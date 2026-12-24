"""
(C) Copyright 2021 Hewlett Packard Enterprise Development LP

Licensed under the Apache License, Version 2.0 (the "License"); you may
not use this file except in compliance with the License. You may obtain
a copy of the License at

https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
License for the specific language governing permissions and limitations
under the License.
"""

# The verdict of the SDK on a peer's certificate, for the X.509 conformance tests.
#
# spiffetls authenticates a peer only during a TLS handshake, so authenticate runs a
# loopback handshake in which a plain pyOpenSSL peer presents the certificate chain. The
# SDK refuses a peer on any error in its verification, so authenticate also observes why:
# an unexpected error fails the case and isn't a rejection.

import base64
import socket
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator, List, Mapping, Optional, Sequence, Tuple, cast

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from OpenSSL import SSL, crypto

from spiffe import X509Source
from spiffe.utils.errors import X509CertificateError
from spiffetls import ListenOptions, _context_generation, _peer_verification, dial, listen
from spiffetls.errors import TLSConnectionError
from spiffetls.mode import ServerTlsMode
from testutils.utils import run_with_time_limit

from peer_harness import (
    ScriptedSource,
    handshake,
    peer_context,
    peer_server,
    tls_recv,
    x509_response,
)
from peer_pki import Leaf, authority, leaf

_TIMEOUT = 10.0
# For a whole handshake. It is above the sum of the network waits, so it ends only a hang
# that they don't bound, such as one in the SDK's verification.
_HANDSHAKE_TIMEOUT = 45.0


def _presented(chain: Sequence[str], private_key: str) -> Leaf:
    """The certificate chain and key that the test peer presents."""
    certs = [x509.load_der_x509_certificate(base64.b64decode(der)) for der in chain]
    key = serialization.load_der_private_key(base64.b64decode(private_key), password=None)
    assert isinstance(key, (ec.EllipticCurvePrivateKey, rsa.RSAPrivateKey))
    return Leaf(certs[0], key, tuple(certs[1:]))


@contextmanager
def _source(bundles: Mapping[str, Sequence[str]]) -> Iterator[X509Source]:
    """An X509Source that holds exactly the given bundles."""
    ders = {
        trust_domain: b"".join(base64.b64decode(der) for der in authorities)
        for trust_domain, authorities in bundles.items()
    }
    # The SVID of the side under test is setup only. It needs a trust domain with a bundle,
    # and the first will do. Its issuer isn't in that bundle.
    own_trust_domain = next(iter(ders))
    own_id = f"spiffe://{own_trust_domain}/under-test"
    response = x509_response(leaf(authority("under-test-ca"), [own_id]), own_id, [])
    response.svids[0].bundle = ders.pop(own_trust_domain)
    for trust_domain, der in ders.items():
        response.federated_bundles[f"spiffe://{trust_domain}"] = der
    source = ScriptedSource(response).source
    try:
        yield source
    finally:
        source.close()


def _verification_failed(error: Optional[BaseException]) -> bool:
    """Whether this side's handshake failed because it refused the peer's certificate.

    An alert received from the peer, an I/O failure and a timeout have another
    reason or another type. OpenSSL reports the reason last, after the errors that led
    to it, such as those of a signature that doesn't verify.
    """
    if type(error) is not SSL.Error:
        return False
    openssl_errors = cast("List[Tuple[str, str, str]]", error.args[0])
    return [reason for _, _, reason in openssl_errors][-1:] == ["certificate verify failed"]


@dataclass
class _Verification:
    """What the side under test saw while verifying the peer's certificate."""

    refused_by_openssl: bool = False
    raised: List[Exception] = field(default_factory=list[Exception])

    def rejected_the_certificate(self) -> bool:
        """Whether a failed verification was a verdict on the certificate.

        X509CertificateError is the SDK's verdict. Without an error from its checks,
        only OpenSSL's own path validation can have refused the certificate.
        """
        if self.raised:
            return all(type(error) is X509CertificateError for error in self.raised)
        return self.refused_by_openssl


@contextmanager
def _observed_verification() -> Iterator[_Verification]:
    """Observes the verification of the contexts built while the block runs."""
    seen = _Verification()
    new_callback = _peer_verification.peer_verify_callback
    authenticate_peer = _peer_verification._authenticate_peer  # pyright: ignore[reportPrivateUsage]

    def observed_callback(*args: Any) -> Any:
        callback = new_callback(*args)

        def verify(
            connection: SSL.Connection,
            cert: crypto.X509,
            errno: int,
            depth: int,
            preverify_ok: int,
        ) -> bool:
            if not preverify_ok:
                seen.refused_by_openssl = True
            return callback(connection, cert, errno, depth, preverify_ok)

        return verify

    def observed_authenticate(*args: Any) -> None:
        try:
            authenticate_peer(*args)
        except Exception as error:
            seen.raised.append(error)
            raise

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(_context_generation, "peer_verify_callback", observed_callback)
        patch.setattr(_peer_verification, "_authenticate_peer", observed_authenticate)
        yield seen


# Each role runs one handshake and returns "accept" or "reject", the values of a
# case's `expected`. Any other failure propagates and fails the case.
def _dial(source: X509Source, presented: Leaf) -> str:
    with peer_server(presented) as (host, port):
        try:
            conn = dial(f"{host}:{port}", source, timeout=_TIMEOUT)
        except TLSConnectionError as e:
            if _verification_failed(e.__cause__):
                return "reject"
            raise
        conn.close()
        return "accept"


@contextmanager
def _peer_client(presented: Leaf, address: Tuple[str, int]) -> Iterator[None]:
    """A plain TLS client that handshakes while the block runs the server side."""
    context = peer_context(SSL.TLS_CLIENT_METHOD, presented)
    sock = socket.create_connection(address, timeout=_TIMEOUT)
    conn = SSL.Connection(context, sock)
    conn.set_connect_state()

    def run() -> None:
        try:
            handshake(conn, _TIMEOUT)
            # A TLS 1.3 client finishes first. Wait for the server's alert or close,
            # so that closing this side can't disturb the server's handshake.
            tls_recv(conn, 1, _TIMEOUT)
        except (SSL.Error, OSError):
            pass

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    try:
        yield
    finally:
        thread.join(_TIMEOUT)
        conn.close()


def _listen(source: X509Source, presented: Leaf) -> str:
    options = ListenOptions(tls_mode=ServerTlsMode.MTLS)
    with listen("127.0.0.1:0", source, options) as listener:
        listener.settimeout(_TIMEOUT)
        with _peer_client(presented, listener.getsockname()[:2]):
            conn, _ = listener.accept()
            try:
                handshake(conn, _TIMEOUT)
            except SSL.Error as e:
                if _verification_failed(e):
                    return "reject"
                raise
            finally:
                conn.close()
            return "accept"


Role = Callable[[X509Source, Leaf], str]
ROLES: Mapping[str, Role] = {"dial": _dial, "listen": _listen}


def authenticate(
    role: Role,
    chain: Sequence[str],
    private_key: str,
    bundles: Mapping[str, Sequence[str]],
) -> str:
    """Authenticates a peer that presents the chain, and returns "accept" or "reject".

    The side under test holds all the bundles, which map a trust domain's name to its
    authorities. Certificates and key are the base64 of their DER encoding. Any failure
    other than a rejection of the certificate propagates.
    """
    with _source(bundles) as source, _observed_verification() as seen:
        presented = _presented(chain, private_key)
        outcome = run_with_time_limit(lambda: role(source, presented), _HANDSHAKE_TIMEOUT)
    # Not an assert: pytest rewrites asserts only in test modules, so python -O would remove it.
    if outcome == "reject" and not seen.rejected_the_certificate():
        raise AssertionError(
            f"refused without a verdict on the certificate, raised: {seen.raised!r}"
        )
    return outcome
