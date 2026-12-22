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

# X509-SVID test vectors from spiffe-conformance, an independent corpus of SPIFFE
# test vectors: https://github.com/maxlambrecht/spiffe-conformance
#
# conformance/x509-svid.json is vectors/x509-svid.json at the tag below, vendored
# unmodified. MANIFEST_SHA256 is its digest in vectors/SHA256SUMS at that tag.
# docs/integration.md at the tag defines how the cases are run, and its "Upgrade
# to a new tag" section how to move to a newer one.
#
# spiffetls authenticates a peer only during a TLS handshake, so each case is a
# loopback handshake in which a plain pyOpenSSL peer presents the case's chain.
# The cases run once through dial and once through listen, each run with its own
# setup check. The SDK refuses a peer on any error in its verification, so the test
# also observes why: an unexpected error is a failed case, not a rejection.

import base64
import hashlib
import json
import socket
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator, List, Optional, Tuple, cast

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

CORPUS_TAG = "v0.4.0"
CORPUS_COMMIT = "816c4fd451464093804c00353be26ced46090afe"
MANIFEST_PATH = Path(__file__).parent / "conformance" / "x509-svid.json"
MANIFEST_SHA256 = "2cd3782e562637a5bdc5bccfdbaf4cf88bd19d936e53cbc41e55f86d38c70f7e"
SETUP_CASE_ID = "V-XSVID-001"
OPERATIONS = {"validate_svid"}
_TIMEOUT = 10.0
# For a whole handshake. It is above the sum of the network waits, so it ends only a hang
# that they don't bound, such as one in the SDK's verification.
_HANDSHAKE_TIMEOUT = 45.0

# Verify the vendored manifest before any case is collected, so a drifted copy
# fails the run instead of running different cases.
_manifest_bytes = MANIFEST_PATH.read_bytes()
assert hashlib.sha256(_manifest_bytes).hexdigest() == MANIFEST_SHA256, (
    f"{MANIFEST_PATH.name} doesn't match spiffe-conformance {CORPUS_TAG}"
)
MANIFEST: dict[str, Any] = json.loads(_manifest_bytes)
assert MANIFEST["format_version"] == 1, "unsupported manifest format_version"

CASES: list[dict[str, Any]] = [case for case in MANIFEST["cases"] if "retired" not in case]

assert OPERATIONS, "no conformance operations declared"
for _operation in OPERATIONS:
    assert _operation in MANIFEST["operations"], f"unknown operation {_operation}"
    assert any(
        case["operation"] == _operation and case["expected"] is not None for case in CASES
    ), f"no scored case for operation {_operation}"


def _presented(case: dict[str, Any]) -> Leaf:
    """The certificate chain and key that the test peer presents."""
    chain = [
        x509.load_der_x509_certificate(base64.b64decode(der)) for der in case["input"]["chain"]
    ]
    key = serialization.load_der_private_key(
        base64.b64decode(case["input"]["private_key"]), password=None
    )
    assert isinstance(key, (ec.EllipticCurvePrivateKey, rsa.RSAPrivateKey))
    return Leaf(chain[0], key, tuple(chain[1:]))


@contextmanager
def _source(case: dict[str, Any]) -> Iterator[X509Source]:
    """An X509Source whose only bundle holds the case's authorities."""
    trust_domain = case["input"]["trust_domain"]
    # The SVID of the side under test is setup only. Its issuer isn't in the bundle,
    # which holds nothing but the case's authorities.
    own_id = f"spiffe://{trust_domain}/under-test"
    response = x509_response(leaf(authority("under-test-ca"), [own_id]), own_id, [])
    response.svids[0].bundle = b"".join(
        base64.b64decode(der) for der in case["input"]["authorities"]
    )
    source = ScriptedSource(response).source
    try:
        yield source
    finally:
        source.close()


def _verification_failed(error: Optional[BaseException]) -> bool:
    """Whether this side's handshake failed because it refused the peer's certificate.

    An alert received from the peer, an I/O failure and a timeout have another
    reason or another type.
    """
    if type(error) is not SSL.Error:
        return False
    openssl_errors = cast("List[Tuple[str, str, str]]", error.args[0])
    return [reason for _, _, reason in openssl_errors] == ["certificate verify failed"]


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


def _run(role: Role, case: dict[str, Any]) -> str:
    with _source(case) as source, _observed_verification() as seen:
        presented = _presented(case)
        outcome = run_with_time_limit(lambda: role(source, presented), _HANDSHAKE_TIMEOUT)
    if outcome == "reject":
        assert seen.rejected_the_certificate(), (
            f"refused without a verdict on the certificate, raised: {seen.raised!r}"
        )
    return outcome


@pytest.fixture(scope="module", params=[_dial, _listen], ids=["dial", "listen"])
def role(request: pytest.FixtureRequest) -> Role:
    """A side under test that passed the setup check.

    A side that refuses every certificate would pass every scored case, so if it
    doesn't accept the conforming leaf, none of its cases run.
    """
    under_test = cast(Role, request.param)
    setup_case = next(case for case in CASES if case["id"] == SETUP_CASE_ID)
    assert _run(under_test, setup_case) == "accept", (
        f"setup check failed: {SETUP_CASE_ID} wasn't accepted"
    )
    return under_test


@pytest.mark.parametrize("case", [pytest.param(case, id=case["id"]) for case in CASES])
def test_x509_svid_conformance(role: Role, case: dict[str, Any]) -> None:
    if case["operation"] not in OPERATIONS:
        pytest.skip(f"unsupported: operation {case['operation']} isn't declared")
    if case["expected"] is None:
        pytest.skip(f"unscored: {case['ambiguity']}")

    assert _run(role, case) == case["expected"]
