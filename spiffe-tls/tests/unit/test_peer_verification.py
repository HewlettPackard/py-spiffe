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

# Peer authentication through every spiffetls entry point.
#
# Every case runs a real handshake. Peer verification must hold independently of
# authorize_fn:
#
# * the leaf meets the X509-SVID section 5.2 profile, and
# * the chain validates against the bundle of the leaf's own trust domain, taken
#   from the source's current state. No other authority can vouch for it.

from __future__ import annotations

import datetime
import http.client
import logging
from contextlib import contextmanager
import socket
import ssl
import threading
import time
from pathlib import Path
from typing import Callable, Iterator, List, Optional, Tuple, cast

import grpc
import pytest
from OpenSSL import SSL, crypto
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

from spiffe import SpiffeId, TrustDomain, X509Source, X509Svid
from spiffe.svid.errors import InvalidLeafCertificateError
from spiffetls import ListenOptions, SpiffeSSLContext, listen
from spiffetls.mode import ClientTlsMode, ServerTlsMode
from spiffetls.tlsconfig import authorize

from peer_harness import (
    Server,
    fetch_presented_chain,
    start_server,
    AuthorizeFn,
    ScriptedSource,
    adapter_accepts,
    connect_to_server,
    dial_accepts,
    handshake,
    peer_context,
    peer_server,
    x509_response,
)
from peer_pki import Authority, Leaf, authority, cross_sign, leaf

TARGET = "spiffe://a.test/admin"
OWN_ID = "spiffe://a.test/victim"

CA_A = authority("CA a.test", "spiffe://a.test")
CA_A_INT = authority("CA a.test intermediate", "spiffe://a.test", parent=CA_A)
CA_A_INT_2 = authority("CA a.test second intermediate", parent=CA_A_INT)
CA_A_NEW = authority("CA a.test rotated", "spiffe://a.test")
CA_B = authority("CA b.test", "spiffe://b.test")
CA_B_INT = authority("CA b.test intermediate", "spiffe://b.test", parent=CA_B)
CA_C = authority("CA c.test", "spiffe://c.test")
CA_WEB = authority("CA outside any SPIFFE bundle")

OWN = leaf(CA_A, [OWN_ID])

ACCEPTED_PEERS = {
    "own-domain": leaf(CA_A, [TARGET]),
    "federated-domain": leaf(CA_B, ["spiffe://b.test/service"]),
    "own-domain-via-intermediate": leaf(CA_A_INT, [TARGET]),
    "own-domain-via-two-intermediates": leaf(CA_A_INT_2, [TARGET]),
    "federated-domain-via-intermediate": leaf(CA_B_INT, ["spiffe://b.test/service"]),
}

REJECTED_PEERS = {
    "local-id-from-federated-ca": leaf(CA_B, [TARGET]),
    "local-id-via-federated-intermediate": leaf(CA_B_INT, [TARGET]),
    "federated-id-from-local-ca": leaf(CA_A, ["spiffe://b.test/x"]),
    "ca-true": leaf(CA_A, [TARGET], ca=True),
    "key-cert-sign": leaf(CA_A, [TARGET], key_cert_sign=True),
    "crl-sign": leaf(CA_A, [TARGET], crl_sign=True),
    "root-path-id": leaf(CA_A, ["spiffe://a.test"]),
    "two-uri-sans": leaf(CA_A, [TARGET, "spiffe://a.test/other"]),
    "dns-san-only": leaf(CA_A, dns=["localhost"]),
    "non-spiffe-uri-san": leaf(CA_A, ["https://a.test/admin"]),
    "root-as-leaf": Leaf(CA_A.cert, CA_A.key),
    "ca-shaped": leaf(
        CA_A, ["spiffe://a.test"], ca=True, key_cert_sign=True, crl_sign=True, eku=None
    ),
    "malformed-spiffe-id": leaf(CA_A, ["spiffe://a.test/admin/"]),
    "unknown-trust-domain": leaf(CA_A, ["spiffe://unknown.test/x"]),
}

AUTHORIZERS: List[Tuple[str, Optional[AuthorizeFn]]] = [
    ("none", None),
    ("any", authorize.authorize_any()),
    ("member_of", authorize.authorize_member_of(TrustDomain("a.test"))),
    ("id", authorize.authorize_id(SpiffeId(TARGET))),
]


def _snapshot(federated: bool = True) -> ScriptedSource:
    return ScriptedSource(
        x509_response(OWN, OWN_ID, [CA_A], {"b.test": [CA_B]} if federated else None)
    )


@contextmanager
def _serving(kind: str, scripted: ScriptedSource) -> Iterator[Server]:
    server = start_server(kind, scripted.source)
    try:
        yield server
    finally:
        server.close()


@pytest.fixture
def scripted() -> Iterator[ScriptedSource]:
    scripted_source = _snapshot()
    yield scripted_source
    scripted_source.source.close()


@pytest.fixture
def source(scripted: ScriptedSource) -> X509Source:
    return scripted.source


def _listen_accepts(
    source: X509Source,
    presented: Leaf,
    authorize_fn: Optional[AuthorizeFn] = None,
    tls_mode: ServerTlsMode = ServerTlsMode.MTLS,
) -> bool:
    server = listen(
        "127.0.0.1:0", source, ListenOptions(tls_mode=tls_mode, authorize_fn=authorize_fn)
    )
    try:
        return _server_accepts(server, presented)
    finally:
        server.close()


def _server_accepts(server: SSL.Connection, presented: Leaf) -> bool:
    result, _ = connect_to_server(
        lambda: server.accept()[0],
        server.getsockname()[:2],
        peer_context(SSL.TLS_CLIENT_METHOD, presented),
    )
    if not result.accepted:
        assert "certificate verify failed" in result.error, result.error
    return result.accepted


def _adapter_server_accepts(context: SpiffeSSLContext, presented: Leaf) -> bool:
    """Server role of SpiffeSSLContext through wrap_socket."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(10)

    def accept() -> SSL.Connection:
        sock, _ = listener.accept()
        sock.settimeout(None)
        return context.wrap_socket(sock, server_side=True).connection

    try:
        result, _ = connect_to_server(
            accept,
            listener.getsockname()[:2],
            peer_context(SSL.TLS_CLIENT_METHOD, presented),
        )
    finally:
        listener.close()
    if not result.accepted:
        assert "certificate verify failed" in result.error, result.error
    return result.accepted


Role = Callable[[X509Source, Leaf, Optional[AuthorizeFn]], bool]

ROLES: List[Tuple[str, Role]] = [("listen", _listen_accepts), ("dial", dial_accepts)]


def _adapter_client(source: X509Source, presented: Leaf) -> bool:
    return adapter_accepts(SpiffeSSLContext(source), presented)


def _adapter_server(source: X509Source, presented: Leaf) -> bool:
    context = SpiffeSSLContext(source, protocol=SSL.TLS_SERVER_METHOD)
    return _adapter_server_accepts(context, presented)


ADAPTER_ROLES = [("client", _adapter_client), ("server", _adapter_server)]


@pytest.mark.parametrize(
    "authorize_fn", [a for _, a in AUTHORIZERS[:3]], ids=["none", "any", "member_of"]
)
@pytest.mark.parametrize("role", [r for _, r in ROLES], ids=[n for n, _ in ROLES])
@pytest.mark.parametrize(
    "case",
    ["own-domain", "own-domain-via-intermediate", "own-domain-via-two-intermediates"],
)
def test_conforming_own_domain_peer_is_accepted(
    source: X509Source, role: Role, authorize_fn: Optional[AuthorizeFn], case: str
) -> None:
    assert role(source, ACCEPTED_PEERS[case], authorize_fn)


@pytest.mark.parametrize("role", [r for _, r in ROLES], ids=[n for n, _ in ROLES])
def test_control_peer_is_accepted_by_exact_id_authorizer(
    source: X509Source, role: Role
) -> None:
    assert role(source, ACCEPTED_PEERS["own-domain"], AUTHORIZERS[3][1])


@pytest.mark.parametrize(
    "authorize_fn", [a for _, a in AUTHORIZERS], ids=[n for n, _ in AUTHORIZERS]
)
@pytest.mark.parametrize("role", [r for _, r in ROLES], ids=[n for n, _ in ROLES])
@pytest.mark.parametrize("uri", ["SPIFFE://a.test/admin", "Spiffe://a.test/admin"])
def test_peer_with_a_mixed_case_scheme_is_accepted_as_the_lowercase_id(
    source: X509Source, role: Role, authorize_fn: Optional[AuthorizeFn], uri: str
) -> None:
    # The scheme of a SPIFFE ID is case-insensitive. The exact-ID authorizer expects
    # the lower-case TARGET, so it accepts only if the peer is read as that ID.
    assert role(source, leaf(CA_A, [uri]), authorize_fn)


@pytest.mark.parametrize("role", [r for _, r in ROLES], ids=[n for n, _ in ROLES])
@pytest.mark.parametrize("case", ["federated-domain", "federated-domain-via-intermediate"])
def test_conforming_federated_peer_is_accepted(
    source: X509Source, role: Role, case: str
) -> None:
    assert role(source, ACCEPTED_PEERS[case], None)


@pytest.mark.parametrize(
    "authorize_fn", [a for _, a in AUTHORIZERS], ids=[n for n, _ in AUTHORIZERS]
)
@pytest.mark.parametrize("role", [r for _, r in ROLES], ids=[n for n, _ in ROLES])
@pytest.mark.parametrize("case", list(REJECTED_PEERS))
def test_invalid_peer_is_rejected_under_every_authorizer(
    source: X509Source, role: Role, authorize_fn: Optional[AuthorizeFn], case: str
) -> None:
    assert not role(source, REJECTED_PEERS[case], authorize_fn)


@pytest.mark.parametrize("role", [r for _, r in ROLES], ids=[n for n, _ in ROLES])
@pytest.mark.parametrize("case", list(REJECTED_PEERS))
def test_invalid_peer_never_reaches_permissive_authorize_fn(
    source: X509Source, role: Role, case: str
) -> None:
    calls: List[crypto.X509] = []

    def permissive(cert: crypto.X509) -> bool:
        calls.append(cert)
        return True

    assert not role(source, REJECTED_PEERS[case], permissive)
    assert not calls


@pytest.mark.parametrize("role", [r for _, r in ROLES], ids=[n for n, _ in ROLES])
def test_authorize_fn_still_decides_for_a_valid_peer(source: X509Source, role: Role) -> None:
    calls: List[crypto.X509] = []

    def deny(cert: crypto.X509) -> bool:
        calls.append(cert)
        return False

    assert not role(source, ACCEPTED_PEERS["own-domain-via-intermediate"], deny)
    assert len(calls) == 1


class _LookupFailed(Exception):
    pass


@pytest.mark.parametrize("role", [r for _, r in ROLES], ids=[n for n, _ in ROLES])
def test_authorize_fn_that_raises_rejects_the_peer(
    source: X509Source, role: Role, caplog: pytest.LogCaptureFixture
) -> None:
    def raises(cert: crypto.X509) -> bool:
        raise _LookupFailed("no entry for this peer")

    # The role helpers require a plain "certificate verify failed" handshake error. An
    # exception left in pyOpenSSL's context can surface on another connection instead.
    assert not role(source, ACCEPTED_PEERS["own-domain-via-intermediate"], raises)
    assert any("_LookupFailed" in r.getMessage() for r in caplog.records)


def test_authorize_fn_exception_does_not_reach_another_connection(
    source: X509Source,
) -> None:
    calls: List[crypto.X509] = []

    def raises_once(cert: crypto.X509) -> bool:
        calls.append(cert)
        if len(calls) == 1:
            raise _LookupFailed("no entry for this peer")
        return True

    peer = ACCEPTED_PEERS["own-domain-via-intermediate"]
    server = listen("127.0.0.1:0", source, ListenOptions(authorize_fn=raises_once))
    try:
        context = server.get_context()
        assert not _server_accepts(server, peer)
        # Before 26.5, pyOpenSSL kept an exception raised in the verify callback on the
        # context and raised it from the next failing call of any connection made from
        # that context. Later connections from the same context must fail, or succeed,
        # on their own merits: _server_accepts requires a plain "certificate verify
        # failed" rejection, and connect_to_server fails on any other server exception.
        assert not _server_accepts(server, REJECTED_PEERS["unknown-trust-domain"])
        assert _server_accepts(server, peer)
        assert server.get_context() is context
        assert len(calls) == 2
    finally:
        server.close()


@pytest.mark.parametrize("role", [r for _, r in ROLES], ids=[n for n, _ in ROLES])
@pytest.mark.parametrize("result", ["denied", 1, object()], ids=["str", "int", "object"])
def test_only_true_from_authorize_fn_authorizes(
    source: X509Source, role: Role, result: object
) -> None:
    assert not role(
        source,
        ACCEPTED_PEERS["own-domain-via-intermediate"],
        lambda cert: result,  # type: ignore[arg-type,return-value]
    )


class _UnprintableError(Exception):
    def __repr__(self) -> str:
        raise RuntimeError("repr failed")

    def __str__(self) -> str:
        raise RuntimeError("str failed")


@pytest.mark.parametrize("role", [r for _, r in ROLES], ids=[n for n, _ in ROLES])
def test_authorize_fn_error_that_cannot_be_logged_still_rejects_the_peer(
    source: X509Source, role: Role
) -> None:
    def raises(cert: crypto.X509) -> bool:
        raise _UnprintableError()

    assert not role(source, ACCEPTED_PEERS["own-domain-via-intermediate"], raises)


def _returns_one(cert: crypto.X509) -> bool:
    return 1  # type: ignore[return-value]  # pyright: ignore[reportReturnType]


class _FailingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        raise RuntimeError("filter failed")


@pytest.mark.parametrize("role", [r for _, r in ROLES], ids=[n for n, _ in ROLES])
@pytest.mark.parametrize(
    "peer,authorize_fn",
    [
        (REJECTED_PEERS["local-id-from-federated-ca"], None),
        (ACCEPTED_PEERS["own-domain-via-intermediate"], _returns_one),
    ],
    ids=["authentication", "authorization"],
)
def test_rejection_that_cannot_be_logged_still_rejects_the_peer(
    source: X509Source,
    role: Role,
    peer: Leaf,
    authorize_fn: Optional[AuthorizeFn],
) -> None:
    logger = logging.getLogger("spiffetls._peer_verification")
    failing = _FailingFilter()
    logger.addFilter(failing)
    try:
        assert not role(source, peer, authorize_fn)
    finally:
        logger.removeFilter(failing)


def _anonymous_server_completes_handshake(context: SpiffeSSLContext) -> bool:
    """Connects the adapter's client role to a TLS 1.2 server that has no certificate."""
    server_context = SSL.Context(SSL.TLS_SERVER_METHOD)
    server_context.set_max_proto_version(SSL.TLS1_2_VERSION)
    server_context.set_cipher_list(b"aNULL:@SECLEVEL=0")
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(10)

    def serve() -> None:
        try:
            sock, _ = listener.accept()
        except OSError:
            return
        conn = SSL.Connection(server_context, sock)
        conn.set_accept_state()
        try:
            handshake(conn)
        except (SSL.Error, OSError):
            pass
        finally:
            sock.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    sock = socket.create_connection(listener.getsockname()[:2], timeout=10)
    sock.settimeout(None)
    try:
        wrapped = context.wrap_socket(sock)
    except ssl.SSLError:
        return False
    finally:
        thread.join(10)
        listener.close()
    wrapped.close()
    return True


@pytest.mark.parametrize("ciphers", ["ALL:@SECLEVEL=0", "HIGH:@SECLEVEL=0"])
def test_adapter_client_never_negotiates_a_suite_without_server_authentication(
    source: X509Source, ciphers: str
) -> None:
    context = SpiffeSSLContext(source)
    context.set_ciphers(ciphers)

    assert not _anonymous_server_completes_handshake(context)


def test_adapter_rejects_a_cipher_string_of_only_anonymous_suites(source: X509Source) -> None:
    context = SpiffeSSLContext(source)

    with pytest.raises(SSL.Error):
        context.set_ciphers("aNULL:@SECLEVEL=0")


@pytest.mark.parametrize("ciphers", ["ALL:@SECLEVEL=0\x00", b"ALL:@SECLEVEL=0\x00"])
def test_adapter_rejects_a_cipher_string_with_a_nul_character(
    source: X509Source, ciphers: str | bytes
) -> None:
    # OpenSSL reads the cipher string up to the first NUL character.
    context = SpiffeSSLContext(source)
    before = context._ctx  # pyright: ignore[reportPrivateUsage]

    with pytest.raises(ValueError):
        context.set_ciphers(ciphers)

    assert context._ctx is before  # pyright: ignore[reportPrivateUsage]
    assert not _anonymous_server_completes_handshake(context)


def test_adapter_keeps_working_with_a_legacy_cipher_string(source: X509Source) -> None:
    context = SpiffeSSLContext(source)
    context.set_ciphers("ALL:@SECLEVEL=0")

    assert adapter_accepts(context, ACCEPTED_PEERS["own-domain"])


@pytest.mark.parametrize(
    "role", [r for _, r in ADAPTER_ROLES], ids=[n for n, _ in ADAPTER_ROLES]
)
@pytest.mark.parametrize("case", list(ACCEPTED_PEERS))
def test_adapter_accepts_conforming_peer(
    source: X509Source, role: Callable[[X509Source, Leaf], bool], case: str
) -> None:
    assert role(source, ACCEPTED_PEERS[case])


@pytest.mark.parametrize(
    "role", [r for _, r in ADAPTER_ROLES], ids=[n for n, _ in ADAPTER_ROLES]
)
@pytest.mark.parametrize("case", list(REJECTED_PEERS))
def test_adapter_rejects_invalid_peer(
    source: X509Source, role: Callable[[X509Source, Leaf], bool], case: str
) -> None:
    assert not role(source, REJECTED_PEERS[case])


@pytest.mark.parametrize("verify_mode", [ssl.CERT_REQUIRED, ssl.CERT_OPTIONAL])
@pytest.mark.parametrize("case", ["local-id-from-federated-ca", "ca-true", "dns-san-only"])
def test_adapter_verify_mode_setter_keeps_peer_verification(
    source: X509Source, verify_mode: ssl.VerifyMode, case: str
) -> None:
    context = SpiffeSSLContext(source)
    context.verify_mode = verify_mode

    assert not adapter_accepts(context, REJECTED_PEERS[case])
    assert adapter_accepts(context, ACCEPTED_PEERS["own-domain-via-intermediate"])


@pytest.mark.parametrize(
    "case,expected", [("own-domain", True), ("local-id-from-federated-ca", False)]
)
def test_adapter_through_stdlib_http_client(
    source: X509Source, case: str, expected: bool
) -> None:
    peer = {**ACCEPTED_PEERS, **REJECTED_PEERS}[case]
    with peer_server(peer) as (host, port):
        client = http.client.HTTPSConnection(
            host,
            port,
            # SpiffeSSLContext is an ssl.SSLContext at runtime but not to the type checker.
            context=cast(ssl.SSLContext, SpiffeSSLContext(source)),
            timeout=None,
        )
        try:
            if expected:
                client.request("GET", "/")
                assert client.getresponse().status == 200
            else:
                with pytest.raises(ssl.SSLError, match="certificate verify failed"):
                    client.request("GET", "/")
        finally:
            client.close()


# Characterization of the current certificate purpose check.
#
# These leaves come from the peer's own trust domain and meet the leaf profile. Only
# OpenSSL's pass over the context's store checks their purpose: the check against the
# trust domain bundle sets none. The cases fail if the verify callback stops honoring
# that pass. They do not decide which extended key usages validators must require.

SERVER_AUTH = ExtendedKeyUsageOID.SERVER_AUTH
CLIENT_AUTH = ExtendedKeyUsageOID.CLIENT_AUTH
CODE_SIGNING = ExtendedKeyUsageOID.CODE_SIGNING

# Each verifier, with the purpose its peer needs and the opposite role's purpose.
PURPOSE_ROLES = [
    pytest.param(_listen_accepts, CLIENT_AUTH, SERVER_AUTH, id="listen"),
    pytest.param(dial_accepts, SERVER_AUTH, CLIENT_AUTH, id="dial"),
    pytest.param(_adapter_server, CLIENT_AUTH, SERVER_AUTH, id="adapter-server"),
    pytest.param(_adapter_client, SERVER_AUTH, CLIENT_AUTH, id="adapter-client"),
]


@pytest.mark.parametrize("role,needed,opposite", PURPOSE_ROLES)
def test_peer_with_only_the_needed_purpose_is_accepted(
    source: X509Source,
    role: Callable[[X509Source, Leaf], bool],
    needed: x509.ObjectIdentifier,
    opposite: x509.ObjectIdentifier,
) -> None:
    assert role(source, leaf(CA_A, [TARGET], eku=[needed]))


@pytest.mark.parametrize("wrong", ["code-signing-only", "opposite-role-only"])
@pytest.mark.parametrize("role,needed,opposite", PURPOSE_ROLES)
def test_peer_with_wrong_purpose_is_rejected(
    source: X509Source,
    role: Callable[[X509Source, Leaf], bool],
    needed: x509.ObjectIdentifier,
    opposite: x509.ObjectIdentifier,
    wrong: str,
) -> None:
    eku = CODE_SIGNING if wrong == "code-signing-only" else opposite

    # The role helpers also require the failure to be "certificate verify failed".
    assert not role(source, leaf(CA_A, [TARGET], eku=[eku]))


# Peer leaves outside their validity period.

_NOW = datetime.datetime.now(datetime.timezone.utc)
_MINUTE = datetime.timedelta(minutes=1)

# Both windows lie within the validity of CA_A and CA_B, so that only the leaf's own
# validity is at fault.
_EXPIRED = (_NOW - 50 * _MINUTE, _NOW - 10 * _MINUTE)
_NOT_YET_VALID = (_NOW + 10 * _MINUTE, _NOW + 50 * _MINUTE)
_FEDERATED_ID = "spiffe://b.test/service"

VALIDITY_PEERS = {
    "expired": leaf(CA_A, [TARGET], not_before=_EXPIRED[0], not_after=_EXPIRED[1]),
    "not-yet-valid": leaf(
        CA_A, [TARGET], not_before=_NOT_YET_VALID[0], not_after=_NOT_YET_VALID[1]
    ),
    "expired-federated": leaf(
        CA_B, [_FEDERATED_ID], not_before=_EXPIRED[0], not_after=_EXPIRED[1]
    ),
    "not-yet-valid-federated": leaf(
        CA_B, [_FEDERATED_ID], not_before=_NOT_YET_VALID[0], not_after=_NOT_YET_VALID[1]
    ),
}

PEER_ROLES = [
    pytest.param(_listen_accepts, id="listen"),
    pytest.param(dial_accepts, id="dial"),
    pytest.param(_adapter_server, id="adapter-server"),
    pytest.param(_adapter_client, id="adapter-client"),
]


@pytest.mark.parametrize("role", PEER_ROLES)
@pytest.mark.parametrize("case", list(VALIDITY_PEERS))
def test_peer_outside_its_validity_period_is_rejected(
    source: X509Source, role: Callable[[X509Source, Leaf], bool], case: str
) -> None:
    # The chain is otherwise valid for its trust domain. The role helpers also require
    # the failure to be "certificate verify failed".
    assert not role(source, VALIDITY_PEERS[case])


@pytest.mark.parametrize("role", [r for _, r in ROLES], ids=[n for n, _ in ROLES])
@pytest.mark.parametrize("case", list(VALIDITY_PEERS))
def test_peer_outside_its_validity_period_never_reaches_permissive_authorize_fn(
    source: X509Source, role: Role, case: str
) -> None:
    calls: List[crypto.X509] = []

    def permissive(cert: crypto.X509) -> bool:
        calls.append(cert)
        return True

    assert not role(source, VALIDITY_PEERS[case], permissive)
    assert not calls


# Peer leaves without Basic Constraints or Key Usage.
#
# The X509-SVID specification requires leaves to be issued with cA false (section 4.1)
# and with Key Usage that sets digitalSignature (section 4.3). For validation, section
# 5.2 requires cA to be false and keyCertSign and cRLSign not to be set; it doesn't say
# how to treat a leaf without the extensions. X509Svid rejects such a leaf. Peer
# verification checks the extensions only when they are present, so it accepts one.
#
# The tests below pin that acceptance, which is not the intended contract: spiffe-tls
# 0.6.0 is to reject these leaves as hardening. When these tests fail because of that,
# replace them with tests that assert the rejection.

MISSING_EXTENSION_PEERS = {
    "no-basic-constraints": leaf(CA_A, [TARGET], basic_constraints=False),
    "no-key-usage": leaf(CA_A, [TARGET], key_usage=False),
    "no-basic-constraints-and-no-key-usage": leaf(
        CA_A, [TARGET], basic_constraints=False, key_usage=False
    ),
}


@pytest.mark.parametrize("role", PEER_ROLES)
@pytest.mark.parametrize("case", list(MISSING_EXTENSION_PEERS))
def test_characterization_peer_leaf_missing_basic_constraints_or_key_usage_is_accepted(
    source: X509Source, role: Callable[[X509Source, Leaf], bool], case: str
) -> None:
    # Characterizes today's behavior, which spiffe-tls 0.6.0 is to change.
    assert role(source, MISSING_EXTENSION_PEERS[case])


@pytest.mark.parametrize("case", list(MISSING_EXTENSION_PEERS))
def test_svid_admission_rejects_a_leaf_missing_basic_constraints_or_key_usage(
    case: str,
) -> None:
    # The contrast the characterization tests above pin: the same leaves that
    # authenticate as peers cannot be loaded as an SVID.
    peer = MISSING_EXTENSION_PEERS[case]

    with pytest.raises(InvalidLeafCertificateError):
        X509Svid.parse_raw(peer.chain_der(), peer.key_der())


# System trust store (WebPKI opt-ins). The extra authority stands in for a system root.

SYSTEM_ROOT_PEERS = {
    "spiffe-id": leaf(CA_WEB, [TARGET]),
    "dns-only": leaf(CA_WEB, dns=["localhost"]),
    "unknown-domain-spiffe-id": leaf(CA_WEB, ["spiffe://unknown.test/x"]),
}


@pytest.fixture
def system_root(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    bundle = tmp_path / "system-roots.pem"
    bundle.write_bytes(CA_WEB.cert.public_bytes(serialization.Encoding.PEM))
    certs_dir = tmp_path / "certs"
    certs_dir.mkdir()
    monkeypatch.setenv("SSL_CERT_FILE", str(bundle))
    monkeypatch.setenv("SSL_CERT_DIR", str(certs_dir))


@pytest.mark.usefixtures("system_root")
@pytest.mark.parametrize(
    "authorize_fn", [a for _, a in AUTHORIZERS], ids=[n for n, _ in AUTHORIZERS]
)
@pytest.mark.parametrize("case", list(SYSTEM_ROOT_PEERS))
def test_system_root_never_authenticates_a_peer(
    source: X509Source, authorize_fn: Optional[AuthorizeFn], case: str
) -> None:
    peer = SYSTEM_ROOT_PEERS[case]

    assert not _listen_accepts(source, peer, authorize_fn, ServerTlsMode.MTLS_WEB)
    assert not dial_accepts(source, peer, authorize_fn, ClientTlsMode.TLS_WEB)


@pytest.mark.usefixtures("system_root")
@pytest.mark.parametrize("case", list(SYSTEM_ROOT_PEERS))
def test_system_root_never_authenticates_through_adapter(
    source: X509Source, case: str
) -> None:
    context = SpiffeSSLContext(source, use_system_trusted_cas=True)

    assert not adapter_accepts(context, SYSTEM_ROOT_PEERS[case])


@pytest.mark.usefixtures("system_root")
def test_web_modes_still_accept_conforming_spiffe_peers(source: X509Source) -> None:
    peer = ACCEPTED_PEERS["own-domain"]

    assert _listen_accepts(source, peer, None, ServerTlsMode.MTLS_WEB)
    assert dial_accepts(source, peer, None, ClientTlsMode.TLS_WEB)
    assert adapter_accepts(SpiffeSSLContext(source, use_system_trusted_cas=True), peer)


# The trust decision reads the source's current snapshot, also on long-lived contexts.


def _long_lived_verdicts(
    source: X509Source,
) -> Tuple[Callable[[Leaf], Tuple[bool, bool]], SSL.Connection]:
    server = listen("127.0.0.1:0", source)
    adapter = SpiffeSSLContext(source)

    def verdicts(peer: Leaf) -> Tuple[bool, bool]:
        return _server_accepts(server, peer), adapter_accepts(adapter, peer)

    return verdicts, server


@pytest.mark.parametrize("federated", [None, {"c.test": [CA_C]}], ids=["empty", "replaced"])
def test_withdrawn_federated_bundle_stops_authenticating(
    scripted: ScriptedSource, federated: Optional[dict[str, list[Authority]]]
) -> None:
    peer = ACCEPTED_PEERS["federated-domain"]
    verdicts, server = _long_lived_verdicts(scripted.source)
    try:
        assert verdicts(peer) == (True, True)

        scripted.update(x509_response(OWN, OWN_ID, [CA_A], federated))

        assert verdicts(peer) == (False, False)
    finally:
        server.close()


def test_exit_on_the_update_that_withdraws_a_federated_bundle_stops_authenticating(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    withdrawn = threading.Event()
    watcher_left = threading.Event()

    def pick(svids: List[X509Svid]) -> X509Svid:
        if withdrawn.is_set():
            raise SystemExit("no matching SVID")
        return svids[0]

    def on_thread_exit(_: threading.ExceptHookArgs) -> None:
        watcher_left.set()

    monkeypatch.setattr(threading, "excepthook", on_thread_exit)
    scripted = ScriptedSource(
        x509_response(OWN, OWN_ID, [CA_A], {"b.test": [CA_B]}), svid_picker=pick
    )
    peer = ACCEPTED_PEERS["federated-domain"]
    verdicts, server = _long_lived_verdicts(scripted.source)
    try:
        assert verdicts(peer) == (True, True)

        withdrawn.set()
        scripted.enqueue(x509_response(OWN, OWN_ID, [CA_A]))
        assert watcher_left.wait(10), "the watcher did not end"

        assert verdicts(peer) == (False, False)
    finally:
        server.close()
        scripted.source.close()


def test_added_federated_bundle_starts_authenticating() -> None:
    scripted = _snapshot(federated=False)
    peer = ACCEPTED_PEERS["federated-domain"]
    verdicts, server = _long_lived_verdicts(scripted.source)
    try:
        assert verdicts(peer) == (False, False)

        scripted.update(x509_response(OWN, OWN_ID, [CA_A], {"b.test": [CA_B]}))

        assert verdicts(peer) == (True, True)
    finally:
        server.close()
        scripted.source.close()


def test_removed_own_domain_root_stops_authenticating(scripted: ScriptedSource) -> None:
    old_peer = ACCEPTED_PEERS["own-domain"]
    new_peer = leaf(CA_A_NEW, [TARGET])
    verdicts, server = _long_lived_verdicts(scripted.source)
    try:
        assert verdicts(old_peer) == (True, True)

        scripted.update(x509_response(leaf(CA_A_NEW, [OWN_ID]), OWN_ID, [CA_A_NEW]))

        assert verdicts(old_peer) == (False, False)
        assert verdicts(new_peer) == (True, True)
    finally:
        server.close()


def test_root_moved_to_another_domain_stops_vouching_for_the_first(
    scripted: ScriptedSource,
) -> None:
    peer = ACCEPTED_PEERS["own-domain"]
    verdicts, server = _long_lived_verdicts(scripted.source)
    try:
        assert verdicts(peer) == (True, True)

        scripted.update(
            x509_response(
                leaf(CA_A_NEW, [OWN_ID]), OWN_ID, [CA_A_NEW], {"b.test": [CA_B, CA_A]}
            )
        )

        assert verdicts(peer) == (False, False)
    finally:
        server.close()


@pytest.mark.parametrize("how", ["closed", "terminal-error"])
def test_unavailable_source_fails_closed(scripted: ScriptedSource, how: str) -> None:
    peer = ACCEPTED_PEERS["own-domain"]
    verdicts, server = _long_lived_verdicts(scripted.source)
    try:
        assert verdicts(peer) == (True, True)

        if how == "closed":
            scripted.source.close()
        else:
            scripted.fail(grpc.StatusCode.INVALID_ARGUMENT)
            _wait_until(scripted.source.is_closed)

        assert verdicts(peer) == (False, False)
    finally:
        server.close()


@pytest.mark.parametrize("kind", ["listen", "adapter-server"])
def test_unavailable_source_still_serves_clients_that_present_no_certificate(
    scripted: ScriptedSource, kind: str
) -> None:
    # Documented: the source's availability matters to handshakes that verify a peer
    # certificate. With no certificate to verify, an optional-certificate server completes.
    with _serving(kind, scripted) as server:
        assert fetch_presented_chain(server.address)

        scripted.source.close()

        assert fetch_presented_chain(server.address)
        with pytest.raises(SSL.Error):
            fetch_presented_chain(
                server.address,
                peer_context(SSL.TLS_CLIENT_METHOD, ACCEPTED_PEERS["own-domain"]),
            )


def _wait_until(predicate: Callable[[], bool]) -> None:
    deadline = time.monotonic() + 10
    while not predicate():
        assert time.monotonic() < deadline, "condition not reached"
        time.sleep(0.01)


# Documented limitation. OpenSSL's pass over the combined store prefers a certificate it
# holds over the one the peer sent. With a cross-signed intermediate in another domain's
# bundle, it builds the path under that domain, and the peer's own certificate for the
# intermediate is not available to the check against the peer's bundle.

# CA_A_INT's name and key, certified by b.test.
CA_A_INT_CROSS_BY_B = cross_sign(CA_A_INT, CA_B)


@pytest.mark.parametrize("role", [r for _, r in ROLES], ids=[n for n, _ in ROLES])
@pytest.mark.parametrize(
    "b_bundle,accepted",
    [([CA_B], True), ([CA_B, CA_A_INT_CROSS_BY_B], False)],
    ids=["control", "cross-signed-intermediate-in-other-bundle"],
)
def test_cross_signed_intermediate_in_another_bundle_fails_closed(
    role: Role,
    b_bundle: List[Authority],
    accepted: bool,
    caplog: pytest.LogCaptureFixture,
) -> None:
    scripted = ScriptedSource(x509_response(OWN, OWN_ID, [CA_A], {"b.test": b_bundle}))
    try:
        peer = ACCEPTED_PEERS["own-domain-via-intermediate"]

        assert role(scripted.source, peer, None) is accepted
    finally:
        scripted.source.close()

    # The rejection comes from the scoped check: OpenSSL's first pass succeeded.
    scoped_rejections = [r for r in caplog.records if r.name == "spiffetls._peer_verification"]
    assert bool(scoped_rejections) is not accepted
    if not accepted:
        _assert_names_claimed_id(scoped_rejections[0].getMessage(), TARGET, "a.test")


def _assert_names_claimed_id(message: str, spiffe_id: str, trust_domain: str) -> None:
    # The ID comes from an unauthenticated certificate, so the message must say so.
    assert "claimed" in message
    assert f"'{spiffe_id}'" in message
    assert f"'{trust_domain}'" in message


@pytest.mark.parametrize("role", [r for _, r in ROLES], ids=[n for n, _ in ROLES])
def test_rejection_of_an_id_outside_the_issuers_domain_names_the_claimed_id(
    source: X509Source, role: Role, caplog: pytest.LogCaptureFixture
) -> None:
    # CA_A is trusted for a.test, but the leaf claims an ID in b.test.
    assert not role(source, REJECTED_PEERS["federated-id-from-local-ca"], None)

    rejections = [r for r in caplog.records if r.name == "spiffetls._peer_verification"]
    assert len(rejections) == 1, [r.getMessage() for r in rejections]
    _assert_names_claimed_id(rejections[0].getMessage(), "spiffe://b.test/x", "b.test")


@pytest.mark.parametrize("role", [r for _, r in ROLES], ids=[n for n, _ in ROLES])
def test_rejection_log_line_bounds_the_claimed_id(
    source: X509Source, role: Role, caplog: pytest.LogCaptureFixture
) -> None:
    # A holder of a trusted authority's key chooses the text of the claimed ID.
    claimed = "spiffe://a.test/" + "a" * 60_000
    assert not role(source, leaf(CA_B, [claimed]), None)

    rejections = [r for r in caplog.records if r.name == "spiffetls._peer_verification"]
    assert len(rejections) == 1
    message = rejections[0].getMessage()
    assert message.startswith("Rejected peer certificate: Peer chain for claimed SPIFFE ID")
    assert "spiffe://a.test/aaaa" in message
    assert len(message) <= 1024


@pytest.mark.parametrize("role", [r for _, r in ROLES], ids=[n for n, _ in ROLES])
def test_authorizer_log_line_bounds_the_peer_id(
    source: X509Source, role: Role, caplog: pytest.LogCaptureFixture
) -> None:
    # The peer is authenticated in b.test, so the authorizer sees an ID it chose.
    peer = leaf(CA_B, ["spiffe://b.test/" + "a" * 60_000])
    authorize_fn = authorize.authorize_one_of({SpiffeId(TARGET)})

    assert not role(source, peer, authorize_fn)

    messages = [r.getMessage() for r in caplog.records if r.name.startswith("spiffetls")]
    assert messages
    assert all(len(m) <= 1024 for m in messages), [len(m) for m in messages]


@pytest.mark.parametrize(
    "role", [r for _, r in ADAPTER_ROLES], ids=[n for n, _ in ADAPTER_ROLES]
)
def test_cross_signed_intermediate_fails_closed_through_adapter(
    role: Callable[[X509Source, Leaf], bool],
) -> None:
    scripted = ScriptedSource(
        x509_response(OWN, OWN_ID, [CA_A], {"b.test": [CA_B, CA_A_INT_CROSS_BY_B]})
    )
    try:
        assert not role(scripted.source, ACCEPTED_PEERS["own-domain-via-intermediate"])
    finally:
        scripted.source.close()
