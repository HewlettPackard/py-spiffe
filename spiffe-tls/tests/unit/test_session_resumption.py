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

# TLS session resumption on the contexts the package builds.
#
# A resumed handshake does not run the verify callback, so neither the SPIFFE checks
# nor authorize_fn would see the peer, and an expired peer certificate would not be
# noticed. Every server must therefore run a full handshake for a client that offers
# a previous session: with TLS 1.2 session IDs and tickets and TLS 1.3 tickets, with
# any OpenSSL version, and even when a session ID context is set on its context. No
# public API sets one; the tests set it through a private hook, because it is what
# makes OpenSSL resume at all.

from __future__ import annotations

import datetime
import importlib
import socket
import ssl
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Callable, Dict, Iterator, List, Optional, Tuple

import pytest
from OpenSSL import SSL, crypto
from OpenSSL._util import lib as openssl_lib  # pyright: ignore[reportMissingImports]

import spiffetls._context_generation as context_generation
from spiffe import X509Source
from spiffetls import ListenOptions, SpiffeSSLContext, create_ssl_context, dial, listen
from spiffetls._peer_verification import peer_verify_callback

from peer_harness import (
    AuthorizeFn,
    ScriptedSource,
    handshake,
    peer_context,
    peer_server,
    tls_recv,
    tls_send,
    tls_shutdown,
    x509_response,
)
from peer_pki import Leaf, authority, leaf

_TIMEOUT = 10.0

OWN_ID = "spiffe://a.test/server"
CA = authority("CA a.test", "spiffe://a.test")
OWN = leaf(CA, [OWN_ID])
PEER = leaf(CA, ["spiffe://a.test/client"])


@dataclass(frozen=True)
class TlsCase:
    version: int
    # OP_NO_TICKET on the client makes a TLS 1.2 server fall back to session IDs.
    client_options: int


TLS_CASES = {
    "tls1.2-session-id": TlsCase(SSL.TLS1_2_VERSION, SSL.OP_NO_TICKET),
    "tls1.2-ticket": TlsCase(SSL.TLS1_2_VERSION, 0),
    "tls1.3-ticket": TlsCase(SSL.TLS1_3_VERSION, 0),
}

SERVER_KINDS = ["listen", "adapter-server", "create_ssl_context"]
AUTHORIZING_SERVER_KINDS = ["listen", "create_ssl_context"]


def _resumed(conn: SSL.Connection) -> bool:
    # pyOpenSSL has no wrapper for SSL_session_reused.
    return bool(openssl_lib.SSL_session_reused(conn._ssl))  # pyright: ignore[reportPrivateUsage, reportUnknownMemberType, reportUnknownArgumentType]


def _client_context(case: TlsCase, presented: Leaf = PEER) -> SSL.Context:
    context = peer_context(SSL.TLS_CLIENT_METHOD, presented)
    context.set_min_proto_version(case.version)
    context.set_max_proto_version(case.version)
    if case.client_options:
        context.set_options(case.client_options)
    return context


@dataclass
class Handshake:
    accepted: bool = False
    server_resumed: Optional[bool] = None
    client_resumed: Optional[bool] = None
    error: str = ""
    session: Optional[SSL.Session] = None


@dataclass
class Endpoint:
    address: Tuple[str, int]
    accept: Callable[[], SSL.Connection]


def _connect(
    endpoint: Endpoint, client_context: SSL.Context, session: Optional[SSL.Session] = None
) -> Handshake:
    """Connects a plain client that offers session, if given, to a server under test.

    An application data round trip makes a TLS 1.3 server-side rejection observable
    and delivers TLS 1.3 tickets before the client's session is taken.
    """
    result = Handshake()
    failures: List[BaseException] = []

    def serve() -> None:
        try:
            conn = endpoint.accept()
            try:
                handshake(conn)
                result.accepted = True
                result.server_resumed = _resumed(conn)
                tls_send(conn, b"pong:" + tls_recv(conn, 16))
                tls_shutdown(conn)
            except (SSL.Error, OSError) as e:
                result.accepted = False
                result.error = repr(e)
            finally:
                conn.close()
        except BaseException as e:
            failures.append(e)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    sock = socket.create_connection(endpoint.address, timeout=_TIMEOUT)
    client = SSL.Connection(client_context, sock)
    client.set_connect_state()
    if session is not None:
        client.set_session(session)
    try:
        handshake(client)
        result.client_resumed = _resumed(client)
        tls_send(client, b"ping")
        tls_recv(client, 64)
        result.session = client.get_session()
        # A clean close_notify keeps the client session resumable.
        tls_shutdown(client)
    except (SSL.Error, OSError):
        pass
    finally:
        client.close()
        thread.join(_TIMEOUT)
    assert not thread.is_alive(), "server thread did not finish"
    assert not failures, failures
    return result


@contextmanager
def _raw_listener() -> Iterator[socket.socket]:
    raw = socket.socket()
    raw.bind(("127.0.0.1", 0))
    raw.listen(4)
    raw.settimeout(_TIMEOUT)
    try:
        yield raw
    finally:
        raw.close()


def _accepted(raw: socket.socket) -> socket.socket:
    sock, _ = raw.accept()
    sock.settimeout(None)
    return sock


@contextmanager
def _adapter_endpoint(context: SpiffeSSLContext) -> Iterator[Endpoint]:
    """A SpiffeSSLContext in server role, wrapping every accepted socket."""
    with _raw_listener() as raw:
        yield Endpoint(
            raw.getsockname()[:2],
            lambda: context.wrap_socket(_accepted(raw), server_side=True).connection,
        )


@contextmanager
def _plain_endpoint(context: SSL.Context) -> Iterator[Endpoint]:
    """A pyOpenSSL server context used directly, as create_ssl_context's is."""
    with _raw_listener() as raw:

        def accept() -> SSL.Connection:
            conn = SSL.Connection(context, _accepted(raw))
            conn.set_accept_state()
            return conn

        yield Endpoint(raw.getsockname()[:2], accept)


@contextmanager
def _server(
    kind: str, source: X509Source, authorize_fn: Optional[AuthorizeFn] = None
) -> Iterator[Endpoint]:
    """A server under test that requires and verifies a client certificate."""
    if kind == "listen":
        listener = listen("127.0.0.1:0", source, ListenOptions(authorize_fn=authorize_fn))
        try:
            yield Endpoint(listener.getsockname()[:2], lambda: listener.accept()[0])
        finally:
            listener.close()
    elif kind == "adapter-server":
        assert authorize_fn is None, "SpiffeSSLContext takes no authorize_fn"
        with _adapter_endpoint(SpiffeSSLContext(source, protocol=SSL.TLS_SERVER_METHOD)) as e:
            yield e
    else:
        assert kind == "create_ssl_context", kind
        with pytest.warns(FutureWarning):
            context = create_ssl_context(SSL.TLS_SERVER_METHOD, source, authorize_fn)
        with _plain_endpoint(context) as e:
            yield e


@pytest.fixture
def scripted() -> Iterator[ScriptedSource]:
    scripted_source = ScriptedSource(x509_response(OWN, OWN_ID, [CA]))
    yield scripted_source
    scripted_source.source.close()


@pytest.fixture
def verify_calls(monkeypatch: pytest.MonkeyPatch) -> List[int]:
    """Counts the calls of the verify callback on every context built from now on."""
    calls = [0]

    def counting(
        source: X509Source, authorize_fn: Optional[AuthorizeFn]
    ) -> Callable[[SSL.Connection, crypto.X509, int, int, int], bool]:
        inner = peer_verify_callback(source, authorize_fn)

        def callback(
            conn: SSL.Connection, cert: crypto.X509, errno: int, depth: int, ok: int
        ) -> bool:
            calls[0] += 1
            return inner(conn, cert, errno, depth, ok)

        return callback

    monkeypatch.setattr(context_generation, "peer_verify_callback", counting)
    return calls


def _set_session_id_context(monkeypatch: pytest.MonkeyPatch) -> None:
    """Sets a session ID context on every context built from now on."""
    original = context_generation.build_context

    def build_context(
        method: int,
        x509_source: X509Source,
        authorize_fn: Optional[AuthorizeFn],
        verify_mode: int,
    ) -> SSL.Context:
        context = original(method, x509_source, authorize_fn, verify_mode)
        context.set_session_id(b"spiffetls-test")
        return context

    for module in ("spiffetls.listen", "spiffetls.stdlib_context", "spiffetls.context"):
        monkeypatch.setattr(importlib.import_module(module), "build_context", build_context)


@pytest.fixture(params=[False, True], ids=["default", "session-id-context-set"])
def session_id_context(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> None:
    if request.param:
        _set_session_id_context(monkeypatch)


class Counter:
    """An authorize_fn that counts its calls and returns the current verdict."""

    def __init__(self) -> None:
        self.calls = 0
        self.allow = True

    def __call__(self, cert: crypto.X509) -> bool:
        self.calls += 1
        return self.allow


def _assert_full_handshake(second: Handshake) -> None:
    assert second.accepted, second.error
    assert second.server_resumed is False
    assert second.client_resumed is False


# Control: the client offers its session, and a server that allows resumption
# resumes it, in every TLS case. Without this, the tests below could pass only because
# nothing is ever offered.


@pytest.mark.parametrize("case", list(TLS_CASES))
def test_plain_server_with_a_session_id_context_resumes_the_offered_session(
    case: str,
) -> None:
    # peer_context sets a session ID context on a server context.
    with _plain_endpoint(peer_context(SSL.TLS_SERVER_METHOD, OWN)) as endpoint:
        client_context = _client_context(TLS_CASES[case])
        first = _connect(endpoint, client_context)
        assert first.accepted, first.error

        second = _connect(endpoint, client_context, first.session)

    assert second.accepted, second.error
    assert second.server_resumed is True
    assert second.client_resumed is True


@pytest.mark.usefixtures("session_id_context")
@pytest.mark.parametrize("kind", SERVER_KINDS)
@pytest.mark.parametrize("case", list(TLS_CASES))
def test_offered_session_is_not_resumed_and_the_peer_is_verified_again(
    scripted: ScriptedSource,
    verify_calls: List[int],
    kind: str,
    case: str,
) -> None:
    authorizer = Counter() if kind in AUTHORIZING_SERVER_KINDS else None
    client_context = _client_context(TLS_CASES[case])
    with _server(kind, scripted.source, authorizer) as server:
        first = _connect(server, client_context)
        assert first.accepted, first.error
        verified_first = verify_calls[0]
        assert verified_first > 0
        assert authorizer is None or authorizer.calls == 1

        second = _connect(server, client_context, first.session)

    _assert_full_handshake(second)
    assert verify_calls[0] - verified_first == verified_first
    assert authorizer is None or authorizer.calls == 2


@pytest.mark.usefixtures("session_id_context")
@pytest.mark.parametrize("kind", AUTHORIZING_SERVER_KINDS)
@pytest.mark.parametrize("case", list(TLS_CASES))
def test_peer_deauthorized_after_a_handshake_is_rejected_on_the_next(
    scripted: ScriptedSource, kind: str, case: str
) -> None:
    authorizer = Counter()
    client_context = _client_context(TLS_CASES[case])
    with _server(kind, scripted.source, authorizer) as server:
        first = _connect(server, client_context)
        assert first.accepted, first.error
        authorizer.allow = False

        second = _connect(server, client_context, first.session)
        fresh = _connect(server, _client_context(TLS_CASES[case]))

    assert not second.accepted
    assert second.server_resumed is None
    assert not fresh.accepted
    assert authorizer.calls == 3


# Lifetime of the expiring peer certificate: the time the nine first handshakes may
# take, with room for a slow runner. The test waits for the rest of it.
_EXPIRING_LIFETIME = datetime.timedelta(seconds=5)


@pytest.mark.usefixtures("session_id_context")
def test_peer_whose_svid_expired_after_a_handshake_is_rejected_on_the_next(
    scripted: ScriptedSource,
) -> None:
    # One certificate and one wait serve every server and TLS case.
    with (
        _server("listen", scripted.source) as listen_server,
        _server("adapter-server", scripted.source) as adapter_server,
        _server("create_ssl_context", scripted.source) as legacy_server,
    ):
        servers = {
            "listen": listen_server,
            "adapter-server": adapter_server,
            "create_ssl_context": legacy_server,
        }
        short_lived = leaf(
            CA,
            ["spiffe://a.test/client"],
            not_after=datetime.datetime.now(datetime.timezone.utc) + _EXPIRING_LIFETIME,
        )
        # The encoded validity, which has a precision of one second.
        expires = short_lived.cert.not_valid_after_utc
        offered: Dict[Tuple[str, str], Tuple[SSL.Context, Optional[SSL.Session]]] = {}
        for kind, server in servers.items():
            for case, tls in TLS_CASES.items():
                client_context = _client_context(tls, short_lived)
                first = _connect(server, client_context)
                assert first.accepted, (kind, case, first.error)
                offered[kind, case] = (client_context, first.session)

        # OpenSSL compares whole seconds: the certificate is expired once the current
        # second is past notAfter.
        while datetime.datetime.now(datetime.timezone.utc) < expires + datetime.timedelta(
            seconds=1
        ):
            time.sleep(0.05)

        for (kind, case), (client_context, session) in offered.items():
            second = _connect(servers[kind], client_context, session)
            assert not second.accepted, (kind, case)
            assert "certificate verify failed" in second.error, (kind, case, second.error)


# The settings hold on every context: after a source update, which builds a new
# context for listen() and SpiffeSSLContext and updates create_ssl_context's in place,
# and after a change of the SpiffeSSLContext settings.


@pytest.mark.usefixtures("session_id_context")
@pytest.mark.parametrize("kind", SERVER_KINDS)
@pytest.mark.parametrize("case", list(TLS_CASES))
def test_offered_session_is_not_resumed_after_a_source_update(
    scripted: ScriptedSource,
    verify_calls: List[int],
    kind: str,
    case: str,
) -> None:
    client_context = _client_context(TLS_CASES[case])
    with _server(kind, scripted.source) as server:
        scripted.update(x509_response(leaf(CA, [OWN_ID]), OWN_ID, [CA]))
        first = _connect(server, client_context)
        assert first.accepted, first.error
        verified_first = verify_calls[0]

        second = _connect(server, client_context, first.session)

    _assert_full_handshake(second)
    assert verify_calls[0] - verified_first == verified_first


SETTINGS: List[Tuple[str, Callable[[SpiffeSSLContext], None]]] = [
    ("options", lambda c: setattr(c, "options", ssl.OP_NO_COMPRESSION)),
    ("minimum_version", lambda c: setattr(c, "minimum_version", ssl.TLSVersion.TLSv1_2)),
    ("verify_mode", lambda c: setattr(c, "verify_mode", ssl.CERT_OPTIONAL)),
    ("alpn", lambda c: c.set_alpn_protocols(["h2", "http/1.1"])),
]


@pytest.mark.usefixtures("session_id_context")
@pytest.mark.parametrize("setting", [s for _, s in SETTINGS], ids=[n for n, _ in SETTINGS])
@pytest.mark.parametrize("case", list(TLS_CASES))
def test_adapter_settings_keep_session_resumption_disabled(
    scripted: ScriptedSource,
    verify_calls: List[int],
    setting: Callable[[SpiffeSSLContext], None],
    case: str,
) -> None:
    context = SpiffeSSLContext(scripted.source, protocol=SSL.TLS_SERVER_METHOD)
    setting(context)
    client_context = _client_context(TLS_CASES[case])
    with _adapter_endpoint(context) as server:
        first = _connect(server, client_context)
        assert first.accepted, first.error
        verified_first = verify_calls[0]

        second = _connect(server, client_context, first.session)

    _assert_full_handshake(second)
    assert verify_calls[0] - verified_first == verified_first


def _resumption_disabled(context: SSL.Context) -> bool:
    options = openssl_lib.SSL_CTX_get_options(context._context)  # pyright: ignore[reportPrivateUsage, reportUnknownMemberType, reportUnknownVariableType]
    return bool(options & SSL.OP_NO_TICKET) and (
        context.get_session_cache_mode() == SSL.SESS_CACHE_OFF
    )


def test_listen_context_disables_session_resumption(scripted: ScriptedSource) -> None:
    server = listen("127.0.0.1:0", scripted.source)
    try:
        assert _resumption_disabled(server.get_context())
        scripted.update(x509_response(leaf(CA, [OWN_ID]), OWN_ID, [CA]))
        assert _resumption_disabled(server.get_context())
    finally:
        server.close()


def test_dial_context_disables_session_resumption(scripted: ScriptedSource) -> None:
    with peer_server(leaf(CA, ["spiffe://a.test/peer"])) as (host, port):
        connection = dial(f"{host}:{port}", scripted.source)
        try:
            assert _resumption_disabled(connection.get_context())
        finally:
            connection.close()


@pytest.mark.parametrize(
    "method",
    [SSL.TLS_SERVER_METHOD, SSL.TLS_CLIENT_METHOD, SSL.TLS_METHOD],
    ids=["server", "client", "any-role"],
)
def test_adapter_and_create_ssl_context_disable_session_resumption(
    scripted: ScriptedSource, method: int
) -> None:
    adapter = SpiffeSSLContext(scripted.source, protocol=method)
    with pytest.warns(FutureWarning):
        legacy = create_ssl_context(method, scripted.source)
    assert _resumption_disabled(adapter._ctx)  # pyright: ignore[reportPrivateUsage]
    assert _resumption_disabled(legacy)

    scripted.update(x509_response(leaf(CA, [OWN_ID]), OWN_ID, [CA]))
    adapter.options = ssl.OP_NO_COMPRESSION

    assert _resumption_disabled(adapter._ctx)  # pyright: ignore[reportPrivateUsage]
    assert _resumption_disabled(legacy)
