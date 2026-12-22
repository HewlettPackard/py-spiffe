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

# Credential rotation on long-lived servers.
#
# A TLS context that another thread can use must never be modified. Every source
# update has to build a complete new context and publish it with one reference swap.
# Handshakes then see either the old credentials or the new ones, never a mix, and
# nothing of an earlier generation stays presentable.

from __future__ import annotations

import gc
import logging
import os
import ssl
import socket
import subprocess
import sys
import threading
import weakref
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterator, List, Tuple

import pytest
from OpenSSL import SSL, crypto
from OpenSSL._util import lib as openssl_lib  # pyright: ignore[reportMissingImports]
from cryptography.hazmat.primitives import serialization

from spiffe import X509Source
from spiffetls import SpiffeSSLContext, create_ssl_context, dial, listen
from spiffetls.stdlib_context import WrappedSocket
from spiffetls.errors import ListenError, SslContextError

from peer_harness import (
    SERVER_KINDS,
    AcceptLoop,
    ScriptedSource,
    Server,
    adapter_accepts,
    connect_to_server,
    start_server,
    fetch_presented_chain,
    handshake,
    peer_context,
    peer_server,
    x509_response,
)
from peer_pki import Leaf, authority, leaf

OWN_ID = "spiffe://a.test/server"
OTHER_ID = "spiffe://a.test/replacement"

CA = authority("CA a.test", "spiffe://a.test")
INTERMEDIATE = authority("CA a.test intermediate", "spiffe://a.test", parent=CA)

Address = Tuple[str, int]


def _der(leaf_: Leaf) -> bytes:
    return leaf_.cert.public_bytes(serialization.Encoding.DER)


INTERMEDIATE_DER = INTERMEDIATE.cert.public_bytes(serialization.Encoding.DER)


def _der_of(certificate: crypto.X509) -> bytes:
    return certificate.to_cryptography().public_bytes(serialization.Encoding.DER)


def _response(svid: Leaf, svid_id: str = OWN_ID):  # type: ignore[no-untyped-def]
    return x509_response(svid, svid_id, [CA])


@contextmanager
def _serving(kind: str, scripted: ScriptedSource) -> Iterator[Server]:
    server = start_server(kind, scripted.source)
    try:
        yield server
    finally:
        server.close()


@pytest.fixture
def scripted() -> Iterator[ScriptedSource]:
    first = leaf(INTERMEDIATE, [OWN_ID])
    scripted_source = ScriptedSource(_response(first))
    yield scripted_source
    scripted_source.source.close()


def _presented(server: Server) -> List[bytes]:
    return fetch_presented_chain(server.address)


# Bursts of updates with concurrent handshakes.

RACE_RUNNER = Path(__file__).parent.parent / "race_runner.py"


def _run_race(kind: str, seconds: str, fault: str = "") -> "subprocess.CompletedProcess[str]":
    # The process boundary matters: an unsynchronised context rewrite crashes the
    # interpreter, and the test must report that as a failure rather than die with it.
    env = {**os.environ, "PYTHONPATH": str(RACE_RUNNER.parent)}
    return subprocess.run(
        [sys.executable, "-W", "ignore", str(RACE_RUNNER), kind, "4", seconds, fault],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
    )


@pytest.mark.parametrize("kind", SERVER_KINDS)
def test_back_to_back_updates_do_not_disturb_concurrent_handshakes(kind: str) -> None:
    result = _run_race(kind, "4")

    assert result.returncode == 0, result.stdout + result.stderr
    assert "fail=0" in result.stdout, result.stdout


# The runner must not report success for a run that proved nothing.


@pytest.mark.parametrize("kind", SERVER_KINDS)
def test_race_runner_fails_when_a_client_thread_hangs(kind: str) -> None:
    result = _run_race(kind, "2", "hang")

    assert result.returncode != 0, result.stdout
    assert "FAIL: 1 client thread(s) did not finish" in result.stdout, result.stdout


@pytest.mark.parametrize("kind", SERVER_KINDS)
def test_race_runner_fails_when_the_credentials_never_change(kind: str) -> None:
    result = _run_race(kind, "2", "stale")

    assert result.returncode != 0, result.stdout
    assert "FAIL: the credentials never changed" in result.stdout, result.stdout


# The presented chain.


@pytest.mark.parametrize("kind", SERVER_KINDS)
def test_presented_chain_stays_leaf_plus_intermediate_across_rotations(
    scripted: ScriptedSource, kind: str
) -> None:
    with _serving(kind, scripted) as server:
        for _ in range(60):
            current = leaf(INTERMEDIATE, [OWN_ID])
            scripted.update(_response(current))

            assert _presented(server) == [_der(current), INTERMEDIATE_DER]


# Credentials of another key type.

RSA_ONLY_CLIENT_CIPHERS = b"ECDHE-RSA-AES128-GCM-SHA256"


def _rsa_only_client() -> SSL.Context:
    context = SSL.Context(SSL.TLS_CLIENT_METHOD)
    context.set_max_proto_version(SSL.TLS1_2_VERSION)
    context.set_cipher_list(RSA_ONLY_CLIENT_CIPHERS)
    return context


@pytest.mark.parametrize("kind", SERVER_KINDS)
def test_replaced_rsa_identity_is_not_presented_to_an_rsa_only_client(kind: str) -> None:
    old = leaf(INTERMEDIATE, [OWN_ID], rsa_key=True)
    new = leaf(INTERMEDIATE, [OTHER_ID])
    scripted = ScriptedSource(_response(old))
    try:
        with _serving(kind, scripted) as server:
            control = fetch_presented_chain(server.address, _rsa_only_client())
            assert control == [_der(old), INTERMEDIATE_DER]

            scripted.update(_response(new, OTHER_ID))

            with pytest.raises(SSL.Error):
                fetch_presented_chain(server.address, _rsa_only_client())
            assert _presented(server) == [_der(new), INTERMEDIATE_DER]
    finally:
        scripted.source.close()


# An update that is still being built.


class _Gate:
    """Blocks the watcher thread inside an update, after it began loading credentials."""

    def __init__(self) -> None:
        self.armed = False
        self.entered = threading.Event()
        self.release = threading.Event()


@pytest.fixture
def gate(monkeypatch: pytest.MonkeyPatch) -> _Gate:
    gate_ = _Gate()
    use_privatekey = SSL.Context.use_privatekey

    def gated(self: SSL.Context, *args: object, **kwargs: object) -> None:
        if gate_.armed and threading.current_thread() is not threading.main_thread():
            gate_.entered.set()
            assert gate_.release.wait(30), "gate not released"
        use_privatekey(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(SSL.Context, "use_privatekey", gated)
    return gate_


def _wait_for(predicate: Callable[[], bool]) -> None:
    deadline = threading.Event()
    for _ in range(500):
        if predicate():
            return
        deadline.wait(0.02)
    raise AssertionError("condition not reached")


@pytest.mark.parametrize("kind", SERVER_KINDS)
def test_handshake_during_a_blocked_update_gets_consistent_credentials(
    scripted: ScriptedSource, gate: _Gate, kind: str
) -> None:
    old = leaf(INTERMEDIATE, [OWN_ID])
    new = leaf(INTERMEDIATE, [OWN_ID])
    scripted.update(_response(old))
    with _serving(kind, scripted) as server:
        assert _presented(server) == [_der(old), INTERMEDIATE_DER]
        gate.armed = True
        try:
            # The watcher thread stops while it loads the new key.
            scripted.enqueue(_response(new))
            assert gate.entered.wait(10), "update did not start"

            # A complete handshake succeeds, so key and certificate match, and it
            # presents the old chain in full.
            assert _presented(server) == [_der(old), INTERMEDIATE_DER]
        finally:
            gate.release.set()

        _wait_for(lambda: _presented(server)[0] == _der(new))
        assert _presented(server) == [_der(new), INTERMEDIATE_DER]


# An update that completes while an endpoint is being created (no later update follows).

CA_NEW = authority("CA a.test rotated", "spiffe://a.test")
INTERMEDIATE_NEW = authority(
    "CA a.test rotated intermediate", "spiffe://a.test", parent=CA_NEW
)


@pytest.mark.parametrize("kind", SERVER_KINDS)
def test_update_during_construction_is_published_without_another_update(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """Checks eventual publication of one startup update by retrying connections."""
    old = leaf(INTERMEDIATE, [OWN_ID])
    new = leaf(INTERMEDIATE_NEW, [OWN_ID])
    peer = leaf(INTERMEDIATE_NEW, ["spiffe://a.test/peer"])
    scripted = ScriptedSource(_response(old))
    use_privatekey = SSL.Context.use_privatekey
    delivered: List[bool] = []

    def update_while_building(self: SSL.Context, *args: object, **kwargs: object) -> None:
        # The source applies one complete update after the build began, and no other
        # update follows.
        if not delivered and threading.current_thread() is threading.main_thread():
            delivered.append(True)
            scripted.enqueue(x509_response(new, OWN_ID, [CA_NEW]))
            _wait_for(lambda: scripted.source.get_x509_context().default_svid.leaf == new.cert)
        use_privatekey(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(SSL.Context, "use_privatekey", update_while_building)
    server = start_server(kind, scripted.source, require_client_certificate=True)
    monkeypatch.undo()
    try:
        assert delivered

        def connection_uses_current_credentials() -> bool:
            try:
                client = peer_context(SSL.TLS_CLIENT_METHOD, peer)
                chain = fetch_presented_chain(server.address, client)
            except SSL.Error:
                return False
            return chain[0] == _der(new)

        # The server presents the new SVID and authenticates a peer of the new bundle.
        _wait_for(connection_uses_current_credentials)
    finally:
        server.close()
        scripted.source.close()


# dial() builds one context for its connection and never follows the source.


def _subscription_count(source: X509Source) -> int:
    # Read on every call: the source replaces the collection when subscriptions change.
    return len(source._subscribers)  # pyright: ignore[reportPrivateUsage]


def test_dial_does_not_subscribe_and_its_connection_keeps_its_context() -> None:
    own = leaf(INTERMEDIATE, [OWN_ID])
    scripted = ScriptedSource(_response(own))
    try:
        with peer_server(leaf(INTERMEDIATE, ["spiffe://a.test/peer"])) as (host, port):
            before = _subscription_count(scripted.source)
            connection = dial(f"{host}:{port}", scripted.source)
            try:
                context = connection.get_context()
                assert _subscription_count(scripted.source) == before

                scripted.update(_response(leaf(INTERMEDIATE, [OWN_ID])))

                assert _subscription_count(scripted.source) == before
                assert connection.get_context() is context
                local = connection.get_certificate()
                assert local is not None
                assert _der_of(local) == _der(own)
            finally:
                connection.close()
    finally:
        scripted.source.close()


# A listening socket wrapped once keeps accepting with the current context.


def test_wrapped_listener_accepts_each_connection_with_the_current_context(
    scripted: ScriptedSource,
) -> None:
    context = SpiffeSSLContext(scripted.source, protocol=SSL.TLS_SERVER_METHOD)
    context.verify_mode = ssl.CERT_OPTIONAL
    raw = socket.socket()
    raw.bind(("127.0.0.1", 0))
    raw.listen(4)
    raw.settimeout(0.1)
    wrapped = context.wrap_socket(raw, server_side=True)
    accepted: List[WrappedSocket] = []

    def accept() -> SSL.Connection:
        child, _ = wrapped.accept()
        accepted.append(child)
        return child.connection

    loop = AcceptLoop(accept)
    address = raw.getsockname()[:2]
    first_context = context._ctx  # pyright: ignore[reportPrivateUsage]
    new = leaf(INTERMEDIATE, [OWN_ID])
    try:
        first = fetch_presented_chain(address)
        scripted.update(_response(new))
        second = fetch_presented_chain(address)
    finally:
        raw.close()
        loop.stop()

    assert first[0] != second[0]
    assert second == [_der(new), INTERMEDIATE_DER]
    # Each accepted connection keeps the context it was created with.
    assert accepted[0].connection.get_context() is first_context
    assert accepted[1].connection.get_context() is context._ctx  # pyright: ignore[reportPrivateUsage]
    assert accepted[0].connection.get_context() is not accepted[1].connection.get_context()


def test_wrapped_client_socket_does_not_keep_the_context_alive(
    scripted: ScriptedSource,
) -> None:
    context = SpiffeSSLContext(scripted.source)
    reference = weakref.ref(context)
    left, right = socket.socketpair()
    try:
        wrapped = context.wrap_socket(left, do_handshake_on_connect=False)

        del context
        gc.collect()

        assert reference() is None
        assert wrapped.connection is not None
    finally:
        left.close()
        right.close()


# Publishing.


@pytest.mark.parametrize("kind", SERVER_KINDS)
def test_every_update_publishes_a_new_context(scripted: ScriptedSource, kind: str) -> None:
    with _serving(kind, scripted) as server:
        first = server.current_context()

        scripted.update(_response(leaf(INTERMEDIATE, [OWN_ID])))
        second = server.current_context()
        scripted.update(_response(leaf(INTERMEDIATE, [OWN_ID])))

        assert second is not first
        assert server.current_context() is not second


@pytest.mark.parametrize("kind", SERVER_KINDS)
def test_failed_update_keeps_serving_the_last_complete_context(
    scripted: ScriptedSource, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    old = leaf(INTERMEDIATE, [OWN_ID])
    new = leaf(INTERMEDIATE, [OWN_ID])
    scripted.update(_response(old))
    with _serving(kind, scripted) as server:
        with monkeypatch.context() as patched:

            def fail(*args: object, **kwargs: object) -> None:
                raise RuntimeError("scripted failure")

            patched.setattr(SSL.Context, "use_privatekey", fail)
            scripted.update(_response(new))

        assert _presented(server) == [_der(old), INTERMEDIATE_DER]

        scripted.update(_response(new))
        assert _presented(server) == [_der(new), INTERMEDIATE_DER]


def test_dropped_listener_unsubscribes_from_the_source(scripted: ScriptedSource) -> None:
    before = _subscription_count(scripted.source)
    server = listen("127.0.0.1:0", scripted.source)
    assert _subscription_count(scripted.source) == before + 1

    server.close()
    del server
    gc.collect()
    scripted.update(_response(leaf(INTERMEDIATE, [OWN_ID])))

    assert _subscription_count(scripted.source) == before


def test_failed_listen_leaves_no_subscription(scripted: ScriptedSource) -> None:
    before = _subscription_count(scripted.source)
    taken = socket.socket()
    taken.bind(("127.0.0.1", 0))
    taken.listen(1)
    try:
        with pytest.raises(ListenError):
            listen(f"127.0.0.1:{taken.getsockname()[1]}", scripted.source)
    finally:
        taken.close()

    assert _subscription_count(scripted.source) == before


def test_adapter_interrupted_right_after_subscribing_unsubscribes(
    scripted: ScriptedSource, monkeypatch: pytest.MonkeyPatch
) -> None:
    subscribe = scripted.source.subscribe_for_updates

    def interrupted(callback: Callable[[], None]) -> None:
        subscribe(callback)
        raise KeyboardInterrupt

    before = _subscription_count(scripted.source)
    monkeypatch.setattr(scripted.source, "subscribe_for_updates", interrupted)

    with pytest.raises(KeyboardInterrupt):
        SpiffeSSLContext(scripted.source)

    assert _subscription_count(scripted.source) == before


def test_closed_listener_is_not_kept_alive_by_the_source(scripted: ScriptedSource) -> None:
    server = listen("127.0.0.1:0", scripted.source)
    reference = weakref.ref(server)

    server.close()
    del server
    gc.collect()

    assert reference() is None


# Renegotiation is disabled on every context the package builds.


def _no_renegotiation(context: SSL.Context) -> bool:
    options = openssl_lib.SSL_CTX_get_options(context._context)  # pyright: ignore[reportPrivateUsage]
    return bool(options & getattr(SSL, "OP_NO_RENEGOTIATION"))


def test_listen_context_disables_renegotiation(scripted: ScriptedSource) -> None:
    server = listen("127.0.0.1:0", scripted.source)
    try:
        assert _no_renegotiation(server.get_context())
    finally:
        server.close()


def test_dial_context_disables_renegotiation(scripted: ScriptedSource) -> None:
    with peer_server(leaf(INTERMEDIATE, ["spiffe://a.test/peer"])) as (host, port):
        connection = dial(f"{host}:{port}", scripted.source)
        try:
            assert _no_renegotiation(connection.get_context())
        finally:
            connection.close()


@pytest.mark.parametrize("method", [SSL.TLS_SERVER_METHOD, SSL.TLS_CLIENT_METHOD])
def test_adapter_and_create_ssl_context_disable_renegotiation(
    scripted: ScriptedSource, method: int
) -> None:
    adapter = SpiffeSSLContext(scripted.source, protocol=method)
    assert _no_renegotiation(adapter._ctx)  # pyright: ignore[reportPrivateUsage]
    scripted.update(_response(leaf(INTERMEDIATE, [OWN_ID])))
    assert _no_renegotiation(adapter._ctx)  # pyright: ignore[reportPrivateUsage]

    assert _no_renegotiation(create_ssl_context(method, scripted.source))


# Settings applied by the caller to SpiffeSSLContext survive every new context.


def _adapter_server_settings(source: X509Source) -> SpiffeSSLContext:
    context = SpiffeSSLContext(source, protocol=SSL.TLS_SERVER_METHOD)
    context.verify_mode = ssl.CERT_OPTIONAL
    return context


def _tls_version_and_cipher(context: SpiffeSSLContext) -> Tuple[str, str]:
    """Handshakes a plain client with a server wrapped by the context."""
    raw = socket.socket()
    raw.bind(("127.0.0.1", 0))
    raw.listen(1)

    def serve() -> None:
        sock, _ = raw.accept()
        wrapped = context.wrap_socket(sock, server_side=True)
        try:
            handshake(wrapped.connection)
            wrapped.connection.recv(16)
        except (SSL.Error, OSError):
            pass
        finally:
            wrapped.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    sock = socket.create_connection(raw.getsockname()[:2], timeout=10)
    sock.settimeout(None)
    conn = SSL.Connection(SSL.Context(SSL.TLS_CLIENT_METHOD), sock)
    conn.set_connect_state()
    try:
        handshake(conn)
        conn.sendall(b"ping")
        return conn.get_protocol_version_name(), conn.get_cipher_name() or ""
    finally:
        conn.close()
        thread.join(10)
        raw.close()


def test_adapter_settings_are_replayed_onto_every_new_context(
    scripted: ScriptedSource, monkeypatch: pytest.MonkeyPatch
) -> None:
    alpn: List[List[bytes]] = []
    set_alpn_protos = SSL.Context.set_alpn_protos

    def recording(self: SSL.Context, protos: List[bytes]) -> None:
        alpn.append(protos)
        set_alpn_protos(self, protos)

    monkeypatch.setattr(SSL.Context, "set_alpn_protos", recording)
    context = _adapter_server_settings(scripted.source)
    context.set_alpn_protocols(["h2"])
    context.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256")
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.verify_flags = ssl.VERIFY_X509_STRICT
    before = context._ctx  # pyright: ignore[reportPrivateUsage]
    expected = ("TLSv1.2", "ECDHE-ECDSA-AES128-GCM-SHA256")
    assert _tls_version_and_cipher(context) == expected
    alpn.clear()

    scripted.update(_response(leaf(INTERMEDIATE, [OWN_ID])))

    assert context._ctx is not before  # pyright: ignore[reportPrivateUsage]
    assert _tls_version_and_cipher(context) == expected
    assert alpn == [[b"h2"]]
    assert context.verify_mode == ssl.CERT_OPTIONAL
    assert context.verify_flags == ssl.VERIFY_X509_STRICT


def test_adapter_replays_verify_flags_onto_the_new_store(
    scripted: ScriptedSource, monkeypatch: pytest.MonkeyPatch
) -> None:
    from OpenSSL import crypto

    flags: List[int] = []
    set_flags = crypto.X509Store.set_flags

    def recording(self: crypto.X509Store, value: int) -> None:
        flags.append(value)
        set_flags(self, value)

    monkeypatch.setattr(crypto.X509Store, "set_flags", recording)
    context = SpiffeSSLContext(scripted.source)
    context.verify_flags = ssl.VERIFY_X509_STRICT
    flags.clear()

    scripted.update(_response(leaf(INTERMEDIATE, [OWN_ID])))

    assert flags == [ssl.VERIFY_X509_STRICT]


@pytest.mark.parametrize("server_side", [True, False], ids=["server", "client"])
@pytest.mark.parametrize("include_root", [False, True], ids=["issuing-ca-only", "full-chain"])
def test_adapter_partial_chain_flag_only_applies_to_first_pass(
    server_side: bool, include_root: bool, caplog: pytest.LogCaptureFixture
) -> None:
    """Characterizes the decided behavior: verify_flags apply to the first pass only."""
    bundle = [CA, INTERMEDIATE] if include_root else [INTERMEDIATE]
    own = leaf(INTERMEDIATE, [OWN_ID])
    peer = leaf(INTERMEDIATE, ["spiffe://a.test/peer"])
    with ScriptedSource(x509_response(own, OWN_ID, bundle)).source as source:
        method = SSL.TLS_SERVER_METHOD if server_side else SSL.TLS_CLIENT_METHOD
        context = SpiffeSSLContext(source, protocol=method)
        context.verify_flags = ssl.VERIFY_X509_PARTIAL_CHAIN

        if server_side:
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                listener.settimeout(10)
                wrapped = context.wrap_socket(listener, server_side=True)
                result, _ = connect_to_server(
                    lambda: wrapped.accept()[0].connection,
                    listener.getsockname()[:2],
                    peer_context(SSL.TLS_CLIENT_METHOD, peer),
                )
            accepted = result.accepted
            if not accepted:
                assert "certificate verify failed" in result.error, result.error
        else:
            accepted = adapter_accepts(context, peer)

    assert accepted is include_root
    if not include_root:
        assert any(record.name == "spiffetls._peer_verification" for record in caplog.records)


def test_adapter_setting_an_unchanged_value_keeps_the_context(
    scripted: ScriptedSource,
) -> None:
    # HTTP clients set ALPN and the verify mode before every new connection.
    context = SpiffeSSLContext(scripted.source)
    context.set_alpn_protocols(["http/1.1"])
    context.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256")
    context.options = context.options
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    before = context._ctx  # pyright: ignore[reportPrivateUsage]

    context.set_alpn_protocols(["http/1.1"])
    context.set_alpn_protocols([b"http/1.1"])
    context.set_ciphers(b"ECDHE-ECDSA-AES128-GCM-SHA256")
    context.verify_mode = ssl.CERT_REQUIRED
    context.options = context.options
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    assert context._ctx is before  # pyright: ignore[reportPrivateUsage]


def test_adapter_setting_an_unchanged_value_does_not_read_a_closed_source(
    scripted: ScriptedSource,
) -> None:
    context = SpiffeSSLContext(scripted.source)
    context.set_alpn_protocols(["http/1.1"])
    scripted.source.close()

    context.set_alpn_protocols(["http/1.1"])
    context.verify_mode = ssl.CERT_REQUIRED


def test_adapter_changing_a_setting_after_the_source_closed_fails(
    scripted: ScriptedSource,
) -> None:
    context = SpiffeSSLContext(scripted.source)
    before = context._ctx  # pyright: ignore[reportPrivateUsage]
    scripted.source.close()

    with pytest.raises(SslContextError):
        context.set_alpn_protocols(["h2"])

    assert context._ctx is before  # pyright: ignore[reportPrivateUsage]


def test_adapter_rejects_an_invalid_setting_without_changing_state(
    scripted: ScriptedSource,
) -> None:
    context = SpiffeSSLContext(scripted.source)
    before = context._ctx  # pyright: ignore[reportPrivateUsage]

    with pytest.raises(SSL.Error):
        context.set_ciphers("NO-SUCH-CIPHER")

    scripted.update(_response(leaf(INTERMEDIATE, [OWN_ID])))
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context._ctx is not before  # pyright: ignore[reportPrivateUsage]


class _SetsAlpnWhileLogging(logging.Handler):
    """A log handler that, like one shipping records over HTTPS with the same
    SpiffeSSLContext, sets ALPN on that context for every record.

    The setter is only called when the context's lock is free, so that the test
    reports a held lock instead of deadlocking the source's update thread.
    """

    def __init__(self, context: SpiffeSSLContext) -> None:
        super().__init__(logging.INFO)
        self._context = context
        self.lock_held: List[bool] = []

    def emit(self, record: logging.LogRecord) -> None:
        held = self._context._follower.lock.locked()  # pyright: ignore[reportPrivateUsage]
        self.lock_held.append(held)
        if not held:
            self._context.set_alpn_protocols(["http/1.1"])


@contextmanager
def _handler_on_spiffetls(handler: logging.Handler) -> Iterator[None]:
    logger = logging.getLogger("spiffetls")
    level = logger.level
    logger.setLevel(logging.INFO)
    logger.addHandler(handler)
    try:
        yield
    finally:
        logger.removeHandler(handler)
        logger.setLevel(level)


def test_adapter_logs_a_refresh_after_releasing_its_lock(scripted: ScriptedSource) -> None:
    context = SpiffeSSLContext(scripted.source)
    context.set_alpn_protocols(["http/1.1"])
    handler = _SetsAlpnWhileLogging(context)

    with _handler_on_spiffetls(handler):
        scripted.update(_response(leaf(INTERMEDIATE, [OTHER_ID])))

    assert handler.lock_held == [False]


def test_adapter_logs_a_failed_refresh_after_releasing_its_lock(
    scripted: ScriptedSource, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = SpiffeSSLContext(scripted.source)
    context.set_alpn_protocols(["http/1.1"])
    handler = _SetsAlpnWhileLogging(context)
    before = context._ctx  # pyright: ignore[reportPrivateUsage]

    def fail(*_: object) -> SSL.Context:
        raise SslContextError("building the context", RuntimeError("injected"))

    monkeypatch.setattr(context, "_new_context", fail)
    with _handler_on_spiffetls(handler):
        scripted.update(_response(leaf(INTERMEDIATE, [OTHER_ID])))

    assert handler.lock_held == [False]
    assert context._ctx is before  # pyright: ignore[reportPrivateUsage]
