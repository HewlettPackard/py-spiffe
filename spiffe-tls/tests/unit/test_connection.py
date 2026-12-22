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

# The connections and listeners that dial, listen and accept() return work with `with`.
#
# Leaving a connection's block closes its socket. If the block didn't raise, the peer
# first gets close_notify, sent without blocking. If it raised, the peer gets none, and
# the exception reaches the caller unchanged. Leaving a listener's block closes its
# socket and ends its subscription to the X509Source.
#
# mypy and pyright check this file in strict mode, so the `with` statements, the
# SSL.Connection annotations and contextlib.closing below also cover the types.

from __future__ import annotations

import contextlib
import os
import socket
import threading
import time
from types import SimpleNamespace
from typing import Any, Callable, Iterator, List, Optional, Type

import pytest
from OpenSSL import SSL

from spiffetls import TLSConnection, TLSListener, dial, listen
from spiffetls.errors import ListenError

from peer_harness import (
    ScriptedSource,
    handshake,
    peer_context,
    tls_recv,
    tls_send,
    x509_response,
)
from peer_pki import authority, leaf

CA = authority("CA a.test", "spiffe://a.test")
OWN_ID = "spiffe://a.test/workload"
PEER = leaf(CA, ["spiffe://a.test/peer"])

_TIMEOUT = 10.0

CLOSE_NOTIFY = "close_notify"
NO_CLOSE_NOTIFY = "closed without close_notify"


@pytest.fixture
def scripted() -> Iterator[ScriptedSource]:
    scripted_source = ScriptedSource(x509_response(leaf(CA, [OWN_ID]), OWN_ID, [CA]))
    yield scripted_source
    scripted_source.source.close()


def _how_it_ends(conn: SSL.Connection) -> str:
    """Reads until the peer closes the connection and says how it did."""
    try:
        while True:
            tls_recv(conn, 65536)
    except SSL.ZeroReturnError:
        return CLOSE_NOTIFY
    except SSL.SysCallError:
        return NO_CLOSE_NOTIFY


def _fill_send_buffer(conn: SSL.Connection) -> None:
    """Fills the kernel's send buffer, so that not even close_notify fits.

    Writes below TLS. After a TLS write that didn't fit, OpenSSL would hold a pending
    record, and even a blocking shutdown() would return at once.
    """
    with socket.socket(fileno=os.dup(conn.fileno())) as raw:
        raw.setblocking(False)
        full_since = time.monotonic()
        # The kernel can still move data to the peer's receive buffer, so the buffer
        # counts as full once it has stayed full for a while.
        while time.monotonic() - full_since < 0.2:
            for size in (65536, 1):
                try:
                    while True:
                        raw.send(b"x" * size)
                        full_since = time.monotonic()
                except BlockingIOError:
                    pass
            time.sleep(0.01)
    # The dup shares its blocking mode with the connection's socket.
    conn.setblocking(True)


class _Peer:
    """A plain TLS server for one connection. It greets, then runs `behavior`."""

    def __init__(self, behavior: Callable[[SSL.Connection], None]) -> None:
        self._behavior = behavior
        self._listener = socket.create_server(("127.0.0.1", 0))
        self._listener.settimeout(_TIMEOUT)
        self.address = "127.0.0.1:{}".format(self._listener.getsockname()[1])
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        sock, _ = self._listener.accept()
        conn = SSL.Connection(peer_context(SSL.TLS_SERVER_METHOD, PEER), sock)
        conn.set_accept_state()
        try:
            handshake(conn)
            tls_send(conn, b"hello")
            self._behavior(conn)
        finally:
            sock.close()

    def join(self) -> None:
        self._thread.join(_TIMEOUT)
        self._listener.close()
        assert not self._thread.is_alive(), "peer thread did not finish"


@contextlib.contextmanager
def _peer(behavior: Callable[[SSL.Connection], None]) -> Iterator[_Peer]:
    peer = _Peer(behavior)
    try:
        yield peer
    finally:
        peer.join()


@contextlib.contextmanager
def _recording_peer(ends: List[str]) -> Iterator[_Peer]:
    """A peer that records how its connection ended. Read `ends` after the block."""
    with _peer(lambda conn: ends.append(_how_it_ends(conn))) as peer:
        yield peer


def _dial(peer: _Peer, scripted: ScriptedSource) -> TLSConnection:
    conn = dial(peer.address, scripted.source, timeout=_TIMEOUT)
    # Nothing is left unread, so closing sends no RST that could overtake close_notify.
    assert conn.recv(16) == b"hello"
    return conn


def _is_closed(conn: SSL.Connection) -> bool:
    return bool(conn.fileno() == -1)


@pytest.fixture
def failing_close(monkeypatch: pytest.MonkeyPatch) -> Callable[[], None]:
    """Makes the sockets the test's thread creates from now on close, then raise."""
    test_thread = threading.get_ident()

    class CloseFails(socket.socket):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self._fails = threading.get_ident() == test_thread

        def close(self) -> None:
            was_open = self.fileno() != -1
            super().close()
            if self._fails and was_open:
                raise OSError("close failed")

    return lambda: monkeypatch.setattr(socket, "socket", CloseFails)


BODY_ERRORS = pytest.mark.parametrize("error_type", [RuntimeError, OSError, KeyboardInterrupt])


# --- connections -----------------------------------------------------------------


def test_clean_exit_sends_close_notify_and_closes(scripted: ScriptedSource) -> None:
    ends: List[str] = []
    with _recording_peer(ends) as peer:
        connection = _dial(peer, scripted)
        with connection as conn:
            assert conn is connection
            conn.sendall(b"data")
        assert _is_closed(connection)

    assert ends == [CLOSE_NOTIFY]


@BODY_ERRORS
def test_exit_by_exception_closes_without_close_notify(
    scripted: ScriptedSource, error_type: Type[BaseException]
) -> None:
    error = error_type("body failed")
    ends: List[str] = []
    with _recording_peer(ends) as peer:
        connection = _dial(peer, scripted)
        with pytest.raises(error_type) as excinfo:
            with connection:
                raise error
        assert excinfo.value is error
        assert _is_closed(connection)

    assert ends == [NO_CLOSE_NOTIFY]


def test_clean_exit_does_not_wait_for_a_peer_that_does_not_read(
    scripted: ScriptedSource,
) -> None:
    release = threading.Event()
    exited = threading.Event()

    def leave(conn: TLSConnection) -> None:
        with conn:
            pass
        exited.set()

    def hold(_: SSL.Connection) -> None:
        release.wait(_TIMEOUT)

    with _peer(hold) as peer:
        try:
            conn = _dial(peer, scripted)
            _fill_send_buffer(conn)

            # On a thread, so that an exit that blocks fails the test instead of hanging it.
            threading.Thread(target=leave, args=(conn,), daemon=True).start()
            assert exited.wait(2.0), "__exit__ blocked on a full send buffer"
            assert _is_closed(conn)
        finally:
            release.set()


def test_clean_exit_after_the_peer_closed(scripted: ScriptedSource) -> None:
    with _peer(lambda _: None) as peer:
        connection = _dial(peer, scripted)
        peer.join()
        with connection:
            pass

    assert _is_closed(connection)


def test_clean_exit_before_the_handshake(scripted: ScriptedSource) -> None:
    # An accepted connection has no TLS session yet, so close_notify can't be sent.
    with listen("127.0.0.1:0", scripted.source) as listener:
        with socket.create_connection(listener.getsockname(), timeout=_TIMEOUT):
            conn, _ = listener.accept()
            with conn:
                pass

    assert _is_closed(conn)


def test_connection_can_be_closed_more_than_once(
    scripted: ScriptedSource, monkeypatch: pytest.MonkeyPatch
) -> None:
    shutdowns: List[SSL.Connection] = []
    with _recording_peer([]) as peer:
        connection = _dial(peer, scripted)
        with connection as conn:
            conn.close()
            conn.close()
            # The descriptor number may belong to another socket by now, so the exit
            # must not make OpenSSL write to it.
            monkeypatch.setattr(SSL.Connection, "shutdown", shutdowns.append)
        connection.close()

    assert _is_closed(connection)
    assert shutdowns == []


def test_connection_is_closed_if_sending_close_notify_is_interrupted(
    scripted: ScriptedSource, monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupted(_: SSL.Connection) -> bool:
        raise KeyboardInterrupt

    with _recording_peer([]) as peer:
        connection = _dial(peer, scripted)
        monkeypatch.setattr(SSL.Connection, "shutdown", interrupted)
        with pytest.raises(KeyboardInterrupt):
            with connection:
                pass
        assert _is_closed(connection)


def test_error_restoring_the_blocking_mode_does_not_replace_an_interruption(
    scripted: ScriptedSource, monkeypatch: pytest.MonkeyPatch
) -> None:
    interrupted = threading.Event()

    class FailsToRestore(socket.socket):
        def settimeout(self, value: Optional[float], /) -> None:
            if interrupted.is_set():
                raise OSError("settimeout failed")
            super().settimeout(value)

    def interrupt(_: SSL.Connection) -> bool:
        interrupted.set()
        raise KeyboardInterrupt

    with _recording_peer([]) as peer:
        monkeypatch.setattr(socket, "socket", FailsToRestore)
        connection = _dial(peer, scripted)
        monkeypatch.setattr(SSL.Connection, "shutdown", interrupt)
        with pytest.raises(KeyboardInterrupt):
            with connection:
                pass
        assert _is_closed(connection)


def test_exit_does_not_write_to_a_descriptor_that_another_thread_closed(
    scripted: ScriptedSource, monkeypatch: pytest.MonkeyPatch
) -> None:
    # OpenSSL keeps the descriptor's number. If close() on another thread could run
    # right before shutdown(), close_notify would go to whatever reused the number.
    real_shutdown = SSL.Connection.shutdown
    ours, theirs = socket.socketpair()
    ends: List[str] = []
    with ours, theirs, _recording_peer(ends) as peer:
        connection = _dial(peer, scripted)
        descriptor = connection.fileno()

        def close_and_reuse_the_descriptor() -> None:
            connection.close()
            os.dup2(ours.fileno(), descriptor)

        closer = threading.Thread(target=close_and_reuse_the_descriptor, daemon=True)

        def shutdown_after_close(conn: SSL.Connection) -> bool:
            closer.start()
            # Ends early only if close() doesn't wait for the exit.
            closer.join(0.5)
            return real_shutdown(conn)

        monkeypatch.setattr(SSL.Connection, "shutdown", shutdown_after_close)
        with connection:
            pass
        closer.join(_TIMEOUT)
        assert not closer.is_alive(), "close() on the other thread did not return"
        os.close(descriptor)

        theirs.setblocking(False)
        with pytest.raises(BlockingIOError):
            theirs.recv(64)

    assert ends == [CLOSE_NOTIFY]


@pytest.mark.parametrize("blocking", [True, False], ids=["blocking", "non-blocking"])
@pytest.mark.parametrize(
    "error", [None, SSL.Error(), KeyboardInterrupt()], ids=["sent", "fails", "interrupted"]
)
def test_exit_keeps_the_blocking_mode_of_a_duplicate(
    scripted: ScriptedSource,
    monkeypatch: pytest.MonkeyPatch,
    blocking: bool,
    error: Optional[BaseException],
) -> None:
    real_shutdown = SSL.Connection.shutdown

    def shutdown(conn: SSL.Connection) -> bool:
        assert not os.get_blocking(conn.fileno())
        if error is not None:
            raise error
        return real_shutdown(conn)

    with _peer(lambda _: None) as peer:
        connection = _dial(peer, scripted)
        connection.setblocking(blocking)
        monkeypatch.setattr(SSL.Connection, "shutdown", shutdown)
        with connection.dup() as duplicate:
            with contextlib.suppress(KeyboardInterrupt):
                with connection:
                    pass
            assert _is_closed(connection)
            assert os.get_blocking(duplicate.fileno()) is blocking


def test_connection_close_error_does_not_replace_the_body_error(
    scripted: ScriptedSource, failing_close: Callable[[], None]
) -> None:
    error = RuntimeError("body failed")
    with _recording_peer([]) as peer:
        failing_close()
        connection = _dial(peer, scripted)
        with pytest.raises(RuntimeError) as excinfo:
            with connection:
                raise error
        assert excinfo.value is error
        assert _is_closed(connection)


def test_connection_close_error_does_not_replace_an_interruption_of_the_exit(
    scripted: ScriptedSource,
    monkeypatch: pytest.MonkeyPatch,
    failing_close: Callable[[], None],
) -> None:
    def interrupted(_: SSL.Connection) -> bool:
        raise KeyboardInterrupt

    with _recording_peer([]) as peer:
        failing_close()
        connection = _dial(peer, scripted)
        monkeypatch.setattr(SSL.Connection, "shutdown", interrupted)
        with pytest.raises(KeyboardInterrupt):
            with connection:
                pass
        assert _is_closed(connection)


def test_connection_close_error_after_a_clean_block_is_raised(
    scripted: ScriptedSource, failing_close: Callable[[], None]
) -> None:
    with _recording_peer([]) as peer:
        failing_close()
        connection = _dial(peer, scripted)
        with pytest.raises(OSError, match="close failed"):
            with connection:
                pass
        assert _is_closed(connection)


def test_dialed_connection_is_still_an_ssl_connection(scripted: ScriptedSource) -> None:
    ends: List[str] = []
    with _recording_peer(ends) as peer:
        conn: SSL.Connection = _dial(peer, scripted)
        try:
            assert isinstance(conn, SSL.Connection)
            assert isinstance(conn, TLSConnection)
            # Attributes that SSL.Connection doesn't define still come from the socket.
            assert conn.family == socket.AF_INET
            assert conn.getpeername()[1] == int(peer.address.rsplit(":", 1)[1])
        finally:
            conn.close()
        assert _is_closed(conn)

    # As before, close() alone closes the socket and sends no close_notify.
    assert ends == [NO_CLOSE_NOTIFY]


def test_contextlib_closing_accepts_a_connection(scripted: ScriptedSource) -> None:
    with _recording_peer([]) as peer:
        with contextlib.closing(_dial(peer, scripted)) as conn:
            assert not _is_closed(conn)
        assert _is_closed(conn)


# --- listeners -------------------------------------------------------------------


def _subscribers(scripted: ScriptedSource) -> int:
    return len(scripted.source._subscribers)  # pyright: ignore[reportPrivateUsage]


def _update(scripted: ScriptedSource) -> None:
    scripted.update(x509_response(leaf(CA, [OWN_ID]), OWN_ID, [CA]))


def _assert_released(listener: TLSListener, scripted: ScriptedSource) -> None:
    assert _is_closed(listener)
    assert _subscribers(scripted) == 0
    context = listener.get_context()
    _update(scripted)
    assert listener.get_context() is context


def test_listener_is_released_on_a_clean_exit(scripted: ScriptedSource) -> None:
    created = listen("127.0.0.1:0", scripted.source)
    with created as listener:
        assert listener is created
        address = listener.getsockname()
        context = listener.get_context()
        _update(scripted)
        assert listener.get_context() is not context

    _assert_released(created, scripted)
    with pytest.raises(ConnectionRefusedError):
        socket.create_connection(address, timeout=_TIMEOUT).close()


@BODY_ERRORS
def test_listener_is_released_on_an_exit_by_exception(
    scripted: ScriptedSource, error_type: Type[BaseException]
) -> None:
    error = error_type("body failed")
    listener = listen("127.0.0.1:0", scripted.source)
    with pytest.raises(error_type) as excinfo:
        with listener:
            raise error

    assert excinfo.value is error
    _assert_released(listener, scripted)


def test_closing_a_listener_without_with_releases_it(scripted: ScriptedSource) -> None:
    listener = listen("127.0.0.1:0", scripted.source)

    listener.close()
    _assert_released(listener, scripted)

    listener.close()
    with listener:
        pass
    _assert_released(listener, scripted)


def test_closing_a_listener_again_retries_an_interrupted_unsubscribe(
    scripted: ScriptedSource, monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupted(_: Callable[[], None]) -> None:
        raise KeyboardInterrupt

    listener = listen("127.0.0.1:0", scripted.source)
    with monkeypatch.context() as patched:
        patched.setattr(scripted.source, "unsubscribe_for_updates", interrupted)
        with pytest.raises(KeyboardInterrupt):
            listener.close()
    assert _is_closed(listener)
    assert _subscribers(scripted) == 1

    listener.close()

    assert _subscribers(scripted) == 0


@pytest.mark.parametrize("closed_again", ["the same listener", "a closed listener"])
def test_listener_can_be_closed_again_by_a_signal_handler_that_interrupts_close(
    scripted: ScriptedSource, monkeypatch: pytest.MonkeyPatch, closed_again: str
) -> None:
    # The handler runs on the thread that is unsubscribing and holds the source's lock,
    # which isn't reentrant. Simulated by closing again from inside the removal.
    class Interrupted(List[Callable[[], None]]):
        def remove(self, value: Callable[[], None], /) -> None:
            (listener if closed_again == "the same listener" else closed).close()
            super().remove(value)

    closed = listen("127.0.0.1:0", scripted.source)
    closed.close()
    listener = listen("127.0.0.1:0", scripted.source)
    subscribers = scripted.source._subscribers  # pyright: ignore[reportPrivateUsage]
    monkeypatch.setattr(scripted.source, "_subscribers", Interrupted(subscribers))

    # On a thread, so that a deadlock fails the test instead of hanging it.
    closer = threading.Thread(target=listener.close, daemon=True)
    closer.start()
    closer.join(2.0)

    if closer.is_alive():
        monkeypatch.setattr(
            scripted.source, "_subscribers_lock", threading.Lock()
        )  # lets the fixture clean up
        pytest.fail("close() deadlocked")
    assert _is_closed(listener)
    assert _subscribers(scripted) == 0


def test_listener_closed_while_an_update_is_delivered_is_not_refreshed(
    scripted: ScriptedSource,
) -> None:
    # The source calls the subscribers it had when the update arrived, in order. The
    # first one closes the listener, whose own callback then still runs.
    listeners: List[TLSListener] = []

    def close_listeners() -> None:
        for each in listeners:
            each.close()

    scripted.source.subscribe_for_updates(close_listeners)
    try:
        listener = listen("127.0.0.1:0", scripted.source)
        context = listener.get_context()
        listeners.append(listener)
        _update(scripted)
    finally:
        scripted.source.unsubscribe_for_updates(close_listeners)

    assert listener.get_context() is context
    _assert_released(listener, scripted)


def test_listener_close_error_does_not_replace_the_body_error(
    scripted: ScriptedSource, failing_close: Callable[[], None]
) -> None:
    error = RuntimeError("body failed")
    failing_close()
    listener = listen("127.0.0.1:0", scripted.source)
    with pytest.raises(RuntimeError) as excinfo:
        with listener:
            raise error

    assert excinfo.value is error
    _assert_released(listener, scripted)


@pytest.mark.parametrize(
    ("close_error", "raised"),
    [(RuntimeError, ValueError), (KeyboardInterrupt, KeyboardInterrupt)],
    ids=["error", "interruption"],
)
def test_only_an_interruption_of_closing_replaces_the_body_error(
    scripted: ScriptedSource,
    close_error: Type[BaseException],
    raised: Type[BaseException],
) -> None:
    # The source compares its subscribers when one unsubscribes, so another
    # subscriber's __eq__ can make closing the listener raise anything.
    failing = [True]

    class Subscriber:
        def __call__(self) -> None:
            pass

        def __eq__(self, other: object) -> bool:
            if failing:
                raise close_error("comparison failed")
            return self is other

    subscriber = Subscriber()
    scripted.source.subscribe_for_updates(subscriber)
    listener = listen("127.0.0.1:0", scripted.source)
    with pytest.raises(BaseException) as excinfo:
        with listener:
            raise ValueError("body failed")

    assert excinfo.type is raised
    assert _is_closed(listener)

    failing.clear()
    listener.close()
    scripted.source.unsubscribe_for_updates(subscriber)
    _assert_released(listener, scripted)


def test_listener_close_error_after_a_clean_block_is_raised(
    scripted: ScriptedSource, failing_close: Callable[[], None]
) -> None:
    failing_close()
    listener = listen("127.0.0.1:0", scripted.source)
    with pytest.raises(OSError, match="close failed"):
        with listener:
            pass

    _assert_released(listener, scripted)


# --- failed listen ---------------------------------------------------------------


def _record_sockets(monkeypatch: pytest.MonkeyPatch) -> List[socket.socket]:
    """Records every socket created from now on, which also keeps it from being collected."""
    created: List[socket.socket] = []

    class Recorded(socket.socket):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            created.append(self)

    monkeypatch.setattr(socket, "socket", Recorded)
    return created


def _raises(error: BaseException) -> Callable[..., None]:
    def fail(*_: object) -> None:
        raise error

    return fail


def test_listen_on_an_invalid_port_releases_its_resources(
    scripted: ScriptedSource, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = _subscribers(scripted)
    sockets = _record_sockets(monkeypatch)

    # bind() raises OverflowError, which isn't an OSError.
    with pytest.raises(OverflowError, match="port must be 0-65535"):
        listen("127.0.0.1:65536", scripted.source)

    assert [sock.fileno() for sock in sockets] == [-1]
    assert _subscribers(scripted) == before


@BODY_ERRORS
@pytest.mark.parametrize(
    ("owner", "method"),
    [(TLSListener, "__init__"), (SSL.Connection, "set_accept_state")],
    ids=["construction", "set_accept_state"],
)
def test_listen_that_fails_after_binding_releases_its_resources(
    scripted: ScriptedSource,
    monkeypatch: pytest.MonkeyPatch,
    owner: type,
    method: str,
    error_type: Type[BaseException],
) -> None:
    error = error_type("setup failed")
    before = _subscribers(scripted)
    sockets = _record_sockets(monkeypatch)
    monkeypatch.setattr(owner, method, _raises(error))

    with pytest.raises(error_type) as excinfo:
        listen("127.0.0.1:0", scripted.source)

    assert excinfo.value is error
    assert [sock.fileno() for sock in sockets] == [-1]
    assert _subscribers(scripted) == before


def test_listen_interrupted_right_after_subscribing_unsubscribes(
    scripted: ScriptedSource, monkeypatch: pytest.MonkeyPatch
) -> None:
    interruption = KeyboardInterrupt()
    subscribe = scripted.source.subscribe_for_updates

    def interrupted(callback: Callable[[], None]) -> None:
        subscribe(callback)
        raise interruption

    before = _subscribers(scripted)
    sockets = _record_sockets(monkeypatch)
    monkeypatch.setattr(scripted.source, "subscribe_for_updates", interrupted)

    with pytest.raises(KeyboardInterrupt) as excinfo:
        listen("127.0.0.1:0", scripted.source)

    assert excinfo.value is interruption
    assert sockets == []
    assert _subscribers(scripted) == before


def test_listen_interrupted_once_the_listener_exists_releases_its_resources(
    scripted: ScriptedSource, monkeypatch: pytest.MonkeyPatch
) -> None:
    interruption = KeyboardInterrupt()
    before = _subscribers(scripted)
    sockets = _record_sockets(monkeypatch)
    # Taking the weak reference is the first step after the listener is created.
    monkeypatch.setattr(
        "spiffetls._context_generation.weakref", SimpleNamespace(ref=_raises(interruption))
    )

    with pytest.raises(KeyboardInterrupt) as excinfo:
        listen("127.0.0.1:0", scripted.source)

    assert excinfo.value is interruption
    assert [sock.fileno() for sock in sockets] == [-1]
    assert _subscribers(scripted) == before


def test_listen_close_error_does_not_replace_the_setup_error(
    scripted: ScriptedSource,
    monkeypatch: pytest.MonkeyPatch,
    failing_close: Callable[[], None],
) -> None:
    before = _subscribers(scripted)
    with socket.create_server(("127.0.0.1", 0)) as taken:
        port = taken.getsockname()[1]
        failing_close()
        sockets = _record_sockets(monkeypatch)
        with pytest.raises(ListenError) as excinfo:
            listen(f"127.0.0.1:{port}", scripted.source)

    assert excinfo.value.__cause__ is excinfo.value.original_error
    assert [sock.fileno() for sock in sockets] == [-1]
    assert _subscribers(scripted) == before


# --- accepted connections --------------------------------------------------------


class _Client:
    """A plain TLS client that says hello and records how its connection ended."""

    def __init__(self, listener: TLSListener) -> None:
        self.end = ""
        self._address = listener.getsockname()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        sock = socket.create_connection(self._address, timeout=_TIMEOUT)
        conn = SSL.Connection(peer_context(SSL.TLS_CLIENT_METHOD, PEER), sock)
        conn.set_connect_state()
        try:
            handshake(conn)
            tls_send(conn, b"hello")
            self.end = _how_it_ends(conn)
        finally:
            sock.close()

    def join(self) -> None:
        self._thread.join(_TIMEOUT)
        assert not self._thread.is_alive(), "client thread did not finish"


def test_accepted_connection_sends_close_notify_on_a_clean_exit(
    scripted: ScriptedSource,
) -> None:
    with listen("127.0.0.1:0", scripted.source) as listener:
        client = _Client(listener)
        conn, address = listener.accept()
        with conn:
            assert isinstance(conn, TLSConnection)
            assert conn.recv(16) == b"hello"
            assert address == conn.getpeername()
        assert _is_closed(conn)
        assert not _is_closed(listener)
        client.join()

    assert client.end == CLOSE_NOTIFY


def test_accepted_connection_sends_no_close_notify_on_an_exit_by_exception(
    scripted: ScriptedSource,
) -> None:
    with listen("127.0.0.1:0", scripted.source) as listener:
        client = _Client(listener)
        conn, _ = listener.accept()
        with pytest.raises(KeyboardInterrupt):
            with conn:
                assert conn.recv(16) == b"hello"
                raise KeyboardInterrupt
        assert _is_closed(conn)
        client.join()

    assert client.end == NO_CLOSE_NOTIFY


def test_accepted_connection_outlives_the_listener(scripted: ScriptedSource) -> None:
    with listen("127.0.0.1:0", scripted.source) as listener:
        client = _Client(listener)
        conn, _ = listener.accept()

    with conn:
        assert conn.recv(16) == b"hello"
    client.join()

    assert client.end == CLOSE_NOTIFY


def test_accept_uses_the_current_context(scripted: ScriptedSource) -> None:
    with listen("127.0.0.1:0", scripted.source) as listener:
        first = listener.get_context()
        _update(scripted)
        with socket.create_connection(listener.getsockname(), timeout=_TIMEOUT):
            conn, _ = listener.accept()
            with conn:
                assert conn.get_context() is listener.get_context()
                assert conn.get_context() is not first


def test_accepted_connection_keeps_the_process_default_timeout(
    scripted: ScriptedSource,
) -> None:
    previous = socket.getdefaulttimeout()
    with listen("127.0.0.1:0", scripted.source) as listener:
        with socket.create_connection(listener.getsockname(), timeout=_TIMEOUT):
            socket.setdefaulttimeout(2.0)
            try:
                conn, _ = listener.accept()
            finally:
                socket.setdefaulttimeout(previous)
            with conn:
                assert conn.gettimeout() == 2.0


def test_failed_accept_closes_the_accepted_socket(
    scripted: ScriptedSource, monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupted(_: SSL.Connection) -> None:
        raise KeyboardInterrupt

    with listen("127.0.0.1:0", scripted.source) as listener:
        with socket.create_connection(listener.getsockname(), timeout=_TIMEOUT) as client:
            monkeypatch.setattr(SSL.Connection, "set_accept_state", interrupted)
            # excinfo keeps the accepted socket alive through the traceback, so only an
            # explicit close can end the client's connection.
            with pytest.raises(KeyboardInterrupt) as excinfo:
                listener.accept()
            client.settimeout(2.0)
            assert client.recv(1) == b""
            assert excinfo.value.__traceback__ is not None


def test_accept_on_a_closed_listener_fails(scripted: ScriptedSource) -> None:
    listener = listen("127.0.0.1:0", scripted.source)
    listener.close()

    with pytest.raises(OSError):
        listener.accept()
