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

# dial closes the socket it opened whenever it raises, and raises the same exception
# types as before. Sockets are recorded, so garbage collection cannot close them.
#
# With a timeout, dial connects and completes the handshake within one budget, or
# raises DialTimeoutError. The controlled-clock tests replace `time` in the dial
# module only, so the peers' threads keep the real clock.

from __future__ import annotations

import errno
import importlib
import math
import select
import selectors
import socket
import threading
import time
import warnings
from contextlib import contextmanager
from typing import Any, Callable, Iterator, List, Optional, Tuple, Type, cast

import pytest
from OpenSSL import SSL, crypto

from spiffe import X509Source
from spiffetls import dial
from spiffetls.errors import DialTimeoutError, TLSConnectionError
from spiffetls.mode import ClientTlsMode

from peer_harness import (
    ScriptedSource,
    handshake,
    peer_context,
    peer_server,
    tls_recv,
    tls_send,
    x509_response,
)
from peer_pki import authority, leaf

# The package root shadows the module with the function of the same name.
_dial_module = importlib.import_module("spiffetls.dial")

CA = authority("CA a.test", "spiffe://a.test")
CA_OTHER = authority("CA b.test", "spiffe://b.test")
OWN_ID = "spiffe://a.test/client"
PEER = leaf(CA, ["spiffe://a.test/server"])
PEER_FROM_UNKNOWN_DOMAIN = leaf(CA_OTHER, ["spiffe://b.test/server"])


class _DialSockets:
    """Records the sockets created by the test's thread.

    Tests clear the record after setting up their own sockets, so that only the one
    dial creates remains. Server threads' sockets are not recorded.
    """

    def __init__(self) -> None:
        self.created: List[socket.socket] = []
        self.connect_raises: Optional[BaseException] = None
        self.close_raises: Optional[OSError] = None
        # Runs when connect returns or raises.
        self.after_connect: Callable[[], None] = lambda: None

    def one(self) -> socket.socket:
        assert len(self.created) == 1, self.created
        return self.created[0]


@pytest.fixture
def source() -> Iterator[X509Source]:
    scripted = ScriptedSource(x509_response(leaf(CA, [OWN_ID]), OWN_ID, [CA]))
    yield scripted.source
    scripted.source.close()


@pytest.fixture
def sockets(monkeypatch: pytest.MonkeyPatch) -> Iterator[_DialSockets]:
    recorded = _DialSockets()
    test_thread = threading.get_ident()

    class RecordingSocket(socket.socket):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            if threading.get_ident() == test_thread:
                recorded.created.append(self)

        def connect(self, address: Any) -> None:
            try:
                if recorded.connect_raises is not None:
                    raise recorded.connect_raises
                super().connect(address)
            finally:
                recorded.after_connect()

        def close(self) -> None:
            super().close()
            if recorded.close_raises is not None:
                raise recorded.close_raises

    monkeypatch.setattr(socket, "socket", RecordingSocket)
    yield recorded
    monkeypatch.undo()
    recorded.close_raises = None
    for sock in recorded.created:
        sock.close()


def _is_closed(sock: socket.socket) -> bool:
    return sock.fileno() == -1


def _dial_fails(
    expected: Type[BaseException], address: str, source: X509Source, **kwargs: Any
) -> BaseException:
    with pytest.raises(BaseException) as excinfo:
        dial(address, source, **kwargs)
    assert excinfo.type is expected, repr(excinfo.value)
    return excinfo.value


def test_successful_dial_returns_an_open_connection(
    source: X509Source, sockets: _DialSockets
) -> None:
    with peer_server(PEER) as (host, port):
        sockets.created.clear()
        conn = dial(f"{host}:{port}", source)
        try:
            assert not _is_closed(sockets.one())
            assert conn.fileno() == sockets.one().fileno()
        finally:
            conn.close()


def test_refused_connection_closes_the_socket(
    source: X509Source, sockets: _DialSockets
) -> None:
    # A bound socket that does not listen refuses connections and keeps the port taken.
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        host, port = unused.getsockname()[:2]
        sockets.created.clear()

        _dial_fails(ConnectionError, f"{host}:{port}", source)

    assert _is_closed(sockets.one())


def test_failed_handshake_closes_the_socket(source: X509Source, sockets: _DialSockets) -> None:
    with peer_server(PEER_FROM_UNKNOWN_DOMAIN) as (host, port):
        sockets.created.clear()
        error = _dial_fails(TLSConnectionError, f"{host}:{port}", source)
        assert _is_closed(sockets.one())

    assert "certificate verify failed" in str(error.__cause__), error.__cause__


def _rejects(cert: crypto.X509) -> bool:
    return False


def _raises(cert: crypto.X509) -> bool:
    raise RuntimeError("authorizer failed")


@pytest.mark.parametrize("authorize_fn", [_rejects, _raises], ids=["false", "raises"])
def test_rejected_peer_closes_the_socket(
    source: X509Source, sockets: _DialSockets, authorize_fn: Any
) -> None:
    with peer_server(PEER) as (host, port):
        sockets.created.clear()
        _dial_fails(TLSConnectionError, f"{host}:{port}", source, authorize_fn=authorize_fn)
        assert _is_closed(sockets.one())


def test_interrupted_connect_closes_the_socket(
    source: X509Source, sockets: _DialSockets
) -> None:
    sockets.connect_raises = KeyboardInterrupt()

    _dial_fails(KeyboardInterrupt, "127.0.0.1:1", source)

    assert _is_closed(sockets.one())


def test_error_closing_the_socket_does_not_replace_the_dial_error(
    source: X509Source, sockets: _DialSockets
) -> None:
    sockets.connect_raises = ConnectionRefusedError("refused")
    sockets.close_raises = OSError("close failed")

    _dial_fails(ConnectionError, "127.0.0.1:1", source)

    assert _is_closed(sockets.one())


# --- timeout ---------------------------------------------------------------------

BUDGET = 1.0
# Scheduler slack allowed past the budget.
SLACK = 0.5
# 2**31 - 1 milliseconds, the largest timeout dial accepts.
MAX_TIMEOUT = 2147483.647


# The silent server closes everything after this, on its own clock, so a dial that
# ignores its timeout fails with a closed connection instead of hanging the test.
SILENT_SERVER_LIMIT = BUDGET + SLACK + 2.0


@contextmanager
def _silent_server() -> Iterator[Tuple[str, int]]:
    """A server that accepts connections and never answers, for SILENT_SERVER_LIMIT."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(0.05)
    host, port = listener.getsockname()[:2]
    stop = threading.Event()

    def serve() -> None:
        deadline = time.monotonic() + SILENT_SERVER_LIMIT
        accepted: List[socket.socket] = []
        try:
            while not stop.is_set() and time.monotonic() < deadline:
                try:
                    accepted.append(listener.accept()[0])
                except TimeoutError:
                    pass
        except OSError:
            pass
        finally:
            for conn in accepted:
                conn.close()
            listener.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield host, port
    finally:
        stop.set()
        thread.join(SILENT_SERVER_LIMIT)


@contextmanager
def _trickle_proxy(upstream: Tuple[str, int], chunk: int, delay: float) -> Iterator[str]:
    """Forwards client bytes at once, and server bytes `chunk` at a time every `delay` s."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(10)

    def pump(src: socket.socket, dst: socket.socket, slow: bool) -> None:
        try:
            while True:
                data = src.recv(chunk if slow else 65536)
                if not data:
                    break
                if slow:
                    time.sleep(delay)
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def run() -> None:
        try:
            client, _ = listener.accept()
        except OSError:
            return
        server = socket.create_connection(upstream)
        forward = threading.Thread(target=pump, args=(client, server, False), daemon=True)
        forward.start()
        pump(server, client, True)
        forward.join(10)
        client.close()
        server.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    try:
        host, port = listener.getsockname()[:2]
        yield f"{host}:{port}"
    finally:
        thread.join(10)
        listener.close()


@contextmanager
def _tls_server(
    behavior: Callable[[SSL.Connection], None], start: Optional[threading.Event] = None
) -> Iterator[str]:
    """A plain TLS server for one connection: handshake, then `behavior`.

    With `start`, the handshake begins once it is set.
    """
    context = peer_context(SSL.TLS_SERVER_METHOD, PEER)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(10)

    def serve() -> None:
        try:
            sock, _ = listener.accept()
        except OSError:
            return
        conn = SSL.Connection(context, sock)
        conn.set_accept_state()
        try:
            if start is not None:
                start.wait(10)
            handshake(conn)
            behavior(conn)
        except (SSL.Error, OSError):
            pass
        finally:
            sock.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        host, port = listener.getsockname()[:2]
        yield f"{host}:{port}"
    finally:
        thread.join(10)
        listener.close()


def _closed_port() -> str:
    """An address that refuses connections at once.

    A bound socket that doesn't listen keeps the port taken, but some platforms
    drop connection attempts to it instead of refusing them.
    """
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        host, port = probe.getsockname()[:2]
    return f"{host}:{port}"


def _times_out(address: str, source: X509Source, **kwargs: Any) -> Tuple[BaseException, float]:
    start = time.monotonic()
    error = _dial_fails(DialTimeoutError, address, source, timeout=BUDGET, **kwargs)
    return error, time.monotonic() - start


def test_dial_timeout_error_is_a_timeout_error_only() -> None:
    assert issubclass(DialTimeoutError, TimeoutError)
    assert not issubclass(DialTimeoutError, ConnectionError)
    assert not issubclass(DialTimeoutError, TLSConnectionError)


def test_silent_server_times_out(source: X509Source, sockets: _DialSockets) -> None:
    with _silent_server() as (host, port):
        sockets.created.clear()
        error, elapsed = _times_out(f"{host}:{port}", source)
        assert _is_closed(sockets.one())

    assert BUDGET <= elapsed <= BUDGET + SLACK, elapsed
    assert isinstance(error, TimeoutError)
    assert not isinstance(error, (ConnectionError, TLSConnectionError))
    assert error.__cause__ is None
    assert f"{host}:{port}" in str(error)
    assert "during the TLS handshake" in str(error)


def test_budget_covers_the_whole_handshake(source: X509Source, sockets: _DialSockets) -> None:
    # The server's flight needs several seconds through the proxy, but every read
    # gets some data well within the budget.
    with peer_server(PEER) as upstream, _trickle_proxy(upstream, 64, 0.2) as address:
        sockets.created.clear()
        _, elapsed = _times_out(address, source)
        assert _is_closed(sockets.one())

    assert BUDGET <= elapsed <= BUDGET + SLACK, elapsed


@pytest.mark.parametrize(
    "timeout",
    [
        0,
        0.0,
        -1,
        math.nan,
        math.inf,
        -math.inf,
        math.nextafter(MAX_TIMEOUT, math.inf),
        # Overflows CPython's 64-bit nanosecond time.
        1e10,
        2**31,
        # Too large to convert to a float.
        10**400,
    ],
    ids=[
        "0",
        "0.0",
        "-1",
        "nan",
        "inf",
        "-inf",
        "above-max",
        "1e10",
        "2**31",
        "10**400",
    ],
)
def test_timeout_out_of_range_is_rejected(
    source: X509Source, sockets: _DialSockets, timeout: Any
) -> None:
    # Validation runs before the TLS_WEB warning, which would be raised as an error.
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        error = _dial_fails(
            ValueError, "127.0.0.1:1", source, tls_mode=ClientTlsMode.TLS_WEB, timeout=timeout
        )

    assert "timeout must be" in str(error)
    assert sockets.created == []


def test_largest_timeout_is_accepted(source: X509Source) -> None:
    # The socket timeout and every handshake wait are just under the limit, which they
    # have to honor too: the poll and epoll selectors raise OverflowError above it.
    with peer_server(PEER) as (host, port):
        conn = dial(f"{host}:{port}", source, timeout=MAX_TIMEOUT)
        try:
            assert conn.gettimeout() is None
        finally:
            conn.close()


@pytest.mark.parametrize("timeout", [True, False, "1", b"1", [1.0]])
def test_timeout_of_the_wrong_type_is_rejected(
    source: X509Source, sockets: _DialSockets, timeout: Any
) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        with pytest.raises(TypeError, match="timeout must be"):
            dial("127.0.0.1:1", source, ClientTlsMode.TLS_WEB, timeout=timeout)

    assert sockets.created == []


def test_timeout_is_keyword_only(source: X509Source, sockets: _DialSockets) -> None:
    with pytest.raises(TypeError):
        cast(Any, dial)("127.0.0.1:1", source, ClientTlsMode.TLS, None, BUDGET)

    assert sockets.created == []


def test_connection_has_no_timeout_after_dial(source: X509Source) -> None:
    # Sent well after the budget: a connection with a timeout left set would raise
    # WantReadError at once instead of waiting for it.
    def late(conn: SSL.Connection) -> None:
        time.sleep(BUDGET + SLACK)
        tls_send(conn, b"late")
        try:
            tls_recv(conn, 1)
        except SSL.Error:
            pass

    with _tls_server(late) as address:
        conn = dial(address, source, timeout=BUDGET)
        try:
            assert conn.gettimeout() is None
            assert conn.recv(16) == b"late"
        finally:
            conn.close()


def test_integer_timeout_is_accepted(source: X509Source) -> None:
    with peer_server(PEER) as (host, port):
        conn = dial(f"{host}:{port}", source, timeout=5)
        conn.close()


def test_dial_without_timeout_returns_a_blocking_connection(source: X509Source) -> None:
    with peer_server(PEER) as (host, port):
        conn = dial(f"{host}:{port}", source)
        try:
            assert conn.gettimeout() is None
        finally:
            conn.close()


@pytest.mark.parametrize(
    ("presented", "authorize_fn"),
    [(PEER_FROM_UNKNOWN_DOMAIN, None), (PEER, _rejects)],
    ids=["unknown-domain", "authorize-fn"],
)
def test_rejected_peer_with_timeout_is_a_tls_connection_error(
    source: X509Source, sockets: _DialSockets, presented: Any, authorize_fn: Any
) -> None:
    with peer_server(presented) as (host, port):
        sockets.created.clear()
        _dial_fails(
            TLSConnectionError,
            f"{host}:{port}",
            source,
            authorize_fn=authorize_fn,
            timeout=5.0,
        )
        assert _is_closed(sockets.one())


def test_refused_connection_with_timeout_is_a_connection_error(
    source: X509Source, sockets: _DialSockets
) -> None:
    address = _closed_port()
    sockets.created.clear()

    error = _dial_fails(ConnectionError, address, source, timeout=5.0)

    assert isinstance(error.__cause__, ConnectionRefusedError), repr(error.__cause__)
    assert _is_closed(sockets.one())


def test_interrupted_handshake_wait_closes_the_socket(
    source: X509Source, sockets: _DialSockets, monkeypatch: pytest.MonkeyPatch
) -> None:
    class InterruptedSelector(selectors.DefaultSelector):
        def select(
            self, timeout: Optional[float] = None
        ) -> List[Tuple[selectors.SelectorKey, int]]:
            raise KeyboardInterrupt

    with _silent_server() as (host, port):
        sockets.created.clear()
        monkeypatch.setattr(selectors, "DefaultSelector", InterruptedSelector)

        _dial_fails(KeyboardInterrupt, f"{host}:{port}", source, timeout=5.0)

        assert _is_closed(sockets.one())


@pytest.fixture
def default_timeout() -> Iterator[None]:
    previous = socket.getdefaulttimeout()
    socket.setdefaulttimeout(2.0)
    yield
    socket.setdefaulttimeout(previous)


@pytest.mark.usefixtures("default_timeout")
def test_timeout_takes_precedence_over_the_process_default(source: X509Source) -> None:
    with peer_server(PEER) as (host, port):
        conn = dial(f"{host}:{port}", source, timeout=5.0)
        try:
            assert conn.gettimeout() is None
        finally:
            conn.close()


@pytest.mark.usefixtures("default_timeout")
def test_dial_without_timeout_fails_under_a_process_default_timeout(
    source: X509Source, sockets: _DialSockets
) -> None:
    # Characterizes current behavior, which is kept on purpose: the default makes the
    # socket non-blocking, so the first handshake read finds no data. Whether dial
    # should ignore the default when no timeout is passed is a separate decision;
    # a change to it should change this test deliberately.
    # The server is silent: an answer already there would let the handshake complete.
    with _silent_server() as (host, port):
        sockets.created.clear()
        error = _dial_fails(TLSConnectionError, f"{host}:{port}", source)
        assert _is_closed(sockets.one())

    assert isinstance(error.__cause__, SSL.WantReadError), repr(error.__cause__)


# --- timeout, controlled clock ---------------------------------------------------


class _Clock:
    """Stands in for `time` in the dial module. Moves only when a test advances it."""

    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _Steps:
    def __init__(self) -> None:
        self.handshake = 0


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> _Clock:
    controlled = _Clock()
    monkeypatch.setattr(_dial_module, "time", controlled)
    return controlled


def _advance_clock(
    monkeypatch: pytest.MonkeyPatch,
    clock: _Clock,
    sockets: _DialSockets,
    *,
    after_build: float = 0.0,
    after_connect: float = 0.0,
    on_want_read: float = 0.0,
    after_handshake: float = 0.0,
    before_raising_want_read: Callable[[SSL.Connection], None] = lambda conn: None,
) -> _Steps:
    """Advances the clock at the given points of dial, and counts handshake steps.

    `after_handshake` applies when the last step completes the handshake.
    """
    steps = _Steps()
    real_build = _dial_module.build_context
    real_handshake = SSL.Connection.do_handshake
    test_thread = threading.get_ident()

    def build(*args: Any) -> SSL.Context:
        context: SSL.Context = real_build(*args)
        clock.advance(after_build)
        return context

    def advance_after_connect() -> None:
        clock.advance(after_connect)

    def do_handshake(conn: SSL.Connection) -> None:
        # The peer's handshake runs in another thread and isn't counted.
        if threading.get_ident() != test_thread:
            return real_handshake(conn)
        steps.handshake += 1
        try:
            real_handshake(conn)
        except SSL.WantReadError:
            clock.advance(on_want_read)
            before_raising_want_read(conn)
            raise
        clock.advance(after_handshake)

    monkeypatch.setattr(_dial_module, "build_context", build)
    monkeypatch.setattr(SSL.Connection, "do_handshake", do_handshake)
    sockets.after_connect = advance_after_connect
    return steps


def test_no_connection_is_attempted_once_the_context_build_spent_the_budget(
    monkeypatch: pytest.MonkeyPatch, clock: _Clock, source: X509Source, sockets: _DialSockets
) -> None:
    _advance_clock(monkeypatch, clock, sockets, after_build=BUDGET + SLACK)

    error = _dial_fails(DialTimeoutError, "127.0.0.1:1", source, timeout=BUDGET)

    assert sockets.created == []
    assert "before connecting" in str(error)


def test_no_handshake_step_starts_once_connect_spent_the_budget(
    monkeypatch: pytest.MonkeyPatch, clock: _Clock, source: X509Source, sockets: _DialSockets
) -> None:
    steps = _advance_clock(monkeypatch, clock, sockets, after_connect=BUDGET + SLACK)

    with peer_server(PEER) as (host, port):
        sockets.created.clear()
        _dial_fails(DialTimeoutError, f"{host}:{port}", source, timeout=BUDGET)
        assert _is_closed(sockets.one())

    assert steps.handshake == 0


@pytest.mark.parametrize("late_by", [SLACK, 0.0], ids=["past", "exactly-at"])
def test_handshake_completed_at_or_past_the_deadline_is_a_timeout(
    monkeypatch: pytest.MonkeyPatch,
    clock: _Clock,
    source: X509Source,
    sockets: _DialSockets,
    late_by: float,
) -> None:
    _advance_clock(monkeypatch, clock, sockets, after_handshake=BUDGET + late_by)

    with peer_server(PEER) as (host, port):
        sockets.created.clear()
        _dial_fails(DialTimeoutError, f"{host}:{port}", source, timeout=BUDGET)
        assert _is_closed(sockets.one())


def test_no_handshake_step_runs_once_a_step_spent_the_budget(
    monkeypatch: pytest.MonkeyPatch, clock: _Clock, source: X509Source, sockets: _DialSockets
) -> None:
    # The server answers only after the first step found nothing to read, and dial gets
    # that step's WantReadError once the answer is there for another step to read.
    first_step_done = threading.Event()

    def let_server_answer(conn: SSL.Connection) -> None:
        first_step_done.set()
        assert select.select([conn], [], [], 10)[0], "the server did not answer"

    steps = _advance_clock(
        monkeypatch,
        clock,
        sockets,
        on_want_read=BUDGET + SLACK,
        before_raising_want_read=let_server_answer,
    )

    with _tls_server(lambda conn: None, start=first_step_done) as address:
        sockets.created.clear()
        _dial_fails(DialTimeoutError, address, source, timeout=BUDGET)
        assert _is_closed(sockets.one())

    assert steps.handshake == 1


def test_connect_timeout_at_the_deadline_is_a_dial_timeout(
    monkeypatch: pytest.MonkeyPatch, clock: _Clock, source: X509Source, sockets: _DialSockets
) -> None:
    timed_out = TimeoutError("timed out")
    sockets.connect_raises = timed_out
    _advance_clock(monkeypatch, clock, sockets, after_connect=BUDGET)

    error = _dial_fails(DialTimeoutError, "127.0.0.1:1", source, timeout=BUDGET)

    assert error.__cause__ is timed_out
    assert "while connecting" in str(error)
    assert _is_closed(sockets.one())


def test_kernel_connect_timeout_before_the_deadline_stays_a_connection_error(
    monkeypatch: pytest.MonkeyPatch, clock: _Clock, source: X509Source, sockets: _DialSockets
) -> None:
    timed_out = TimeoutError(errno.ETIMEDOUT, "Operation timed out")
    sockets.connect_raises = timed_out
    _advance_clock(monkeypatch, clock, sockets, after_connect=BUDGET / 2)

    error = _dial_fails(ConnectionError, "127.0.0.1:1", source, timeout=BUDGET)

    assert error.__cause__ is timed_out
    assert _is_closed(sockets.one())


def test_no_wait_starts_once_setting_it_up_spent_the_budget(
    monkeypatch: pytest.MonkeyPatch, clock: _Clock, source: X509Source, sockets: _DialSockets
) -> None:
    waits: List[Optional[float]] = []

    class SlowToRegister(selectors.DefaultSelector):
        def register(
            self, fileobj: Any, events: int, data: Any = None
        ) -> selectors.SelectorKey:
            key = super().register(fileobj, events, data)
            clock.advance(BUDGET + SLACK)
            return key

        def select(
            self, timeout: Optional[float] = None
        ) -> List[Tuple[selectors.SelectorKey, int]]:
            waits.append(timeout)
            return super().select(timeout)

    monkeypatch.setattr(selectors, "DefaultSelector", SlowToRegister)

    with _silent_server() as (host, port):
        sockets.created.clear()
        _dial_fails(DialTimeoutError, f"{host}:{port}", source, timeout=BUDGET)
        assert _is_closed(sockets.one())

    assert waits == []


def _authorizes_late(decision: bool, clock: _Clock) -> Callable[[crypto.X509], bool]:
    def authorize(cert: crypto.X509) -> bool:
        clock.advance(BUDGET + SLACK)
        return decision

    return authorize


def test_late_rejection_by_authorize_fn_is_a_tls_connection_error(
    clock: _Clock, source: X509Source, sockets: _DialSockets
) -> None:
    with peer_server(PEER) as (host, port):
        sockets.created.clear()
        _dial_fails(
            TLSConnectionError,
            f"{host}:{port}",
            source,
            authorize_fn=_authorizes_late(False, clock),
            timeout=BUDGET,
        )
        assert _is_closed(sockets.one())


def test_late_acceptance_by_authorize_fn_is_a_timeout(
    clock: _Clock, source: X509Source, sockets: _DialSockets
) -> None:
    with peer_server(PEER) as (host, port):
        sockets.created.clear()
        _dial_fails(
            DialTimeoutError,
            f"{host}:{port}",
            source,
            authorize_fn=_authorizes_late(True, clock),
            timeout=BUDGET,
        )
        assert _is_closed(sockets.one())


def test_steps_within_the_budget_succeed(
    monkeypatch: pytest.MonkeyPatch, clock: _Clock, source: X509Source, sockets: _DialSockets
) -> None:
    _advance_clock(
        monkeypatch,
        clock,
        sockets,
        after_build=0.2,
        after_connect=0.2,
        on_want_read=0.05,
        after_handshake=0.1,
    )

    with peer_server(PEER) as (host, port):
        conn = dial(f"{host}:{port}", source, timeout=BUDGET)
        try:
            assert conn.gettimeout() is None
        finally:
            conn.close()
