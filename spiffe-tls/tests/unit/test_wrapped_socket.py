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

# The sockets that SpiffeSSLContext wraps wait like ssl.SSLSocket does.
#
# On a socket with a timeout, reads, writes and the client handshake wait until the socket is
# readable or writable, whichever TLS needs, and raise TimeoutError once one deadline for the
# whole operation has passed. In sendall, the deadline moves whenever the socket accepts data.
# If the peer closes the connection, they raise an OSError or return EOF. The [stdlib] rows run
# the same exchange through ssl.SSLContext, as a control. The peer is plain pyOpenSSL.

from __future__ import annotations

import os
import random
import select
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from OpenSSL import SSL

from peer_harness import (
    ScriptedSource,
    handshake,
    peer_context,
    tls_recv,
    tls_send,
    x509_response,
)
from peer_pki import authority, leaf
from spiffetls import SpiffeSSLContext

ID = 'spiffe://a.test/service'
CA = authority('a.test', 'spiffe://a.test')
LEAF = leaf(CA, [ID])

# Ends a test that hangs. No passing test comes near it.
_TIMEOUT = 20.0
_SHORT = 0.5
# Far below what the operations take if every wait gets the whole timeout.
_IN_TIME = 2.5
# For a writer that has to wait several times, _PAUSE each time.
_STEPS_TIMEOUT = 1.0
_PAUSE = 0.4

KIB = 1024
# Not periodic, so that repeated, lost or reordered bytes change it.
DATA = random.Random(0).randbytes(8192 * KIB)

Talk = Callable[[SSL.Connection], object]
MakeContext = Callable[..., Any]

KINDS = pytest.mark.parametrize('kind', ['spiffe', 'stdlib'])
SIDES = pytest.mark.parametrize('side', ['client', 'server'])
READS = pytest.mark.parametrize('read', ['recv', 'recv_into'])
WRITES = pytest.mark.parametrize('write', ['send', 'sendall'])


@pytest.fixture(scope='module')
def make_context(tmp_path_factory: pytest.TempPathFactory) -> Iterator[MakeContext]:
    scripted = ScriptedSource(x509_response(LEAF, ID, [CA]))
    pem: Path = tmp_path_factory.mktemp('pki') / 'svid.pem'
    pem.write_bytes(
        LEAF.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + LEAF.cert.public_bytes(serialization.Encoding.PEM)
    )

    def make(kind: str, side: str = 'client') -> Any:
        if kind == 'spiffe':
            server = side == 'server'
            method = SSL.TLS_SERVER_METHOD if server else SSL.TLS_CLIENT_METHOD
            return SpiffeSSLContext(scripted.source, protocol=method)
        if side == 'server':
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(pem)
        else:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        return context

    yield make
    scripted.source.close()


@contextmanager
def running(target: Callable[[], object]) -> Iterator[None]:
    """Runs target on a thread. The block has to end what target waits for."""

    def run() -> None:
        try:
            target()
        except (SSL.Error, OSError):
            pass  # The socket under test was closed.

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    try:
        yield
    finally:
        thread.join(_TIMEOUT)
        assert not thread.is_alive()


@contextmanager
def tls_peer(sock: socket.socket, talk: Talk, side: str = 'server') -> Iterator[None]:
    """Runs a plain pyOpenSSL peer on a thread. talk() starts after its handshake."""

    def run() -> None:
        method = SSL.TLS_SERVER_METHOD if side == 'server' else SSL.TLS_CLIENT_METHOD
        conn = SSL.Connection(peer_context(method, LEAF), sock)
        if side == 'server':
            conn.set_accept_state()
        else:
            conn.set_connect_state()
        handshake(conn, _TIMEOUT)
        talk(conn)

    with running(run):
        yield


@contextmanager
def connected(context: Any, side: str, talk: Talk) -> Iterator[Any]:
    """Yields a wrapped socket whose peer runs talk()."""
    ours, theirs = socket.socketpair()
    ours.settimeout(_TIMEOUT)
    peer_side = 'client' if side == 'server' else 'server'
    with closing(theirs), tls_peer(theirs, talk, peer_side):
        with closing(context.wrap_socket(ours, server_side=side == 'server')) as wrapped:
            yield wrapped


def writable(sock: Any) -> bool:
    return bool(select.select([], [sock], [], 0)[1])


def readable(sock: Any) -> bool:
    return bool(select.select([sock], [], [], 0)[0])


def wait_until(condition: Callable[[], bool]) -> None:
    deadline = time.monotonic() + _TIMEOUT
    while not condition():
        assert time.monotonic() < deadline
        time.sleep(0.001)


def write_all(sock: Any, write: str, data: bytes) -> None:
    if write == 'sendall':
        sock.sendall(data)
        return
    view = memoryview(data)
    while view:
        view = view[sock.send(view) :]


def read_some(sock: Any, read: str) -> bytes:
    if read == 'recv':
        return bytes(sock.recv(100))
    buffer = bytearray(100)
    return bytes(buffer[: sock.recv_into(buffer)])


def fill_send_buffer(sock: socket.socket) -> int:
    """Writes to the transport, not through TLS, until it takes no more bytes.

    The socket has a timeout, so its descriptor is nonblocking.
    """
    total = 0
    for size in (65536, 1024, 1):
        try:
            while True:
                total += os.write(sock.fileno(), bytes(size))
        except BlockingIOError:
            pass
    return total


def hang_up(sock: socket.socket) -> None:
    """Ends both directions, also for a thread that waits on the socket."""
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass  # The other end is closed.


def drain(sock: socket.socket, size: int) -> None:
    while size:
        size -= len(sock.recv(min(size, 65536)))


@contextmanager
def slow_link(size: int, pause: float) -> Iterator[tuple[socket.socket, socket.socket, Any]]:
    """Joins two sockets. Once the event is set, the first gets its data in small pieces."""
    ours, near = socket.socketpair()
    far, theirs = socket.socketpair()
    slow = threading.Event()

    def forward(source: socket.socket, sink: socket.socket, paced: bool) -> None:
        try:
            while data := source.recv(65536):
                if not (paced and slow.is_set()):
                    sink.sendall(data)
                    continue
                for start in range(0, len(data), size):
                    sink.sendall(data[start : start + size])
                    time.sleep(pause)
        finally:
            # Ends the other direction and the peer too.
            hang_up(near)
            hang_up(far)

    with closing(ours), closing(near), closing(far), closing(theirs):
        with running(lambda: forward(near, far, False)):
            with running(lambda: forward(far, near, True)):
                try:
                    yield ours, theirs, slow
                finally:
                    hang_up(near)
                    hang_up(far)


@KINDS
@SIDES
@WRITES
@pytest.mark.parametrize('size', [16, 1024, 8192], ids=lambda kib: f'{kib}KiB')
def test_upload_to_a_slow_reader(
    make_context: MakeContext, kind: str, side: str, write: str, size: int
) -> None:
    data = DATA[: size * KIB]
    received = bytearray()
    sent = threading.Event()
    sending: list[Any] = []

    def talk(conn: SSL.Connection) -> None:
        # Starts to read when the send buffer is full, or has taken everything.
        wait_until(lambda: bool(sending) and (sent.is_set() or not writable(sending[0])))
        # Until the sender closes, to notice bytes that it repeats at the end.
        while True:
            received.extend(tls_recv(conn, 65536))
            time.sleep(0.0005)

    with connected(make_context(kind, side), side, talk) as sock:
        sending.append(sock)
        write_all(sock, write, data)
        sent.set()

    assert received == data


@KINDS
@SIDES
@WRITES
def test_write_to_a_peer_that_never_reads_times_out(
    make_context: MakeContext, kind: str, side: str, write: str
) -> None:
    done = threading.Event()

    with connected(make_context(kind, side), side, lambda conn: done.wait(_TIMEOUT)) as sock:
        write_all(sock, 'sendall', b'hello')
        sock.settimeout(_SHORT)
        began = time.monotonic()
        try:
            with pytest.raises(TimeoutError):
                write_all(sock, write, DATA)
        finally:
            done.set()

    assert _SHORT <= time.monotonic() - began < _IN_TIME


@contextmanager
def connected_to_stepwise_reader(context: Any) -> Iterator[Any]:
    """Yields a wrapped socket on which every wait for the send buffer takes about _PAUSE.

    _PAUSE after the send buffer is full, the peer reads what is queued at that moment. That empties
    the buffer, so the socket becomes writable on every platform. It's also never more than the
    buffer holds, so 16 KiB, the size of a TLS record, always need at least three of these waits.
    """
    transports: list[socket.socket] = []
    done = threading.Event()

    def talk(conn: SSL.Connection) -> None:
        wait_until(lambda: bool(transports))
        [transport] = transports
        conn.setblocking(True)
        # Not through TLS, which reads a whole record at once.
        with socket.socket(fileno=os.dup(conn.fileno())) as peer:
            while True:
                wait_until(lambda: done.is_set() or not writable(transport))
                if done.wait(_PAUSE):
                    return
                drain(peer, len(peer.recv(65536, socket.MSG_PEEK)))

    try:
        with connected(context, 'client', talk) as sock:
            # Stays open until the peer has finished with it.
            transport = socket.socket(fileno=os.dup(sock.fileno()))
            transport.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * KIB)
            sock.settimeout(_STEPS_TIMEOUT)
            transports.append(transport)
            try:
                yield sock
            finally:
                done.set()
    finally:
        for transport in transports:
            transport.close()


@KINDS
def test_send_has_one_deadline(make_context: MakeContext, kind: str) -> None:
    with connected_to_stepwise_reader(make_context(kind)) as sock:
        began = time.monotonic()
        with pytest.raises(TimeoutError):
            sock.send(DATA[: 64 * KIB])
        took = time.monotonic() - began

    assert _STEPS_TIMEOUT <= took < _STEPS_TIMEOUT + _IN_TIME


def test_sendall_timeout_restarts_when_data_is_accepted(make_context: MakeContext) -> None:
    # ssl.SSLSocket has one deadline here.
    with connected_to_stepwise_reader(make_context('spiffe')) as sock:
        began = time.monotonic()
        sock.sendall(DATA[: 16 * KIB])
        took = time.monotonic() - began

    assert took > _STEPS_TIMEOUT


@KINDS
@WRITES
def test_write_to_a_peer_that_closes(make_context: MakeContext, kind: str, write: str) -> None:
    with connected(make_context(kind), 'client', lambda conn: conn.close()) as sock:
        with pytest.raises(ConnectionError):
            write_all(sock, write, DATA)


@KINDS
@READS
def test_read_after_both_sides_shut_down(
    make_context: MakeContext, kind: str, read: str
) -> None:
    shut_down = threading.Event()

    def talk(conn: SSL.Connection) -> None:
        shut_down.wait(_TIMEOUT)
        conn.shutdown()

    with connected(make_context(kind), 'client', talk) as sock:
        if kind == 'spiffe':
            sock.shutdown(socket.SHUT_WR)
        else:
            sock.settimeout(0.1)
            with pytest.raises(TimeoutError):
                sock.unwrap()
            sock.settimeout(_TIMEOUT)
        shut_down.set()
        with pytest.raises(ssl.SSLZeroReturnError):
            read_some(sock, read)


@KINDS
def test_handshake_has_one_deadline(make_context: MakeContext, kind: str) -> None:
    with slow_link(size=20, pause=0.05) as (ours, theirs, slow):
        slow.set()
        ours.settimeout(_SHORT)
        with tls_peer(theirs, lambda conn: None):
            began = time.monotonic()
            with pytest.raises(TimeoutError):
                make_context(kind).wrap_socket(ours)
            took = time.monotonic() - began
            hang_up(theirs)

    assert _SHORT <= took < _IN_TIME


@KINDS
@READS
def test_read_has_one_deadline(make_context: MakeContext, kind: str, read: str) -> None:
    go = threading.Event()

    def talk(conn: SSL.Connection) -> None:
        go.wait(_TIMEOUT)
        tls_send(conn, DATA[:200])

    with slow_link(size=1, pause=0.05) as (ours, theirs, slow):
        ours.settimeout(_TIMEOUT)
        with tls_peer(theirs, talk):
            with closing(make_context(kind).wrap_socket(ours)) as sock:
                sock.settimeout(_SHORT)
                slow.set()
                go.set()
                began = time.monotonic()
                with pytest.raises(TimeoutError):
                    read_some(sock, read)
                took = time.monotonic() - began

    assert _SHORT <= took < _IN_TIME


@KINDS
@READS
def test_read_of_a_record_in_small_pieces(
    make_context: MakeContext, kind: str, read: str
) -> None:
    go = threading.Event()

    def talk(conn: SSL.Connection) -> None:
        go.wait(_TIMEOUT)
        tls_send(conn, DATA[:2000])

    failed = False
    received = b''
    # More pieces than Python's recursion limit.
    with slow_link(size=1, pause=0.0002) as (ours, theirs, slow):
        ours.settimeout(_TIMEOUT)
        with tls_peer(theirs, talk):
            with closing(make_context(kind).wrap_socket(ours)) as sock:
                slow.set()
                go.set()
                try:
                    received = read_some(sock, read)
                except RecursionError:
                    # pytest would need minutes to format it.
                    failed = True

    assert not failed, 'RecursionError'
    assert received == DATA[:100]


@KINDS
def test_handshake_waits_for_a_full_send_buffer(make_context: MakeContext, kind: str) -> None:
    ours, theirs = socket.socketpair()
    ours.settimeout(_TIMEOUT)
    filled = fill_send_buffer(ours)

    def run() -> None:
        time.sleep(0.2)  # The handshake starts with the buffer full.
        drain(theirs, filled)
        with tls_peer(theirs, lambda conn: tls_send(conn, b'hello')):
            pass

    with closing(theirs), running(run):
        with closing(make_context(kind).wrap_socket(ours)) as sock:
            assert sock.recv(100) == b'hello'


class MemoryClient:
    """A TLS client that isn't tied to its socket, so a test decides what it reads and sends."""

    def __init__(self, sock: socket.socket, version: int = SSL.TLS1_3_VERSION) -> None:
        context = peer_context(SSL.TLS_CLIENT_METHOD, LEAF)
        context.set_max_proto_version(version)
        self._sock = sock
        self._conn = SSL.Connection(context, None)
        self._conn.set_connect_state()

    def _flush(self) -> None:
        try:
            self._sock.sendall(self._conn.bio_read(65536))
        except SSL.WantReadError:
            pass  # There is nothing to send.

    def send_client_hello(self) -> None:
        with pytest.raises(SSL.WantReadError):
            self._conn.do_handshake()
        self._flush()

    def finish_handshake(self) -> None:
        while True:
            try:
                self._conn.do_handshake()
                return
            except SSL.WantReadError:
                self._flush()
                self._conn.bio_write(self._sock.recv(65536))

    def send(self, data: bytes) -> None:
        self._conn.send(data)
        self._flush()


@READS
@pytest.mark.parametrize(
    'version', [SSL.TLS1_2_VERSION, SSL.TLS1_3_VERSION], ids=['TLS1.2', 'TLS1.3']
)
def test_read_that_has_to_write_first(
    make_context: MakeContext, read: str, version: int
) -> None:
    # The handshake of a SpiffeSSLContext server runs in its first read.
    ours, theirs = socket.socketpair()
    ours.settimeout(_TIMEOUT)
    filled = fill_send_buffer(ours)

    def run() -> None:
        client = MemoryClient(theirs, version)
        client.send_client_hello()
        # The server has read the ClientHello, and can't answer it yet.
        wait_until(lambda: not readable(ours))
        time.sleep(0.05)
        drain(theirs, filled)
        client.finish_handshake()
        client.send(b'hello')

    context = make_context('spiffe', 'server')
    with closing(theirs), closing(context.wrap_socket(ours, server_side=True)) as sock:
        with running(run):
            assert read_some(sock, read) == b'hello'


@KINDS
@WRITES
def test_write_when_the_client_closes_during_the_handshake(
    make_context: MakeContext, kind: str, write: str
) -> None:
    ours, theirs = socket.socketpair()
    ours.settimeout(_TIMEOUT)
    context = make_context(kind, 'server')

    def run() -> None:
        MemoryClient(theirs).send_client_hello()
        theirs.recv(65536)
        # A close_notify alert, not encrypted.
        theirs.sendall(b'\x15\x03\x03\x00\x02\x01\x00')

    # Without do_handshake_on_connect, ssl.SSLSocket also runs its handshake in the first write.
    with (
        closing(theirs),
        closing(
            context.wrap_socket(ours, server_side=True, do_handshake_on_connect=False)
        ) as sock,
        running(run),
    ):
        with pytest.raises(ssl.SSLZeroReturnError):
            write_all(sock, write, b'hello')


@KINDS
def test_server_can_write_first(make_context: MakeContext, kind: str) -> None:
    # The handshake of a SpiffeSSLContext server runs in its first write, which has to read.
    received: list[bytes] = []

    def talk(conn: SSL.Connection) -> None:
        received.append(tls_recv(conn, 100))

    with connected(make_context(kind, 'server'), 'server', talk) as sock:
        assert sock.send(b'hello') == 5
        wait_until(lambda: bool(received))

    assert received == [b'hello']


def test_nonblocking_socket_never_waits(make_context: MakeContext) -> None:
    done = threading.Event()

    with connected(make_context('spiffe'), 'client', lambda conn: done.wait(_TIMEOUT)) as sock:
        sock.settimeout(0)
        try:
            for read in ('recv', 'recv_into'):
                with pytest.raises(TimeoutError):
                    read_some(sock, read)
            with pytest.raises(SSL.WantWriteError):
                write_all(sock, 'send', DATA)
            with pytest.raises(TimeoutError):
                sock.sendall(DATA)
        finally:
            done.set()

    ours, theirs = socket.socketpair()
    with closing(ours), closing(theirs):
        ours.settimeout(0)
        with pytest.raises(TimeoutError):
            make_context('spiffe').wrap_socket(ours)


@contextmanager
def https_server(talk: Talk) -> Iterator[str]:
    """Yields the URL of a server that accepts one connection and closes it after talk()."""
    listener = socket.create_server(('127.0.0.1', 0))
    listener.settimeout(_TIMEOUT)

    def serve() -> None:
        sock, _ = listener.accept()
        with closing(sock), tls_peer(sock, talk):
            pass

    with closing(listener), running(serve):
        yield f'https://127.0.0.1:{listener.getsockname()[1]}/'


@KINDS
@pytest.mark.parametrize('size', [16, 1024, 8192], ids=lambda kib: f'{kib}KiB')
@pytest.mark.parametrize('timeout', [5.0, None], ids=['default-timeout', 'no-timeout'])
def test_httpx_upload(
    make_context: MakeContext, kind: str, size: int, timeout: float | None
) -> None:
    # The client that the README recommends.
    body = DATA[: size * KIB]
    received = bytearray()

    def talk(conn: SSL.Connection) -> None:
        time.sleep(0.3)  # The client fills the send buffer.
        head = b''
        while b'\r\n\r\n' not in head:
            head += tls_recv(conn, 65536)
        received.extend(head.partition(b'\r\n\r\n')[2])
        while len(received) < len(body):
            received.extend(tls_recv(conn, 65536))
        tls_send(conn, b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok')

    with https_server(talk) as url:
        with httpx.Client(
            verify=make_context(kind), timeout=timeout, trust_env=False
        ) as client:
            response = client.post(url, content=body)

    assert response.text == 'ok'
    assert received == body


@KINDS
def test_httpx_upload_to_a_server_that_closes(make_context: MakeContext, kind: str) -> None:
    with https_server(lambda conn: tls_recv(conn, 100)) as url:
        with httpx.Client(verify=make_context(kind), trust_env=False) as client:
            with pytest.raises(httpx.HTTPError):
                client.post(url, content=DATA)
