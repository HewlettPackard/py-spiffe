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

# Handshake harness for peer-verification tests.
#
# The harness drives the production path: WorkloadApiClient response conversion and
# watch loop, X509Source, the spiffetls entry points, and pyOpenSSL handshakes over
# loopback. Only the gRPC stub is replaced. Peers that are not under test use plain
# pyOpenSSL contexts.

from __future__ import annotations

import queue
import select
import socket
import ssl
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Callable, Iterator, List, Mapping, Optional, Sequence, Tuple, TypeVar

import grpc
from OpenSSL import SSL, crypto

from spiffe import X509Source, X509Svid
from spiffe._proto import workload_pb2
from spiffe.workloadapi.workload_api_client import WorkloadApiClient
from spiffetls import ListenOptions, SpiffeSSLContext, dial, listen
from spiffetls.errors import TLSConnectionError
from spiffetls.mode import ClientTlsMode, ServerTlsMode

from peer_pki import Authority, Leaf

_TIMEOUT = 10.0
AuthorizeFn = Callable[[crypto.X509], bool]


class _FakeRpcError(grpc.RpcError):
    def __init__(self, code: grpc.StatusCode) -> None:
        super().__init__(str(code))
        self._code = code

    def code(self) -> grpc.StatusCode:
        return self._code

    def details(self) -> str:
        return "scripted"


class _ScriptedStream:
    def __init__(self, stub: ScriptedStub) -> None:
        self._stub = stub

    def __iter__(self) -> _ScriptedStream:
        return self

    def __next__(self) -> workload_pb2.X509SVIDResponse:
        item = self._stub.events.get()
        if isinstance(item, grpc.RpcError):
            raise item
        assert isinstance(item, workload_pb2.X509SVIDResponse)
        return item

    def cancel(self) -> bool:
        self._stub.events.put(_FakeRpcError(grpc.StatusCode.CANCELLED))
        return True


class ScriptedStub:
    """Replaces the gRPC stub; the test scripts responses and status codes."""

    def __init__(self) -> None:
        self.events: queue.Queue[object] = queue.Queue()

    def FetchX509SVID(
        self, request: object, timeout: Optional[float] = None
    ) -> _ScriptedStream:
        return _ScriptedStream(self)


def x509_response(
    own: Leaf,
    own_id: str,
    own_bundle: Sequence[Authority],
    federated: Optional[Mapping[str, Sequence[Authority]]] = None,
) -> workload_pb2.X509SVIDResponse:
    svid = workload_pb2.X509SVID(
        spiffe_id=own_id,
        x509_svid=own.chain_der(),
        x509_svid_key=own.key_der(),
        bundle=b"".join(a.der() for a in own_bundle),
    )
    return workload_pb2.X509SVIDResponse(
        svids=[svid],
        federated_bundles={
            td: b"".join(a.der() for a in cas) for td, cas in (federated or {}).items()
        },
    )


class ScriptedSource:
    """A real X509Source fed by a ScriptedStub."""

    def __init__(
        self,
        first: workload_pb2.X509SVIDResponse,
        svid_picker: Optional[Callable[[List[X509Svid]], X509Svid]] = None,
    ) -> None:
        self._stub = ScriptedStub()
        self._stub.events.put(first)
        client = WorkloadApiClient.__new__(WorkloadApiClient)
        client._default_timeout = None  # pyright: ignore[reportPrivateUsage]
        client._closed = False  # pyright: ignore[reportPrivateUsage]
        client._lock = threading.Lock()  # pyright: ignore[reportPrivateUsage]
        client._spiffe_workload_api_stub = self._stub  # type: ignore[assignment] # pyright: ignore[reportPrivateUsage, reportAttributeAccessIssue]
        client._channel = None  # type: ignore[assignment] # pyright: ignore[reportPrivateUsage, reportAttributeAccessIssue]
        self.source = X509Source(
            workload_api_client=client, timeout_in_seconds=_TIMEOUT, svid_picker=svid_picker
        )

    def enqueue(self, response: workload_pb2.X509SVIDResponse) -> None:
        """Queues an update without waiting for the source to apply it."""
        self._stub.events.put(response)

    def update(self, response: workload_pb2.X509SVIDResponse) -> None:
        """Delivers an update and waits until earlier subscribers have run."""
        done = threading.Event()
        self.source.subscribe_for_updates(done.set)
        try:
            self.enqueue(response)
            assert done.wait(_TIMEOUT), "update not applied"
        finally:
            self.source.unsubscribe_for_updates(done.set)

    def fail(self, code: grpc.StatusCode) -> None:
        self._stub.events.put(_FakeRpcError(code))


T = TypeVar("T")


def _wait(conn: SSL.Connection, readable: bool, deadline: float) -> None:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("TLS I/O deadline exceeded")
    fd = conn.fileno()
    select.select([fd] if readable else [], [] if readable else [fd], [], remaining)


def _io(conn: SSL.Connection, call: Callable[[], T], timeout: float) -> T:
    """Runs a non-blocking pyOpenSSL call to completion, or raises TimeoutError."""
    deadline = time.monotonic() + timeout
    conn.setblocking(False)
    while True:
        try:
            return call()
        except SSL.WantReadError:
            _wait(conn, True, deadline)
        except SSL.WantWriteError:
            _wait(conn, False, deadline)


def handshake(conn: SSL.Connection, timeout: float = _TIMEOUT) -> None:
    _io(conn, conn.do_handshake, timeout)


def tls_recv(conn: SSL.Connection, bufsiz: int, timeout: float = _TIMEOUT) -> bytes:
    return _io(conn, lambda: conn.recv(bufsiz), timeout)


def tls_send(conn: SSL.Connection, data: bytes, timeout: float = _TIMEOUT) -> None:
    deadline = time.monotonic() + timeout
    sent = 0
    while sent < len(data):
        chunk = data[sent:]
        sent += _io(conn, lambda: conn.send(chunk), max(deadline - time.monotonic(), 0))


def tls_shutdown(conn: SSL.Connection, timeout: float = _TIMEOUT) -> None:
    _io(conn, conn.shutdown, timeout)


def peer_context(method: int, presented: Leaf) -> SSL.Context:
    """A plain pyOpenSSL context for the peer that is not under test."""
    context = SSL.Context(method)
    context.use_certificate(crypto.X509.from_cryptography(presented.cert))
    context.use_privatekey(
        crypto.PKey.from_cryptography_key(presented.key)  # type: ignore[arg-type]
    )
    for cert in presented.chain:
        context.add_extra_chain_cert(crypto.X509.from_cryptography(cert))
    if method == SSL.TLS_SERVER_METHOD:
        context.set_session_id(b"test-peer")
    return context


@dataclass
class ServerResult:
    accepted: bool = False
    error: str = ""


def connect_to_server(
    accept: Callable[[], SSL.Connection],
    address: Tuple[str, int],
    client_context: SSL.Context,
    session: Optional[SSL.Session] = None,
) -> Tuple[ServerResult, Optional[SSL.Session]]:
    """Connects a plain client to a server under test and returns the server's verdict.

    An application data round trip makes a TLS 1.3 server-side rejection observable.
    Every step has a deadline.
    """
    result = ServerResult()
    failures: list[BaseException] = []

    def serve() -> None:
        try:
            conn = accept()
            try:
                handshake(conn)
                result.accepted = True
                tls_send(conn, b"pong:" + tls_recv(conn, 16))
                tls_shutdown(conn)
            except (SSL.Error, OSError) as e:
                result.error = repr(e)
            finally:
                conn.close()
        except BaseException as e:
            failures.append(e)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    sock = socket.create_connection(address, timeout=_TIMEOUT)
    client = SSL.Connection(client_context, sock)
    client.set_connect_state()
    if session is not None:
        client.set_session(session)
    new_session: Optional[SSL.Session] = None
    try:
        handshake(client)
        tls_send(client, b"ping")
        tls_recv(client, 64)
        new_session = client.get_session()
        # A clean close_notify keeps the client session resumable.
        tls_shutdown(client)
    except (SSL.Error, OSError):
        pass
    finally:
        client.close()
        thread.join(_TIMEOUT)
    assert not thread.is_alive(), "server thread did not finish"
    assert not failures, failures
    return result, new_session


@contextmanager
def peer_server(presented: Leaf) -> Iterator[Tuple[str, int]]:
    """A plain TLS server that serves one connection and one HTTP response."""
    context = peer_context(SSL.TLS_SERVER_METHOD, presented)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(_TIMEOUT)

    def serve() -> None:
        try:
            sock, _ = listener.accept()
        except OSError:
            return
        conn = SSL.Connection(context, sock)
        conn.set_accept_state()
        try:
            handshake(conn)
            tls_recv(conn, 4096)
            tls_send(conn, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            tls_shutdown(conn)
        except (SSL.Error, OSError):
            pass
        finally:
            sock.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        host, port = listener.getsockname()[:2]
        yield host, port
    finally:
        thread.join(_TIMEOUT)
        listener.close()


def dial_accepts(
    source: X509Source,
    presented: Leaf,
    authorize_fn: Optional[AuthorizeFn] = None,
    tls_mode: ClientTlsMode = ClientTlsMode.TLS,
) -> bool:
    with peer_server(presented) as (host, port):
        try:
            conn = dial(f"{host}:{port}", source, tls_mode, authorize_fn)
        except TLSConnectionError as e:
            assert "certificate verify failed" in str(e.__cause__), e.__cause__
            return False
        conn.close()
        return True


def adapter_accepts(context: SpiffeSSLContext, presented: Leaf) -> bool:
    """Client role of SpiffeSSLContext through wrap_socket."""
    with peer_server(presented) as address:
        sock = socket.create_connection(address, timeout=_TIMEOUT)
        sock.settimeout(None)
        try:
            wrapped = context.wrap_socket(sock, server_hostname="service.a.test")
        except ssl.SSLError as e:
            assert "certificate verify failed" in str(e), e
            sock.close()
            return False
        wrapped.close()
        return True


def fetch_presented_chain(
    address: Tuple[str, int],
    client_context: Optional[SSL.Context] = None,
    timeout: float = _TIMEOUT,
) -> List[bytes]:
    """Handshakes with a server and returns the DER certificates it presented.

    The client verifies nothing and presents no certificate. Raises SSL.Error if the
    handshake fails and TimeoutError if the server stops making progress.
    """
    context = client_context or SSL.Context(SSL.TLS_CLIENT_METHOD)
    sock = socket.create_connection(address, timeout=timeout)
    conn = SSL.Connection(context, sock)
    conn.set_connect_state()
    try:
        handshake(conn, timeout)
        tls_send(conn, b"ping", timeout)
        tls_recv(conn, 64, timeout)
        return [
            crypto.dump_certificate(crypto.FILETYPE_ASN1, cert)
            for cert in conn.get_peer_cert_chain() or []
        ]
    finally:
        conn.close()


class AcceptLoop:
    """Serves connections from an accept function on a thread until stopped.

    accept returns a server-side connection ready for the handshake. It must give up
    with socket.timeout every so often, so that the loop can notice that it was
    stopped, and raise any other error once the listener is closed. Each connection
    echoes one message and has a deadline.
    """

    def __init__(
        self, accept: Callable[[], SSL.Connection], timeout: float = _TIMEOUT
    ) -> None:
        self._accept = accept
        self._timeout = timeout
        self._stopped = threading.Event()
        self._workers: List[threading.Thread] = []
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stopped.is_set():
            try:
                conn = self._accept()
            except socket.timeout:
                continue
            except Exception:
                return
            worker = threading.Thread(target=self._serve, args=(conn,), daemon=True)
            self._workers.append(worker)
            worker.start()

    def _serve(self, conn: SSL.Connection) -> None:
        try:
            handshake(conn, self._timeout)
            tls_send(conn, tls_recv(conn, 16, self._timeout), self._timeout)
            tls_shutdown(conn, self._timeout)
        except (SSL.Error, OSError):
            pass
        finally:
            try:
                conn.close()
            except (SSL.Error, OSError):
                pass

    def alive(self) -> bool:
        return self._thread.is_alive() or any(w.is_alive() for w in self._workers)

    def stop(self) -> None:
        """Stops accepting and waits for the accept thread and every worker."""
        self._stopped.set()
        self._thread.join(_TIMEOUT)
        for worker in self._workers:
            worker.join(_TIMEOUT)


class Server:
    """A long-lived server under test, serving one of the two server entry points."""

    def __init__(
        self,
        kind: str,
        address: Tuple[str, int],
        current_context: Callable[[], SSL.Context],
        loop: AcceptLoop,
        close: Callable[[], None],
    ) -> None:
        self.kind = kind
        self.address = address
        self.current_context = current_context
        self.loop = loop
        self._close = close

    def close(self) -> None:
        self.loop.stop()
        self._close()


SERVER_KINDS = ["listen", "adapter-server"]
_POLL = 0.1


def start_server(
    kind: str, source: X509Source, require_client_certificate: bool = False
) -> Server:
    """Starts a server on loopback. By default it accepts clients without a certificate.

    kind is "listen" (the listener returned by listen) or "adapter-server" (a
    SpiffeSSLContext in server role wrapping every accepted socket). With
    require_client_certificate the server is left as its constructor made it, which
    verifies and requires a client certificate.
    """
    if kind == "listen":
        mode = ServerTlsMode.MTLS if require_client_certificate else ServerTlsMode.TLS
        listener = listen("127.0.0.1:0", source, ListenOptions(tls_mode=mode))
        listener.settimeout(_POLL)
        return Server(
            kind,
            listener.getsockname()[:2],
            listener.get_context,
            AcceptLoop(lambda: listener.accept()[0]),
            listener.close,
        )

    assert kind == "adapter-server", kind
    context = SpiffeSSLContext(source, protocol=SSL.TLS_SERVER_METHOD)
    if not require_client_certificate:
        context.verify_mode = ssl.CERT_OPTIONAL
    raw = socket.socket()
    raw.bind(("127.0.0.1", 0))
    raw.listen(16)
    raw.settimeout(_POLL)

    def accept() -> SSL.Connection:
        sock, _ = raw.accept()
        return context.wrap_socket(sock, server_side=True).connection

    return Server(
        kind,
        raw.getsockname()[:2],
        lambda: context._ctx,  # pyright: ignore[reportPrivateUsage]
        AcceptLoop(accept),
        raw.close,
    )
