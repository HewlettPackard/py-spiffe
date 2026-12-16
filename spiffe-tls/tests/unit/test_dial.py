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

from __future__ import annotations

import socket
import threading
from typing import Any, Iterator, List, Optional, Type

import pytest
from OpenSSL import crypto

from spiffe import X509Source
from spiffetls import dial
from spiffetls.errors import TLSConnectionError

from peer_harness import ScriptedSource, peer_server, x509_response
from peer_pki import authority, leaf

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
            if recorded.connect_raises is not None:
                raise recorded.connect_raises
            super().connect(address)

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
