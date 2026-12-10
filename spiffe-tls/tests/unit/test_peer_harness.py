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

# The harness must fail promptly, and clean up, when a peer stops making progress.

from __future__ import annotations

import socket
import time
from typing import Iterator, List

import pytest
from OpenSSL import SSL

from peer_harness import AcceptLoop, fetch_presented_chain


@pytest.fixture
def idle_listener() -> Iterator[socket.socket]:
    """A TCP listener that accepts connections and never speaks TLS."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    listener.settimeout(0.1)
    yield listener
    listener.close()


def test_client_gives_up_on_a_server_that_makes_no_progress(
    idle_listener: socket.socket,
) -> None:
    started = time.monotonic()

    with pytest.raises(TimeoutError):
        fetch_presented_chain(idle_listener.getsockname()[:2], timeout=0.5)

    assert time.monotonic() - started < 5


def test_accept_loop_stops_even_with_a_client_that_never_speaks(
    idle_listener: socket.socket,
) -> None:
    clients: List[socket.socket] = []

    def accept() -> SSL.Connection:
        sock, _ = idle_listener.accept()
        return SSL.Connection(SSL.Context(SSL.TLS_SERVER_METHOD), sock)

    loop = AcceptLoop(accept, timeout=0.5)
    clients.append(socket.create_connection(idle_listener.getsockname()[:2]))
    try:
        time.sleep(0.3)
        started = time.monotonic()

        loop.stop()

        assert not loop.alive()
        assert time.monotonic() - started < 5
    finally:
        for client in clients:
            client.close()
