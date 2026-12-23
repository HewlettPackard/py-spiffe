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

# Runs every Python block of the package README as shown, against a Workload API server and TLS
# peers in this process.

import queue
import socket
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from OpenSSL import SSL

from peer_harness import handshake, peer_context, peer_server, tls_recv, x509_response
from peer_pki import Leaf, authority, leaf
from spiffetls.errors import TLSConnectionError
from testutils.readme import Block, check_block, python_blocks
from testutils.workload_api import workload_api

SERVER_ID = 'spiffe://example.org/server'
CLIENT_ID = 'spiffe://example.org/client-service'
OTHER_ID = 'spiffe://example.org/other'
CA = authority('example.org', 'spiffe://example.org')

Address = tuple[str, int]


@contextmanager
def environment(own_id: str, shown: Address, local: Address) -> Iterator[pytest.MonkeyPatch]:
    """Gives the block an X.509-SVID and replaces the address it shows with a local one.

    Any other address that isn't local raises KeyError.
    """

    def resolve(address: Address) -> Address:
        return address if address[0] == '127.0.0.1' else {shown: local}[address]

    connect, bind = socket.socket.connect, socket.socket.bind
    create_connection = socket.create_connection

    def local_connect(sock: socket.socket, address: Address) -> None:
        connect(sock, resolve(address))

    def local_bind(sock: socket.socket, address: Address) -> None:
        bind(sock, resolve(address))

    def local_create_connection(address: Address, *args: Any, **kwargs: Any) -> socket.socket:
        return create_connection(resolve(address), *args, **kwargs)

    with (
        workload_api(x509_response(leaf(CA, [own_id]), own_id, [CA])),
        pytest.MonkeyPatch.context() as patch,
    ):
        patch.setattr(socket.socket, 'connect', local_connect)
        patch.setattr(socket.socket, 'bind', local_bind)
        patch.setattr(socket, 'create_connection', local_create_connection)
        # httpx would send the request to a proxy that is set on this machine.
        patch.setenv('no_proxy', '*')
        yield patch


def check_listen(block: Block) -> None:
    def serve_client(spiffe_id: str) -> None:
        listening: queue.Queue[Address] = queue.Queue()
        listen = socket.socket.listen

        def record_listen(sock: socket.socket, backlog: int) -> None:
            listen(sock, backlog)
            listening.put(sock.getsockname())

        def connect() -> None:
            context = peer_context(SSL.TLS_CLIENT_METHOD, leaf(CA, [spiffe_id]))
            try:
                sock = socket.create_connection(listening.get(timeout=10), timeout=10)
                with sock:
                    conn = SSL.Connection(context, sock)
                    conn.set_connect_state()
                    handshake(conn)
                    # Returns when the block closes the connection.
                    tls_recv(conn, 1)
            except (SSL.Error, OSError, queue.Empty):
                pass

        with environment(SERVER_ID, ('localhost', 8443), ('127.0.0.1', 0)) as patch:
            patch.setattr(socket.socket, 'listen', record_listen)
            threading.Thread(target=connect, daemon=True).start()
            block.run()

    serve_client(CLIENT_ID)
    with pytest.raises(SSL.Error, match='certificate verify failed'):
        serve_client(OTHER_ID)


def check_dial(block: Block) -> None:
    def dial_server(spiffe_id: str) -> None:
        with (
            peer_server(leaf(CA, [spiffe_id])) as address,
            environment(CLIENT_ID, ('localhost', 8443), address),
        ):
            block.run()

    dial_server(SERVER_ID)
    with pytest.raises(TLSConnectionError) as rejection:
        dial_server(OTHER_ID)
    assert 'certificate verify failed' in str(rejection.value.__cause__)


def check_httpx(block: Block) -> None:
    def get_from(server: Leaf) -> httpx.Response:
        with (
            peer_server(server) as address,
            environment(CLIENT_ID, ('service.example.org', 443), address),
        ):
            response = block.run()['response']
            assert isinstance(response, httpx.Response)
            return response

    # As the text says, any SPIFFE ID of a trusted domain is accepted.
    for spiffe_id in (SERVER_ID, OTHER_ID):
        assert get_from(leaf(CA, [spiffe_id])).text == 'ok'
    # The same SPIFFE ID, from an authority that isn't in the bundle.
    with pytest.raises(httpx.ConnectError, match='certificate verify failed'):
        get_from(leaf(authority('example.org', 'spiffe://example.org'), [SERVER_ID]))


CHECKS: dict[str, Callable[[Block], None]] = {
    'Server Setup': check_listen,
    'Client Connection': check_dial,
    'Using with Standard HTTP Libraries': check_httpx,
}
BLOCKS = python_blocks(Path(__file__).parents[2] / 'README.md')


@pytest.mark.parametrize('name', sorted(BLOCKS.keys() | CHECKS.keys()))
def test_readme_block(name: str) -> None:
    check_block(name, BLOCKS, CHECKS)
