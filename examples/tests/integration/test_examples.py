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

# Runs the example programs as separate processes. They get their SVIDs from the agent at
# SPIFFE_ENDPOINT_SOCKET.

import re
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest


class Program:
    def __init__(self, process: subprocess.Popen[bytes], log: Path) -> None:
        self._process = process
        self._log = log

    def output(self) -> str:
        return self._log.read_text(encoding='utf-8')

    def wait_for(self, pattern: str) -> re.Match[str] | None:
        """Waits until the output has the pattern.

        Returns None if the program ends without it or after 40 seconds.
        """
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            ended = self._process.poll() is not None
            found = re.search(pattern, self.output(), re.MULTILINE)
            if found or ended:
                return found
            time.sleep(0.1)
        return None


@contextmanager
def run(log: Path, module: str, *args: str) -> Iterator[Program]:
    command = [sys.executable, '-u', '-m', f'py_spiffe_examples.{module}', *args]
    with log.open('wb') as output:
        process = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT)
    try:
        yield Program(process, log)
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


@pytest.fixture(scope='module')
def port() -> int:
    with socket.create_server(('127.0.0.1', 0)) as free:
        return int(free.getsockname()[1])


@pytest.fixture(scope='module')
def server(tmp_path_factory: pytest.TempPathFactory, port: int) -> Iterator[Program]:
    log = tmp_path_factory.mktemp('server') / 'server.log'
    with run(log, 'mtls_smoke_server', '--port', str(port)) as program:
        assert program.wait_for(r'^\[server\] authorize: '), program.output()
        yield program


@pytest.mark.parametrize(
    'module, response',
    [
        ('mtls_smoke_client', r'^\[client\] ok HTTP/1.1 200 OK body=ok '),
        ('httpx_stdlib_mtls_client', r'^\[client\] ok status=200 '),
    ],
)
def test_client_gets_a_response(
    module: str, response: str, server: Program, port: int, tmp_path: Path
) -> None:
    with run(
        tmp_path / 'client.log', module, '--port', str(port), '--interval', '1'
    ) as client:
        assert client.wait_for(response), f'{client.output()}\n{server.output()}'


def test_client_rejects_another_spiffe_id(server: Program, port: int, tmp_path: Path) -> None:
    # By default, the server authorizes its own SPIFFE ID.
    found = server.wait_for(r'^\[server\] authorize: (spiffe://\S+)$')
    assert found, server.output()
    server_id = found[1]
    args = ('--port', str(port), '--interval', '0.5', '--authorize')
    # An attempt can also fail because an SVID has expired: in CI, they live for 5 seconds. So
    # both clients keep trying side by side, and only the authorized ID differs.
    with (
        run(tmp_path / 'other.log', 'mtls_smoke_client', *args, f'{server_id}/other') as other,
        run(tmp_path / 'client.log', 'mtls_smoke_client', *args, server_id) as client,
    ):
        assert other.wait_for(r'^\[client\] fail .*TLSConnectionError'), other.output()
        accepted = client.wait_for(r'(?:^\[client\] ok [\s\S]*?){5}')
        assert accepted, f'{client.output()}\n{server.output()}'
        assert '[client] ok' not in other.output(), other.output()
