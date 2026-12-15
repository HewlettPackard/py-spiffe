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

import json
import subprocess
import sys
import tempfile
import threading
from concurrent import futures
from pathlib import Path
from typing import Any, Callable, Iterator

import grpc
import pytest

from spiffe._proto import workload_pb2, workload_pb2_grpc
from spiffe.spiffe_id.spiffe_id import SpiffeId
from spiffe.svid.jwt_svid import JwtSvid
from spiffe.workloadapi.errors import FetchJwtSvidError
from spiffe.workloadapi.workload_api_client import WorkloadApiClient
from testutils.certs import BUNDLE, CHAIN1, KEY1
from testutils.jwt import JWKS_1_EC_KEY, generate_test_jwt_token

# Calls on a closed client run in a subprocess: some grpcio versions crash the interpreter
# when a closed channel makes its first call of a method, and the test must report that as a
# failure rather than end the test run.

_CLOSED = 'Cannot invoke RPC: Channel closed!'
_CLOSED_UNARY = 'Cannot invoke RPC on closed channel!'

# What each method raises on a closed client, or reports through on_error for the streams:
# the error a closed client raised before this guard when it had already made that call.
CLOSED_ERRORS = {
    'fetch_x509_svid': f'FetchX509SvidError: Error fetching X.509 SVID: {_CLOSED}',
    'fetch_x509_svids': f'FetchX509SvidError: Error fetching X.509 SVID: {_CLOSED}',
    'fetch_x509_context': f'FetchX509SvidError: Error fetching X.509 SVID: {_CLOSED}',
    'fetch_x509_bundles': f'FetchX509BundleError: Error fetching X.509 Bundle: {_CLOSED}',
    'fetch_jwt_svid': f'FetchJwtSvidError: Error fetching JWT SVID: {_CLOSED_UNARY}',
    'fetch_jwt_svids': f'FetchJwtSvidError: Error fetching JWT SVID: {_CLOSED_UNARY}',
    'fetch_jwt_bundles': f'FetchJwtBundleError: Error fetching JWT Bundle: {_CLOSED}',
    'validate_jwt_svid': f'ValidateJwtSvidError: JWT SVID is not valid: {_CLOSED_UNARY}',
    'stream_x509_contexts': f'on_error WorkloadApiError: {_CLOSED}',
    'stream_jwt_bundles': f'on_error WorkloadApiError: {_CLOSED}',
}

OPEN_RESULTS = {
    name: 'update' if name.startswith('stream_') else 'ok' for name in CLOSED_ERRORS
}

_AUDIENCE = 'test'
_JWT_SPIFFE_ID = 'spiffe://test.com/service'

_CHILD_PRELUDE = '''
import json
import threading
import time

from spiffe import JwtSource, WorkloadApiClient, X509Source


def first_callback(stream):
    errors = []
    called = threading.Event()

    def on_update(update):
        called.set()

    def on_error(err):
        errors.append(err)
        called.set()

    handler = stream(on_update, on_error)
    called.wait(5)
    handler.cancel()
    if errors:
        return f'on_error {type(errors[0]).__name__}: {errors[0]}'
    return 'update' if called.is_set() else 'no callback'


def outcome(call):
    try:
        result = call()
    except Exception as err:
        return f'{type(err).__name__}: {err}'
    return result if isinstance(result, str) else 'ok'


def calls(client):
    return {
        'fetch_x509_svid': lambda: client.fetch_x509_svid(timeout=5),
        'fetch_x509_svids': lambda: client.fetch_x509_svids(timeout=5),
        'fetch_x509_context': lambda: client.fetch_x509_context(timeout=5),
        'fetch_x509_bundles': lambda: client.fetch_x509_bundles(timeout=5),
        'fetch_jwt_svid': lambda: client.fetch_jwt_svid({AUDIENCE}, timeout=5),
        'fetch_jwt_svids': lambda: client.fetch_jwt_svids({AUDIENCE}, timeout=5),
        'fetch_jwt_bundles': lambda: client.fetch_jwt_bundles(timeout=5),
        'validate_jwt_svid': lambda: client.validate_jwt_svid(TOKEN, AUDIENCE, timeout=5),
        'stream_x509_contexts': lambda: first_callback(client.stream_x509_contexts),
        'stream_jwt_bundles': lambda: first_callback(client.stream_jwt_bundles),
    }


def every_call(client):
    return {name: outcome(call) for name, call in calls(client).items()}
'''


def _run_child(body: str, socket: str) -> Any:
    """Runs body after the prelude in a new interpreter and returns the JSON it printed last."""
    values = f'SOCKET = {socket!r}\nAUDIENCE = {_AUDIENCE!r}\nTOKEN = {_token()!r}\n'
    completed = subprocess.run(
        [sys.executable, '-X', 'faulthandler', '-c', values + _CHILD_PRELUDE + body],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert completed.returncode == 0, (
        f'child exited with {completed.returncode}\n{completed.stdout}\n{completed.stderr}'
    )
    return json.loads(completed.stdout.splitlines()[-1])


def _token() -> str:
    return generate_test_jwt_token(audience={_AUDIENCE}, spiffe_id=_JWT_SPIFFE_ID)


@pytest.fixture
def unserved_socket(tmp_path: Path) -> str:
    """An existing socket path with no server: a closed client never connects."""
    path = tmp_path / 'agent.sock'
    path.touch()
    return f'unix:{path}'


def test_every_call_on_a_client_closed_before_its_first_call_raises(
    unserved_socket: str,
) -> None:
    results = _run_child(
        '''
results = {}
for name in calls(None):
    client = WorkloadApiClient(SOCKET)
    client.close()
    results[name] = outcome(calls(client)[name])
print(json.dumps(results))
''',
        unserved_socket,
    )

    assert results == CLOSED_ERRORS


def test_source_given_a_closed_client_raises(unserved_socket: str) -> None:
    results = _run_child(
        '''
results = {}
for source in (X509Source, JwtSource):
    client = WorkloadApiClient(SOCKET)
    client.close()
    results[source.__name__] = outcome(
        lambda: source(workload_api_client=client, timeout_in_seconds=5)
    )
print(json.dumps(results))
''',
        unserved_socket,
    )

    assert results == {
        'X509Source': f'X509SourceError: X.509 Source error: Failed to create X509Source: {_CLOSED}',
        'JwtSource': f'JwtSourceError: JWT Source error: Failed to create JwtSource: {_CLOSED}',
    }


def test_source_that_times_out_at_once_raises_the_timeout_error(unserved_socket: str) -> None:
    # The constructor closes its client while the watcher thread may still be about to start
    # its first call on it.
    results = _run_child(
        '''
results = {}
for source in (X509Source, JwtSource):
    outcomes = set()
    for _ in range(20):
        outcomes.add(outcome(lambda: source(socket_path=SOCKET, timeout_in_seconds=0)))
    results[source.__name__] = sorted(outcomes)
time.sleep(1)
print(json.dumps(results))
''',
        unserved_socket,
    )

    assert results == {
        'X509Source': [
            'X509SourceError: X.509 Source error: Failed to initialize X509Source: '
            'Timeout waiting for the first update.'
        ],
        'JwtSource': [
            'JwtSourceError: JWT Source error: Failed to initialize JwtSource: '
            'Timeout waiting for the first update.'
        ],
    }


class _WorkloadApi(workload_pb2_grpc.SpiffeWorkloadAPIServicer):
    """Answers every Workload API call; streams send one response and stay open.

    With `hold_jwt_svid`, FetchJWTSVID answers once `release_jwt_svid` is set or the call ends.
    """

    def __init__(self) -> None:
        self.hold_jwt_svid = False
        self.jwt_svid_requested = threading.Event()
        self.release_jwt_svid = threading.Event()

    def FetchX509SVID(
        self, request: workload_pb2.X509SVIDRequest, context: grpc.ServicerContext
    ) -> Iterator[workload_pb2.X509SVIDResponse]:
        yield workload_pb2.X509SVIDResponse(
            svids=[
                workload_pb2.X509SVID(
                    spiffe_id='spiffe://example.org/service',
                    x509_svid=CHAIN1,
                    x509_svid_key=KEY1,
                    bundle=BUNDLE,
                )
            ]
        )
        _until_done(context)

    def FetchX509Bundles(
        self, request: workload_pb2.X509BundlesRequest, context: grpc.ServicerContext
    ) -> Iterator[workload_pb2.X509BundlesResponse]:
        yield workload_pb2.X509BundlesResponse(bundles={'example.org': BUNDLE})
        _until_done(context)

    def FetchJWTBundles(
        self, request: workload_pb2.JWTBundlesRequest, context: grpc.ServicerContext
    ) -> Iterator[workload_pb2.JWTBundlesResponse]:
        yield workload_pb2.JWTBundlesResponse(bundles={'test.com': JWKS_1_EC_KEY})
        _until_done(context)

    def FetchJWTSVID(
        self, request: workload_pb2.JWTSVIDRequest, context: grpc.ServicerContext
    ) -> workload_pb2.JWTSVIDResponse:
        self.jwt_svid_requested.set()
        if self.hold_jwt_svid and context.add_callback(self.release_jwt_svid.set):
            self.release_jwt_svid.wait(30)
        return workload_pb2.JWTSVIDResponse(
            svids=[workload_pb2.JWTSVID(spiffe_id=_JWT_SPIFFE_ID, svid=_token())]
        )

    def ValidateJWTSVID(
        self, request: workload_pb2.ValidateJWTSVIDRequest, context: grpc.ServicerContext
    ) -> workload_pb2.ValidateJWTSVIDResponse:
        return workload_pb2.ValidateJWTSVIDResponse(spiffe_id=_JWT_SPIFFE_ID)


def _until_done(context: grpc.ServicerContext) -> None:
    done = threading.Event()
    if context.add_callback(done.set):
        done.wait(30)


@pytest.fixture
def workload_api() -> Iterator[tuple[str, _WorkloadApi]]:
    """A real gRPC server for the Workload API on a Unix socket, in this process."""
    servicer = _WorkloadApi()
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=16))
    workload_pb2_grpc.add_SpiffeWorkloadAPIServicer_to_server(servicer, server)  # type: ignore[no-untyped-call]
    # A short directory: Unix socket paths are limited to about 100 bytes.
    with tempfile.TemporaryDirectory(prefix='spiffe') as directory:
        socket = f'unix:{directory}/agent.sock'
        server.add_insecure_port(socket)
        server.start()
        try:
            yield socket, servicer
        finally:
            server.stop(grace=None)


def test_owned_and_supplied_clients_reject_calls_once_closed(
    workload_api: tuple[str, _WorkloadApi],
) -> None:
    socket, _ = workload_api

    results = _run_child(
        '''
fresh = WorkloadApiClient(SOCKET)
open_results = every_call(fresh)
fresh.close()

# Owned: the source created the client and closes it with itself. Its client only made
# the X.509 stream call.
source = X509Source(socket_path=SOCKET, timeout_in_seconds=10)
owned = source._workload_api_client
source.close()

jwt_source = JwtSource(socket_path=SOCKET, timeout_in_seconds=10)
jwt_source.close()

# Supplied: the caller keeps the client open after the source closes, then closes it.
supplied = WorkloadApiClient(SOCKET)
with X509Source(workload_api_client=supplied, timeout_in_seconds=10):
    pass
supplied_after_source = outcome(lambda: supplied.fetch_x509_svid(timeout=5))
supplied.close()

print(json.dumps({
    'open': open_results,
    'owned': every_call(owned),
    'jwt_source_fetch_svid': outcome(lambda: jwt_source.fetch_svid({AUDIENCE}, timeout=5)),
    'supplied_after_source': supplied_after_source,
    'supplied': every_call(supplied),
}))
''',
        socket,
    )

    assert results == {
        'open': OPEN_RESULTS,
        'owned': CLOSED_ERRORS,
        'jwt_source_fetch_svid': CLOSED_ERRORS['fetch_jwt_svid'],
        'supplied_after_source': 'ok',
        'supplied': CLOSED_ERRORS,
    }


def test_close_cancels_a_call_in_flight(workload_api: tuple[str, _WorkloadApi]) -> None:
    socket, servicer = workload_api
    servicer.hold_jwt_svid = True
    client = WorkloadApiClient(socket)
    errors: list[Exception] = []

    def fetch() -> None:
        try:
            client.fetch_jwt_svid({_AUDIENCE})
        except Exception as err:
            errors.append(err)

    caller = threading.Thread(target=fetch)
    caller.start()
    assert servicer.jwt_svid_requested.wait(10)

    client.close()
    caller.join(10)

    assert not caller.is_alive()
    assert len(errors) == 1
    assert isinstance(errors[0], FetchJwtSvidError)
    assert str(errors[0]) == (
        'Error fetching JWT SVID: Could not process response from the Workload API: '
        'Channel closed! (StatusCode.CANCELLED)'
    )


def _in_thread(call: Callable[[], object]) -> tuple[threading.Thread, list[object]]:
    """Runs call in a new thread; the list receives its result or exception."""
    outcome: list[object] = []

    def run() -> None:
        try:
            outcome.append(call())
        except Exception as err:
            outcome.append(err)

    thread = threading.Thread(target=run)
    thread.start()
    return thread, outcome


def test_a_call_completes_while_another_is_in_flight(
    workload_api: tuple[str, _WorkloadApi],
) -> None:
    socket, servicer = workload_api
    servicer.hold_jwt_svid = True
    client = WorkloadApiClient(socket)
    token = _token()

    fetch, fetched = _in_thread(lambda: client.fetch_jwt_svid({_AUDIENCE}, timeout=10))
    assert servicer.jwt_svid_requested.wait(10)
    validate, validated = _in_thread(
        lambda: client.validate_jwt_svid(token, _AUDIENCE, timeout=10)
    )
    try:
        validate.join(5)

        assert not validate.is_alive(), 'validate_jwt_svid waited for fetch_jwt_svid'
        assert fetch.is_alive()
        assert len(validated) == 1
        assert isinstance(validated[0], JwtSvid)
        assert validated[0].spiffe_id == SpiffeId(_JWT_SPIFFE_ID)
    finally:
        servicer.release_jwt_svid.set()
        fetch.join(10)
        validate.join(10)
        client.close()

    assert not fetch.is_alive()
    assert len(fetched) == 1
    assert isinstance(fetched[0], JwtSvid)
    assert fetched[0].spiffe_id == SpiffeId(_JWT_SPIFFE_ID)
