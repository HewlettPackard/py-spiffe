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
from typing import Any, Iterator, Optional

import grpc
import pytest

from spiffe._proto import workload_pb2, workload_pb2_grpc
from testutils.certs import BUNDLE

# Each child process interrupts source constructors with SIGINT, as Ctrl-C would, while the
# Workload API never sends the first update. The signal handler runs in the thread that runs
# the constructor, which only a process of its own guarantees, and a source that leaks stays
# out of the test run.

# Seconds after the constructor starts at which SIGINT arrives: before and after the watcher
# opens its stream, which takes a few milliseconds, and while the constructor waits. Where a
# timed signal lands is not certain: at 0 it can arrive before the constructor starts.
_DELAYS = (0, 0.0005, 0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.1, 0.2)

# Instead of a delay: SIGINT once the agent has the watcher's stream open.
_ONCE_STREAM_OPEN = None

# How many times a child sends SIGINT again, 1 s apart, before it gives up and exits with 1.
_MAX_RESENDS = 5

_SOURCES = ('X509Source', 'JwtSource')

_CHILD = '''
import faulthandler
import json
import os
import signal
import sys
import threading
import time

from spiffe import JwtSource, WorkloadApiClient, X509Source

source = {'X509Source': X509Source, 'JwtSource': JwtSource}[SOURCE]
raised = []
resends = []


def interrupt(signum, frame):
    err = SystemExit(3) if EXCEPTION == 'SystemExit' else KeyboardInterrupt()
    raised.append(err)
    raise err


signal.signal(signal.SIGINT, interrupt)


def interrupt_after(delay):
    handled = len(raised)
    if delay is None:
        sys.stdin.readline()  # the parent's word that the agent has the stream open
    else:
        time.sleep(delay)
    # CPython can leave a SIGINT unhandled while the main thread blocks in an untimed wait, so
    # send it again, as another Ctrl-C would, until the handler has run.
    for resent in range(MAX_RESENDS + 1):
        os.kill(os.getpid(), signal.SIGINT)
        deadline = time.monotonic() + 1
        while len(raised) == handled and time.monotonic() < deadline:
            time.sleep(0.01)
        if len(raised) > handled:
            resends.append(resent)
            return
    print(f'SIGINT not handled after {MAX_RESENDS} resends', file=sys.stderr, flush=True)
    faulthandler.dump_traceback()
    os._exit(1)


def threads():
    return sorted(
        thread.name for thread in threading.enumerate() if thread is not threading.main_thread()
    )


def fds():
    return len(os.listdir('/dev/fd'))


def released(base_fds):
    """Waits up to 1 s for the threads and descriptors to return to the baseline."""
    deadline = time.monotonic() + 1
    while (threads() or fds() > base_fds) and time.monotonic() < deadline:
        time.sleep(0.01)
    return threads(), max(0, fds() - base_fds)


# The first call starts gRPC's process-wide resources, which are part of the baseline.
client = WorkloadApiClient(SOCKET)
client.fetch_x509_bundles(timeout=10)
if SUPPLIED:
    arguments = {'workload_api_client': client}
else:
    client.close()
    arguments = {'socket_path': SOCKET}
released(fds())
base_fds = fds()

for delay in DELAYS:
    caught = None
    trigger = threading.Thread(target=interrupt_after, args=(delay,))
    try:
        trigger.start()
        source(timeout_in_seconds=None, **arguments)
    except BaseException as err:
        caught = err
    trigger.join()
    left_threads, leaked_fds = released(base_fds)
    print(json.dumps({
        'delay': delay,
        'raised': repr(caught),
        'unchanged': caught is not None and caught is raised[-1],
        'threads': left_threads,
        'leaked_fds': leaked_fds,
        'resends': resends[-1],
    }), flush=True)
    sys.stdin.readline()

result = {}
if SUPPLIED:
    try:
        client.fetch_x509_bundles(timeout=10)
        result['supplied_client'] = 'ok'
    except Exception as err:
        result['supplied_client'] = f'{type(err).__name__}: {err}'
    client.close()
print(json.dumps(result), flush=True)
'''


class _HangingWorkloadApi(workload_pb2_grpc.SpiffeWorkloadAPIServicer):
    """Opens the X.509 and JWT bundle streams and never answers them.

    FetchX509Bundles answers, so a child can tell that a client still works.
    """

    def __init__(self) -> None:
        self._changed = threading.Condition()
        self.open_streams = 0
        self.opened_streams = 0
        # Streams that ended while this server still held them: the client cancelled them or
        # closed its channel.
        self.cancelled_streams = 0

    def _hold(self, context: grpc.ServicerContext) -> Iterator[Any]:
        ended = threading.Event()
        held = True

        def end() -> None:
            with self._changed:
                self.open_streams -= 1
                if held:
                    self.cancelled_streams += 1
                self._changed.notify_all()
            ended.set()

        with self._changed:
            self.open_streams += 1
            self.opened_streams += 1
            self._changed.notify_all()
        if not context.add_callback(end):
            end()
        ended.wait(30)
        with self._changed:
            held = False
        return iter(())

    def FetchX509SVID(
        self, request: workload_pb2.X509SVIDRequest, context: grpc.ServicerContext
    ) -> Iterator[workload_pb2.X509SVIDResponse]:
        return self._hold(context)

    def FetchJWTBundles(
        self, request: workload_pb2.JWTBundlesRequest, context: grpc.ServicerContext
    ) -> Iterator[workload_pb2.JWTBundlesResponse]:
        return self._hold(context)

    def FetchX509Bundles(
        self, request: workload_pb2.X509BundlesRequest, context: grpc.ServicerContext
    ) -> Iterator[workload_pb2.X509BundlesResponse]:
        yield workload_pb2.X509BundlesResponse(bundles={'example.org': BUNDLE})

    def wait_opened(self, count: int, timeout: float) -> bool:
        """Waits up to timeout seconds until count streams have been opened in all."""
        with self._changed:
            return self._changed.wait_for(lambda: self.opened_streams >= count, timeout)

    def open_streams_after(self, timeout: float) -> int:
        """Waits up to timeout seconds for every held stream to end; returns those still open."""
        with self._changed:
            self._changed.wait_for(lambda: self.open_streams == 0, timeout)
            return self.open_streams


@pytest.fixture
def hanging_workload_api() -> Iterator[tuple[str, _HangingWorkloadApi]]:
    """A real gRPC server for the Workload API on a Unix socket, in this process."""
    servicer = _HangingWorkloadApi()
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=32))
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


def interrupt_constructions(
    socket: str,
    agent: _HangingWorkloadApi,
    source: str,
    *,
    exception: str = 'KeyboardInterrupt',
    supplied: bool = False,
    delays: tuple[Optional[float], ...] = _DELAYS,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Interrupts one construction per delay, or once its stream is open, in a child process.

    Returns what each interrupted construction left 1 s later, with the streams the agent saw
    opened, cancelled and still open, and the child's final report.
    """
    values = (
        f'SOCKET = {socket!r}\nSOURCE = {source!r}\nEXCEPTION = {exception!r}\n'
        f'SUPPLIED = {supplied!r}\nDELAYS = {delays!r}\nMAX_RESENDS = {_MAX_RESENDS!r}\n'
    )
    results: list[dict[str, Any]] = []
    final = ''
    with (
        tempfile.TemporaryFile('w+') as stderr,
        subprocess.Popen(
            [sys.executable, '-X', 'faulthandler', '-c', values + _CHILD],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=stderr,
            text=True,
        ) as child,
    ):
        assert child.stdin is not None and child.stdout is not None
        watchdog = threading.Timer(120, child.kill)
        watchdog.start()
        try:
            opened, cancelled = agent.opened_streams, agent.cancelled_streams
            for delay in delays:
                stream_open = None
                if delay is _ONCE_STREAM_OPEN:
                    stream_open = agent.wait_opened(opened + 1, 10)
                    child.stdin.write('\n')
                    child.stdin.flush()
                line = child.stdout.readline()
                if not line:
                    break
                result = json.loads(line)
                if stream_open is not None:
                    result['stream_open_at_interrupt'] = stream_open
                result['open_streams'] = agent.open_streams_after(1)
                result['streams_opened'] = agent.opened_streams - opened
                result['streams_cancelled'] = agent.cancelled_streams - cancelled
                opened, cancelled = agent.opened_streams, agent.cancelled_streams
                results.append(result)
                child.stdin.write('\n')
                child.stdin.flush()
            final = child.stdout.readline()
            child.wait(30)
        finally:
            watchdog.cancel()
            if child.poll() is None:
                child.kill()
                child.wait()
        stderr.seek(0)
        assert child.returncode == 0, (
            f'child exited with {child.returncode}\n{results}\n{stderr.read()}'
        )
    return results, json.loads(final)


def _released(raised: str, delays: tuple[float, ...] = _DELAYS) -> list[dict[str, Any]]:
    """What each interrupted construction must leave: the original exception and nothing else."""
    return [
        {
            'delay': delay,
            'raised': raised,
            'unchanged': True,
            'threads': [],
            'leaked_fds': 0,
            'open_streams': 0,
        }
        for delay in delays
    ]


def _outcomes(results: list[dict[str, Any]], *, streams: bool = False) -> list[dict[str, Any]]:
    # How many times the child sent SIGINT again varies from run to run. Whether a timed signal
    # lands before or after the stream opens is not certain, so unless streams is set, the
    # streams opened and cancelled are not asserted either.
    ignored = {'resends'} if streams else {'resends', 'streams_opened', 'streams_cancelled'}
    return [{k: v for k, v in result.items() if k not in ignored} for result in results]


@pytest.mark.parametrize('source', _SOURCES)
def test_keyboard_interrupt_in_constructor_releases_the_source(
    hanging_workload_api: tuple[str, _HangingWorkloadApi], source: str
) -> None:
    socket, agent = hanging_workload_api

    results, _ = interrupt_constructions(socket, agent, source)

    assert _outcomes(results) == _released('KeyboardInterrupt()')


@pytest.mark.parametrize('source', _SOURCES)
def test_system_exit_in_constructor_releases_the_source(
    hanging_workload_api: tuple[str, _HangingWorkloadApi], source: str
) -> None:
    socket, agent = hanging_workload_api
    delays = (0.001, 0.05)

    results, _ = interrupt_constructions(
        socket, agent, source, exception='SystemExit', delays=delays
    )

    assert _outcomes(results) == _released('SystemExit(3)', delays)


@pytest.mark.parametrize('source', _SOURCES)
def test_interrupted_constructor_leaves_a_supplied_client_open(
    hanging_workload_api: tuple[str, _HangingWorkloadApi], source: str
) -> None:
    socket, agent = hanging_workload_api

    results, final = interrupt_constructions(socket, agent, source, supplied=True)

    assert _outcomes(results) == _released('KeyboardInterrupt()')
    assert final == {'supplied_client': 'ok'}


@pytest.mark.parametrize('supplied', [False, True], ids=['owned_client', 'supplied_client'])
@pytest.mark.parametrize('source', _SOURCES)
def test_interrupt_once_the_stream_is_open_cancels_it(
    hanging_workload_api: tuple[str, _HangingWorkloadApi], source: str, supplied: bool
) -> None:
    socket, agent = hanging_workload_api
    delays = (_ONCE_STREAM_OPEN,) * 3

    results, final = interrupt_constructions(
        socket, agent, source, supplied=supplied, delays=delays
    )

    assert _outcomes(results, streams=True) == [
        {
            'delay': None,
            'raised': 'KeyboardInterrupt()',
            'unchanged': True,
            'threads': [],
            'leaked_fds': 0,
            'stream_open_at_interrupt': True,
            'open_streams': 0,
            'streams_opened': 1,
            'streams_cancelled': 1,
        }
    ] * len(delays)
    assert final == ({'supplied_client': 'ok'} if supplied else {})
