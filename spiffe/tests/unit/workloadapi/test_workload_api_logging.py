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

# What the watches and the sources log, and that they work the same when logging fails. The agent
# and the model are those of test_source_sequences: every event sent through `state` also checks
# the retries, the backoff, the notifications and what the source shows.

import contextlib
import logging
import threading
from collections.abc import Callable, Iterable, Iterator
from typing import Any, Optional, Union
from unittest.mock import patch

import grpc
import pytest

from spiffe import JwtSource, X509Source, X509Svid
from spiffe._proto import workload_pb2
from spiffe.workloadapi import workload_api_client
from spiffe.workloadapi.errors import X509SourceError
from spiffe.workloadapi.workload_api_client import RetryPolicy, StreamCancelHandler

from .test_source_sequences import (
    _TIMEOUT,
    _JwtSourceMachine,
    _RpcError,
    _SourceMachine,
    _X509SourceMachine,
)

_CLIENT = 'spiffe.workloadapi.workload_api_client'
_LOGGERS = (_CLIENT, 'spiffe.workloadapi.x509_source', 'spiffe.workloadapi.jwt_source')

_BUNDLES = {'own.test': frozenset({0})}

_Line = tuple[str, str]


class _Handler(logging.Handler):
    """Calls `emit` with each record."""

    def __init__(self, emit: Callable[[logging.LogRecord], object]) -> None:
        super().__init__()
        self._emit = emit

    def emit(self, record: logging.LogRecord) -> None:
        self._emit(record)


def _from_this_test() -> Callable[[logging.LogRecord], bool]:
    """Returns a check that leaves out the records of sources that other tests left open."""
    other_threads = set(threading.enumerate()) - {threading.current_thread()}
    return lambda record: threading.current_thread() not in other_threads


@contextlib.contextmanager
def _logging_to(handler: logging.Handler) -> Iterator[None]:
    logger = logging.getLogger('spiffe')
    level = logger.level
    logger.setLevel(logging.DEBUG)
    logger.addHandler(handler)
    try:
        yield
    finally:
        logger.removeHandler(handler)
        logger.setLevel(level)


class _Log:
    def __init__(self) -> None:
        self.records: list[logging.LogRecord] = []

    def take(self, name: str = _CLIENT) -> list[_Line]:
        """Returns the level and message of the logger's records since the last call."""
        records = self.records.copy()
        self.records.clear()
        return [(r.levelname, r.getMessage()) for r in records if r.name == name]


@pytest.fixture
def log() -> Iterator[_Log]:
    log = _Log()
    handler = _Handler(log.records.append)
    handler.addFilter(_from_this_test())
    with _logging_to(handler):
        yield log


@pytest.fixture(params=(_X509SourceMachine, _JwtSourceMachine))
def state(request: pytest.FixtureRequest) -> Iterator[_SourceMachine]:
    machine: _SourceMachine = request.param()
    yield machine
    machine.teardown()


@pytest.fixture(params=('filter', 'handler'))
def failing_logging(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> Iterator[Callable[[], list[str]]]:
    """Makes every log call raise, and fails the test if an exception ends a thread.

    Returns a function that lists the messages since its last call.
    """
    messages: list[str] = []
    ended: list[object] = []
    monkeypatch.setattr(threading, 'excepthook', lambda args: ended.append(args.exc_value))

    from_this_test = _from_this_test()

    def fail(record: logging.LogRecord) -> bool:
        if not from_this_test(record):
            return True
        messages.append(record.getMessage())
        raise RuntimeError('logging failed')

    def take() -> list[str]:
        taken, messages[:] = messages[:], []
        return taken

    with _logging_to(_Handler(fail) if request.param == 'handler' else logging.NullHandler()):
        loggers = [logging.getLogger(name) for name in _LOGGERS]
        if request.param == 'filter':
            for logger in loggers:
                logger.addFilter(fail)
        try:
            yield take
        finally:
            for logger in loggers:
                logger.removeFilter(fail)
    assert ended == []


def _what(state: _SourceMachine) -> str:
    return 'X.509 contexts' if isinstance(state, _X509SourceMachine) else 'JWT bundles'


def _lost(state: _SourceMachine, cause: str) -> _Line:
    return (
        'WARNING',
        f'Workload API stream of {_what(state)} lost: {cause}. '
        'Repeats of this cause are logged at DEBUG',
    )


def _lost_again(state: _SourceMachine, cause: str) -> _Line:
    return 'DEBUG', f'Workload API stream of {_what(state)} lost again: {cause}'


def _recovered(state: _SourceMachine) -> _Line:
    return 'INFO', f'Workload API stream of {_what(state)} recovered'


def _ended(state: _SourceMachine, cause: str) -> _Line:
    return (
        'ERROR',
        f'Workload API watch of {_what(state)} has ended, '
        f'no further updates will arrive: {cause}',
    )


# Logging that fails.


def test_updates_arrive_when_logging_fails(
    state: _SourceMachine, failing_logging: Callable[[], list[str]]
) -> None:
    state.open(bundles=_BUNDLES)
    state.set_bundle(domain='fed1.test', authorities=frozenset({0}))
    state.set_bundle(domain='fed1.test', authorities=frozenset({1}))

    assert len([line for line in failing_logging() if 'setting new' in line]) == 3


def test_updates_arrive_after_an_outage_when_logging_fails(
    state: _SourceMachine, failing_logging: Callable[[], list[str]]
) -> None:
    state.open(bundles=_BUNDLES, denials=2)
    state.disconnect(how='UNAVAILABLE', times=2)
    state.disconnect(how='end')
    state.set_bundle(domain='fed1.test', authorities=frozenset({0}))
    state.set_bundle(domain='fed1.test', authorities=frozenset({1}))

    lines = failing_logging()
    assert len([line for line in lines if ' lost' in line]) == 5
    assert len([line for line in lines if 'recovered' in line]) == 2


def test_every_subscriber_is_called_when_logging_a_failed_one_fails(
    state: _SourceMachine, failing_logging: Callable[[], list[str]]
) -> None:
    def fail() -> None:
        raise ValueError('subscriber failed')

    calls: list[str] = []
    state.open(bundles=_BUNDLES)
    state.source.subscribe_for_updates(fail)
    state.source.subscribe_for_updates(lambda: calls.append('called'))

    state.repeat()
    state.repeat()

    assert calls == ['called', 'called']
    assert len([line for line in failing_logging() if 'subscriber failed' in line]) == 2


def test_close_does_not_raise_when_logging_fails(
    state: _SourceMachine, failing_logging: Callable[[], list[str]]
) -> None:
    state.open(bundles=_BUNDLES)
    failing_logging()

    state.close()

    assert [line for line in failing_logging() if line.startswith('Closing')] != []


def test_error_that_closes_the_source_is_reported_when_logging_fails(
    state: _SourceMachine, failing_logging: Callable[[], list[str]]
) -> None:
    state.open(bundles=_BUNDLES)

    state.unretryable_error(code='INVALID_ARGUMENT')

    with pytest.raises(state.closed_error, match='INVALID_ARGUMENT'):
        state._shown()
    assert len([line for line in failing_logging() if 'INVALID_ARGUMENT' in line]) == 2


def test_response_with_duplicate_hints_is_applied_when_logging_fails(
    failing_logging: Callable[[], list[str]],
) -> None:
    state = _X509SourceMachine()
    state.open(bundles=_BUNDLES)
    state.svids = [0, 1]
    response = state._accepted_response()
    assert isinstance(response, workload_pb2.X509SVIDResponse)
    for svid in response.svids:
        svid.hint = 'internal'

    with patch.object(state, '_accepted_response', return_value=response):
        state.repeat()
    state.teardown()

    assert [line for line in failing_logging() if 'duplicate hint' in line] != []


@pytest.mark.parametrize('error', (KeyboardInterrupt, SystemExit))
def test_an_exit_raised_while_logging_leaves_close(
    state: _SourceMachine, error: type[BaseException]
) -> None:
    def leave(record: logging.LogRecord) -> None:
        raise error()

    state.open(bundles=_BUNDLES)

    with _logging_to(_Handler(leave)), pytest.raises(error):
        state.source.close()

    assert state.source.is_closed()


# Outages.


def test_outage_warns_once_for_each_cause(state: _SourceMachine, log: _Log) -> None:
    state.open(bundles=_BUNDLES)
    assert log.take() == []

    state.disconnect(how='UNAVAILABLE', times=3)
    state.deny()
    state.deny()
    state.disconnect(how='end', times=2)
    state.disconnect(how='UNAVAILABLE')

    assert log.take() == [
        _lost(state, 'StatusCode.UNAVAILABLE'),
        _lost_again(state, 'StatusCode.UNAVAILABLE'),
        _lost_again(state, 'StatusCode.UNAVAILABLE'),
        _lost(state, 'StatusCode.PERMISSION_DENIED'),
        _lost_again(state, 'StatusCode.PERMISSION_DENIED'),
        _lost(state, 'ended without an error'),
        _lost_again(state, 'ended without an error'),
        _lost_again(state, 'StatusCode.UNAVAILABLE'),
    ]

    # The same response as before the outage. Only the first one ends it.
    state.repeat()
    state.repeat()
    assert log.take() == [_recovered(state)]

    state.disconnect(how='UNAVAILABLE')
    assert log.take() == [_lost(state, 'StatusCode.UNAVAILABLE')]


def test_denial_before_the_first_update_is_an_outage(state: _SourceMachine, log: _Log) -> None:
    state.open(bundles=_BUNDLES, denials=2)

    assert log.take() == [
        _lost(state, 'StatusCode.PERMISSION_DENIED'),
        _lost_again(state, 'StatusCode.PERMISSION_DENIED'),
        _recovered(state),
    ]


def test_unretryable_error_during_an_outage_ends_the_watch(
    state: _SourceMachine, log: _Log
) -> None:
    state.open(bundles=_BUNDLES)
    state.disconnect(how='UNAVAILABLE')
    log.take()

    state.unretryable_error(code='INVALID_ARGUMENT')

    assert log.take() == [_ended(state, 'StatusCode.INVALID_ARGUMENT')]


def test_rejected_response_ends_the_watch(state: _SourceMachine, log: _Log) -> None:
    state.open(bundles=_BUNDLES)
    state.disconnect(how='UNAVAILABLE')
    log.take()

    state.malformed_bundle(domain='own.test', content=b'malformed')

    x509 = isinstance(state, _X509SourceMachine)
    error = 'ParseX509BundleError' if x509 else 'ParseJWTBundleError'
    assert log.take() == [_ended(state, error)]


def test_closing_the_source_during_an_outage_is_not_a_failure(
    state: _SourceMachine, log: _Log
) -> None:
    state.open(bundles=_BUNDLES)
    state.disconnect(how='UNAVAILABLE')
    log.take()

    state.close()

    assert [(record.levelname, record.name) for record in log.records] == [
        ('INFO', type(state.source).__module__)
    ]


# A source that closes while it applies a response. It gets the handler that cancels its watch only
# after the watch has started, so either can come first.


@contextlib.contextmanager
def _registering(
    source_type: type[Union[X509Source, JwtSource]],
    may_register: threading.Event,
    on_registered: Callable[[], None],
) -> Iterator[None]:
    """Holds back the cancellation handler of a source until `may_register` is set."""
    register = source_type._set_client_cancel_handler

    def register_when_allowed(source: Any, handler: StreamCancelHandler) -> None:
        assert may_register.wait(_TIMEOUT)
        register(source, handler)
        on_registered()

    with patch.object(source_type, '_set_client_cancel_handler', register_when_allowed):
        yield


def _join(threads: Iterable[threading.Thread]) -> None:
    for thread in threads:
        thread.join(_TIMEOUT)
        assert not thread.is_alive()


@pytest.mark.parametrize('picker_fails', (True, False))
@pytest.mark.parametrize('handler', ('first', 'last'))
def test_recovery_during_initialization_depends_on_the_picker(
    handler: str, picker_fails: bool, log: _Log
) -> None:
    state = _X509SourceMachine()
    state.trust_bundles = dict(_BUNDLES)

    def pick(svids: list[X509Svid]) -> X509Svid:
        if picker_fails:
            raise ValueError('no matching SVID')
        return svids[0]

    def send() -> None:
        state.agent.send(_RpcError('UNAVAILABLE'))
        state.agent.send(state._accepted_response())

    may_register = threading.Event()
    if handler == 'first':
        may_register.set()
    else:
        send()
    threads = set(threading.enumerate())

    with (
        _registering(X509Source, may_register, send if handler == 'first' else lambda: None),
        patch.object(
            workload_api_client, 'StreamCancelHandler', return_value=state.cancel_handler
        ),
    ):
        sources: list[X509Source] = []
        with (
            pytest.raises(X509SourceError, match='no matching SVID')
            if picker_fails
            else contextlib.nullcontext()
        ):
            sources.append(X509Source(state.client, timeout_in_seconds=5, svid_picker=pick))
        for _ in range(3):  # one for each event, and one for the next
            state.agent.settle()

        lost = _lost(state, 'StatusCode.UNAVAILABLE')
        assert log.take() == ([lost] if picker_fails else [lost, _recovered(state)])
        assert state.agent.is_watched() == (not picker_fails)
        assert state.cancel_handler.waits == [0.1]

        may_register.set()
        for source in sources:
            source.close()
        _join(set(threading.enumerate()) - threads)
    assert log.take() == []
    state.client.close()


@pytest.mark.parametrize('handler', ('first', 'last'))
def test_source_closed_by_a_subscriber_does_not_recover(
    state: _SourceMachine, handler: str, log: _Log
) -> None:
    source_type = X509Source if isinstance(state, _X509SourceMachine) else JwtSource
    may_register = threading.Event()
    registered = threading.Event()
    threads = set(threading.enumerate())

    with _registering(source_type, may_register, registered.set):
        state.open(bundles=_BUNDLES)
        if handler == 'first':
            may_register.set()
            assert registered.wait(_TIMEOUT)
        state.disconnect(how='UNAVAILABLE')
        state.source.subscribe_for_updates(state.source.close)

        state.agent.send(state._accepted_response())
        state.agent.settle()

        assert state.source.is_closed()
        assert log.take() == [_lost(state, 'StatusCode.UNAVAILABLE')]
        assert not state.agent.is_watched()

        may_register.set()
        _join(set(threading.enumerate()) - threads)
    assert log.take() == []


# Watches without a source.


def _watch(
    state: _SourceMachine,
    retry_policy: Optional[RetryPolicy] = None,
    on_success: Callable[[], None] = lambda: None,
    on_error: Callable[[], None] = lambda: None,
) -> list[str]:
    """Starts a watch with the client of `state`, and returns the list its errors go to.

    Without a policy, the watch doesn't retry.
    """
    errors: list[str] = []

    def fail(error: Exception) -> None:
        errors.append(str(error))
        on_error()

    if isinstance(state, _X509SourceMachine):
        stream: Callable[..., object] = state.client.stream_x509_contexts
    else:
        stream = state.client.stream_jwt_bundles
    stream(
        lambda update: on_success(),
        fail,
        retry_connect=retry_policy is not None,
        retry_policy=retry_policy,
    )
    state.agent.settle()
    return errors


def test_watch_without_retry_ends_with_the_stream(state: _SourceMachine, log: _Log) -> None:
    errors = _watch(state)

    state.agent.send(StopIteration())
    state.agent.settle()

    assert errors == ['Workload API stream ended unexpectedly']
    assert log.take() == [_ended(state, 'ended without an error')]


def test_watch_ends_when_the_retries_run_out(state: _SourceMachine, log: _Log) -> None:
    errors = _watch(state, RetryPolicy(max_retries=1, base_backoff_in_seconds=0))

    for _ in range(2):
        state.agent.send(_RpcError('UNAVAILABLE'))
        state.agent.settle()

    assert errors == [f'gRPC error: {grpc.StatusCode.UNAVAILABLE}']
    assert log.take() == [
        _lost(state, 'StatusCode.UNAVAILABLE'),
        _ended(state, 'StatusCode.UNAVAILABLE'),
    ]


@pytest.mark.parametrize('during_an_outage', (False, True))
def test_closing_the_client_of_a_watch_is_not_a_failure(
    state: _SourceMachine, during_an_outage: bool, log: _Log
) -> None:
    errors = _watch(state, RetryPolicy(base_backoff_in_seconds=0))
    if during_an_outage:
        state.agent.send(_RpcError('UNAVAILABLE'))
        state.agent.settle()
        log.take()

    state.client.close()
    # What grpcio raises for a stream that is open when the channel closes.
    state.agent.send(_RpcError('CANCELLED'))
    state.agent.settle()

    assert errors == ['gRPC error: StatusCode.CANCELLED']
    assert log.take() == []


@pytest.mark.parametrize('event', (StopIteration(), _RpcError('UNAVAILABLE')))
def test_stream_lost_after_the_client_closed_is_not_an_outage(
    state: _SourceMachine, event: Exception, log: _Log
) -> None:
    errors = _watch(state, RetryPolicy(base_backoff_in_seconds=0))

    state.client.close()
    state.agent.send(event)
    state.agent.settle()

    assert errors == ['Cannot invoke RPC: Channel closed!']
    assert log.take() == []


@pytest.mark.parametrize('raised_by', ('callback', 'response'))
def test_text_of_an_error_that_ends_a_watch_is_not_logged(
    state: _SourceMachine, raised_by: str, log: _Log
) -> None:
    def fail() -> None:
        raise ValueError('a secret')

    state.trust_bundles = dict(_BUNDLES)
    if raised_by == 'callback':
        errors = _watch(state, on_success=fail)
        state.agent.send(state._accepted_response())
    else:
        errors = _watch(state)
        contents = state._contents()
        state.agent.send(state._response({**contents, 'a secret': contents['own.test']}))
    state.agent.settle()

    [error] = errors
    assert 'a secret' in error
    assert [record.levelname for record in log.records] == ['ERROR']
    # The attributes of a record include its arguments.
    assert 'a secret' not in str(vars(log.records[0]))


def test_status_of_an_error_is_read_once(state: _SourceMachine, log: _Log) -> None:
    class Error(_RpcError):
        reads = 0

        def code(self) -> grpc.StatusCode:
            self.reads += 1
            if self.reads > 1:
                raise RuntimeError('read again')
            return super().code()

    updates: list[str] = []
    errors = _watch(
        state,
        RetryPolicy(base_backoff_in_seconds=0),
        on_success=lambda: updates.append('update'),
    )
    state.trust_bundles = dict(_BUNDLES)

    state.agent.send(Error('UNAVAILABLE'))
    state.agent.settle()
    state.agent.send(state._accepted_response())
    state.agent.settle()

    assert (updates, errors) == (['update'], [])
    assert log.take() == [_lost(state, 'StatusCode.UNAVAILABLE'), _recovered(state)]

    # An unretryable error ends the watch.
    state.agent.send(_RpcError('CANCELLED'))
    state.agent.settle()


def test_end_of_a_watch_is_logged_once_when_its_callback_fails(
    state: _SourceMachine, log: _Log
) -> None:
    failures = [ValueError('callback failed')]

    def fail_once() -> None:
        if failures:
            raise failures.pop()

    errors = _watch(state, on_error=fail_once)

    state.agent.send(StopIteration())
    state.agent.settle()

    # The callback gets its own failure too.
    assert errors == ['Workload API stream ended unexpectedly', 'callback failed']
    assert log.take() == [_ended(state, 'ended without an error')]


def test_watch_cancelled_by_its_callback_does_not_recover(
    state: _SourceMachine, log: _Log
) -> None:
    updates: list[object] = []

    def cancel(update: object) -> None:
        updates.append(update)
        handler.cancel()

    if isinstance(state, _X509SourceMachine):
        stream: Callable[..., StreamCancelHandler] = state.client.stream_x509_contexts
    else:
        stream = state.client.stream_jwt_bundles
    state.trust_bundles = dict(_BUNDLES)
    policy = RetryPolicy(base_backoff_in_seconds=0)
    handler = stream(cancel, lambda error: None, retry_policy=policy)
    state.agent.settle()
    state.agent.send(_RpcError('UNAVAILABLE'))
    state.agent.settle()
    log.take()

    state.agent.send(state._accepted_response())
    state.agent.settle()

    assert len(updates) == 1
    assert log.take() == []


def test_end_of_a_watch_is_logged_when_its_callback_closes_the_client(
    state: _SourceMachine, log: _Log
) -> None:
    # A source closes its own client on an error.
    _watch(state, on_error=state.client.close)

    state.agent.send(_RpcError('INVALID_ARGUMENT'))
    state.agent.settle()

    assert log.take() == [_ended(state, 'StatusCode.INVALID_ARGUMENT')]


def test_records_name_the_line_that_logs(state: _SourceMachine, log: _Log) -> None:
    state.open(bundles=_BUNDLES)
    state.disconnect(how='UNAVAILABLE')
    state.source.close()
    state.agent.settle()

    source_file = f'{type(state.source).__module__.rpartition(".")[2]}.py'
    assert {record.filename for record in log.records} == {
        'workload_api_client.py',
        source_file,
    }
    assert (log.records[-1].filename, log.records[-1].funcName) == (source_file, 'close')
