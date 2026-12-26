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

# What X509Source, JwtSource and the streams of WorkloadApiClient do when the thread that applies
# updates ends because of an exception outside Exception, or can't start.
#
# The client, its parser and its watch loop are real. Only the gRPC stub is replaced. Every wait has
# a timeout, and constructors run on their own thread, so a hang fails the test.

import asyncio
import logging
import threading
from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from typing import Any, Optional, Union
from unittest.mock import patch

import pytest

from spiffe import JwtSource, X509Source
from spiffe.workloadapi.errors import JwtSourceError, WorkloadApiError, X509SourceError
from spiffe.workloadapi.workload_api_client import StreamCancelHandler, WorkloadApiClient

from .test_source_sequences import (
    _TIMEOUT,
    _Agent,
    _JwtSourceMachine,
    _SourceMachine,
    _X509SourceMachine,
)
from .test_workload_api_logging import _registering

_CLIENT_LOGGER = 'spiffe.workloadapi.workload_api_client'

_Source = Union[X509Source, JwtSource]


class _Exit(BaseException):
    """Like asyncio.CancelledError, or the PanicException of a Rust extension."""


class _Unprintable:
    """An argument that makes str() and repr() of its exception raise."""

    def __init__(self, raised: type[BaseException]) -> None:
        self._raised = raised

    def __str__(self) -> str:
        raise self._raised('no text')

    __repr__ = __str__


_EXITS = (SystemExit, _Exit)


class _Kind:
    """What differs between the two sources."""

    def __init__(
        self,
        source_type: type[_Source],
        error: type[WorkloadApiError],
        machine: type[_SourceMachine],
        stream: str,
        process: str,
        watched: str,
    ) -> None:
        self.source_type = source_type
        self.error = error
        self.stream = stream
        self.process = process
        self.watched = watched
        # Only for its responses.
        self._machine = machine()
        self._machine.trust_bundles = {'own.test': frozenset({0})}

    def response(self) -> Any:
        return self._machine._accepted_response()

    def read(self, source: _Source) -> object:
        return source.get_x509_context() if isinstance(source, X509Source) else source.bundles


_X509 = _Kind(
    X509Source,
    X509SourceError,
    _X509SourceMachine,
    'stream_x509_contexts',
    '_process_x509_context',
    'X.509 contexts',
)
_JWT = _Kind(
    JwtSource,
    JwtSourceError,
    _JwtSourceMachine,
    'stream_jwt_bundles',
    '_process_jwt_bundles',
    'JWT bundles',
)
_KINDS = pytest.mark.parametrize('kind', (_X509, _JWT), ids=('x509', 'jwt'))
_OWNED = pytest.mark.parametrize('owned', (True, False), ids=('owned', 'supplied'))
_EXIT_TYPES = pytest.mark.parametrize('exit_type', _EXITS)
# What describing an error raises.
_TEXT_RAISES = pytest.mark.parametrize('text_raises', (RuntimeError, asyncio.CancelledError))


class _Client:
    """A real client whose stub is a scripted agent, and how often it was closed."""

    def __init__(self) -> None:
        self.agent = _Agent()
        with patch.object(WorkloadApiClient, '_check_spiffe_socket_exists'):
            self.client = WorkloadApiClient('unix:///dummy.path')
        self.client._spiffe_workload_api_stub = self.agent  # type: ignore[assignment]
        self.close_count = 0
        self._close = self.client.close
        self.client.close = self._count_close  # type: ignore[method-assign]

    def _count_close(self) -> None:
        self.close_count += 1
        self._close()

    def join_watcher(self) -> None:
        assert self.agent._waiting.acquire(timeout=_TIMEOUT), 'the watcher did not start'
        assert self.agent._watcher is not None
        self.agent._watcher.join(_TIMEOUT)
        assert not self.agent.is_watched(), 'the watcher did not end'


class _Construction:
    """A constructor without a timeout, on its own thread."""

    def __init__(
        self, kind: _Kind, client: _Client, owned: bool, picker: Optional[Any] = None
    ) -> None:
        self._source: Optional[_Source] = None
        self._error: Optional[BaseException] = None
        arguments: dict[str, Any] = {} if owned else {'workload_api_client': client.client}
        if picker is not None:
            arguments['svid_picker'] = picker
        module = kind.source_type.__module__

        def run() -> None:
            try:
                with patch(f'{module}.WorkloadApiClient', return_value=client.client):
                    self._source = kind.source_type(**arguments)
            except BaseException as err:
                self._error = err

        self._thread = threading.Thread(target=run, daemon=True)
        self._thread.start()

    def _join(self) -> None:
        self._thread.join(_TIMEOUT)
        assert not self._thread.is_alive(), 'the constructor did not return'

    def source(self) -> _Source:
        self._join()
        assert self._source is not None, self._error
        return self._source

    def error(self) -> BaseException:
        self._join()
        assert self._error is not None, 'the constructor did not raise'
        return self._error


@pytest.fixture
def client() -> Iterator[_Client]:
    client = _Client()
    yield client
    client._close()


@pytest.fixture
def left_threads(monkeypatch: pytest.MonkeyPatch) -> list[type[BaseException]]:
    """The types of the exceptions that ended a thread."""
    left: list[type[BaseException]] = []
    monkeypatch.setattr(threading, 'excepthook', lambda args: left.append(args.exc_type))
    return left


def _errors(caplog: pytest.LogCaptureFixture) -> list[tuple[str, str]]:
    return [
        (record.name, record.getMessage())
        for record in caplog.records
        if record.levelno >= logging.WARNING
    ]


def _watch_ended(kind: _Kind, cause: str) -> tuple[str, str]:
    return (
        _CLIENT_LOGGER,
        f'Workload API watch of {kind.watched} has ended, '
        f'no further updates will arrive: {cause}',
    )


def _assert_client(client: _Client, owned: bool) -> None:
    """The client was closed once if the source owned it, and is open otherwise."""
    assert client.close_count == (1 if owned else 0)
    assert client.client._closed == owned


def _assert_failed(
    kind: _Kind, source: _Source, client: _Client, owned: bool, match: str
) -> None:
    assert source.is_closed(), 'the source is open without a watcher'
    with pytest.raises(kind.error, match=match):
        kind.read(source)
    _assert_client(client, owned)


# The watcher exits.


class _Raising:
    """Raises from a callback, or from the processing of a response, once armed."""

    def __init__(self, error: BaseException) -> None:
        self._error = error
        self.armed = False

    def subscriber(self) -> None:
        if self.armed:
            raise self._error

    def picker(self, svids: Any) -> Any:
        self.subscriber()
        return svids[0]

    def processing(self, kind: _Kind, client: _Client) -> AbstractContextManager[object]:
        process = getattr(client.client, kind.process)

        def raising(response: Any) -> Any:
            self.subscriber()
            return process(response)

        return patch.object(client.client, kind.process, raising)


_ORIGINS = pytest.mark.parametrize(
    'kind, origin',
    (
        (_X509, 'picker'),
        (_X509, 'subscriber'),
        (_X509, 'processing'),
        (_JWT, 'subscriber'),
        (_JWT, 'processing'),
    ),
    ids=lambda value: value.stream if isinstance(value, _Kind) else value,
)


@_OWNED
@_EXIT_TYPES
@_ORIGINS
def test_exit_on_a_later_update_closes_the_source(
    kind: _Kind,
    origin: str,
    exit_type: type[BaseException],
    owned: bool,
    client: _Client,
    left_threads: list[type[BaseException]],
    caplog: pytest.LogCaptureFixture,
) -> None:
    raising = _Raising(exit_type('callback'))
    picker = raising.picker if origin == 'picker' else None
    client.agent.send(kind.response())
    with raising.processing(kind, client) if origin == 'processing' else nullcontext():
        source = _Construction(kind, client, owned, picker).source()
        if origin == 'subscriber':
            source.subscribe_for_updates(raising.subscriber)

        raising.armed = True
        client.agent.send(kind.response())
        client.join_watcher()

    _assert_failed(kind, source, client, owned, match=exit_type.__name__)
    # The exit still ends the thread as it would without the client.
    assert left_threads == [exit_type]
    [source_line, watch_line] = _errors(caplog)
    assert source_line[0] == kind.source_type.__module__
    assert watch_line == _watch_ended(kind, exit_type.__name__)


@_OWNED
@_EXIT_TYPES
@pytest.mark.parametrize(
    'kind, origin',
    ((_X509, 'picker'), (_X509, 'processing'), (_JWT, 'processing')),
    ids=lambda value: value.stream if isinstance(value, _Kind) else value,
)
def test_exit_before_the_first_update_is_stored_ends_the_constructor(
    kind: _Kind,
    origin: str,
    exit_type: type[BaseException],
    owned: bool,
    client: _Client,
    left_threads: list[type[BaseException]],
) -> None:
    raising = _Raising(exit_type('callback'))
    raising.armed = True
    client.agent.send(kind.response())
    with raising.processing(kind, client) if origin == 'processing' else nullcontext():
        error = _Construction(
            kind, client, owned, raising.picker if origin == 'picker' else None
        ).error()
        client.join_watcher()

    assert isinstance(error, kind.error)
    assert f"{exit_type.__name__}('callback')" in str(error)
    assert isinstance(error.__cause__, WorkloadApiError)
    _assert_client(client, owned)
    assert left_threads == [exit_type]


@_OWNED
@_EXIT_TYPES
@_KINDS
def test_exit_of_a_subscriber_on_the_first_update_closes_the_source(
    kind: _Kind,
    exit_type: type[BaseException],
    owned: bool,
    client: _Client,
    left_threads: list[type[BaseException]],
) -> None:
    raising = _Raising(exit_type('subscriber'))
    raising.armed = True
    sources: list[_Source] = []
    open_stream = getattr(client.client, kind.stream)

    def subscribe_first(on_success: Any, on_error: Any) -> StreamCancelHandler:
        sources.append(on_error.__self__)
        sources[0].subscribe_for_updates(raising.subscriber)
        handler: StreamCancelHandler = open_stream(on_success, on_error)
        return handler

    client.agent.send(kind.response())
    with patch.object(client.client, kind.stream, subscribe_first):
        construction = _Construction(kind, client, owned)
        # The update is stored before subscribers run, so the constructor may return or raise.
        construction._join()
        client.join_watcher()

    _assert_failed(kind, sources[0], client, owned, match=exit_type.__name__)
    assert left_threads == [exit_type]


# An error that has no text. Its type is reported instead, whatever describing it raises.


@_TEXT_RAISES
@pytest.mark.parametrize('error_type', (SystemExit, ValueError))
@_ORIGINS
def test_error_without_text_on_a_later_update(
    kind: _Kind,
    origin: str,
    error_type: type[BaseException],
    text_raises: type[BaseException],
    client: _Client,
    left_threads: list[type[BaseException]],
    caplog: pytest.LogCaptureFixture,
) -> None:
    raising = _Raising(error_type(_Unprintable(text_raises)))
    picker = raising.picker if origin == 'picker' else None
    contained = origin == 'subscriber' and error_type is ValueError
    client.agent.send(kind.response())
    with raising.processing(kind, client) if origin == 'processing' else nullcontext():
        source = _Construction(kind, client, False, picker).source()
        if origin == 'subscriber':
            source.subscribe_for_updates(raising.subscriber)

        raising.armed = True
        client.agent.send(kind.response())
        if contained:
            for _ in range(3):  # both updates were applied, and the watcher waits for the next
                assert client.agent._waiting.acquire(timeout=_TIMEOUT)
            assert not source.is_closed()
            source.close()
            client.agent._waiting.release()
        client.join_watcher()

    if not contained:
        _assert_failed(kind, source, client, owned=False, match=error_type.__name__)
    assert left_threads == ([SystemExit] if error_type is SystemExit else [])
    assert any(error_type.__name__ in message for _, message in _errors(caplog))


@_TEXT_RAISES
@pytest.mark.parametrize('error_type', (SystemExit, ValueError))
@pytest.mark.parametrize(
    'kind, origin',
    ((_X509, 'picker'), (_X509, 'processing'), (_JWT, 'processing')),
    ids=lambda value: value.stream if isinstance(value, _Kind) else value,
)
def test_error_without_text_before_the_first_update_ends_the_constructor(
    kind: _Kind,
    origin: str,
    error_type: type[BaseException],
    text_raises: type[BaseException],
    client: _Client,
    left_threads: list[type[BaseException]],
) -> None:
    raising = _Raising(error_type(_Unprintable(text_raises)))
    raising.armed = True
    client.agent.send(kind.response())
    with raising.processing(kind, client) if origin == 'processing' else nullcontext():
        error = _Construction(
            kind, client, False, raising.picker if origin == 'picker' else None
        ).error()
        client.join_watcher()

    assert isinstance(error, kind.error)
    assert error_type.__name__ in str(error)
    _assert_client(client, owned=False)
    assert left_threads == ([SystemExit] if error_type is SystemExit else [])


@_TEXT_RAISES
@pytest.mark.parametrize('error_type', (SystemExit, OSError))
@_KINDS
def test_error_without_text_from_the_stream_method_ends_the_constructor(
    kind: _Kind,
    error_type: type[BaseException],
    text_raises: type[BaseException],
    client: _Client,
    left_threads: list[type[BaseException]],
) -> None:
    starter: list[threading.Thread] = []

    def refuse(*_: object) -> None:
        starter.append(threading.current_thread())
        raise error_type(_Unprintable(text_raises))

    with patch.object(client.client, kind.stream, refuse):
        error = _Construction(kind, client, owned=True).error()
        starter[0].join(_TIMEOUT)
        assert not starter[0].is_alive()

    assert isinstance(error, kind.error)
    assert error_type.__name__ in str(error)
    _assert_client(client, owned=True)
    assert left_threads == ([SystemExit] if error_type is SystemExit else [])


# Reporting that raises.


@contextmanager
def _failing_logging(raised: type[BaseException]) -> Iterator[None]:
    """Makes every error or warning that the sources and the client log raise."""

    class Handler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            raise raised('logging')

    logger, handler = logging.getLogger('spiffe'), Handler(logging.WARNING)
    logger.addHandler(handler)
    try:
        yield
    finally:
        logger.removeHandler(handler)


@pytest.mark.parametrize('origin', ('processing', 'stream'))
@_KINDS
def test_logging_that_raises_does_not_replace_the_exit(
    kind: _Kind,
    origin: str,
    client: _Client,
    left_threads: list[type[BaseException]],
) -> None:
    starter: list[threading.Thread] = []

    def leave(*_: object) -> None:
        starter.append(threading.current_thread())
        raise _Exit('exit')

    client.agent.send(kind.response())
    name = kind.process if origin == 'processing' else kind.stream
    with _failing_logging(SystemExit), patch.object(client.client, name, leave):
        error = _Construction(kind, client, owned=True).error()
        starter[0].join(_TIMEOUT)
        assert not starter[0].is_alive()

    assert isinstance(error, kind.error)
    _assert_client(client, owned=True)
    assert left_threads == [_Exit]


@pytest.mark.parametrize('raised', (ValueError, SystemExit))
@_KINDS
def test_on_error_that_raises_does_not_replace_the_exit(
    kind: _Kind,
    raised: type[BaseException],
    client: _Client,
    left_threads: list[type[BaseException]],
) -> None:
    errors: list[Exception] = []

    def on_success(_: object) -> None:
        raise _Exit('on_success')

    def on_error(error: Exception) -> None:
        errors.append(error)
        raise raised('on_error')

    client.agent.send(kind.response())
    getattr(client.client, kind.stream)(on_success, on_error)
    client.join_watcher()

    assert len(errors) == 1
    assert left_threads == [_Exit]


# The source gets the handler that cancels its watch only after the watch has started, so close() can
# come first. The client then doesn't know that the source closed.
@pytest.mark.parametrize('handler', ('before_close', 'after_exit'))
@_OWNED
@_EXIT_TYPES
@pytest.mark.parametrize(
    'kind, origin',
    ((_X509, 'picker'), (_X509, 'subscriber'), (_JWT, 'subscriber')),
    ids=lambda value: value.stream if isinstance(value, _Kind) else value,
)
def test_exit_after_close_changes_nothing(
    kind: _Kind,
    origin: str,
    handler: str,
    exit_type: type[BaseException],
    owned: bool,
    client: _Client,
    left_threads: list[type[BaseException]],
    caplog: pytest.LogCaptureFixture,
) -> None:
    raising = _Raising(exit_type('callback'))
    entered, proceed = threading.Event(), threading.Event()

    def block() -> None:
        if raising.armed:
            entered.set()
            assert proceed.wait(_TIMEOUT)
        raising.subscriber()

    def picker(svids: Any) -> Any:
        block()
        return svids[0]

    may_register, registered = threading.Event(), threading.Event()
    if handler == 'before_close':
        may_register.set()
    client.agent.send(kind.response())
    with _registering(kind.source_type, may_register, registered.set):
        source = _Construction(
            kind, client, owned, picker if origin == 'picker' else None
        ).source()
        if handler == 'before_close':
            assert registered.wait(_TIMEOUT)
        if origin == 'subscriber':
            source.subscribe_for_updates(block)
        raising.armed = True
        client.agent.send(kind.response())
        assert entered.wait(_TIMEOUT)
        source.close()
        proceed.set()
        client.join_watcher()
        may_register.set()
        assert registered.wait(_TIMEOUT)

    _assert_failed(kind, source, client, owned, match='source is closed')
    assert left_threads == [exit_type]
    if handler == 'before_close':
        assert _errors(caplog) == []


# The streams of the client.


@_EXIT_TYPES
@_KINDS
def test_stream_reports_an_exit_from_on_success(
    kind: _Kind,
    exit_type: type[BaseException],
    client: _Client,
    left_threads: list[type[BaseException]],
    caplog: pytest.LogCaptureFixture,
) -> None:
    errors: list[Exception] = []

    def on_success(_: object) -> None:
        raise exit_type('on_success')

    client.agent.send(kind.response())
    getattr(client.client, kind.stream)(on_success, errors.append)
    client.join_watcher()

    [error] = errors
    assert isinstance(error, WorkloadApiError)
    assert str(error) == f"{exit_type.__name__}('on_success')"
    assert left_threads == [exit_type]
    assert _errors(caplog) == [_watch_ended(kind, exit_type.__name__)]


@_EXIT_TYPES
@_KINDS
def test_stream_does_not_report_an_exit_after_cancel(
    kind: _Kind,
    exit_type: type[BaseException],
    client: _Client,
    left_threads: list[type[BaseException]],
    caplog: pytest.LogCaptureFixture,
) -> None:
    errors: list[Exception] = []
    handlers: list[StreamCancelHandler] = []
    started = threading.Event()

    def on_success(_: object) -> None:
        assert started.wait(_TIMEOUT)
        handlers[0].cancel()
        raise exit_type('on_success')

    client.agent.send(kind.response())
    handlers.append(getattr(client.client, kind.stream)(on_success, errors.append))
    started.set()
    client.join_watcher()

    assert errors == []
    assert left_threads == [exit_type]
    assert _errors(caplog) == []


@pytest.mark.parametrize('raised', (ValueError, *_EXITS))
@_KINDS
def test_stream_reports_once_when_on_error_raises(
    kind: _Kind,
    raised: type[BaseException],
    client: _Client,
    left_threads: list[type[BaseException]],
    caplog: pytest.LogCaptureFixture,
) -> None:
    errors: list[Exception] = []

    def on_success(_: object) -> None:
        raise KeyError('on_success')

    def on_error(error: Exception) -> None:
        errors.append(error)
        raise raised('on_error')

    client.agent.send(kind.response())
    getattr(client.client, kind.stream)(on_success, on_error)
    client.join_watcher()

    assert len(errors) == 1
    assert left_threads == [raised]
    assert _errors(caplog) == [_watch_ended(kind, 'KeyError')]


# The watcher can't start.


@contextmanager
def _refusing_thread(target: str) -> Iterator[None]:
    """Refuses to start a thread with this target, as the operating system does at a limit.

    At the end, waits for the threads that did start.
    """
    start = threading.Thread.start
    started: list[threading.Thread] = []

    def start_or_refuse(thread: threading.Thread) -> None:
        if f'({target})' in thread.name:
            raise RuntimeError("can't start new thread")
        start(thread)
        started.append(thread)

    with patch.object(threading.Thread, 'start', start_or_refuse):
        yield
    for thread in started:
        thread.join(_TIMEOUT)
        assert not thread.is_alive()


@_OWNED
@pytest.mark.parametrize('target', ('_start_watcher', 'watch_target'))
@_KINDS
def test_thread_that_cannot_start_ends_the_constructor(
    kind: _Kind,
    target: str,
    owned: bool,
    client: _Client,
    left_threads: list[type[BaseException]],
    caplog: pytest.LogCaptureFixture,
) -> None:
    with _refusing_thread(target):
        error = _Construction(kind, client, owned).error()

    assert isinstance(error, kind.error)
    assert "can't start new thread" in str(error)
    assert isinstance(error.__cause__, RuntimeError)
    _assert_client(client, owned)
    assert left_threads == []
    assert [name for name, _ in _errors(caplog)] == [kind.source_type.__module__]


@_OWNED
@pytest.mark.parametrize('raised', (OSError, *_EXITS))
@_KINDS
def test_stream_method_that_raises_ends_the_constructor(
    kind: _Kind,
    raised: type[BaseException],
    owned: bool,
    client: _Client,
    left_threads: list[type[BaseException]],
) -> None:
    starter: list[threading.Thread] = []

    def refuse(*_: object) -> None:
        starter.append(threading.current_thread())
        raise raised('no stream')

    with patch.object(client.client, kind.stream, refuse):
        error = _Construction(kind, client, owned).error()
        starter[0].join(_TIMEOUT)
        assert not starter[0].is_alive()

    assert isinstance(error, kind.error)
    assert 'no stream' in str(error)
    assert isinstance(error.__cause__, OSError if raised is OSError else WorkloadApiError)
    _assert_client(client, owned)
    assert left_threads == ([] if raised is OSError else [raised])
