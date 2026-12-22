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

# What X509Source and JwtSource do with updates, errors, pickers and subscribers around closure,
# and with caller code that could run under their locks. Every interleaving is forced with events
# or hooks, and every wait has a timeout.

import contextlib
import logging
import threading
import weakref
from collections.abc import Callable, Iterator
from functools import partial
from typing import Any, Optional, Union, cast
from unittest.mock import patch

import pytest

from spiffe import JwtBundle, JwtBundleSet, X509Bundle, X509BundleSet, X509Svid
from spiffe.spiffe_id.spiffe_id import TrustDomain
from spiffe.workloadapi.errors import JwtSourceError, WorkloadApiError, X509SourceError
from spiffe.workloadapi.jwt_source import JwtSource
from spiffe.workloadapi.workload_api_client import WorkloadApiClient
from spiffe.workloadapi.x509_context import X509Context
from spiffe.workloadapi.x509_source import X509Source
from testutils.certs import BUNDLE, CHAIN1, KEY1
from testutils.jwt import JWKS_1_EC_KEY

_TIMEOUT = 5.0

_Source = Union[X509Source, JwtSource]
_Picker = Callable[[list[X509Svid]], X509Svid]

_SOURCES: tuple[type[_Source], ...] = (X509Source, JwtSource)
_CLOSURES = ('close', 'terminal_error')


class _FakeCancelHandler:
    def __init__(self) -> None:
        self.cancelled = threading.Event()
        self.cancel_count = 0

    def cancel(self) -> None:
        self.cancel_count += 1
        self.cancelled.set()


class _FakeClient:
    """Sends one update when the stream opens and leaves the rest to the test.

    deliver and fail are the source's stream callbacks.
    """

    deliver: Callable[[Any], None]
    fail: Callable[[Exception], None]
    watcher: threading.Thread

    def __init__(self, first_update: object) -> None:
        self.first_update = first_update
        self.cancel_handler = _FakeCancelHandler()
        self.close_count = 0
        self.close_error: Optional[Exception] = None

    def stream_x509_contexts(
        self,
        on_success: Callable[[X509Context], None],
        on_error: Callable[[Exception], None],
    ) -> _FakeCancelHandler:
        return self._stream(on_success, on_error)

    def stream_jwt_bundles(
        self,
        on_success: Callable[[JwtBundleSet], None],
        on_error: Callable[[Exception], None],
    ) -> _FakeCancelHandler:
        return self._stream(on_success, on_error)

    def _stream(
        self, on_success: Callable[[Any], None], on_error: Callable[[Exception], None]
    ) -> _FakeCancelHandler:
        self.deliver = on_success
        self.fail = on_error
        self.watcher = threading.current_thread()
        on_success(self.first_update)
        return self.cancel_handler

    def close(self) -> None:
        self.close_count += 1
        if self.close_error is not None:
            raise self.close_error


class _ReportingClient(_FakeClient):
    """Returns the cancel handler first and reports from another thread, as the real client does.

    source is the source that opened the stream.
    """

    source: _Source

    def __init__(self, report: Callable[['_ReportingClient'], None]) -> None:
        super().__init__(first_update=None)
        self._report = report

    def _stream(
        self, on_success: Callable[[Any], None], on_error: Callable[[Exception], None]
    ) -> _FakeCancelHandler:
        self.deliver = on_success
        self.fail = on_error
        self.source = getattr(on_error, '__self__')
        watcher = threading.current_thread()

        def report() -> None:
            watcher.join(_TIMEOUT)  # the source holds the cancel handler once this ends
            with contextlib.suppress(_LogError, WorkloadApiError):
                self._report(self)

        threading.Thread(target=report, daemon=True).start()
        return self.cancel_handler


class _LateHandlerClient(_FakeClient):
    """Sends the first update and returns the cancel handler only once install is called."""

    def __init__(self, first_update: object) -> None:
        super().__init__(first_update)
        self._may_return = threading.Event()

    def _stream(
        self, on_success: Callable[[Any], None], on_error: Callable[[Exception], None]
    ) -> _FakeCancelHandler:
        handler = super()._stream(on_success, on_error)
        assert self._may_return.wait(_TIMEOUT)
        return handler

    def install(self) -> None:
        """Lets the source install the cancel handler and waits until it has."""
        self._may_return.set()
        self.watcher.join(_TIMEOUT)
        assert not self.watcher.is_alive()


class _FailingCancelHandler(_FakeCancelHandler):
    def cancel(self) -> None:
        super().cancel()
        raise RuntimeError('cancel failed')


class _LogError(Exception):
    """What a failing log handler raises."""


class _FailingHandler(logging.Handler):
    """Fails on every record or, given read, when read raises.

    Records from threads that were already running are ignored: they come from sources that
    other tests left open.
    """

    def __init__(self, read: Optional[Callable[[], object]] = None) -> None:
        super().__init__()
        self._read = read
        self._other_threads = set(threading.enumerate()) - {threading.current_thread()}

    def emit(self, record: logging.LogRecord) -> None:
        if threading.current_thread() in self._other_threads:
            return
        if self._read is None:
            raise _LogError()
        self._read()


@contextlib.contextmanager
def _logging_to(source_type: type[_Source], handler: logging.Handler) -> Iterator[None]:
    logger = logging.getLogger(source_type.__module__)
    level = logger.level
    logger.setLevel(logging.DEBUG)
    logger.addHandler(handler)
    try:
        yield
    finally:
        logger.removeHandler(handler)
        logger.setLevel(level)


class _HookedEvent(threading.Event):
    """Runs a hook the first time it is set."""

    def __init__(self, hook: Callable[[], None]) -> None:
        super().__init__()
        self._hook: Optional[Callable[[], None]] = hook

    def set(self) -> None:
        super().set()
        hook, self._hook = self._hook, None
        if hook is not None:
            hook()


class _HookedLock:
    """A lock that runs a hook after the first release at which ready() is true."""

    def __init__(self, ready: Callable[[], bool], hook: Callable[[], None]) -> None:
        self._lock = threading.Lock()
        self._ready = ready
        self._hook: Optional[Callable[[], None]] = hook

    def __enter__(self) -> None:
        self._lock.acquire()

    def __exit__(self, *exc_info: object) -> None:
        self._lock.release()
        if self._hook is not None and self._ready():
            hook, self._hook = self._hook, None
            hook()


class _Worker:
    """Runs a call on its own thread, so that a deadlock fails the test instead of hanging it."""

    def __init__(self, call: Callable[[], object]) -> None:
        self.errors: list[BaseException] = []

        def run() -> None:
            try:
                call()
            except BaseException as err:
                self.errors.append(err)

        self._thread = threading.Thread(target=run, daemon=True)
        self._thread.start()

    def join(self) -> None:
        self._thread.join(_TIMEOUT)
        assert not self._thread.is_alive(), 'the call did not return'
        assert self.errors == []


class _SignallingLock:
    """A lock that sets an event when a thread finds it taken."""

    def __init__(self, contended: threading.Event) -> None:
        self._lock = threading.Lock()
        self._contended = contended

    def __enter__(self) -> None:
        if not self._lock.acquire(blocking=False):
            self._contended.set()
            assert self._lock.acquire(timeout=_TIMEOUT)

    def __exit__(self, *exc_info: object) -> None:
        self._lock.release()


class _BlockingPicker:
    """Picks the first SVID. Once armed, a call waits for release before it returns or raises."""

    def __init__(self, error: Optional[Exception] = None) -> None:
        self.error = error
        self.armed = False
        self.entered = threading.Event()
        self.release = threading.Event()
        # The source treats anything the picker raises as a picker failure, so a wait that
        # times out is recorded here instead of raised.
        self.timed_out = False
        self.returned = False

    def __call__(self, svids: list[X509Svid]) -> X509Svid:
        if self.armed:
            self.entered.set()
            self.timed_out = not self.release.wait(_TIMEOUT)
            if self.error is not None:
                raise self.error
            self.returned = True
        return svids[0]


def _new_update(source_type: type[_Source]) -> object:
    trust_domain = TrustDomain('example.org')
    if source_type is X509Source:
        bundle = X509Bundle.parse_raw(trust_domain, BUNDLE)
        return X509Context([X509Svid.parse_raw(CHAIN1, KEY1)], X509BundleSet.of([bundle]))
    return JwtBundleSet.of([JwtBundle.parse(trust_domain, JWKS_1_EC_KEY)])


def _construct(
    source_type: type[_Source],
    client: _FakeClient,
    picker: Optional[_Picker] = None,
    timeout: Optional[float] = None,
) -> _Source:
    """Creates a source that owns the fake client."""
    module = source_type.__module__
    with patch(f'{module}.WorkloadApiClient', return_value=client):
        if source_type is X509Source:
            return X509Source(timeout_in_seconds=timeout, svid_picker=picker)
        return JwtSource(timeout_in_seconds=timeout)


def _open(
    source_type: type[_Source], picker: Optional[_Picker] = None
) -> tuple[_Source, _FakeClient]:
    """Creates a source that has received its first update."""
    client = _FakeClient(_new_update(source_type))
    source = _construct(source_type, client, picker, _TIMEOUT)
    # The watcher ends once the source holds the cancel handler, so a closure in the test
    # can't overlap that.
    client.watcher.join(_TIMEOUT)
    assert not client.watcher.is_alive()
    return source, client


def _stored(source: _Source) -> tuple[object, ...]:
    """What the source holds. Getters raise once it is closed, so read it directly."""
    if isinstance(source, X509Source):
        return source._x509_svid, source._x509_bundle_set
    return (source._jwt_bundle_set,)


def _assert_stored(source: _Source, expected: tuple[object, ...]) -> None:
    """The source still holds these very objects."""
    assert [id(held) for held in _stored(source)] == [id(held) for held in expected]


def _close(source: _Source, client: _FakeClient, closure: str) -> None:
    if closure == 'close':
        source.close()
    else:
        client.fail(WorkloadApiError('first error'))


def _read(source: _Source) -> object:
    if isinstance(source, X509Source):
        return source.get_x509_context()
    return source.bundles


def _material(held: object) -> list[object]:
    """The SVIDs and bundles in an update or in what _read returns."""
    if isinstance(held, X509Context):
        return [*held.x509_svids, *held.x509_bundle_set.bundles]
    if isinstance(held, JwtBundleSet):
        return [*held.bundles]
    return [*cast(frozenset[JwtBundle], held)]


def _assert_closed_by(source: _Source, closure: str) -> None:
    """The getters report how the source closed."""
    error_type: type[Exception]
    if isinstance(source, X509Source):
        error_type, what = X509SourceError, 'X.509 context'
    else:
        error_type, what = JwtSourceError, 'Jwt Bundles'
    reason = (
        'source is closed'
        if closure == 'close'
        else f'source has error: {WorkloadApiError("first error")}'
    )

    with pytest.raises(error_type) as err:
        _read(source)

    assert source.is_closed()
    assert str(err.value).endswith(f'Cannot get {what}: {reason}')


def _levels_of(caplog: pytest.LogCaptureFixture, text: str) -> list[int]:
    """The levels of the records that mention text."""
    return [record.levelno for record in caplog.records if text in record.getMessage()]


def _assert_released(client: _FakeClient) -> None:
    """The stream was cancelled once and the owned client closed once."""
    assert (client.cancel_handler.cancel_count, client.close_count) == (1, 1)


@pytest.mark.parametrize('closure', _CLOSURES)
def test_update_in_the_picker_at_closure_is_discarded(closure: str) -> None:
    picker = _BlockingPicker()
    source, client = _open(X509Source, picker)
    calls: list[str] = []
    source.subscribe_for_updates(lambda: calls.append('called'))
    before = _stored(source)

    picker.armed = True
    update = _Worker(lambda: client.deliver(_new_update(X509Source)))
    assert picker.entered.wait(_TIMEOUT)
    # Closure returns while the picker is still running.
    _Worker(partial(_close, source, client, closure)).join()
    picker.release.set()
    update.join()

    assert picker.returned and not picker.timed_out
    _assert_stored(source, before)
    assert calls == []
    _assert_closed_by(source, closure)


@pytest.mark.parametrize('closure', _CLOSURES)
def test_picker_error_after_closure_is_discarded(
    closure: str, caplog: pytest.LogCaptureFixture
) -> None:
    picker = _BlockingPicker(error=ValueError('no matching SVID'))
    source, client = _open(X509Source, picker)

    picker.armed = True
    update = _Worker(lambda: client.deliver(_new_update(X509Source)))
    assert picker.entered.wait(_TIMEOUT)
    _Worker(partial(_close, source, client, closure)).join()
    caplog.clear()
    picker.release.set()
    update.join()

    assert not picker.timed_out
    _assert_closed_by(source, closure)
    assert _levels_of(caplog, 'no matching SVID') == [logging.WARNING]


@pytest.mark.parametrize('closure', _CLOSURES)
def test_picker_error_overtaken_by_closure_is_only_a_warning(
    closure: str, caplog: pytest.LogCaptureFixture
) -> None:
    picker = _BlockingPicker(error=ValueError('no matching SVID'))
    source, client = _open(X509Source, picker)
    report = source._on_error

    # The source closes after the picker has raised and before its error is recorded.
    def close_then_report(error: Exception) -> None:
        _Worker(partial(_close, source, client, closure)).join()
        report(error)

    picker.armed = True
    picker.release.set()
    with patch.object(source, '_on_error', close_then_report):
        client.deliver(_new_update(X509Source))

    assert not picker.timed_out
    _assert_closed_by(source, closure)
    assert _levels_of(caplog, 'no matching SVID') == [logging.WARNING]


def test_picker_error_on_an_open_source_is_logged_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    picker = _BlockingPicker(error=ValueError('no matching SVID'))
    source, client = _open(X509Source, picker)

    picker.armed = True
    picker.release.set()
    client.deliver(_new_update(X509Source))

    assert not picker.timed_out
    assert source.is_closed()
    assert _levels_of(caplog, 'no matching SVID') == [logging.ERROR]


@pytest.mark.parametrize('closure', _CLOSURES)
@pytest.mark.parametrize('source_type', _SOURCES)
def test_update_after_closure_is_discarded(source_type: type[_Source], closure: str) -> None:
    picked: list[str] = []

    def picker(svids: list[X509Svid]) -> X509Svid:
        picked.append('picked')
        return svids[0]

    source, client = _open(source_type, picker)
    calls: list[str] = []
    source.subscribe_for_updates(lambda: calls.append('called'))
    before = _stored(source)
    _close(source, client, closure)
    source.subscribe_for_updates(lambda: calls.append('subscribed after closure'))
    picked.clear()

    client.deliver(_new_update(source_type))

    assert picked == []
    _assert_stored(source, before)
    assert calls == []
    _assert_closed_by(source, closure)


@pytest.mark.parametrize('closure', _CLOSURES)
@pytest.mark.parametrize('source_type', _SOURCES)
def test_error_after_closure_keeps_the_recorded_state(
    source_type: type[_Source], closure: str, caplog: pytest.LogCaptureFixture
) -> None:
    source, client = _open(source_type)
    _close(source, client, closure)
    caplog.clear()

    client.fail(WorkloadApiError('late error'))

    _assert_closed_by(source, closure)
    assert _levels_of(caplog, 'late error') == [logging.WARNING]
    assert (client.cancel_handler.cancel_count, client.close_count) == (1, 1)


@pytest.mark.parametrize('source_type', _SOURCES)
def test_subscriber_added_after_closure_is_not_called_by_an_earlier_update(
    source_type: type[_Source],
) -> None:
    source, client = _open(source_type)
    calls: list[str] = []
    source.subscribe_for_updates(lambda: calls.append('before closure'))

    def close_and_subscribe() -> None:
        source.close()
        source.subscribe_for_updates(lambda: calls.append('after closure'))

    # The source sets this event after it stores an update and before it calls subscribers.
    source._initialization_event = _HookedEvent(close_and_subscribe)

    _Worker(lambda: client.deliver(_new_update(source_type))).join()

    assert calls == ['before closure']


@pytest.mark.parametrize('source_type', _SOURCES)
def test_subscriber_list_is_taken_in_the_critical_section_that_stores(
    source_type: type[_Source],
) -> None:
    source, client = _open(source_type)
    calls: list[str] = []
    source.subscribe_for_updates(lambda: calls.append('before closure'))
    before = _stored(source)

    def close_and_subscribe() -> None:
        source.close()
        source.subscribe_for_updates(lambda: calls.append('after closure'))

    # Runs as soon as the lock is released after the store.
    source._lock = _HookedLock(  # type: ignore[assignment]
        lambda: _stored(source)[-1] is not before[-1], close_and_subscribe
    )

    _Worker(lambda: client.deliver(_new_update(source_type))).join()

    assert calls == ['before closure']


def test_picker_that_closes_the_source_stops_its_update() -> None:
    sources: list[X509Source] = []
    calls: list[str] = []

    def subscriber() -> None:
        calls.append('called')

    def picker(svids: list[X509Svid]) -> X509Svid:
        for source in sources:
            source.subscribe_for_updates(subscriber)
            source.unsubscribe_for_updates(subscriber)
            source.close()
        return svids[0]

    source, client = _open(X509Source, picker)
    assert isinstance(source, X509Source)
    source.subscribe_for_updates(subscriber)
    before = _stored(source)
    sources.append(source)

    _Worker(lambda: client.deliver(_new_update(X509Source))).join()

    _assert_stored(source, before)
    assert calls == []
    _assert_closed_by(source, 'close')


class _Callback:
    """A subscriber that equals every other one, and runs on_compare when it is compared."""

    def __init__(self, calls: list[str], name: str) -> None:
        self.calls = calls
        self.name = name
        self.on_compare: Optional[Callable[[], object]] = None

    def __call__(self) -> None:
        self.calls.append(self.name)

    def __eq__(self, other: object) -> bool:
        on_compare, self.on_compare = self.on_compare, None
        if on_compare is not None:
            on_compare()
        return isinstance(other, _Callback)

    __hash__ = object.__hash__


def _run_during_a_comparison(
    source: _Source,
    compared: _Callback,
    first: Callable[[], object],
    second: Callable[[], object],
    before_resume: Callable[[], object] = lambda: None,
) -> None:
    """Runs second while first is in the middle of comparing compared.

    first resumes once second has either returned or found the subscriber lock taken.
    """
    entered = threading.Event()
    resume = threading.Event()
    second_progressed = threading.Event()

    def pause() -> None:
        entered.set()
        assert resume.wait(_TIMEOUT)

    def run_second() -> None:
        second()
        second_progressed.set()

    compared.on_compare = pause
    source._subscribers_lock = _SignallingLock(second_progressed)  # type: ignore[assignment]
    first_worker = _Worker(first)
    assert entered.wait(_TIMEOUT)
    second_worker = _Worker(run_second)
    assert second_progressed.wait(_TIMEOUT)
    before_resume()
    resume.set()
    first_worker.join()
    second_worker.join()


@pytest.mark.parametrize('source_type', _SOURCES)
def test_unsubscribe_with_an_eq_that_reads_the_source(source_type: type[_Source]) -> None:
    source, client = _open(source_type)
    calls: list[str] = []
    reads_source = _Callback(calls, 'reads source')
    reads_source.on_compare = source.is_closed

    def other() -> None:
        calls.append('other')

    source.subscribe_for_updates(reads_source)
    source.subscribe_for_updates(other)

    _Worker(lambda: source.unsubscribe_for_updates(other)).join()
    client.deliver(_new_update(source_type))

    assert calls == ['reads source']


@pytest.mark.parametrize('source_type', _SOURCES)
def test_eq_can_read_the_source_while_an_update_is_delivered(
    source_type: type[_Source],
) -> None:
    source, client = _open(source_type)
    calls: list[str] = []
    compared = _Callback(calls, 'compared')
    update_progressed = threading.Event()
    updates: list[_Worker] = []

    def deliver_then_read() -> None:
        updates.append(_Worker(lambda: client.deliver(_new_update(source_type))))
        # The update has either been stored or is waiting for the subscriber lock.
        assert update_progressed.wait(_TIMEOUT)
        source.is_closed()

    def other() -> None:
        calls.append('other')

    compared.on_compare = deliver_then_read
    source.subscribe_for_updates(compared)
    source.subscribe_for_updates(other)
    source._initialization_event = _HookedEvent(update_progressed.set)
    source._subscribers_lock = _SignallingLock(update_progressed)  # type: ignore[assignment]

    _Worker(lambda: source.unsubscribe_for_updates(other)).join()
    updates[0].join()

    # The overlapping update was applied before the removal, so it still calls both.
    assert calls == ['compared', 'other']
    client.deliver(_new_update(source_type))
    assert calls == ['compared', 'other', 'compared']


@pytest.mark.parametrize('source_type', _SOURCES)
def test_overlapping_unsubscribes_remove_what_list_remove_would(
    source_type: type[_Source],
) -> None:
    source, client = _open(source_type)
    calls: list[str] = []
    first = _Callback(calls, 'first')
    second = _Callback(calls, 'second')
    for callback in (first, second, first):
        source.subscribe_for_updates(callback)
    unsubscribe = partial(source.unsubscribe_for_updates, _Callback(calls, 'argument'))

    _run_during_a_comparison(source, first, unsubscribe, unsubscribe)
    client.deliver(_new_update(source_type))

    # Each call removes the first equal registration, which leaves the last one.
    assert calls == ['first']


@pytest.mark.parametrize('source_type', _SOURCES)
def test_unsubscribe_releases_a_subscriber_whose_finalizer_reads_the_source(
    source_type: type[_Source],
) -> None:
    source, client = _open(source_type)
    calls: list[str] = []
    first = _Callback(calls, 'first')
    held = [_Callback(calls, 'second')]
    source.subscribe_for_updates(first)
    source.subscribe_for_updates(held[0])
    finalizer = weakref.finalize(held[0], source.is_closed)
    unsubscribe = partial(source.unsubscribe_for_updates, _Callback(calls, 'argument'))

    def unsubscribe_twice() -> None:
        unsubscribe()
        unsubscribe()

    _run_during_a_comparison(
        source, first, unsubscribe, unsubscribe_twice, before_resume=held.clear
    )
    client.deliver(_new_update(source_type))

    assert not finalizer.alive
    assert calls == []


@pytest.mark.parametrize(
    'source_type, replaced',
    [(X509Source, 'svid'), (X509Source, 'bundle set'), (JwtSource, 'bundle set')],
)
def test_finalizer_of_replaced_material_can_read_the_source(
    source_type: type[_Source], replaced: str
) -> None:
    source, client = _open(source_type)
    client.first_update = None  # the source now holds the only references
    update = _new_update(source_type)
    calls: list[str] = []
    read: list[object] = []

    def read_source() -> None:
        calls.append('finalizer')
        read.append(_read(source))

    weakref.finalize(_stored(source)[0 if replaced == 'svid' else -1], read_source)
    source.subscribe_for_updates(lambda: calls.append('subscriber'))

    _Worker(lambda: client.deliver(update)).join()

    # The old material is released before subscribers run, and the finalizer sees the new one.
    assert calls == ['finalizer', 'subscriber']
    assert list(map(id, _material(read[0]))) == list(map(id, _material(update)))


class _ReadsOnMissingAttribute:
    """Reads the source when an attribute lookup misses."""

    def __getattr__(self, name: str) -> Any:
        self.is_closed()
        raise AttributeError(name)


class _X509SourceWithGetattr(_ReadsOnMissingAttribute, X509Source):
    pass


class _JwtSourceWithGetattr(_ReadsOnMissingAttribute, JwtSource):
    pass


@pytest.mark.parametrize(
    'source_type, subclass',
    [(X509Source, _X509SourceWithGetattr), (JwtSource, _JwtSourceWithGetattr)],
)
def test_first_update_with_a_getattr_that_reads_the_source(
    source_type: type[_Source], subclass: type[_Source]
) -> None:
    update = _new_update(source_type)
    client = cast(WorkloadApiClient, _FakeClient(update))
    sources: list[_Source] = []

    _Worker(lambda: sources.append(subclass(client))).join()

    assert list(map(id, _material(_read(sources[0])))) == list(map(id, _material(update)))


class _Unprintable:
    def __call__(self) -> None:
        pass

    def __repr__(self) -> str:
        raise RuntimeError('no repr')


@pytest.mark.parametrize('source_type', _SOURCES)
def test_unsubscribe_ignores_an_absent_callback_whose_repr_raises(
    source_type: type[_Source],
) -> None:
    source, _ = _open(source_type)

    _Worker(partial(source.unsubscribe_for_updates, _Unprintable())).join()


def _fail_the_stream(client: _FakeClient) -> None:
    client.fail(WorkloadApiError('first error'))


@pytest.mark.parametrize('source_type', _SOURCES)
def test_terminal_error_before_the_first_update_survives_a_failing_log_handler(
    source_type: type[_Source],
) -> None:
    client = _ReportingClient(_fail_the_stream)

    def construct() -> None:
        with pytest.raises((_LogError, WorkloadApiError)):
            _construct(source_type, client)

    with _logging_to(source_type, _FailingHandler(read=lambda: _read(client.source))):
        _Worker(construct).join()

    _assert_released(client)


@pytest.mark.parametrize('source_type', _SOURCES)
def test_terminal_error_on_a_source_in_use_survives_a_failing_log_handler(
    source_type: type[_Source],
) -> None:
    source, client = _open(source_type)

    def fail() -> None:
        with contextlib.suppress(_LogError, WorkloadApiError):
            _fail_the_stream(client)

    with _logging_to(source_type, _FailingHandler(read=partial(_read, source))):
        _Worker(fail).join()

    _assert_closed_by(source, 'terminal_error')
    _assert_released(client)


@pytest.mark.parametrize('source_type', _SOURCES)
def test_close_survives_a_failing_log_handler(source_type: type[_Source]) -> None:
    source, client = _open(source_type)

    def close() -> None:
        with contextlib.suppress(_LogError):
            source.close()

    with _logging_to(source_type, _FailingHandler()):
        _Worker(close).join()

    _assert_closed_by(source, 'close')
    _assert_released(client)


@pytest.mark.parametrize('failing_step', ('cancel', 'client_close'))
@pytest.mark.parametrize('closing', ('error_before_first_update', 'error_in_use', 'close'))
@pytest.mark.parametrize('source_type', _SOURCES)
def test_a_failing_release_step_and_log_handler_do_not_stop_the_other_steps(
    source_type: type[_Source], closing: str, failing_step: str
) -> None:
    def break_client(client: _FakeClient) -> None:
        if failing_step == 'cancel':
            client.cancel_handler = _FailingCancelHandler()
        else:
            client.close_error = RuntimeError('close failed')

    if closing == 'error_before_first_update':
        client: _FakeClient = _ReportingClient(_fail_the_stream)
        break_client(client)

        def act() -> None:
            with pytest.raises((_LogError, WorkloadApiError)):
                _construct(source_type, client)

    else:
        client = _FakeClient(_new_update(source_type))
        break_client(client)
        source = _construct(source_type, client, timeout=_TIMEOUT)
        client.watcher.join(_TIMEOUT)

        def act() -> None:
            with contextlib.suppress(_LogError):
                if closing == 'close':
                    source.close()
                else:
                    _fail_the_stream(client)

    with _logging_to(source_type, _FailingHandler()):
        _Worker(act).join()

    _assert_released(client)


@pytest.mark.parametrize('closure', _CLOSURES)
@pytest.mark.parametrize('source_type', _SOURCES)
def test_handler_installed_while_the_source_closes_is_cancelled_once(
    source_type: type[_Source], closure: str
) -> None:
    client = _LateHandlerClient(_new_update(source_type))
    source = _construct(source_type, client, timeout=_TIMEOUT)
    # Installs the handler once the source is closed and before it cancels its stream.
    source._lock = _HookedLock(  # type: ignore[assignment]
        lambda: source._closed, client.install
    )

    _Worker(partial(_close, source, client, closure)).join()

    assert not client.watcher.is_alive()
    _assert_released(client)


@pytest.mark.parametrize('closure', _CLOSURES)
@pytest.mark.parametrize('source_type', _SOURCES)
def test_handler_installed_after_closure_is_cancelled_once(
    source_type: type[_Source], closure: str
) -> None:
    client = _LateHandlerClient(_new_update(source_type))
    source = _construct(source_type, client, timeout=_TIMEOUT)

    _Worker(partial(_close, source, client, closure)).join()
    assert client.cancel_handler.cancel_count == 0
    client.install()

    _assert_released(client)


def _failing_picker(armed: threading.Event) -> _Picker:
    def pick(svids: list[X509Svid]) -> X509Svid:
        if armed.is_set():
            raise ValueError('no matching SVID')
        return svids[0]

    return pick


def test_picker_error_closes_the_source_despite_a_failing_log_handler() -> None:
    armed = threading.Event()
    source, client = _open(X509Source, _failing_picker(armed))
    armed.set()

    def deliver() -> None:
        with contextlib.suppress(_LogError):
            client.deliver(_new_update(X509Source))

    with _logging_to(X509Source, _FailingHandler()):
        _Worker(deliver).join()

    assert source.is_closed()
    _assert_released(client)


def test_picker_error_before_the_first_update_survives_a_failing_log_handler() -> None:
    armed = threading.Event()
    armed.set()
    client = _ReportingClient(lambda client: client.deliver(_new_update(X509Source)))

    def construct() -> None:
        with pytest.raises((_LogError, WorkloadApiError)):
            _construct(X509Source, client, _failing_picker(armed))

    with _logging_to(X509Source, _FailingHandler()):
        _Worker(construct).join()

    _assert_released(client)


@pytest.mark.parametrize('source_type', _SOURCES)
def test_failing_debug_log_does_not_lose_an_update(source_type: type[_Source]) -> None:
    source, client = _open(source_type)
    calls: list[str] = []
    source.subscribe_for_updates(lambda: calls.append('called'))
    before = _stored(source)
    handler = _FailingHandler()
    handler.addFilter(lambda record: record.levelno == logging.DEBUG)

    with _logging_to(source_type, handler), contextlib.suppress(_LogError):
        client.deliver(_new_update(source_type))

    assert _stored(source)[-1] is not before[-1]
    assert calls == ['called']


# Contract tests: behavior around closure that the checks above must preserve.


class _ClosedByItsPicker(X509Source):
    def __init__(self, client: _FakeClient) -> None:
        super().__init__(
            cast(WorkloadApiClient, client),
            timeout_in_seconds=_TIMEOUT,
            svid_picker=self._close_and_pick,
        )

    def _close_and_pick(self, svids: list[X509Svid]) -> X509Svid:
        self.close()
        return svids[0]


def test_picker_that_closes_the_source_does_not_leave_the_constructor_waiting() -> None:
    client = _FakeClient(_new_update(X509Source))
    sources: list[X509Source] = []

    _Worker(lambda: sources.append(_ClosedByItsPicker(client))).join()

    _assert_closed_by(sources[0], 'close')


@pytest.mark.parametrize('source_type', _SOURCES)
def test_close_does_not_wait_for_a_running_callback(source_type: type[_Source]) -> None:
    source, client = _open(source_type)
    entered = threading.Event()
    release = threading.Event()
    seen_closed: list[bool] = []

    def blocking() -> None:
        entered.set()
        release.wait(_TIMEOUT)
        seen_closed.append(source.is_closed())

    source.subscribe_for_updates(blocking)
    source.subscribe_for_updates(lambda: seen_closed.append(source.is_closed()))

    update = _Worker(lambda: client.deliver(_new_update(source_type)))
    assert entered.wait(_TIMEOUT)
    _Worker(source.close).join()
    assert seen_closed == []
    release.set()
    update.join()

    assert seen_closed == [True, True]


@pytest.mark.parametrize('source_type', _SOURCES)
def test_subscriber_can_close_the_source(source_type: type[_Source]) -> None:
    source, client = _open(source_type)
    calls: list[str] = []

    def closing() -> None:
        source.subscribe_for_updates(later)
        source.unsubscribe_for_updates(later)
        source.close()
        calls.append('closing')

    def later() -> None:
        calls.append(f'later, closed={source.is_closed()}')

    source.subscribe_for_updates(closing)
    source.subscribe_for_updates(later)

    _Worker(lambda: client.deliver(_new_update(source_type))).join()

    assert calls == ['closing', 'later, closed=True']


@pytest.mark.parametrize('closure', _CLOSURES)
@pytest.mark.parametrize('source_type', _SOURCES)
def test_subscribe_and_unsubscribe_after_closure(
    source_type: type[_Source], closure: str
) -> None:
    source, client = _open(source_type)
    calls: list[str] = []

    def subscribed_before() -> None:
        calls.append('before')

    def subscribed_after() -> None:
        calls.append('after')

    source.subscribe_for_updates(subscribed_before)
    _close(source, client, closure)

    source.subscribe_for_updates(subscribed_after)
    source.unsubscribe_for_updates(subscribed_before)
    source.unsubscribe_for_updates(subscribed_after)
    source.unsubscribe_for_updates(subscribed_after)

    assert len(source._subscribers) == 0
    assert calls == []
