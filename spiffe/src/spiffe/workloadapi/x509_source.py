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

import threading
import warnings
from contextlib import suppress
from typing import Optional, Callable, List, FrozenSet, Tuple, cast

from spiffe._logging import ContainedLogger, error_text
from spiffe.bundle.x509_bundle.x509_bundle_set import X509BundleSet
from spiffe.bundle.x509_bundle.x509_bundle import X509Bundle
from spiffe.spiffe_id.spiffe_id import TrustDomain
from spiffe.svid.x509_svid import X509Svid
from spiffe.workloadapi.errors import X509SourceError, WorkloadApiError
from spiffe.workloadapi.workload_api_client import (
    SOURCE_CLOSED,
    StreamCancelHandler,
    WorkloadApiClient,
)
from spiffe.workloadapi.x509_context import X509Context

_logger = ContainedLogger(__name__)

"""
This module provides an implementation of an X.509 Source.
"""


class X509Source:
    """Source of X509-SVIDs and X.509 bundles maintained via the Workload API.

    A source inherited after a fork stops receiving updates. Its methods, including is_closed() and close(),
    can block indefinitely. Create a new source in each worker.

    Ownership of returned objects: the accessors (get_x509_context, get_bundle_for_trust_domain and the
    deprecated svid and bundles) return the source's own X509Svid and X509Bundle objects, not copies.
    X509Bundle.add_authority and remove_authority change the bundle for every holder, including the
    source, and so the trust anchors that later calls return, until a Workload API update replaces the
    source's bundles. Don't mutate returned objects. spiffe 0.5.0 will return copies or immutable views
    from every public accessor.
    """

    def __init__(
        self,
        workload_api_client: Optional[WorkloadApiClient] = None,
        socket_path: Optional[str] = None,
        timeout_in_seconds: Optional[float] = None,
        svid_picker: Optional[Callable[[List[X509Svid]], X509Svid]] = None,
    ) -> None:
        """Creates a new X509Source.

           It blocks until the initial update has been received from the Workload API or until timeout_in_seconds is reached.
           It keeps trying while the agent doesn't answer or the workload isn't registered. If it creates its own
           client and the socket file doesn't exist, it raises ArgumentError at once, whatever the timeout.
           If the constructor raises, including on KeyboardInterrupt or SystemExit while it waits, it closes the
           source first; a client that was passed in stays open.

           If the Workload API returns an unretryable error, or the thread that applies updates ends because of
           an exception, the source closes itself, with the same effect as close().


        Args:
            workload_api_client: A WorkloadApiClient that will be used to fetch the X.509 materials from the Workload API.
                                 If not provided, a default client will be created and owned by this source; the source
                                 will close it when the source is closed. If a client is provided, the caller retains
                                 ownership and is responsible for closing it; the source will not close a client it
                                 does not own.

            socket_path: Address of the Workload API with its scheme, for example unix:///tmp/spire-agent/public/api.sock.
                         Used if workload_api_client is not provided. If neither is given, the
                         SPIFFE_ENDPOINT_SOCKET environment variable must be set.

            timeout_in_seconds: Time to wait for the first update of the Workload API. Without it, the constructor
                                waits indefinitely.

            svid_picker: Function to choose the X.509 SVID from the list returned by the Workload API,
                    for example by `X509Svid.hint`. If it is not set, the default SVID is picked.
                    The picker is called on every Workload API update, not only during initialization.
                    If it raises at any time, including SystemExit or another exception outside Exception,
                    the X509Source fails closed: it is closed permanently and does not recover when a later
                    update would match again, so any TLS context built on it (for example with spiffe-tls)
                    stops working until a new source is created.

        Returns:
            X509Source: New X509Source object, initialized with the X509Context fetched from the Workload API.

        Raises:
            ArgumentError: If the address is invalid, its socket file doesn't exist, or neither socket_path nor
                           SPIFFE_ENDPOINT_SOCKET is set.

            X509SourceError: If timeout_in_seconds passes before the first update, the Workload API returns an
                             unretryable error, svid_picker raises, or the source can't start receiving
                             updates, for example because no thread can start.
        """
        self._initialization_event = threading.Event()
        self._error: Optional[Exception] = None
        self._closed = False
        self._lock = threading.Lock()
        # A tuple that subscribe and unsubscribe replace under _subscribers_lock.
        self._subscribers: Tuple[Callable[[], None], ...] = ()
        self._subscribers_lock = threading.Lock()

        # Track ownership: if we create the client, we own it
        self._owns_client = workload_api_client is None
        self._owned_client_closed = False
        self._workload_api_client = workload_api_client or WorkloadApiClient(socket_path)
        self._picker = svid_picker
        self._client_cancel_handler: Optional[StreamCancelHandler] = None
        self._stream_cancelled = False

        try:
            # Start the watcher in a separate thread
            try:
                threading.Thread(target=self._start_watcher, daemon=True).start()
            except Exception as err:
                self._on_error(err)

            # Wait for the first update or an error
            initialized = self._initialization_event.wait(timeout=timeout_in_seconds)

            if not initialized:
                self.close()
                raise X509SourceError(
                    "Failed to initialize X509Source: Timeout waiting for the first update."
                )

            if self._error is not None:
                self.close()
                raise X509SourceError(
                    f"Failed to create X509Source: {error_text(self._error)}"
                ) from self._error
        except BaseException:
            # The caller gets no source to close, so release what this one started even when
            # KeyboardInterrupt or SystemExit stops the constructor.
            self._release()
            raise

    @property
    def svid(self) -> X509Svid:
        """Deprecated: use get_x509_context().default_svid. Returns the X509-SVID that the source holds, not a copy.

        Emits a DeprecationWarning.

        Raises:
            X509SourceError: In case this X509Source is closed or has an error.
        """
        warnings.warn(
            (
                'X509Source.svid is deprecated; '
                'use X509Source.get_x509_context().default_svid instead.'
            ),
            DeprecationWarning,
            stacklevel=2,
        )
        with self._lock:
            if self._error is not None:
                raise X509SourceError(
                    f'Cannot get X.509 SVID: source has error: {self._error}'
                )
            if self._closed:
                raise X509SourceError('Cannot get X.509 SVID: source is closed')
            return self._x509_svid

    def get_x509_context(self) -> X509Context:
        """Returns an X509Context whose SVID and bundles come from the same Workload API update.

        The X509Context and its X509BundleSet are new objects, but the X509Svid and X509Bundle objects in
        them are the source's own. Don't mutate them; see the class documentation.

        Raises:
            X509SourceError: In case this X509Source is closed or has an error.
        """
        with self._lock:
            if self._error is not None:
                raise X509SourceError(
                    f'Cannot get X.509 context: source has error: {self._error}'
                )
            if self._closed:
                raise X509SourceError('Cannot get X.509 context: source is closed')

            bundle_set = X509BundleSet.of(list(self._x509_bundle_set.bundles))
            return X509Context(
                x509_svids=[self._x509_svid],
                x509_bundle_set=bundle_set,
            )

    @property
    def bundles(self) -> FrozenSet[X509Bundle]:
        """Deprecated: use get_x509_context().x509_bundle_set.bundles. Returns the set of all X509Bundles.

        Emits a DeprecationWarning.

        The set is new on every call, but the X509Bundle objects in it are the source's own. See
        the class documentation for what that means for changing them.

        Raises:
            X509SourceError: In case this X509Source is closed or has an error.
        """
        warnings.warn(
            (
                'X509Source.bundles is deprecated; '
                'use X509Source.get_x509_context().x509_bundle_set.bundles instead.'
            ),
            DeprecationWarning,
            stacklevel=2,
        )
        with self._lock:
            if self._error is not None:
                raise X509SourceError(
                    f'Cannot get X.509 Bundles: source has error: {self._error}'
                )
            if self._closed:
                raise X509SourceError('Cannot get X.509 Bundles: source is closed')
            return frozenset(self._x509_bundle_set.bundles)

    def get_bundle_for_trust_domain(self, trust_domain: TrustDomain) -> Optional[X509Bundle]:
        """Returns the X.509 bundle for the given trust domain, or None if the source has none.

        The bundle is the source's own, not a copy. See the class documentation for what that means for changing it.

        Raises:
            X509SourceError: In case this X509Source is closed or has an error.
        """
        with self._lock:
            if self._error is not None:
                raise X509SourceError(
                    f'Cannot get X.509 Bundle: source has error: {self._error}'
                )
            if self._closed:
                raise X509SourceError('Cannot get X.509 Bundle: source is closed')
            return self._x509_bundle_set.get_bundle_for_trust_domain(trust_domain)

    def close(self) -> None:
        """Closes this X509Source and its stream, and its client if the source created it.

        A client passed to the constructor stays open, and the caller is responsible for closing it.
        After close, svid, get_x509_context, bundles and get_bundle_for_trust_domain raise X509SourceError.

        close() requests cancellation of the Workload API stream without waiting for the watcher
        thread to terminate.

        A closed source stores no further update. An update already being applied when the source
        closes may still run its svid_picker, whose result or error is discarded, or finish calling
        subscribers, which see is_closed() return True, after close() returns.

        IMPORTANT: client code must call this method when the X509Source is not needed anymore, as the
        source keeps its Workload API stream open until then.
        """
        self._release()
        _logger.info("Closing X.509 Source")

    def _release(self) -> None:
        """Closes the source, cancels its stream and closes the client if it owns it."""
        with self._lock:
            self._closed = True

        self._finish_closing()

    def _finish_closing(self) -> None:
        """Releases what a closed source holds and wakes a waiting constructor.

        Each step runs even if an earlier one raises.
        """
        try:
            self._cancel_stream()
        finally:
            try:
                self._close_owned_client()
            finally:
                # A closed source discards updates, so no update will wake it.
                self._initialization_event.set()

    def _cancel_stream(self) -> None:
        cancel_handler: Optional[StreamCancelHandler]
        with self._lock:
            if self._stream_cancelled:
                return
            self._stream_cancelled = True
            cancel_handler = self._client_cancel_handler

        try:
            if cancel_handler:
                cancel_handler.cancel()
        except Exception as err:
            _logger.exception(
                'Exception canceling the Workload API client connection: %s', err
            )

    def _close_owned_client(self) -> None:
        with self._lock:
            if not self._owns_client or self._owned_client_closed:
                return
            self._owned_client_closed = True

        try:
            self._workload_api_client.close()
        except Exception as err:
            _logger.exception('Exception closing owned Workload API client: %s', err)

    def _set_client_cancel_handler(self, cancel_handler: StreamCancelHandler) -> None:
        with self._lock:
            self._client_cancel_handler = cancel_handler
            should_cancel = self._closed or self._stream_cancelled
            if should_cancel:
                # Claimed here, so that _cancel_stream doesn't cancel it again.
                self._stream_cancelled = True

        if should_cancel:
            try:
                cancel_handler.cancel()
            except Exception as err:
                _logger.exception(
                    'Exception canceling the Workload API client connection: %s', err
                )

    def is_closed(self) -> bool:
        """Returns whether the source is closed, by close() or after an error that ended its updates.

        See close() for how a closed source behaves.
        """
        with self._lock:
            return self._closed

    def subscribe_for_updates(self, callback: Callable[[], None]) -> None:
        """
        Allows clients to register a callback function for updates on the source.

        The callback runs without internal locks held, so it may call close(),
        subscribe_for_updates and unsubscribe_for_updates. Subscribing to a closed source
        succeeds, but the callback is never called.

        An Exception from the callback is logged, and the source keeps updating. Any other exception, such as
        SystemExit or asyncio.CancelledError, ends the thread that applies updates, so the source closes
        permanently.

        Args:
            callback (Callable[[], None]): The callback function to register.
        """
        with self._subscribers_lock:
            self._subscribers = (*self._subscribers, callback)

    def unsubscribe_for_updates(self, callback: Callable[[], None]) -> None:
        """
        Allows clients to unregister a previously registered callback function.

        It also works on a closed source. An update already being applied may still call the
        callback after this returns.

        Args:
            callback (Callable[[], None]): The callback function to unregister.
        """
        with self._subscribers_lock:
            subscribers = list(self._subscribers)
            try:
                subscribers.remove(callback)
            except ValueError:
                return
            self._subscribers = tuple(subscribers)

    def _start_watcher(self) -> None:
        try:
            cancel_handler = self._workload_api_client.stream_x509_contexts(
                # The client's public signature says None; only its watch loop reads the result.
                cast(Callable[[X509Context], None], self._on_update),
                self._on_error,
            )
        except Exception as err:
            # No watch started, so nothing else reports it to the constructor.
            self._on_error(err)
            return
        except BaseException as err:
            # Whatever reporting raises must not replace err.
            with suppress(BaseException):
                self._on_error(WorkloadApiError(error_text(err, repr)))
            raise
        self._set_client_cancel_handler(cancel_handler)

    def _on_update(self, x509_context: X509Context) -> object:
        self._set_context(x509_context)
        return SOURCE_CLOSED if self.is_closed() else None

    def _set_context(self, x509_context: X509Context) -> None:
        # Don't start the picker for an update that arrives after closure.
        if self.is_closed():
            return

        try:
            svid = (
                self._picker(x509_context.x509_svids)
                if self._picker
                else x509_context.default_svid
            )
        except Exception as err:
            wrapped_err = Exception(f"Failed to pick X509 SVID: {error_text(err)}")
            self._on_error(wrapped_err)
            return

        # One critical section: the update is stored and dispatched, or the source has
        # closed and it is discarded.
        with self._lock:
            if self._closed:
                return
            # Hold what this update replaces until the lock is released: dropping the last
            # reference can run a finalizer, which may read this source.
            # Unset before the first update, so read __dict__: a missing attribute would call
            # a subclass's __getattr__ with the lock held.
            replaced_svid = self.__dict__.get('_x509_svid')
            replaced_bundle_set = self.__dict__.get('_x509_bundle_set')
            self._x509_svid = svid
            self._x509_bundle_set = x509_context.x509_bundle_set
            # Read without _subscribers_lock: the tuple never changes, and unsubscribe holds
            # that lock while it runs __eq__, which may be waiting for _lock.
            subscribers = self._subscribers
        del replaced_svid, replaced_bundle_set

        # Signal that the X509Source has been successfully initialized
        self._initialization_event.set()

        self._notify_subscribers(subscribers)
        _logger.debug('X.509 Source: setting new update')

    def _notify_subscribers(self, subscribers: Tuple[Callable[[], None], ...]) -> None:
        for callback in subscribers:
            try:
                callback()
            except Exception as err:
                # Anything else, such as SystemExit, ends the watch, which closes the source.
                _logger.exception('An error occurred while notifying a subscriber: %s', err)

    def _on_error(self, error: Exception) -> None:
        # The first closure wins: a later error doesn't change what the getters report.
        with self._lock:
            already_closed = self._closed
            if not already_closed:
                self._error = error
                self._closed = True
        # Log last: logging runs caller code.
        self._finish_closing()
        if already_closed:
            _logger.warning('X509 Source: ignoring an error after closure: %s', error)
        else:
            self._log_error(error)

    @staticmethod
    def _log_error(err: Exception) -> None:
        _logger.error('X509 Source Error: %s', err)

    def __enter__(self) -> 'X509Source':
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.close()
