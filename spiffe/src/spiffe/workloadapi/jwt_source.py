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
from typing import Optional, Set, Callable, List, FrozenSet, Tuple, cast

from spiffe.spiffe_id.spiffe_id import SpiffeId
from spiffe._logging import ContainedLogger, error_text
from spiffe.bundle.jwt_bundle.jwt_bundle import JwtBundle
from spiffe.bundle.jwt_bundle.jwt_bundle_set import JwtBundleSet
from spiffe.spiffe_id.spiffe_id import TrustDomain
from spiffe.svid.jwt_svid import JwtSvid
from spiffe.workloadapi.workload_api_client import (
    SOURCE_CLOSED,
    StreamCancelHandler,
    WorkloadApiClient,
)
from spiffe.workloadapi.errors import JwtSourceError, WorkloadApiError
from spiffe.errors import ArgumentError

"""
This module defines the default source implementation for JWT Bundles and SVIDs.
"""

_logger = ContainedLogger(__name__)

__all__ = ['JwtSource']


class JwtSource:
    """
    JWTSource acts as a source for JWT-SVIDs and JWT bundles, automatically maintained through
    updates from the Workload API.

    A source inherited after a fork stops receiving updates. Its methods, including is_closed() and close(),
    can block indefinitely. Create a new source in each worker.
    """

    def __init__(
        self,
        workload_api_client: Optional[WorkloadApiClient] = None,
        socket_path: Optional[str] = None,
        timeout_in_seconds: Optional[float] = None,
    ) -> None:
        """Creates a new JwtSource.

           It blocks until the initial update has been received from the Workload API or until timeout_in_seconds is reached.
           It keeps trying while the agent doesn't answer or the workload isn't registered. If it creates its own
           client and the socket file doesn't exist, it raises ArgumentError at once, whatever the timeout.
           If the constructor raises, including on KeyboardInterrupt or SystemExit while it waits, it closes the
           source first; a client that was passed in stays open.
           If the Workload API returns an unretryable error, or the thread that applies updates ends because of
           an exception, the source closes itself, with the same effect as close().

        Args:
            workload_api_client: A WorkloadApiClient object that will be used to fetch the JWT materials from the Workload API.
                                 If not provided, a default client will be created and owned by this source; the source
                                 will close it when the source is closed. If a client is provided, the caller retains
                                 ownership and is responsible for closing it; the source will not close a client it
                                 does not own.
            socket_path: Address of the Workload API with its scheme, for example unix:///tmp/spire-agent/public/api.sock.
                         Used if workload_api_client is not provided. If neither is given, the
                         SPIFFE_ENDPOINT_SOCKET environment variable must be set.
            timeout_in_seconds: Time to wait for the first update of the Workload API. Without it, the constructor
                                waits indefinitely.

        Returns:
            JwtSource: New JwtSource object, initialized with the JwtBundleSet fetched from the Workload API.

        Raises:
            ArgumentError: If the address is invalid, its socket file doesn't exist, or neither socket_path nor
                           SPIFFE_ENDPOINT_SOCKET is set.
            JwtSourceError: If timeout_in_seconds passes before the first update, the Workload API returns an
                            unretryable error, or the source can't start receiving updates, for example because no
                            thread can start.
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
        self._workload_api_client = (
            workload_api_client if workload_api_client else WorkloadApiClient(socket_path)
        )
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
                raise JwtSourceError(
                    "Failed to initialize JwtSource: Timeout waiting for the first update."
                )

            if self._error is not None:
                self.close()
                raise JwtSourceError(
                    f"Failed to create JwtSource: {error_text(self._error)}"
                ) from self._error
        except BaseException:
            # The caller gets no source to close, so release what this one started even when
            # KeyboardInterrupt or SystemExit stops the constructor.
            self._release()
            raise

    @property
    def bundles(self) -> FrozenSet[JwtBundle]:
        """Returns the set of all JwtBundles.

        The set is new on every call, but the JwtBundle objects in it are the source's own, not copies.
        JwtBundle has no public method that changes it.
        """
        with self._lock:
            if self._error is not None:
                raise JwtSourceError(
                    f'Cannot get Jwt Bundles: source has error: {self._error}'
                )
            if self._closed:
                raise JwtSourceError('Cannot get Jwt Bundles: source is closed')
            return frozenset(self._jwt_bundle_set.bundles)

    def fetch_svid(
        self,
        audience: Set[str],
        subject: Optional[SpiffeId] = None,
        timeout: Optional[float] = None,
    ) -> JwtSvid:
        """Fetches a JWT-SVID from the source.

        Each call fetches a new JWT-SVID from the Workload API through the source's client.

        On a closed source, including one that closed itself after an unretryable Workload API
        error, the behavior depends on who owns the client. If the source created its client, the
        client is closed and this raises FetchJwtSvidError. If the caller supplied the client, the
        call still goes through it and emits a FutureWarning: this is deprecated, and in the next
        breaking release it will raise as well.

        Args:
            audience: Set of audiences for the JWT SVID.
            subject: SPIFFE ID subject for the JWT.
            timeout: Deadline in seconds for the Workload API call. Overrides the client default.

        Raises:
            ArgumentError: In case audiences is empty.
            FetchJwtSvidError: In case there is an error in fetching the JWT-SVID from the Workload API.
        """
        if not audience:
            raise ArgumentError('Audience cannot be empty')
        self._warn_if_closed_with_supplied_client('fetch_svid')

        jwt_svid = self._workload_api_client.fetch_jwt_svid(audience, subject, timeout=timeout)
        return jwt_svid

    def fetch_svids(
        self,
        audiences: Set[str],
        subject: Optional[SpiffeId] = None,
        timeout: Optional[float] = None,
    ) -> List[JwtSvid]:
        """Fetches all JWT-SVIDs from the source.

        Each call fetches new JWT-SVIDs from the Workload API through the source's client.

        On a closed source, including one that closed itself after an unretryable Workload API
        error, the behavior depends on who owns the client. If the source created its client, the
        client is closed and this raises FetchJwtSvidError. If the caller supplied the client, the
        call still goes through it and emits a FutureWarning: this is deprecated, and in the next
        breaking release it will raise as well.

        Args:
            audiences: Set of audiences for the JWT SVID.
            subject: SPIFFE ID subject for the JWT.
            timeout: Deadline in seconds for the Workload API call. Overrides the client default.

        Raises:
            ArgumentError: In case audiences is empty.
            FetchJwtSvidError: In case there is an error in fetching the JWT-SVID from the Workload API.
        """
        if not audiences:
            raise ArgumentError('Audience cannot be empty')
        self._warn_if_closed_with_supplied_client('fetch_svids')

        jwt_svid = self._workload_api_client.fetch_jwt_svids(
            audiences, subject, timeout=timeout
        )
        return jwt_svid

    def _warn_if_closed_with_supplied_client(self, method: str) -> None:
        # Read the state under the lock, but warn and call the client outside it: a warning filter
        # or handler runs caller code, and the fetch may block on the Workload API.
        with self._lock:
            if not self._closed or self._owns_client:
                return
            error = self._error

        state = f'source has error: {error}' if error is not None else 'source is closed'
        warnings.warn(
            f'Calling JwtSource.{method} on a closed JwtSource ({state}) is deprecated. '
            'It still fetches through the caller-supplied WorkloadApiClient, but will raise in '
            'the next breaking release, as it already does when the source owns its client. '
            'Fetch while the source is open, or call the WorkloadApiClient directly.',
            FutureWarning,
            stacklevel=3,
        )

    def get_bundle_for_trust_domain(self, trust_domain: TrustDomain) -> Optional[JwtBundle]:
        """Returns the JWT bundle for the given trust domain, or None if the source has none.

        The source holds the bundles in the last Workload API update: that of the workload's trust domain and
        those of the trust domains it is federated with. Reading one doesn't call the Workload API. While the
        Workload API is unreachable, the source keeps the last bundles.

        The bundle is the source's own, not a copy. JwtBundle has no public method that changes it.

        Args:
            trust_domain: The trust domain of the bundle. To validate a token, use that of the SPIFFE ID you accept.

        Returns:
            The JwtBundle, or None if the last update had no bundle for the trust domain.

        Raises:
            JwtSourceError: If the source is closed, by close() or after an error that ended its updates.
        """
        with self._lock:
            if self._error is not None:
                raise JwtSourceError(f'Cannot get JWT Bundle: source has error: {self._error}')
            if self._closed:
                raise JwtSourceError('Cannot get JWT Bundle: source is closed')
            return self._jwt_bundle_set.get_bundle_for_trust_domain(trust_domain)

    def close(self) -> None:
        """Closes this JwtSource and its stream, and its client if the source created it.

        A client passed to the constructor stays open, and the caller is responsible for closing it.
        After close, bundles and get_bundle_for_trust_domain raise JwtSourceError. What fetch_svid and
        fetch_svids do depends on who owns the client; see their docstrings.

        IMPORTANT: client code must call this method when the JwtSource is not needed anymore, as the
        source keeps its Workload API stream open until then.

        close() requests cancellation of the Workload API stream without waiting for the watcher
        thread to terminate.

        A closed source stores no further update. An update already stored when the source closes
        may still finish calling subscribers, which see is_closed() return True, after close()
        returns.
        """
        self._release()
        _logger.info("Closing JWT Source")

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
                'JWT Source: Exception canceling the Workload API client connection: %s', err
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
                    'JWT Source: Exception canceling the Workload API client connection: %s',
                    err,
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
            cancel_handler = self._workload_api_client.stream_jwt_bundles(
                # The client's public signature says None; only its watch loop reads the result.
                cast(Callable[[JwtBundleSet], None], self._on_update),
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

    def _on_update(self, jwt_bundle_set: JwtBundleSet) -> object:
        self._set_jwt_bundle_set(jwt_bundle_set)
        return SOURCE_CLOSED if self.is_closed() else None

    def _set_jwt_bundle_set(self, jwt_bundle_set: JwtBundleSet) -> None:
        # One critical section: the update is stored and dispatched, or the source has
        # closed and it is discarded.
        with self._lock:
            if self._closed:
                return
            # Hold what this update replaces until the lock is released: dropping the last
            # reference can run a finalizer, which may read this source.
            # Unset before the first update, so read __dict__: a missing attribute would call
            # a subclass's __getattr__ with the lock held.
            replaced_bundle_set = self.__dict__.get('_jwt_bundle_set')
            self._jwt_bundle_set = jwt_bundle_set
            # Read without _subscribers_lock: the tuple never changes, and unsubscribe holds
            # that lock while it runs __eq__, which may be waiting for _lock.
            subscribers = self._subscribers
        del replaced_bundle_set

        # Signal that the JwtSource has been successfully initialized
        self._initialization_event.set()
        self._notify_subscribers(subscribers)
        _logger.debug('JWT Source: setting new bundle update')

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
            _logger.warning('JWT Source: ignoring an error after closure: %s', error)
        else:
            self._log_error(error)

    @staticmethod
    def _log_error(err: Exception) -> None:
        _logger.error('JWT Source Error: %s', err)

    def __enter__(self) -> 'JwtSource':
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.close()
