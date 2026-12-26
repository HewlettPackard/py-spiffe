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

from __future__ import annotations

from fractions import Fraction
import math
import os
import threading
from contextlib import suppress
from typing import (
    Optional,
    List,
    Mapping,
    Callable,
    Dict,
    Set,
    Iterable,
    Iterator,
    Protocol,
    Tuple,
    TypeVar,
)

import grpc
from grpc import StatusCode

from spiffe._logging import ContainedLogger, error_text
from spiffe.bundle.jwt_bundle.jwt_bundle import JwtBundle
from spiffe.bundle.jwt_bundle.jwt_bundle_set import JwtBundleSet
from spiffe.bundle.x509_bundle.x509_bundle import X509Bundle
from spiffe.bundle.x509_bundle.x509_bundle_set import X509BundleSet
from spiffe.config import ConfigSetter
from spiffe.errors import ArgumentError, PySpiffeError
from spiffe._proto import (
    workload_pb2,
)
from spiffe._proto import workload_pb2_grpc
from spiffe.spiffe_id.spiffe_id import SpiffeId
from spiffe.spiffe_id.spiffe_id import TrustDomain
from spiffe.svid.jwt_svid import JwtSvid
from spiffe.svid.x509_svid import X509Svid
from spiffe.workloadapi.errors import (
    FetchX509SvidError,
    FetchX509BundleError,
    FetchJwtSvidError,
    FetchJwtBundleError,
    ValidateJwtSvidError,
    WorkloadApiError,
)
from spiffe.workloadapi.grpc import header_manipulator_client_interceptor
from spiffe.workloadapi.handle_error import handle_error
from spiffe.workloadapi.x509_context import X509Context

"""
This module provides a Workload API client.
"""

WORKLOAD_API_HEADER_KEY = 'workload.spiffe.io'
WORKLOAD_API_HEADER_VALUE = 'true'

_logger = ContainedLogger(__name__)

# GRPC Error Codes that the client will not retry on:
#  - INVALID_ARGUMENT is not retried according to the SPIFFE spec because the request is invalid
#  - CANCELLED is not retried because it occurs when the caller has canceled the operation.
_NON_RETRYABLE_CODES = {grpc.StatusCode.CANCELLED, grpc.StatusCode.INVALID_ARGUMENT}

_STREAM_ENDED_ERROR = 'Workload API stream ended unexpectedly'
# How the log lines name it, where they name the gRPC status of an error.
_STREAM_ENDED_CAUSE = 'ended without an error'

# The errors grpcio raises for a call on a closed channel, from a streaming call and from a
# blocking unary call.
_CLOSED_CHANNEL_ERROR = 'Cannot invoke RPC: Channel closed!'
_CLOSED_CHANNEL_UNARY_ERROR = 'Cannot invoke RPC on closed channel!'

# What the update callback of a source returns once the source has closed, to end its watch. The
# source may not have the handler that cancels the watch yet: it gets it after the watch starts.
SOURCE_CLOSED = object()

__all__ = ['WorkloadApiClient', 'RetryPolicy']

_T = TypeVar("_T")
_T_co = TypeVar("_T_co", covariant=True)
_TRequest = TypeVar("_TRequest")
_TResponse = TypeVar("_TResponse")


class _CancelableIterator(Protocol[_T_co]):
    def __iter__(self) -> Iterator[_T_co]: ...

    def __next__(self) -> _T_co: ...

    def cancel(self) -> bool: ...


_SvidMessage = TypeVar('_SvidMessage', workload_pb2.X509SVID, workload_pb2.JWTSVID)


def _select_first_svid_per_hint(
    svids: Iterable[_SvidMessage],
) -> Iterator[Tuple[_SvidMessage, bool]]:
    """Yields each SVID message paired with whether it is selected.

    Per the SPIFFE Workload API spec, when more than one SVID message has the same hint,
    the first one SHOULD be selected. SVID messages without a hint are always selected.
    """
    seen_hints: Set[str] = set()
    for svid in svids:
        selected = True
        if svid.hint:
            if svid.hint in seen_hints:
                selected = False
                _logger.debug('Ignoring SVID with duplicate hint %r', svid.hint)
            else:
                seen_hints.add(svid.hint)
        yield svid, selected


def _first_svid_per_hint(svids: Iterable[_SvidMessage]) -> List[_SvidMessage]:
    return [svid for svid, selected in _select_first_svid_per_hint(svids) if selected]


class _WorkloadApiStub(Protocol):
    FetchX509SVID: grpc.UnaryStreamMultiCallable[
        workload_pb2.X509SVIDRequest, workload_pb2.X509SVIDResponse
    ]
    FetchX509Bundles: grpc.UnaryStreamMultiCallable[
        workload_pb2.X509BundlesRequest, workload_pb2.X509BundlesResponse
    ]
    FetchJWTSVID: grpc.UnaryUnaryMultiCallable[
        workload_pb2.JWTSVIDRequest, workload_pb2.JWTSVIDResponse
    ]
    FetchJWTBundles: grpc.UnaryStreamMultiCallable[
        workload_pb2.JWTBundlesRequest, workload_pb2.JWTBundlesResponse
    ]
    ValidateJWTSVID: grpc.UnaryUnaryMultiCallable[
        workload_pb2.ValidateJWTSVIDRequest, workload_pb2.ValidateJWTSVIDResponse
    ]


# The smallest positive float is 2 ** -1074 and the largest finite one is below 2 ** 1024, so
# base * 2 ** 2100 exceeds any finite cap for every positive float base. The limit is 2200 to
# leave room for the rounding of the float logarithm used to compare against it.
_BACKOFF_EXPONENT_LIMIT_BITS = 2200

# Largest rational power computed exactly, in bits of numerator plus denominator.
_EXACT_POWER_LIMIT_BITS = 1 << 16


def _scaled_backoff(base: float, factor: float, attempt: int) -> float:
    """Returns base * factor ** attempt when the plain float computation overflows.

    The power can exceed the float range while the scaled delay, with a tiny base, does not.
    The product is computed exactly as a rational and rounded once. A factor so close to 1 that
    the exact power would be too large only gets there after billions of attempts; it falls
    back to logarithms, which are accurate to about 1e-6 there.
    """
    if not base > 0:
        return 0.0
    ratio = Fraction(factor)
    if attempt * (ratio.numerator.bit_length() + ratio.denominator.bit_length()) > (
        _EXACT_POWER_LIMIT_BITS
    ):
        try:
            return math.exp(math.log(base) + attempt * math.log(factor))
        except OverflowError:
            return math.inf
    try:
        return float(Fraction(base) * ratio**attempt)
    except OverflowError:
        return math.inf


class RetryPolicy:
    """Defines the retry policy using an exponential backoff strategy."""

    UNLIMITED_RETRIES = 0  # Signifies unlimited retries

    def __init__(
        self,
        max_retries: int = UNLIMITED_RETRIES,
        base_backoff_in_seconds: float = 0.1,
        backoff_factor: int = 2,
        max_backoff: float = 5,
    ) -> None:
        self.max_retries = max_retries
        self.base_backoff = base_backoff_in_seconds
        self.backoff_factor = backoff_factor
        self.max_backoff = max_backoff


class RetryHandler:
    def __init__(self, retry_policy: Optional[RetryPolicy] = None) -> None:
        self.retry_policy: RetryPolicy = (
            retry_policy if retry_policy is not None else RetryPolicy()
        )
        self.attempt: int = 0

    def should_retry(self, error_code: StatusCode) -> bool:
        """Determines whether the operation should be retried based on the error code and attempt count."""
        if error_code in _NON_RETRYABLE_CODES:
            return False
        return self.can_retry()

    def can_retry(self) -> bool:
        """Determines whether the retry limit allows another attempt."""
        # Allow unlimited retries when max_retries is set to UNLIMITED_RETRIES (0)
        if (
            self.retry_policy.max_retries != RetryPolicy.UNLIMITED_RETRIES
            and self.attempt >= self.retry_policy.max_retries
        ):
            return False
        return True

    def get_backoff(self) -> float:
        """Calculates the backoff time for the current attempt, then increments the attempt counter."""
        policy = self.retry_policy
        base, factor, cap = policy.base_backoff, policy.backoff_factor, policy.max_backoff
        attempt = self.attempt
        if factor > 1 and attempt * math.log2(factor) > _BACKOFF_EXPONENT_LIMIT_BITS:
            # factor ** attempt is certainly above 2 ** 2100, so any positive base reaches the
            # cap. Skip the power: its size grows with the attempt. The logarithm is only a
            # pre-bound, and the margin over 2100 absorbs its rounding.
            backoff_time = cap if base > 0 else min(base, cap)
        else:
            try:
                scaled = base * factor**attempt
            except OverflowError:
                scaled = _scaled_backoff(base, factor, attempt)
            backoff_time = min(scaled, cap)
        self.attempt += 1
        return backoff_time

    def reset(self) -> None:
        """Resets the attempt counter to zero."""
        self.attempt = 0


class StreamCancelHandler:
    def __init__(self) -> None:
        self.response_iterator: Optional[_CancelableIterator[object]] = None
        self._cancel_event = threading.Event()
        self._lock = threading.Lock()

    def set_iterator(self, iterator: _CancelableIterator[object]) -> None:
        with self._lock:
            self.response_iterator = iterator
            # If already cancelled, cancel the iterator immediately to avoid race
            if self._cancel_event.is_set():
                try:
                    iterator.cancel()
                except Exception:
                    pass

    def cancel(self) -> None:
        self._cancel_event.set()
        with self._lock:
            if self.response_iterator:
                try:
                    self.response_iterator.cancel()
                except Exception:
                    pass

    def is_cancelled(self) -> bool:
        return self._cancel_event.is_set()

    def wait_cancelled(self, timeout: float) -> bool:
        """Waits until the handler is cancelled or timeout is reached."""
        return self._cancel_event.wait(timeout)


class _WatchLog:
    """Logs the outages and the end of one watch.

    An outage starts when the stream fails or ends, and lasts until a response is accepted. Only the
    first failure of each cause is a warning, because an outage can bring any number of retries.
    """

    def __init__(self, watched: str) -> None:
        self._watched = watched
        # The causes logged since the last accepted response.
        self._causes: Set[str] = set()
        self._ended = False

    def stream_lost(self, cause: str) -> None:
        if cause in self._causes:
            _logger.debug('Workload API stream of %s lost again: %s', self._watched, cause)
            return
        self._causes.add(cause)
        _logger.warning(
            'Workload API stream of %s lost: %s. Repeats of this cause are logged at DEBUG',
            self._watched,
            cause,
        )

    def response_accepted(self) -> None:
        if self._causes:
            self._causes.clear()
            _logger.info('Workload API stream of %s recovered', self._watched)

    def watch_ended(self, cause: str) -> None:
        if self._ended:
            return
        self._ended = True
        _logger.error(
            'Workload API watch of %s has ended, no further updates will arrive: %s',
            self._watched,
            cause,
        )


class WorkloadApiClient:
    """A SPIFFE Workload API Client."""

    def __init__(
        self,
        socket_path: Optional[str] = None,
        default_timeout: Optional[float] = None,
    ) -> None:
        """
        Creates a new Workload API Client.

        This client interfaces with the Workload API using a Unix Domain Socket (UDS). If `socket_path` is not explicitly provided,
        the client uses the address in the `SPIFFE_ENDPOINT_SOCKET` environment variable.

        Parameters:
            socket_path (Optional[str]): Address of the Workload API with its scheme, for example
                                        `unix:///tmp/spire-agent/public/api.sock`. If omitted, the client takes it
                                        from the `SPIFFE_ENDPOINT_SOCKET` environment variable.
            default_timeout (Optional[float]): Default deadline, in seconds, applied to every blocking
                                        Workload API call (the one-shot fetch and validate methods). Each
                                        call may override it with its own `timeout` argument. When `None`
                                        (the default), calls block without a deadline, preserving the
                                        previous behavior. This deadline does not apply to the long-lived
                                        streaming methods (`stream_x509_contexts`, `stream_jwt_bundles`).

        Raises:
            ArgumentError: If the address is invalid, its socket file doesn't exist, or neither `socket_path` nor
                           `SPIFFE_ENDPOINT_SOCKET` is set.
        """
        self._default_timeout = default_timeout
        try:
            self._config = ConfigSetter(spiffe_endpoint_socket=socket_path).get_config()
            self._check_spiffe_socket_exists(self._config.spiffe_endpoint_socket)
        except ArgumentError as e:
            raise ArgumentError('Invalid WorkloadApiClient configuration: {}'.format(str(e)))

        self._closed = False
        self._lock = threading.Lock()
        self._channel = self._get_spiffe_grpc_channel()
        self._spiffe_workload_api_stub: _WorkloadApiStub = (
            # grpc doesn't generate types, see https://github.com/grpc/grpc/pull/37877.
            workload_pb2_grpc.SpiffeWorkloadAPIStub(self._channel)  # type: ignore[no-untyped-call]
        )

    def _resolve_timeout(self, timeout: Optional[float]) -> Optional[float]:
        """Returns the per-call timeout when provided, otherwise the client default."""
        return timeout if timeout is not None else self._default_timeout

    @handle_error(error_cls=FetchX509SvidError)
    def fetch_x509_svid(self, timeout: Optional[float] = None) -> X509Svid:
        """Fetches the default X509-SVID, i.e. the first in the list returned by the Workload API.

        Args:
            timeout: Deadline in seconds for this call. Overrides the client default.

        Returns:
            X509Svid: Instance of X509Svid object.

        Raises:
            FetchX509SvidError: When there is an error fetching the X.509 SVID from the Workload API, or when the
                                response payload cannot be processed to be converted to a X509Svid object.
        """
        response = self._call_fetch_x509_svid(self._resolve_timeout(timeout))

        svid = response.svids[0]

        return self._create_x509_svid(svid)

    @handle_error(error_cls=FetchX509SvidError)
    def fetch_x509_svids(self, timeout: Optional[float] = None) -> List[X509Svid]:
        """Fetches all X509-SVIDs.

        If more than one SVID has the same non-empty hint, only the first one is returned.

        Args:
            timeout: Deadline in seconds for this call. Overrides the client default.

        Returns:
            X509Svid: List of of X509Svid object.

        Raises:
            FetchX509SvidError: When there is an error fetching the X.509 SVID from the Workload API, or when the
                                response payload cannot be processed to be converted to a X509Svid object.
        """
        response = self._call_fetch_x509_svid(self._resolve_timeout(timeout))

        result = []
        for svid in _first_svid_per_hint(response.svids):
            result.append(self._create_x509_svid(svid))

        return result

    @handle_error(error_cls=FetchX509SvidError)
    def fetch_x509_context(self, timeout: Optional[float] = None) -> X509Context:
        """Fetches an X.509 context (X.509 SVIDs and X.509 Bundles keyed by TrustDomain).

        If more than one SVID has the same non-empty hint, only the first one is included in the
        context. The trust bundles of all SVIDs, including ignored duplicates, are added to the
        bundle set.

        Args:
            timeout: Deadline in seconds for this call. Overrides the client default.

        Returns:
            X509Context: An object containing a List of X509Svids and a X509BundleSet.

        Raises:
            FetchX509SvidError: When there is an error fetching the X.509 SVID from the Workload API, or when the
                                response payload cannot be processed to be converted to a X509Svid object.

            FetchX509BundleError: When there is an error fetching the X.509 Bundles from the Workload API, or when the
                                  response payload cannot be processed to be converted to a X509Bundle objects.
        """
        response = self._call_fetch_x509_svid(self._resolve_timeout(timeout))
        return self._process_x509_context(response)

    @handle_error(error_cls=FetchX509BundleError)
    def fetch_x509_bundles(self, timeout: Optional[float] = None) -> X509BundleSet:
        """Fetches X.509 bundles, keyed by trust domain.

        Args:
            timeout: Deadline in seconds for this call. Overrides the client default.

        Returns:
            X509BundleSet: Set of X509Bundle objects.

        Raises:
            FetchX509BundleError: When there is an error fetching the X.509 Bundles from the Workload API, or when the
                                  response payload cannot be processed to be converted to a X509Bundle objects.
        """
        response = self._call_fetch_x509_bundles(self._resolve_timeout(timeout))
        return self._create_x509_bundle_set(response.bundles)

    @handle_error(error_cls=FetchJwtSvidError)
    def fetch_jwt_svid(
        self,
        audience: Set[str],
        subject: Optional[SpiffeId] = None,
        timeout: Optional[float] = None,
    ) -> JwtSvid:
        """Fetches a SPIFFE JWT-SVID.

        Args:
            audience: Set of audiences for the JWT SVID.
            subject: SPIFFE ID subject for the JWT.
            timeout: Deadline in seconds for this call. Overrides the client default.

        Returns:
            JwtSvid: Instance of JwtSvid object.
        Raises:
            ArgumentError: In case audience is empty.
            FetchJwtSvidError: In case there is an error in fetching the JWT-SVID from the Workload API.
        """
        if not audience:
            raise ArgumentError('Parameter audiences cannot be empty')

        subject_str = str(subject) if subject is not None else ''
        response = self._call_unary(
            self._spiffe_workload_api_stub.FetchJWTSVID,
            workload_pb2.JWTSVIDRequest(
                audience=audience,
                spiffe_id=subject_str,
            ),
            self._resolve_timeout(timeout),
        )

        if len(response.svids) == 0:
            raise FetchJwtSvidError('JWT SVID response is empty')

        svid_message = response.svids[0]
        return JwtSvid.parse_insecure(svid_message.svid, audience, hint=svid_message.hint)

    @handle_error(error_cls=FetchJwtSvidError)
    def fetch_jwt_svids(
        self,
        audience: Set[str],
        subject: Optional[SpiffeId] = None,
        timeout: Optional[float] = None,
    ) -> List[JwtSvid]:
        """Fetches all SPIFFE JWT-SVIDs.

        If more than one SVID has the same non-empty hint, only the first one is returned.

        Args:
            audience: Set of audiences for the JWT SVID.
            subject: SPIFFE ID subject for the JWT.
            timeout: Deadline in seconds for this call. Overrides the client default.

        Raises:
            ArgumentError: In case audience is empty.
            FetchJwtSvidError: In case there is an error in fetching the JWT-SVID from the Workload API.
        """
        if not audience:
            raise ArgumentError('Parameter audiences cannot be empty')

        subject_str = str(subject) if subject is not None else ''
        response = self._call_unary(
            self._spiffe_workload_api_stub.FetchJWTSVID,
            workload_pb2.JWTSVIDRequest(
                audience=audience,
                spiffe_id=subject_str,
            ),
            self._resolve_timeout(timeout),
        )

        if len(response.svids) == 0:
            raise FetchJwtSvidError('JWT SVID response is empty')

        svids = []
        for s in _first_svid_per_hint(response.svids):
            svids.append(JwtSvid.parse_insecure(s.svid, audience, hint=s.hint))

        return svids

    @handle_error(error_cls=FetchJwtBundleError)
    def fetch_jwt_bundles(self, timeout: Optional[float] = None) -> JwtBundleSet:
        """Fetches the JWT bundles for JWT-SVID validation, keyed by trust domain.

        Args:
            timeout: Deadline in seconds for this call. Overrides the client default.

        Returns:
            JwtBundleSet: Set of JwtBundle objects.

        Raises:
            FetchJwtBundleError: In case there is an error in fetching the JWT-Bundle from the Workload API or
                                in case the set of jwt_authorities cannot be parsed from the Workload API Response.
        """
        response = self._call_fetch_jwt_bundles(self._resolve_timeout(timeout))
        jwt_bundles: Dict[TrustDomain, JwtBundle] = self._create_td_jwt_bundle_dict(response)
        return JwtBundleSet(jwt_bundles)

    @handle_error(error_cls=ValidateJwtSvidError)
    def validate_jwt_svid(
        self, token: str, audience: str, timeout: Optional[float] = None
    ) -> JwtSvid:
        """Asks the Workload API to validate a JWT-SVID received from another workload.

        Each call is a request to the Workload API. To validate tokens locally, use JwtSvid.parse_and_validate with
        a bundle from a JwtSource.

        A valid token shows which SPIFFE ID it was issued to, not that this ID is allowed to call you. The caller
        has to compare the spiffe_id of the result with the IDs it accepts.

        Args:
            token: The encoded token.
            audience: The expected audience. The token's 'aud' claim must contain it.
            timeout: Deadline in seconds for this call. Overrides the client default.

        Returns:
            JwtSvid: The validated JWT-SVID.

        Raises:
            ArgumentError: If the token or the audience is empty.
            ValidateJwtSvidError: If the Workload API rejects the token, the call fails, for example because the
                Workload API is unreachable, or the token cannot be parsed. The type doesn't tell these apart.
        """
        if not token:
            raise ArgumentError('Token cannot be empty')
        if not audience:
            raise ArgumentError('Audience cannot be empty')

        self._call_unary(
            self._spiffe_workload_api_stub.ValidateJWTSVID,
            workload_pb2.ValidateJWTSVIDRequest(
                audience=audience,
                svid=token,
            ),
            self._resolve_timeout(timeout),
        )
        return JwtSvid.parse_insecure(token, {audience})

    def stream_x509_contexts(
        self,
        on_success: Callable[[X509Context], None],
        on_error: Callable[[Exception], None],
        retry_connect: bool = True,
        retry_policy: Optional[RetryPolicy] = None,
    ) -> StreamCancelHandler:
        """
        Establishes a streaming gRPC connection to receive continuous updates of X.509 contexts from the Workload API.

        This method asynchronously listens for X.509 context updates, invoking `on_success` with each new context received.
        If an error occurs during streaming or processing, `on_error` is called with the encountered exception.
        An exception outside `Exception` from `on_success`, such as `SystemExit`, is also reported to `on_error` and
        then ends the watcher thread.

        While the watcher remains active, a normal end of the response stream is not treated as permanent completion.
        When `retry_connect` is True, the client reconnects according to `retry_policy` (retry/backoff state resets only
        after a valid update is delivered). When `retry_connect` is False, stream end is fail-closed and `on_error` is
        called. Calling `cancel()` on the returned handler stops the watcher promptly without invoking `on_error` or
        starting another connection.

        Parameters:
            on_success (Callable[[X509Context], None]): Callback for each update received.
            on_error (Callable[[Exception], None]): Callback for streaming, processing, or fail-closed stream-end errors.
            retry_connect (bool, optional): Enables automatic retries on stream end and connection failures.
                Defaults to True.
            retry_policy (Optional[RetryPolicy], optional): Custom retry behavior; uses default if None.

        Returns:
            StreamCancelHandler: A handler that can be used to cancel the streaming operation.

        Usage example:
            cancel_handler = client.stream_x509_contexts(on_success, on_error)
            # To cancel the streaming:
            cancel_handler.cancel()
        """
        cancel_handler = StreamCancelHandler()
        retry_handler = RetryHandler(retry_policy) if retry_connect else None

        def watch_target() -> None:
            self._watch_x509_context_updates(
                cancel_handler, retry_handler, on_success, on_error
            )

        t = threading.Thread(target=watch_target, daemon=True)
        t.start()

        return cancel_handler

    def stream_jwt_bundles(
        self,
        on_success: Callable[[JwtBundleSet], None],
        on_error: Callable[[Exception], None],
        retry_connect: bool = True,
        retry_policy: Optional[RetryPolicy] = None,
    ) -> StreamCancelHandler:
        """
        Establishes a streaming gRPC connection to receive continuous updates of Jwt Bundles from the Workload API.

        This method asynchronously listens for Jwt Bundles updates, invoking `on_success` with each new update received.
        If an error occurs during streaming or processing, `on_error` is called with the encountered exception.
        An exception outside `Exception` from `on_success`, such as `SystemExit`, is also reported to `on_error` and
        then ends the watcher thread.

        While the watcher remains active, a normal end of the response stream is not treated as permanent completion.
        When `retry_connect` is True, the client reconnects according to `retry_policy` (retry/backoff state resets only
        after a valid update is delivered). When `retry_connect` is False, stream end is fail-closed and `on_error` is
        called. Calling `cancel()` on the returned handler stops the watcher promptly without invoking `on_error` or
        starting another connection.

        Parameters:
            on_success (Callable[[JwtBundleSet], None]): Callback for each update received.
            on_error (Callable[[Exception], None]): Callback for streaming, processing, or fail-closed stream-end errors.
            retry_connect (bool, optional): Enables automatic retries on stream end and connection failures.
                Defaults to True.
            retry_policy (Optional[RetryPolicy], optional): Custom retry behavior; uses default if None.

        Returns:
            StreamCancelHandler: A handler that can be used to cancel the streaming operation.

        Usage example:
            cancel_handler = client.stream_jwt_bundles(on_success, on_error)
            # To cancel the streaming:
            cancel_handler.cancel()
        """
        cancel_handler = StreamCancelHandler()
        retry_handler = RetryHandler(retry_policy) if retry_connect else None

        def watch_target() -> None:
            self._watch_jwt_bundles_updates(
                cancel_handler, retry_handler, on_success, on_error
            )

        t = threading.Thread(target=watch_target, daemon=True)
        t.start()

        return cancel_handler

    def get_spiffe_endpoint_socket(self) -> str:
        """Returns the spiffe endpoint socket config for this WorkloadApiClient.

        Returns:
            str: spiffe endpoint socket configuration value.
        """

        return self._config.spiffe_endpoint_socket

    def close(self) -> None:
        """Closes the WorkloadClient along with the current connections.

        Calls in progress are cancelled. Every later call fails with the error of its method,
        and the streaming methods report it through `on_error`.
        """
        with self._lock:
            self._closed = True
            self._channel.close()

    # Private methods
    def _watch_x509_context_updates(
        self,
        cancel_handler: StreamCancelHandler,
        retry_handler: Optional[RetryHandler],
        on_success: Callable[[X509Context], None],
        on_error: Callable[[Exception], None],
    ) -> None:
        self._watch(
            'X.509 contexts',
            lambda: self._spiffe_workload_api_stub.FetchX509SVID(
                workload_pb2.X509SVIDRequest()
            ),
            self._process_x509_context,
            cancel_handler,
            retry_handler,
            on_success,
            on_error,
        )

    def _watch_jwt_bundles_updates(
        self,
        cancel_handler: StreamCancelHandler,
        retry_handler: Optional[RetryHandler],
        on_success: Callable[[JwtBundleSet], None],
        on_error: Callable[[Exception], None],
    ) -> None:
        self._watch(
            'JWT bundles',
            lambda: self._spiffe_workload_api_stub.FetchJWTBundles(
                workload_pb2.JWTBundlesRequest()
            ),
            self._process_jwt_bundles,
            cancel_handler,
            retry_handler,
            on_success,
            on_error,
        )

    def _watch(
        self,
        watched: str,
        start: Callable[[], _CancelableIterator[_TResponse]],
        process: Callable[[_TResponse], _T],
        cancel_handler: StreamCancelHandler,
        retry_handler: Optional[RetryHandler],
        on_success: Callable[[_T], object],
        on_error: Callable[[Exception], None],
    ) -> None:
        watch_log = _WatchLog(watched)
        reported = False

        # Closing the client ends its watches on purpose, so neither of these logs anything then.

        def lose(cause: str) -> None:
            if not self._closed:
                watch_log.stream_lost(cause)

        def end(cause: str, message: str) -> None:
            nonlocal reported
            reported = True
            # The message can hold text of the callbacks or of the response, so only on_error gets
            # it. Read _closed before that call, which may close the client because of the error.
            client_closed = self._closed
            try:
                on_error(WorkloadApiError(message))
            finally:
                # Log last: logging runs caller code.
                if not client_closed:
                    watch_log.watch_ended(cause)

        try:
            self._run_watch(
                start,
                process,
                cancel_handler,
                retry_handler,
                on_success,
                watch_log.response_accepted,
                lose,
                end,
            )
        except BaseException as err:
            # The loop reports each Exception it handles. This is what it doesn't handle, such as
            # SystemExit from a callback, or what on_error raised after a report.
            if not reported and not cancel_handler.is_cancelled():
                # Whatever reporting raises must not replace err. Its text alone can be empty or just
                # a number, so use its repr.
                with suppress(BaseException):
                    end(type(err).__name__, error_text(err, repr))
            raise

    def _run_watch(
        self,
        start: Callable[[], _CancelableIterator[_TResponse]],
        process: Callable[[_TResponse], _T],
        cancel_handler: StreamCancelHandler,
        retry_handler: Optional[RetryHandler],
        on_success: Callable[[_T], object],
        response_accepted: Callable[[], None],
        lose: Callable[[str], None],
        end: Callable[[str, str], None],
    ) -> None:
        while True:
            if cancel_handler.is_cancelled():
                break
            try:
                response_iterator = self._start_call(start)
                cancel_handler.set_iterator(response_iterator)

                for item in response_iterator:
                    if cancel_handler.is_cancelled():
                        break
                    if on_success(process(item)) is SOURCE_CLOSED:
                        cancel_handler.cancel()
                        return
                    if retry_handler:
                        retry_handler.reset()
                    if not cancel_handler.is_cancelled():
                        response_accepted()

                if not self._reconnect_after_stream_end(
                    cancel_handler, retry_handler, lose, end
                ):
                    break

            except grpc.RpcError as grpc_err:
                if cancel_handler.is_cancelled():
                    break
                code = grpc_err.code()
                if retry_handler is None or not retry_handler.should_retry(code):
                    end(str(code), f"gRPC error: {code}")
                    break

                lose(str(code))
                try:
                    backoff = retry_handler.get_backoff()
                    if cancel_handler.wait_cancelled(backoff):
                        break
                except Exception as err:
                    if not cancel_handler.is_cancelled():
                        end(type(err).__name__, error_text(err))
                    break

            except Exception as err:
                if cancel_handler.is_cancelled():
                    break
                end(type(err).__name__, error_text(err))
                break  # Exit on unexpected errors

    @staticmethod
    def _reconnect_after_stream_end(
        cancel_handler: StreamCancelHandler,
        retry_handler: Optional[RetryHandler],
        lose: Callable[[str], None],
        end: Callable[[str, str], None],
    ) -> bool:
        if cancel_handler.is_cancelled():
            return False

        if retry_handler is None or not retry_handler.can_retry():
            if not cancel_handler.is_cancelled():
                end(_STREAM_ENDED_CAUSE, _STREAM_ENDED_ERROR)
            return False

        lose(_STREAM_ENDED_CAUSE)
        backoff = retry_handler.get_backoff()
        return not cancel_handler.wait_cancelled(backoff)

    def _process_x509_context(
        self, x509_svid_response: workload_pb2.X509SVIDResponse
    ) -> X509Context:
        svids = []
        bundle_set = self._create_x509_bundle_set(x509_svid_response.federated_bundles)
        for svid, selected in _select_first_svid_per_hint(x509_svid_response.svids):
            # An SVID ignored for a duplicate hint still carries the bundle of its trust domain,
            # so the bundle is kept. It is keyed by the trust domain of the validated leaf, hence
            # an ignored SVID that cannot be parsed contributes nothing.
            try:
                x509_svid = self._create_x509_svid(svid)
                bundle = X509Bundle.parse_raw(x509_svid.spiffe_id.trust_domain, svid.bundle)
            except PySpiffeError as err:
                if selected:
                    raise
                _logger.debug(
                    'Ignoring trust bundle of SVID with duplicate hint %r: %s', svid.hint, err
                )
                continue

            if selected:
                svids.append(x509_svid)
            bundle_set.put(bundle)

        return X509Context(svids, bundle_set)

    def _process_jwt_bundles(
        self, jwt_bundles_response: workload_pb2.JWTBundlesResponse
    ) -> JwtBundleSet:
        return self._create_jwt_bundle_set(jwt_bundles_response.bundles)

    def _get_spiffe_grpc_channel(self) -> grpc.Channel:
        target = self._grpc_target(self._config.spiffe_endpoint_socket)
        grpc_insecure_channel = grpc.insecure_channel(target)
        spiffe_client_interceptor = (
            header_manipulator_client_interceptor.header_adder_interceptor(
                WORKLOAD_API_HEADER_KEY, WORKLOAD_API_HEADER_VALUE
            )
        )

        return grpc.intercept_channel(grpc_insecure_channel, spiffe_client_interceptor)

    def _call_fetch_x509_svid(
        self, timeout: Optional[float] = None
    ) -> workload_pb2.X509SVIDResponse:
        response = self._start_call(
            lambda: self._spiffe_workload_api_stub.FetchX509SVID(
                workload_pb2.X509SVIDRequest(), timeout=timeout
            )
        )
        try:
            try:
                item = next(response)
            except StopIteration:
                raise FetchX509SvidError('X.509 SVID response is invalid')
        finally:
            self._cancel_response_iterator(response)
        if len(item.svids) == 0:
            raise FetchX509SvidError('X.509 SVID response is empty')
        return item

    def _call_fetch_x509_bundles(
        self, timeout: Optional[float] = None
    ) -> workload_pb2.X509BundlesResponse:
        response = self._start_call(
            lambda: self._spiffe_workload_api_stub.FetchX509Bundles(
                workload_pb2.X509BundlesRequest(), timeout=timeout
            )
        )
        try:
            try:
                item = next(response)
            except StopIteration:
                raise FetchX509BundleError('X.509 Bundles response is invalid')
        finally:
            self._cancel_response_iterator(response)
        if len(item.bundles) == 0:
            raise FetchX509BundleError('X.509 Bundles response is empty')
        return item

    def _call_fetch_jwt_bundles(
        self, timeout: Optional[float] = None
    ) -> workload_pb2.JWTBundlesResponse:
        response = self._start_call(
            lambda: self._spiffe_workload_api_stub.FetchJWTBundles(
                workload_pb2.JWTBundlesRequest(), timeout=timeout
            )
        )
        try:
            try:
                item = next(response)
            except StopIteration:
                raise FetchJwtBundleError('JWT Bundles response is invalid')
        finally:
            self._cancel_response_iterator(response)
        if len(item.bundles) == 0:
            raise FetchJwtBundleError('JWT Bundles response is empty')
        return item

    def _start_call(
        self, start: Callable[[], _T], closed_error: str = _CLOSED_CHANNEL_ERROR
    ) -> _T:
        """Starts a call on the channel, or raises if the client is closed.

        The check and the start hold the lock that `close()` takes, so the channel cannot be
        closed between them. grpcio can crash the process when a closed channel makes the
        first call of a method, which a client closed before any call would otherwise do.
        `start` must return once the call has started.
        """
        with self._lock:
            if self._closed:
                # The error grpcio raises on a closed channel that already made the call, so a
                # closed client fails the same way whether or not it made any call.
                raise ValueError(closed_error)
            return start()

    def _call_unary(
        self,
        rpc: grpc.UnaryUnaryMultiCallable[_TRequest, _TResponse],
        request: _TRequest,
        timeout: Optional[float],
    ) -> _TResponse:
        """Makes a unary call, waiting for the response outside the lock of `_start_call`."""
        future = self._start_call(
            lambda: rpc.future(request, timeout=timeout), _CLOSED_CHANNEL_UNARY_ERROR
        )
        try:
            return future.result()
        finally:
            # Like a blocking call, stop the call if the wait is interrupted.
            future.cancel()

    @staticmethod
    def _cancel_response_iterator(response: object) -> None:
        cancel = getattr(response, 'cancel', None)
        if not callable(cancel):
            return

        try:
            cancel()
        except Exception as err:
            _logger.debug('Error cancelling Workload API response stream: %s', err)

    @staticmethod
    def _create_x509_bundle_set(resp_bundles: Mapping[str, bytes]) -> X509BundleSet:
        x509_bundles = [
            X509Bundle.parse_raw(TrustDomain(td), resp_bundles[td]) for td in resp_bundles
        ]
        return X509BundleSet.of(x509_bundles)

    @staticmethod
    def _create_jwt_bundle_set(resp_bundles: Mapping[str, bytes]) -> JwtBundleSet:
        jwt_bundles = [
            JwtBundle.parse(TrustDomain(td), bundle) for td, bundle in resp_bundles.items()
        ]
        return JwtBundleSet.of(jwt_bundles)

    @staticmethod
    def _create_x509_svid(svid: workload_pb2.X509SVID) -> X509Svid:
        cert = svid.x509_svid
        key = svid.x509_svid_key
        return X509Svid.parse_raw(cert, key, hint=svid.hint)

    @staticmethod
    def _create_td_jwt_bundle_dict(
        jwt_bundle_response: workload_pb2.JWTBundlesResponse,
    ) -> Dict[TrustDomain, JwtBundle]:
        return {
            TrustDomain(td): JwtBundle.parse(TrustDomain(td), jwk_set)
            for td, jwk_set in jwt_bundle_response.bundles.items()
        }

    def __enter__(self) -> 'WorkloadApiClient':
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.close()

    @staticmethod
    def _check_spiffe_socket_exists(spiffe_socket: str) -> None:
        path_to_check = WorkloadApiClient._strip_unix_scheme(spiffe_socket)
        if not path_to_check:
            raise ArgumentError('SPIFFE endpoint socket is empty')
        if not os.path.exists(path_to_check):
            raise ArgumentError(f'SPIFFE socket file "{path_to_check}" does not exist.')

    @staticmethod
    def _grpc_target(value: str) -> str:
        """Returns the gRPC target for UDS, normalizing unix:/// to unix:/."""
        if value.startswith('unix:'):
            path = value[5:]
            if path.startswith('/'):
                path = '/' + path.lstrip('/')
            return f'unix:{path}'
        if value.startswith('/'):
            return f'unix:{value}'
        raise ArgumentError(
            f'Invalid SPIFFE endpoint socket "{value}": only unix domain sockets are supported'
        )

    @staticmethod
    def _strip_unix_scheme(value: str) -> str:
        """Strips unix: scheme and normalizes leading slashes for filesystem checks."""
        path = value[5:] if value.startswith('unix:') else value
        if path.startswith('/'):
            path = '/' + path.lstrip('/')
        return path
