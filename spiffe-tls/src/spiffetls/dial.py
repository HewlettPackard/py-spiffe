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

import logging
import selectors
import socket
import time
import warnings
from typing import Optional, Callable

from OpenSSL import SSL, crypto

from spiffe.workloadapi.x509_source import X509Source
from spiffetls._context_generation import build_context
from spiffetls.connection import TLSConnection
from spiffetls.errors import DialTimeoutError, TLSConnectionError
from spiffetls.mode import ClientTlsMode

_logger: logging.Logger = logging.getLogger(__name__)

# The largest timeout, in seconds, that every supported Python and platform honors:
# 2**31 - 1 milliseconds, about 24.8 days. CPython passes socket and selector waits to
# poll() and epoll_wait() as a C int of milliseconds. Above it, the epoll and poll
# selectors raise OverflowError, and connect's own wait wraps around (CPython 3.10) or
# ends early with a TimeoutError (3.13 and later). This value converts to exactly
# 2**31 - 1 milliseconds; the next larger float doesn't.
_MAX_TIMEOUT = (2**31 - 1) / 1000


def dial(
    address: str,
    x509_source: X509Source,
    tls_mode: ClientTlsMode = ClientTlsMode.TLS,
    authorize_fn: Optional[Callable[[crypto.X509], bool]] = None,
    *,
    timeout: Optional[float] = None,
) -> TLSConnection:
    """
    Establishes a secure TLS connection to a server at the specified address.

    This function creates a client-side connection using certificates and keys provided by the X509Source.
    The server must present an X509-SVID that validates against the source's bundle for its trust
    domain. `authorize_fn` can further restrict which servers are accepted.

    With `timeout`, `dial` returns only if the TLS handshake, including peer verification and
    `authorize_fn`, completed within it. Otherwise it closes its socket and raises
    `DialTimeoutError`. The timeout doesn't bound DNS resolution, which happens while connecting:
    pass an IP address if that matters. An `authorize_fn` that blocks isn't interrupted. If it
    returns after the timeout expired, a rejection still raises `TLSConnectionError`, and an
    acceptance raises `DialTimeoutError`. The returned connection has no timeout, with or without
    `timeout`, and setting a socket timeout on it gives non-blocking I/O with pyOpenSSL, not a
    timeout.

    Without `timeout`, a process-wide default set with `socket.setdefaulttimeout()` makes the
    handshake fail with `TLSConnectionError`. Pass `timeout`, which takes precedence over it.

    Use the returned connection in a `with` block, which closes it. Otherwise call its `close()`.

    Args:
        address (str): Target server address in 'host:port' format.
        tls_mode(ClientTlsMode, optional): Client-side TLS mode. Defaults to ClientTlsMode.TLS.
        x509_source (X509Source): Provides the client's X.509 certificates and keys.
        authorize_fn (Callable[[crypto.X509], bool], optional): A callback for additional server
        certificate validation. If not provided, any server with a valid X509-SVID is accepted.
        It runs only for authenticated peers. Only a return value of True accepts the peer; False, any other value, or an exception rejects it.
        timeout (float, optional): Keyword-only. Seconds that building the TLS context, connecting
        and the TLS handshake may take together. Must be positive and at most 2147483.647
        (2**31 - 1 milliseconds, about 24.8 days), the largest socket timeout every supported
        platform honors. Defaults to None, which sets no limit.

    Returns:
        TLSConnection: A secured connection to the server, an `OpenSSL.SSL.Connection` that works
        with `with`.

    Raises:
        DialTimeoutError: If `timeout` expired. It's a `TimeoutError`, not a `ConnectionError`.
        If the operating system gives up connecting before `timeout` expires, `dial` raises
        `ConnectionError` caused by a `TimeoutError` instead, as it does without a timeout.
        ConnectionError: If the TCP connection fails.
        TLSConnectionError: If the TLS handshake fails or the server is rejected.
        SslContextError: If the TLS context can't be built from the X509Source.
        ValueError: If `timeout` is zero, negative, NaN, infinite or above 2147483.647, or
        `address` isn't in 'host:port' format.
        TypeError: If `timeout` isn't a number, or is a bool.
    """

    budget = _check_timeout(timeout)
    deadline = None if budget is None else _Deadline(address, budget)

    if tls_mode == ClientTlsMode.TLS_WEB:
        warnings.warn(
            'ClientTlsMode.TLS_WEB is deprecated and behaves like ClientTlsMode.TLS: '
            'system roots never authenticate a peer.',
            FutureWarning,
            stacklevel=2,
        )

    host, port = address.split(':')

    # Configures SSL context for the client to verify the server's certificate.
    # The client always attempts to verify the server's certificate to ensure a secure connection.
    verify_mode = SSL.VERIFY_PEER

    # The context serves this connection only, so it is built from the current state
    # and is not subscribed to later source updates.
    ssl_context = build_context(SSL.TLS_CLIENT_METHOD, x509_source, authorize_fn, verify_mode)

    if deadline is not None:
        # No connection is attempted without budget.
        deadline.remaining("before connecting")

    sock = socket.socket()
    try:
        conn = TLSConnection(ssl_context, sock)

        try:
            if deadline is None:
                conn.connect((host, int(port)))
                conn.do_handshake()
                return conn
            _connect_and_handshake(conn, sock, (host, int(port)), deadline)
            return conn
        except SSL.Error as ssl_error:
            raise TLSConnectionError(
                "TLS connection failed", address=address, reason=str(ssl_error)
            ) from ssl_error
        except DialTimeoutError:
            raise
        except socket.error as sock_error:
            raise ConnectionError(f"Socket connection failed: {sock_error}") from sock_error
    except BaseException:
        # The caller gets no connection to close, so the socket is closed here,
        # without letting an error from close replace the original one.
        try:
            sock.close()
        except OSError:
            pass
        raise


def _check_timeout(timeout: object) -> Optional[float]:
    if timeout is None:
        return None
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise TypeError(
            f"timeout must be a number of seconds or None, not {type(timeout).__name__}"
        )
    # Compared before converting, so an int too large for a float is rejected too.
    # NaN fails the comparison.
    if not 0 < timeout <= _MAX_TIMEOUT:
        raise ValueError(f"timeout must be positive and at most {_MAX_TIMEOUT} seconds")
    return float(timeout)


class _Deadline:
    """One budget for the whole dial, counted from the call."""

    def __init__(self, address: str, budget: float) -> None:
        self._address = address
        self._budget = budget
        self._at = time.monotonic() + budget

    def expired(self) -> bool:
        return time.monotonic() >= self._at

    def error(self, phase: str) -> DialTimeoutError:
        return DialTimeoutError(
            f"dial to {self._address} timed out after {self._budget}s {phase}"
        )

    def remaining(self, phase: str) -> float:
        """Returns the time left, or raises DialTimeoutError if none is left."""
        # The deadline itself counts as expired.
        left = self._at - time.monotonic()
        if left <= 0:
            raise self.error(phase)
        return left


def _connect_and_handshake(
    conn: SSL.Connection, sock: socket.socket, target: tuple[str, int], deadline: _Deadline
) -> None:
    sock.settimeout(deadline.remaining("before connecting"))
    try:
        conn.connect(target)
    except TimeoutError as err:
        # The operating system can give up first; that stays a connection failure.
        if deadline.expired():
            raise deadline.error("while connecting") from err
        raise

    # With a socket timeout set, the descriptor is non-blocking and pyOpenSSL raises
    # WantReadError or WantWriteError instead of waiting, so the handshake is driven
    # here. The budget is checked before each step and each wait, so a step that runs
    # long, such as peer verification or authorize_fn, can't stretch a wait past it.
    phase = "during the TLS handshake"
    while True:
        deadline.remaining(phase)
        try:
            conn.do_handshake()
            break
        except SSL.WantReadError:
            events = selectors.EVENT_READ
        except SSL.WantWriteError:
            events = selectors.EVENT_WRITE
        # selectors, unlike select.select, handles descriptors above FD_SETSIZE.
        with selectors.DefaultSelector() as selector:
            selector.register(sock, events)
            # Checked last, so setting up the wait can't make it start past the deadline.
            selector.select(deadline.remaining(phase))

    # A handshake that completed after the deadline is a timeout.
    deadline.remaining(phase)
    # The caller gets a blocking connection, as without a timeout.
    sock.settimeout(None)
