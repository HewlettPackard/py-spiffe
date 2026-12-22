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

import socket
import threading
from types import TracebackType
from typing import Any, Callable, Optional, Tuple, Type, Union

from OpenSSL import SSL


class TLSConnection(SSL.Connection):
    """
    An `OpenSSL.SSL.Connection` that works with `with`.

    `dial` and `TLSListener.accept()` create it; don't construct it directly.

    Leaving the `with` block closes the socket. If the block didn't raise, the exit first tries
    once to send `close_notify`, without blocking and without waiting for the peer's, and ignores
    a failure to send it. If the block raised, no `close_notify` is sent, so the peer can't take a
    partial exchange for a complete one, and the exception propagates. An error from closing the
    socket is raised only if the block didn't raise and the exit wasn't interrupted before.
    """

    def __init__(self, context: SSL.Context, sock: socket.socket) -> None:
        super().__init__(context, sock)
        self._spiffe_sock = sock
        # Keeps close() on another thread from closing the socket while the exit sends
        # close_notify. Never held while waiting for the peer.
        self._spiffe_lock = threading.RLock()

    def close(self) -> None:
        """Closes the socket without sending `close_notify`. Closing again does nothing."""
        with self._spiffe_lock:
            self._spiffe_sock.close()

    def __enter__(self) -> 'TLSConnection':
        return self

    def __exit__(
        self,
        exc_type: Optional[Type[BaseException]],
        exc_val: Optional[BaseException],
        exc_tb: Optional[TracebackType],
    ) -> None:
        if exc_type is None:
            try:
                self._send_close_notify()
            except BaseException:
                _close_quietly(self)
                raise
            self.close()
        else:
            _close_quietly(self)

    def _send_close_notify(self) -> None:
        with self._spiffe_lock:
            # OpenSSL holds the descriptor's number, which another socket may have by now
            # if this one is closed.
            if self._spiffe_sock.fileno() == -1:
                return
            timeout = self._spiffe_sock.gettimeout()
            try:
                # A blocking shutdown() waits for as long as the send buffer is full.
                self._spiffe_sock.setblocking(False)
                self.shutdown()
            except (SSL.Error, OSError):
                pass
            finally:
                # A dup() of the socket shares its blocking mode and may outlive it.
                try:
                    self._spiffe_sock.settimeout(timeout)
                except OSError:
                    pass


class TLSListener(SSL.Connection):
    """
    A listening `OpenSSL.SSL.Connection` that works with `with`.

    `listen` creates it; don't construct it directly.

    Leaving the `with` block calls `close()`. An exception from the block propagates, and an
    error from closing is raised only if the block didn't raise.
    """

    def __init__(
        self, context: SSL.Context, sock: socket.socket, unsubscribe: Callable[[], None]
    ) -> None:
        super().__init__(context, sock)
        self._spiffe_sock = sock
        self._spiffe_unsubscribe = unsubscribe

    def accept(self) -> Tuple[TLSConnection, Any]:
        """
        Waits for a client and returns its connection and address.

        The connection uses the listener's current context. Its TLS handshake hasn't run yet: it
        runs on the first read or write, or with `do_handshake()`. The caller closes the
        connection; closing the listener doesn't.
        """
        client, address = self._spiffe_sock.accept()
        try:
            connection = TLSConnection(self.get_context(), client)
            connection.set_accept_state()
        except BaseException:
            _close_quietly(client)
            raise
        return connection, address

    def close(self) -> None:
        """
        Closes the listening socket and stops following the X509Source.

        Connections that were already accepted stay open. Closing again does nothing.
        """
        try:
            self._spiffe_unsubscribe()
        finally:
            self._spiffe_sock.close()

    def __enter__(self) -> 'TLSListener':
        return self

    def __exit__(
        self,
        exc_type: Optional[Type[BaseException]],
        exc_val: Optional[BaseException],
        exc_tb: Optional[TracebackType],
    ) -> None:
        if exc_type is None:
            self.close()
        else:
            _close_quietly(self)


def _close_quietly(resource: Union[socket.socket, TLSConnection, TLSListener]) -> None:
    """Closes it without letting an error from closing replace the exception being raised.

    An interruption, such as KeyboardInterrupt, still propagates.
    """
    try:
        resource.close()
    except Exception:
        pass
