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
import logging
import warnings
from typing import Callable, Optional, Tuple

from OpenSSL import SSL, crypto

from spiffe.workloadapi.x509_source import X509Source
from spiffetls._context_generation import FollowSource, build_context
from spiffetls.connection import TLSListener
from spiffetls.errors import ListenError
from spiffetls.mode import ServerTlsMode

_logger: logging.Logger = logging.getLogger(__name__)


class ListenOptions:
    """
    Configuration options for creating a TLS listening socket with the listen function.

    Attributes:
        tls_mode (ServerTlsMode): Server-side TLS mode. Defaults to ServerTlsMode.MTLS.
            MTLS requires a client certificate and verifies it. TLS does not require one and verifies
            a certificate if the client presents one. MTLS_WEB is deprecated and behaves like MTLS.
            Using MTLS_WEB in listen() emits a FutureWarning.
        authorize_fn (Callable[[crypto.X509], bool], optional): Optional callback function for additional client
            certificate verification. It runs only for authenticated peers. Only a return value of True accepts the peer; False, any other value, or an exception rejects it.
        backlog (int): Maximum number of queued connections. Default is 5.
        socket_family (int): Socket family. Default is socket.AF_INET.
        socket_type (int): Socket type. Default is socket.SOCK_STREAM.

    This class allows for customization of the listening socket and SSL context behavior, including SSL mode, authorization function, and socket characteristics.
    """

    def __init__(
        self,
        tls_mode: ServerTlsMode = ServerTlsMode.MTLS,
        authorize_fn: Optional[Callable[[crypto.X509], bool]] = None,
        backlog: int = 5,
        socket_family: int = socket.AF_INET,
        socket_type: int = socket.SOCK_STREAM,
    ) -> None:
        self.tls_mode = tls_mode
        self.authorize_fn = authorize_fn
        self.backlog = backlog
        self.socket_family = socket_family
        self.socket_type = socket_type


def listen(
    address: str, x509_source: X509Source, options: Optional[ListenOptions] = None
) -> TLSListener:
    """
    Creates a TLS listening socket bound to the specified address.

    Args:
        address (str): The address to bind the server to, formatted as 'host:port'.
        x509_source (X509Source): Source of X.509 certificates and private key for TLS configuration.
        options (ListenOptions, optional): Optional configuration options for the server. Defaults to None.

    Returns:
        TLSListener: A listening `OpenSSL.SSL.Connection` that works with `with`. Its `accept()`
        returns `TLSConnection`s.

    Use the returned listener in a `with` block, which closes it. Otherwise call its `close()`.
    Closing it also ends its subscription to the X.509 source.

    This function sets up a server socket to listen for incoming TLS connections based on the provided X.509 source.
    The returned listener follows the source: after every update, accept() uses a new context
    that holds the source's current credentials and bundles. Connections that were accepted
    earlier keep the context they were created with. The listener's context is replaced on every
    update. pyOpenSSL 26.2 and later refuse settings on listener.get_context() (for example a minimum
    TLS version, an ALPN selection callback or a cipher list) with ValueError, because the
    listener has created a connection from the context by the time listen() returns. With earlier
    versions a setting applies, but it doesn't carry over to the next generation. SpiffeSSLContext
    applies its own settings (verify mode and flags, ciphers, ALPN protocols, options and TLS versions)
    to every new context, but it has no ALPN selection callback and no authorize_fn.

    The listener's contexts don't resume TLS sessions: every handshake is a full one, and peer
    verification and authorize_fn apply to each as tls_mode and options configure them. Turning the
    session cache back on and setting a session ID context on listener.get_context() would make
    resumption possible, and resumed handshakes skip both. pyOpenSSL 26.2 and later refuse that
    change, because the listener has created a connection from the context by the time listen()
    returns. With earlier versions it lasts until the next source update replaces the context.
    """

    if options is None:
        options = ListenOptions()

    if options.tls_mode == ServerTlsMode.MTLS_WEB:
        warnings.warn(
            'ServerTlsMode.MTLS_WEB is deprecated and behaves like ServerTlsMode.MTLS: '
            'system roots never authenticate a peer.',
            FutureWarning,
            stacklevel=2,
        )

    host, port = _parse_address(address)

    # For mTLS, require the client to present a certificate and fail if no certificate is presented.
    # For TLS, verify the peer's certificate if presented but do not require a client certificate.
    verify_mode = (
        SSL.VERIFY_PEER | SSL.VERIFY_FAIL_IF_NO_PEER_CERT
        if options.tls_mode in (ServerTlsMode.MTLS, ServerTlsMode.MTLS_WEB)
        else SSL.VERIFY_PEER
    )

    authorize_fn = options.authorize_fn

    def new_context() -> SSL.Context:
        return build_context(SSL.TLS_SERVER_METHOD, x509_source, authorize_fn, verify_mode)

    sock: Optional[socket.socket] = None

    def create() -> TLSListener:
        nonlocal sock
        ssl_context = new_context()

        try:
            sock = socket.socket(options.socket_family, options.socket_type)
            sock.bind((host, int(port)))
            sock.listen(options.backlog)
        except socket.error as err:
            raise ListenError(host, port, err) from err

        listener = TLSListener(ssl_context, sock, follower.stop)
        listener.set_accept_state()
        return listener

    # Every source update builds a complete new context. accept() creates each
    # connection from the context the listener holds at that moment, so connections
    # get the old context or the new one, never one that is being modified. The
    # listener subscribes before its first context is built, so no update is missed.
    def follow(listener: TLSListener) -> None:
        listener.set_context(new_context())

    follower = FollowSource(x509_source, follow)
    try:
        return follower.start(create)
    except BaseException:
        # The caller gets no listener to close, so the socket is closed here, without
        # letting an error from close replace the original one.
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        raise


def _parse_address(address: str) -> Tuple[str, int]:
    try:
        host, port_str = address.split(':')
        port = int(port_str)
        return host, port
    except ValueError:
        raise ValueError(
            f"Invalid address format or port number: '{address}'. Format should be 'host:port'."
        )
