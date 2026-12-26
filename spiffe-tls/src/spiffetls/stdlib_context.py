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

---

Portions of this code are adapted from urllib3's contrib/pyopenssl.py module
with modifications to support SPIFFE X.509 SVIDs with automatic refresh.

MIT License

Copyright (c) 2008-2020 Andrey Petrov and contributors.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""

from __future__ import annotations

import dataclasses
import logging
import ssl
import time
import warnings
from socket import socket as socket_cls
from socket import timeout
from typing import (
    TYPE_CHECKING,
    Callable,
    Literal,
    MutableSequence,
    TypeAlias,
    TypeVar,
    overload,
)

import OpenSSL.SSL
from cryptography import x509
from OpenSSL import SSL, crypto

from spiffe.workloadapi.x509_source import X509Source
from spiffetls._context_generation import FollowSource, build_context
from spiffetls import util

if TYPE_CHECKING:
    from OpenSSL.crypto import X509

try:
    from cryptography.x509 import UnsupportedExtension  # type: ignore[attr-defined]
except ImportError:
    # UnsupportedExtension is gone in cryptography >= 2.1.0
    class UnsupportedExtension(Exception):  # type: ignore[no-redef]
        pass


_stdlib_to_openssl_verify = {
    ssl.CERT_NONE: OpenSSL.SSL.VERIFY_NONE,
    ssl.CERT_OPTIONAL: OpenSSL.SSL.VERIFY_PEER,
    ssl.CERT_REQUIRED: OpenSSL.SSL.VERIFY_PEER + OpenSSL.SSL.VERIFY_FAIL_IF_NO_PEER_CERT,
}
_openssl_to_stdlib_verify = {v: k for k, v in _stdlib_to_openssl_verify.items()}

# The SSLvX values are the most likely to be missing in the future
# but we check them all just to be sure.
_OP_NO_SSLv2_OR_SSLv3: int = getattr(OpenSSL.SSL, "OP_NO_SSLv2", 0) | getattr(
    OpenSSL.SSL, "OP_NO_SSLv3", 0
)
_OP_NO_TLSv1: int = getattr(OpenSSL.SSL, "OP_NO_TLSv1", 0)
_OP_NO_TLSv1_1: int = getattr(OpenSSL.SSL, "OP_NO_TLSv1_1", 0)
_OP_NO_TLSv1_2: int = getattr(OpenSSL.SSL, "OP_NO_TLSv1_2", 0)
_OP_NO_TLSv1_3: int = getattr(OpenSSL.SSL, "OP_NO_TLSv1_3", 0)

_openssl_to_ssl_minimum_version: dict[int, int] = {
    ssl.TLSVersion.MINIMUM_SUPPORTED: _OP_NO_SSLv2_OR_SSLv3,
    ssl.TLSVersion.TLSv1: _OP_NO_SSLv2_OR_SSLv3,
    ssl.TLSVersion.TLSv1_1: _OP_NO_SSLv2_OR_SSLv3 | _OP_NO_TLSv1,
    ssl.TLSVersion.TLSv1_2: _OP_NO_SSLv2_OR_SSLv3 | _OP_NO_TLSv1 | _OP_NO_TLSv1_1,
    ssl.TLSVersion.TLSv1_3: (
        _OP_NO_SSLv2_OR_SSLv3 | _OP_NO_TLSv1 | _OP_NO_TLSv1_1 | _OP_NO_TLSv1_2
    ),
    ssl.TLSVersion.MAXIMUM_SUPPORTED: (
        _OP_NO_SSLv2_OR_SSLv3 | _OP_NO_TLSv1 | _OP_NO_TLSv1_1 | _OP_NO_TLSv1_2
    ),
}
_openssl_to_ssl_maximum_version: dict[int, int] = {
    ssl.TLSVersion.MINIMUM_SUPPORTED: (
        _OP_NO_SSLv2_OR_SSLv3 | _OP_NO_TLSv1 | _OP_NO_TLSv1_1 | _OP_NO_TLSv1_2 | _OP_NO_TLSv1_3
    ),
    ssl.TLSVersion.TLSv1: (
        _OP_NO_SSLv2_OR_SSLv3 | _OP_NO_TLSv1_1 | _OP_NO_TLSv1_2 | _OP_NO_TLSv1_3
    ),
    ssl.TLSVersion.TLSv1_1: _OP_NO_SSLv2_OR_SSLv3 | _OP_NO_TLSv1_2 | _OP_NO_TLSv1_3,
    ssl.TLSVersion.TLSv1_2: _OP_NO_SSLv2_OR_SSLv3 | _OP_NO_TLSv1_3,
    ssl.TLSVersion.TLSv1_3: _OP_NO_SSLv2_OR_SSLv3,
    ssl.TLSVersion.MAXIMUM_SUPPORTED: _OP_NO_SSLv2_OR_SSLv3,
}

_PeerCertTuple: TypeAlias = tuple[tuple[str, str], ...]
_PeerCertTupleTuple: TypeAlias = tuple[_PeerCertTuple, ...]
_PeerCertRetDictType: TypeAlias = dict[str, str | _PeerCertTupleTuple | _PeerCertTuple]
_PeerCertRetType: TypeAlias = _PeerCertRetDictType | bytes | None

# OpenSSL will only write 16K at a time
SSL_WRITE_BLOCKSIZE = 16384

_logger: logging.Logger = logging.getLogger(__name__)

_T = TypeVar("_T")


def _dnsname_to_stdlib(name: str) -> str | None:
    """Converts a dNSName SubjectAlternativeName field to the standard library form.

    Cryptography produces a dNSName as a unicode string that was idna-decoded
    from ASCII bytes. We need to idna-encode that string to get it back, and
    then on Python 3 we also need to convert to unicode via UTF-8 (the stdlib
    uses PyUnicode_FromStringAndSize on it, which decodes via UTF-8).

    Args:
        name: The DNS name to convert.

    Returns:
        The converted name, or None if the name cannot be idna-encoded.
    """

    def idna_encode(name: str) -> bytes | None:
        """Borrowed from the Python Cryptography Project.

        Encodes a DNS name using IDNA encoding, handling wildcards correctly.
        """
        import idna

        try:
            for prefix in ["*.", "."]:
                if name.startswith(prefix):
                    name = name[len(prefix) :]
                    return prefix.encode("ascii") + idna.encode(name)
            return idna.encode(name)
        except idna.core.IDNAError:
            return None

    # Don't send IPv6 addresses through the IDNA encoder.
    if ":" in name:
        return name

    encoded_name = idna_encode(name)
    if encoded_name is None:
        return None
    return encoded_name.decode("utf-8")


def get_subj_alt_name(peer_cert: X509) -> list[tuple[str, str]]:
    """Given a PyOpenSSL certificate, provides all the subject alternative names.

    Args:
        peer_cert: The PyOpenSSL certificate to extract SANs from.

    Returns:
        A list of tuples containing (type, value) pairs for each SAN.
    """
    cert = peer_cert.to_cryptography()

    # We want to find the SAN extension. Ask Cryptography to locate it (it's
    # faster than looping in Python)
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        # No such extension, return the empty list.
        return []
    except (
        x509.DuplicateExtension,
        UnsupportedExtension,
        x509.UnsupportedGeneralNameType,
        UnicodeError,
    ) as e:
        # A problem has been found with the quality of the certificate. Assume
        # no SAN field is present.
        _logger.warning(
            "A problem was encountered with the certificate that prevented "
            "extraction of the SubjectAlternativeName field. This can "
            "affect certificate validation. The error was %s",
            e,
        )
        return []

    # We want to return dNSName and iPAddress fields. We need to cast the IPs
    # back to strings because the match_hostname function wants them as
    # strings.
    # Sadly the DNS names need to be idna encoded and then, on Python 3, UTF-8
    # decoded. This is pretty frustrating, but that's what the standard library
    # does with certificates, and so we need to attempt to do the same.
    # We also want to skip over names which cannot be idna encoded.
    names = [
        ("DNS", name)
        for name in map(_dnsname_to_stdlib, ext.get_values_for_type(x509.DNSName))
        if name is not None
    ]
    names.extend(("IP Address", str(name)) for name in ext.get_values_for_type(x509.IPAddress))

    return names


class _Deadline:
    """The time that one operation on a socket may take, from the socket's timeout.

    All the waits of the operation share it, as in ssl.SSLSocket. With restart_on_write, it
    starts again whenever the socket accepts more data, so only a peer that stops reading
    exceeds it.
    """

    def __init__(self, sock: socket_cls, restart_on_write: bool = False) -> None:
        self._sock = sock
        self._timeout = sock.gettimeout()
        self._restart_on_write = restart_on_write
        self._start()

    def _start(self) -> None:
        self._at = None if self._timeout is None else time.monotonic() + self._timeout

    def run(self, call: Callable[[], _T], timeout_message: str) -> _T:
        """Repeats a pyOpenSSL call until it no longer has to wait for the socket.

        On a socket with a timeout, pyOpenSSL raises WantReadError or WantWriteError instead of
        waiting. Reads and writes can raise either, because a server's handshake runs in its
        first one. After WantWriteError, OpenSSL needs the same data again, so call has to pass
        the same arguments every time.

        Raises:
            timeout: If the time is up and the call still has to wait.
            OpenSSL.SSL.WantReadError, OpenSSL.SSL.WantWriteError: On a nonblocking socket.
        """
        while True:
            try:
                return call()
            except (OpenSSL.SSL.WantReadError, OpenSSL.SSL.WantWriteError) as e:
                if self._timeout == 0:
                    raise
                left = None if self._at is None else self._at - time.monotonic()
                read = isinstance(e, OpenSSL.SSL.WantReadError)
                # A negative time would make poll() wait forever.
                if (left is not None and left <= 0) or not util.wait_for_socket(
                    self._sock, read=read, write=not read, timeout=left
                ):
                    raise timeout(timeout_message) from e
                if self._restart_on_write and not read:
                    self._start()


def _connection_closed() -> ssl.SSLError:
    return ssl.SSLZeroReturnError(ssl.SSL_ERROR_ZERO_RETURN, "TLS connection has been closed")


class WrappedSocket:
    """API-compatibility wrapper for Python OpenSSL's Connection class.

    This class wraps an OpenSSL Connection to provide an interface compatible
    with Python's standard library socket interface.
    """

    def __init__(
        self,
        connection: OpenSSL.SSL.Connection,
        socket: socket_cls,
        suppress_ragged_eofs: bool = True,
        context_supplier: Callable[[], OpenSSL.SSL.Context] | None = None,
    ) -> None:
        """Initialize a wrapped socket.

        Args:
            connection: The OpenSSL Connection to wrap.
            socket: The underlying socket.
            suppress_ragged_eofs: Whether to suppress ragged EOF errors.
            context_supplier: Returns the SSL context that accept() uses for each new
                connection. Without it, accept() uses the connection's own context.
        """
        self.connection = connection
        self.socket = socket
        self.suppress_ragged_eofs = suppress_ragged_eofs
        self._io_refs = 0
        self._closed = False
        self._context_supplier = context_supplier

    def fileno(self) -> int:
        """Return the socket's file descriptor."""
        return self.socket.fileno()

    def _decref_socketios(self) -> None:
        """Decrement socket IO reference count."""
        if self._io_refs > 0:
            self._io_refs -= 1
        if self._closed:
            self.close()

    def recv(self, bufsiz: int = 1024, flags: int | None = None) -> bytes:
        """Receive data from the socket.

        Args:
            bufsiz: Maximum amount of data to be received at once.
            flags: Optional socket flags.

        Returns:
            The received data.

        Raises:
            OSError: If a system call error occurs.
            ssl.SSLError: If an SSL error occurs.
            timeout: If a timeout occurs.
        """
        try:
            return _Deadline(self.socket).run(
                lambda: self.connection.recv(bufsiz, flags), "The read operation timed out"
            )
        except OpenSSL.SSL.SysCallError as e:
            if self.suppress_ragged_eofs and e.args == (-1, "Unexpected EOF"):
                return b""
            else:
                raise OSError(e.args[0], str(e)) from e
        except OpenSSL.SSL.ZeroReturnError as e:
            if self.connection.get_shutdown() == OpenSSL.SSL.RECEIVED_SHUTDOWN:
                return b""
            else:
                raise _connection_closed() from e
        except OpenSSL.SSL.WantReadError as e:
            # The socket is nonblocking.
            raise timeout("The read operation timed out") from e
        # TLS 1.3 post-handshake authentication
        except OpenSSL.SSL.Error as e:
            raise ssl.SSLError(f"read error: {e!r}") from e

    def recv_into(
        self,
        buffer: MutableSequence[int],
        nbytes: int | None = None,
        flags: int | None = None,
    ) -> int:
        """Receive data from the socket into a buffer.

        Args:
            buffer: Writable buffer where bytes will be copied.
            nbytes: Optional maximum number of bytes to receive.
            flags: Optional socket flags.

        Returns:
            The number of bytes received.

        Raises:
            OSError: If a system call error occurs.
            ssl.SSLError: If an SSL error occurs.
            timeout: If a timeout occurs.
        """
        try:
            return _Deadline(self.socket).run(
                lambda: self.connection.recv_into(buffer, nbytes, flags),
                "The read operation timed out",
            )
        except OpenSSL.SSL.SysCallError as e:
            if self.suppress_ragged_eofs and e.args == (-1, "Unexpected EOF"):
                return 0
            else:
                raise OSError(e.args[0], str(e)) from e
        except OpenSSL.SSL.ZeroReturnError as e:
            if self.connection.get_shutdown() == OpenSSL.SSL.RECEIVED_SHUTDOWN:
                return 0
            else:
                raise _connection_closed() from e
        except OpenSSL.SSL.WantReadError as e:
            # The socket is nonblocking.
            raise timeout("The read operation timed out") from e
        # TLS 1.3 post-handshake authentication
        except OpenSSL.SSL.Error as e:
            raise ssl.SSLError(f"read error: {e!r}") from e

    def settimeout(self, timeout: float) -> None:
        """Set the timeout on the socket.

        Args:
            timeout: The timeout value in seconds.
        """
        return self.socket.settimeout(timeout)

    def _write(self, data: bytes, flags: int = 0, restart_on_write: bool = False) -> int:
        """Send what one pyOpenSSL call accepts, with the errors of ssl.SSLSocket."""
        try:
            return _Deadline(self.socket, restart_on_write).run(
                lambda: self.connection.send(data, flags), "The write operation timed out"
            )
        except OpenSSL.SSL.SysCallError as e:
            raise OSError(e.args[0], str(e)) from e
        except OpenSSL.SSL.ZeroReturnError as e:
            # The peer closed during a handshake that the first write drives.
            raise _connection_closed() from e

    def sendall(self, data: bytes) -> None:
        """Send all data to the socket.

        The socket's timeout starts again whenever the socket accepts part of the data.

        After a timeout, the connection has to be closed. Part of the data may have been sent,
        and a later write could report success but send the rest of this data instead of its own.

        Args:
            data: The data to send.

        Raises:
            OSError: If a system call error occurs or the connection is closed.
            timeout: If a timeout occurs.
        """
        total_sent = 0
        while total_sent < len(data):
            chunk = data[total_sent : total_sent + SSL_WRITE_BLOCKSIZE]
            try:
                total_sent += self._write(chunk, restart_on_write=True)
            except OpenSSL.SSL.WantWriteError as e:
                # The socket is nonblocking.
                raise timeout("The write operation timed out") from e

    def send(self, data: bytes, flags: int = 0) -> int:
        """Send data to the socket.

        After a timeout, the connection has to be closed. Part of the data may have been sent,
        and a later write could report success but send the rest of this data instead of its own.

        Args:
            data: The data to send.
            flags: Optional flags for the send operation.

        Returns:
            The number of bytes sent, which can be less than the length of the data.

        Raises:
            OSError: If a system call error occurs or the connection is closed.
            timeout: If a timeout occurs.
            OpenSSL.SSL.WantWriteError: If the socket is nonblocking and its send buffer is full.
        """
        return self._write(data, flags)

    def shutdown(self, how: int) -> None:
        """Shutdown the socket connection.

        Args:
            how: How to shutdown the connection.

        Raises:
            ssl.SSLError: If an SSL error occurs during shutdown.
        """
        try:
            self.connection.shutdown()
        except OpenSSL.SSL.Error as e:
            raise ssl.SSLError(f"shutdown error: {e!r}") from e

    def close(self) -> None:
        """Close the socket."""
        self._closed = True
        if self._io_refs <= 0:
            self._real_close()

    def _real_close(self) -> None:
        """Actually close the underlying connection."""
        try:
            return self.connection.close()  # type: ignore[no-any-return]
        except OpenSSL.SSL.Error:
            return

    @overload
    def getpeercert(
        self, binary_form: Literal[False] = False
    ) -> _PeerCertRetDictType | None: ...

    @overload
    def getpeercert(self, binary_form: Literal[True]) -> bytes | None: ...

    @overload
    def getpeercert(self, binary_form: bool) -> _PeerCertRetType: ...

    def getpeercert(self, binary_form: bool = False) -> _PeerCertRetType:
        """Get the peer's certificate.

        Args:
            binary_form: If True, return the certificate in binary (DER) form.

        Returns:
            The peer certificate in the requested format, or None if no cert.
        """
        x509 = self.connection.get_peer_certificate()

        if not x509:
            return None

        if binary_form:
            return crypto.dump_certificate(crypto.FILETYPE_ASN1, x509)

        return {
            "subject": ((("commonName", x509.get_subject().CN),),),
            "subjectAltName": tuple(get_subj_alt_name(x509)),
        }

    def version(self) -> str:
        """Get the TLS protocol version.

        Returns:
            The TLS version string.
        """
        return self.connection.get_protocol_version_name()

    def selected_alpn_protocol(self) -> str | None:
        """Get the selected ALPN protocol.

        Returns:
            The selected ALPN protocol, or None if none was negotiated.
        """
        alpn_proto = self.connection.get_alpn_proto_negotiated()
        return alpn_proto.decode() if alpn_proto else None

    def accept(self) -> tuple[WrappedSocket, tuple[str, int]]:
        """Accept a new connection.

        Returns:
            A tuple of (wrapped socket, address).
        """
        client_socket, address = self.socket.accept()
        # A listener of a context that follows its source accepts with the current one.
        supplier = self._context_supplier
        context = supplier() if supplier else self.connection.get_context()
        cnx = OpenSSL.SSL.Connection(context, client_socket)
        cnx.set_accept_state()

        return WrappedSocket(cnx, client_socket), address


WrappedSocket.makefile = socket_cls.makefile  # type: ignore[attr-defined]


_NO_UNAUTHENTICATED_SUITES = b":!aNULL:!eNULL"


@dataclasses.dataclass(frozen=True)
class _Settings:
    """What the caller configured on a SpiffeSSLContext.

    It is applied to every SSL context the SpiffeSSLContext builds, so that a source
    update never loses a setting.
    """

    verify_mode: int = _stdlib_to_openssl_verify[ssl.CERT_REQUIRED]
    verify_flags: int | None = None
    ciphers: bytes | None = None
    alpn_protocols: tuple[bytes, ...] | None = None
    options: int = 0
    # True once options or a version limit was set: only then are options applied.
    options_set: bool = False
    minimum_version: int = ssl.TLSVersion.MINIMUM_SUPPORTED
    maximum_version: int = ssl.TLSVersion.MAXIMUM_SUPPORTED


class SpiffeSSLContext:
    """SSL context that supports automatic refresh of SPIFFE X.509 SVIDs.

    It can replace a standard library ssl.SSLContext only in clients that call its
    wrap_socket method, such as synchronous httpx. It has no wrap_bio, so it doesn't
    support asyncio. It follows an X509Source as certificates rotate.

    Peers are always authenticated as X509-SVIDs against the source's current bundle
    for their trust domain, unless verify_mode is set to ssl.CERT_NONE. The hostname
    is not checked and no particular SPIFFE ID is required. Verification has two passes:
    OpenSSL checks the chain against the context's store, honoring verify_flags, and the
    chain must then validate against the bundle of the peer's trust domain alone, with
    default flags. If the source is closed or has failed, handshakes that verify a peer
    certificate fail. A server with verify_mode ssl.CERT_OPTIONAL still completes
    handshakes with clients that present no certificate.

    Every source update, and every change of a setting, builds a complete new SSL
    context from the source's current state and the settings, and replaces the previous
    one. Sockets wrapped earlier keep the context they were created with.

    A server doesn't resume TLS sessions, and none of its settings change that: every
    handshake is a full one, and peer verification applies to each as verify_mode
    configures it.

    Example:
        import httpx
        from spiffe import X509Source
        from spiffetls import SpiffeSSLContext

        with (
            X509Source(timeout_in_seconds=30) as x509_source,
            # Accepts any SPIFFE ID from a trusted domain.
            # Use dial() with authorize_fn to require a specific peer.
            httpx.Client(verify=SpiffeSSLContext(x509_source)) as client,
        ):
            response = client.get("https://service.example.org/data")
            response.raise_for_status()
    """

    def __init__(
        self,
        x509_source: X509Source,
        use_system_trusted_cas: bool = False,
        protocol: int = SSL.TLS_CLIENT_METHOD,
    ) -> None:
        """Initialize a SpiffeSSLContext.

        Args:
            x509_source: The X509Source providing SPIFFE certificates.
            use_system_trusted_cas: Deprecated. It has no effect: system roots never
                authenticate a peer. Passing True emits a FutureWarning.
            protocol: The SSL/TLS protocol method to use.
        """
        if use_system_trusted_cas:
            warnings.warn(
                'use_system_trusted_cas is deprecated and has no effect: '
                'system roots never authenticate a peer.',
                FutureWarning,
                stacklevel=2,
            )

        self.protocol = protocol
        self._x509_source = x509_source
        self._settings = _Settings()
        self.check_hostname = False
        # Subscribes first, then builds the first context. The follower's lock also
        # serializes changes of the settings with the source updates.
        self._follower = FollowSource(
            x509_source, SpiffeSSLContext._refresh, SpiffeSSLContext._log_refreshed
        )
        self._follower.start(self._create)

    @property
    def __class__(self) -> type:
        """Return ssl.SSLContext as the class for compatibility with type checks."""
        return ssl.SSLContext

    @__class__.setter
    def __class__(self, value: type) -> None:
        raise TypeError(f"__class__ assignment is not supported for {type(self).__name__}")

    def _new_context(self, settings: _Settings) -> SSL.Context:
        """Builds a complete SSL context from the source's current state and settings."""
        ctx = build_context(self.protocol, self._x509_source, None, settings.verify_mode)
        if settings.verify_flags is not None:
            cert_store = ctx.get_cert_store()
            if cert_store is None:
                raise RuntimeError("OpenSSL certificate store is unavailable")
            cert_store.set_flags(settings.verify_flags)
        if settings.ciphers is not None:
            # A suite without server authentication completes a handshake in which no
            # certificate is sent, so the peer is never verified.
            ctx.set_cipher_list(settings.ciphers + _NO_UNAUTHENTICATED_SUITES)
        if settings.alpn_protocols is not None:
            ctx.set_alpn_protos(list(settings.alpn_protocols))
        if settings.options_set:
            ctx.set_options(
                settings.options
                | _openssl_to_ssl_minimum_version[settings.minimum_version]
                | _openssl_to_ssl_maximum_version[settings.maximum_version]
            )
        return ctx

    def _create(self) -> SpiffeSSLContext:
        """Builds the first SSL context. Called with the follower's lock held."""
        self._ctx = self._new_context(self._settings)
        return self

    def _refresh(self) -> None:
        """Replaces the SSL context with one built from the source's current state.

        Called with the follower's lock held.
        """
        self._ctx = self._new_context(self._settings)

    @staticmethod
    def _log_refreshed() -> None:
        """Called after the follower's lock is released."""
        _logger.info("SSL context rebuilt after a source update.")

    def _configure(self, **changes: object) -> None:
        """Applies a change of settings by replacing the SSL context.

        Setting the value that was last set changes nothing. HTTP clients set ALPN
        and the verify mode before every connection. If the new context cannot be built,
        for example because the source is closed, the settings and the context stay as
        they were and the error is raised.
        """
        with self._follower.lock:
            settings = dataclasses.replace(self._settings, **changes)  # type: ignore[arg-type]
            if settings == self._settings:
                return
            ctx = self._new_context(settings)
            self._settings = settings
            self._ctx = ctx

    @property
    def options(self) -> int:
        """Get the SSL options bitmask."""
        return self._settings.options

    @options.setter
    def options(self, value: int) -> None:
        """Set the SSL options bitmask.

        Args:
            value: The options bitmask.
        """
        self._configure(options=value, options_set=True)

    @property
    def verify_flags(self) -> int:
        """Get the certificate verification flags."""
        flags = self._settings.verify_flags
        return ssl.VERIFY_X509_TRUSTED_FIRST if flags is None else flags

    @verify_flags.setter
    def verify_flags(self, value: int) -> None:
        """Set the certificate verification flags.

        The flags apply to OpenSSL's verification against the context's store. The check
        against the bundle of the peer's trust domain always uses default flags.

        Args:
            value: The verification flags.
        """
        self._configure(verify_flags=value)

    @property
    def verify_mode(self) -> int:
        """Get the certificate verification mode."""
        return _openssl_to_stdlib_verify[self._ctx.get_verify_mode()]

    @verify_mode.setter
    def verify_mode(self, value: ssl.VerifyMode) -> None:
        """Set the certificate verification mode.

        Args:
            value: The verification mode.
        """
        self._configure(verify_mode=_stdlib_to_openssl_verify[value])

    def set_default_verify_paths(self) -> None:
        """Set default verification paths (no-op for SPIFFE contexts)."""
        pass

    def set_ciphers(self, ciphers: bytes | str) -> None:
        """Set the available ciphers for the SSL connection.

        Suites without authentication (aNULL) or without encryption (eNULL) are always
        removed from the list, so that a peer always presents a certificate to verify.

        Args:
            ciphers: The cipher list string.

        Raises:
            ValueError: If the string contains a NUL character.
        """
        if isinstance(ciphers, str):
            ciphers = ciphers.encode("utf-8")
        if b"\x00" in ciphers:
            # OpenSSL would stop reading at the NUL, before the suites removed below.
            raise ValueError("embedded null character")
        self._configure(ciphers=ciphers)

    def load_verify_locations(
        self,
        cafile: str | None = None,
        capath: str | None = None,
        cadata: bytes | None = None,
    ) -> None:
        """Load verification locations (no-op for SPIFFE contexts).

        Args:
            cafile: Path to CA certificate file (unused).
            capath: Path to CA certificate directory (unused).
            cadata: CA certificate data (unused).
        """
        pass

    def load_cert_chain(
        self,
        certfile: str,
        keyfile: str | None = None,
        password: str | None = None,
    ) -> None:
        """Load certificate chain (no-op for SPIFFE contexts).

        Args:
            certfile: Path to certificate file (unused).
            keyfile: Path to key file (unused).
            password: Password for encrypted key (unused).
        """
        pass

    def set_alpn_protocols(self, protocols: list[bytes | str]) -> None:
        """Set ALPN protocols to advertise during handshake.

        Args:
            protocols: List of ALPN protocol identifiers.
        """
        self._configure(alpn_protocols=tuple(util.to_bytes(p, "ascii") for p in protocols))

    def wrap_socket(
        self,
        sock: socket_cls,
        server_side: bool = False,
        do_handshake_on_connect: bool = True,
        suppress_ragged_eofs: bool = True,
        server_hostname: bytes | str | None = None,
    ) -> WrappedSocket:
        """Wrap a socket with SSL/TLS.

        Args:
            sock: The socket to wrap.
            server_side: Whether this is a server-side socket.
            do_handshake_on_connect: Whether to perform the handshake immediately.
            suppress_ragged_eofs: Whether to suppress ragged EOF errors.
            server_hostname: The expected server hostname for SNI.

        Returns:
            A WrappedSocket instance.

        Raises:
            ssl.SSLError: If the handshake fails.
            timeout: If the handshake times out.
        """
        # One read: the context may be replaced by a source update at any time.
        cnx = OpenSSL.SSL.Connection(self._ctx, sock)

        # If server_hostname is an IP, don't use it for SNI, per RFC6066 Section 3
        if server_hostname and not util.is_ipaddress(server_hostname):
            if isinstance(server_hostname, str):
                server_hostname = server_hostname.encode("utf-8")
            cnx.set_tlsext_host_name(server_hostname)

        if server_side:
            cnx.set_accept_state()
        else:
            cnx.set_connect_state()

        if do_handshake_on_connect and not server_side:
            try:
                _Deadline(sock).run(cnx.do_handshake, "select timed out")
            except OpenSSL.SSL.WantReadError as e:
                # The socket is nonblocking.
                raise timeout("select timed out") from e
            except OpenSSL.SSL.Error as e:
                raise ssl.SSLError(f"bad handshake: {e!r}") from e

        # Only a server-side socket can be a listener that accepts connections. A client
        # socket keeps no reference to this context.
        supplier = (lambda: self._ctx) if server_side else None
        return WrappedSocket(cnx, sock, context_supplier=supplier)

    @property
    def minimum_version(self) -> int:
        """Get the minimum TLS version."""
        return self._settings.minimum_version

    @minimum_version.setter
    def minimum_version(self, minimum_version: int) -> None:
        """Set the minimum TLS version.

        Args:
            minimum_version: The minimum TLS version to support.
        """
        self._configure(minimum_version=minimum_version, options_set=True)

    @property
    def maximum_version(self) -> int:
        """Get the maximum TLS version."""
        return self._settings.maximum_version

    @maximum_version.setter
    def maximum_version(self, maximum_version: int) -> None:
        """Set the maximum TLS version.

        Args:
            maximum_version: The maximum TLS version to support.
        """
        self._configure(maximum_version=maximum_version, options_set=True)
