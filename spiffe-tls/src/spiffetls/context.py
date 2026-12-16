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
import warnings
import weakref
from typing import Callable, Optional

from OpenSSL import SSL, crypto

from spiffe.workloadapi.x509_source import X509Source
from spiffetls._context_generation import (
    build_context,
    load_ca_bundles,
    load_certificate_chain,
)
from spiffetls.errors import SslContextError

_logger: logging.Logger = logging.getLogger(__name__)


def create_ssl_context(
    method: int,
    x509_source: X509Source,
    authorize_fn: Optional[Callable[[crypto.X509], bool]] = None,
    verify_mode: int = SSL.VERIFY_PEER | SSL.VERIFY_FAIL_IF_NO_PEER_CERT,
    use_system_trusted_cas: bool = False,
) -> SSL.Context:
    """Configures and returns an SSL context for secure connections.

    This function abstracts the complexity of configuring SSL contexts with
    certificates provided by a X509Source, including setting up custom
    certificate verification if needed.

    When verify_mode includes SSL.VERIFY_PEER, a certificate presented by the peer is
    accepted only if it meets the X509-SVID leaf profile and its chain validates
    against the source's current bundle for the trust domain of its SPIFFE ID. This
    applies with or without authorize_fn, which runs only for peers that passed.
    Replacing the verify callback on the returned context removes these checks.
    As returned, the context doesn't resume TLS sessions: every handshake is a full one,
    and these checks and authorize_fn apply to each as configured. Turning its session
    cache back on and setting a session ID context makes resumption possible, and
    resumed handshakes skip them. Such a change stays across source updates, which
    update this context in place. pyOpenSSL 26.2 and later accept it only before a
    connection has been created from the context.

    Deprecated: calling this function emits a FutureWarning, and it will be removed in a
    future release. The returned context is updated in place when the source changes.
    The subscription keeps only a weak reference to the context. Once the context is garbage
    collected, the next source update removes the subscription.
    pyOpenSSL 26.2 and later refuse to change a context once a connection has been created
    from it. From then on the source still takes each update, but installing the new SVID
    into this context fails and the source logs the error. The context keeps presenting its
    previous SVID: peers receive it until it expires, and handshakes fail after that.
    Authorities added to the source's bundles are still added to the context's trust store.
    With earlier pyOpenSSL versions updates apply, but the certificate chain grows with each
    update, the SVID it replaced can stay presentable to peers that only support another key
    type, and an update can overlap with threads that create connections from it. Use
    listen() or SpiffeSSLContext, which build a new context for every source update, or
    dial(), which builds one context per call.

    Args:
        method: SSL method to use (e.g., SSL.TLS_SERVER_METHOD).
        x509_source: Provides the certificates and private keys.
        authorize_fn: Optional callback that further restricts the accepted peers.
            It runs only for authenticated peers. Only a return value of True accepts the peer; False, any other value, or an exception rejects it.
        verify_mode: Determines the SSL certificate verification strategy.
        use_system_trusted_cas (bool): Deprecated. It has no effect: system roots never
            authenticate a peer. Passing True makes this function emit an additional
            FutureWarning. Default is False.

    Returns:
        Configured SSL.Context object.

    Raises:
        SslContextError: If SSL context configuration fails.
    """
    warnings.warn(
        'create_ssl_context is deprecated and will be removed in a future release. '
        'With pyOpenSSL 26.2 or later, once a connection has been created from its '
        'context, the context keeps presenting its previous SVID after the source '
        'rotates it. Use listen() or SpiffeSSLContext, which build a new context for '
        'every update, or dial(), which builds one context per call.',
        FutureWarning,
        stacklevel=2,
    )

    if use_system_trusted_cas:
        warnings.warn(
            'use_system_trusted_cas is deprecated and has no effect: '
            'system roots never authenticate a peer.',
            FutureWarning,
            stacklevel=2,
        )

    ssl_context = build_context(method, x509_source, authorize_fn, verify_mode)

    context_ref = weakref.ref(ssl_context)

    def on_update() -> None:
        context = context_ref()
        if context is None:
            x509_source.unsubscribe_for_updates(on_update)
            return
        _on_source_update(context, x509_source)

    try:
        x509_source.subscribe_for_updates(on_update)
    except Exception as err:
        raise SslContextError("Unexpected error during SSL context setup", err) from err

    return ssl_context


def _on_source_update(ssl_context: SSL.Context, x509_source: X509Source) -> None:
    """
    Callback function to reload certificates.
    """
    snapshot = x509_source.get_x509_context()
    load_ca_bundles(ssl_context, snapshot.x509_bundle_set.bundles)
    load_certificate_chain(ssl_context, snapshot.default_svid)
    _logger.info("Certificates updated in SSL context.")
