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

"""Complete SSL contexts, built from the source's current state.

A context that another thread can use is never modified. On every source update the
owner of a long-lived endpoint builds a new context with build_context and publishes
it with one reference swap. Handshakes then see either the previous context or the new
one, each complete, and nothing of an earlier generation remains presentable.
"""

import logging
import threading
import weakref
from typing import Callable, Generic, Iterable, Optional, TypeVar

from OpenSSL import SSL, crypto

from spiffe.bundle.x509_bundle.x509_bundle import X509Bundle
from spiffe.svid.x509_svid import X509Svid
from spiffe.workloadapi.x509_source import X509Source
from spiffetls._peer_verification import peer_verify_callback
from spiffetls.errors import SslContextError

_logger: logging.Logger = logging.getLogger(__name__)

T = TypeVar('T')
S = TypeVar('S')

_OP_NO_RENEGOTIATION: int = getattr(SSL, 'OP_NO_RENEGOTIATION')


def build_context(
    method: int,
    x509_source: X509Source,
    authorize_fn: Optional[Callable[[crypto.X509], bool]],
    verify_mode: int,
) -> SSL.Context:
    """Builds a new, complete SSL context from the source's current state.

    The context holds the current SVID (key, certificate and intermediates), the
    authorities of the current bundles, the peer verification callback and its
    options. It is not shared with any other thread until the caller publishes it.

    Raises:
        SslContextError: If the context cannot be configured.
    """
    ssl_context = _stage("creating the SSL context", SSL.Context, method)
    # One snapshot: the key, the chain and the authorities of a context all belong
    # to the same generation, whatever the source does while the context is built.
    snapshot = _stage("reading the X509Source", x509_source.get_x509_context)
    _stage("loading the SVID", load_certificate_chain, ssl_context, snapshot.default_svid)
    _stage(
        "loading the trusted authorities",
        load_ca_bundles,
        ssl_context,
        snapshot.x509_bundle_set.bundles,
    )
    # A peer cannot renegotiate after its certificate was verified.
    _stage("disabling TLS renegotiation", ssl_context.set_options, _OP_NO_RENEGOTIATION)
    # A resumed handshake skips peer verification.
    _stage("disabling TLS session resumption", disable_session_resumption, ssl_context)
    _stage(
        "configuring peer verification",
        ssl_context.set_verify,
        verify_mode,
        peer_verify_callback(x509_source, authorize_fn),
    )
    return ssl_context


def _stage(detail: str, step: Callable[..., S], *args: object) -> S:
    """Runs one step of the setup. A failure names the step and keeps the cause."""
    try:
        return step(*args)
    except Exception as err:
        raise SslContextError(detail, err) from err


def load_certificate_chain(ssl_context: SSL.Context, svid: X509Svid) -> None:
    """Loads an SVID: leaf certificate, private key and intermediates."""
    # pyOpenSSL 26 takes cryptography objects. The key is handed over without an
    # intermediate PEM copy.
    ssl_context.use_certificate(svid.leaf)  # type: ignore[arg-type]
    ssl_context.use_privatekey(svid.private_key)  # type: ignore[arg-type]

    # Ensure the private key and certificate match
    ssl_context.check_privatekey()

    # Load the rest of certificate chain
    for cert in svid.cert_chain[1:]:
        ssl_context.add_extra_chain_cert(cert)  # type: ignore[arg-type]


def disable_session_resumption(ssl_context: SSL.Context) -> None:
    """Makes every handshake on the context a full one.

    A resumed handshake does not run the verify callback, so neither the SPIFFE
    checks nor authorize_fn would see the peer, and an expired peer certificate would
    not be noticed. OP_NO_TICKET stops stateless tickets, but OpenSSL then keeps
    sessions in its cache instead (TLS 1.2 session IDs, TLS 1.3 stateful tickets),
    so the cache is turned off too. Either setting alone still allows resumption
    once a session ID context is set.

    Both settings apply in every role: a context's method does not decide which side
    of a connection it serves (TLS_METHOD serves both), and clients created by dial()
    and SpiffeSSLContext never offer a session.
    """
    ssl_context.set_options(SSL.OP_NO_TICKET)
    ssl_context.set_session_cache_mode(SSL.SESS_CACHE_OFF)


def load_ca_bundles(ssl_context: SSL.Context, bundles: Iterable[X509Bundle]) -> None:
    """Adds the authorities of the bundles to the context's store."""
    cert_store = ssl_context.get_cert_store()
    if cert_store is None:
        raise RuntimeError("SSL context certificate store is unavailable")
    for bundle in bundles:
        for ca_cert in bundle.x509_authorities:
            cert_store.add_cert(crypto.X509.from_cryptography(ca_cert))


class FollowSource(Generic[T]):
    """Keeps a long-lived endpoint on the context of the source's latest generation.

    start() subscribes first and only then creates the endpoint, with the lock held.
    The endpoint is therefore built from the state of the source after the
    subscription: an update that completes during construction is either part of
    that state or delivered to refresh() once construction is done. Builds and
    refreshes run one at a time and each reads the source when it runs, so an older
    build can never replace a newer one.

    The subscription does not keep the endpoint alive and removes itself once the
    endpoint is gone; stop() ends it earlier. If refresh fails, the endpoint keeps the
    context it has: peers are still authenticated against the source's current state on
    every handshake.

    The outcome of a refresh is logged, and on_refreshed is called, only after the
    lock is released. A log handler may use the endpoint, for example to send the
    record over HTTPS, and its setters take the same lock.
    """

    def __init__(
        self,
        x509_source: X509Source,
        refresh: Callable[[T], None],
        on_refreshed: Optional[Callable[[], None]] = None,
    ) -> None:
        self._source = x509_source
        self._refresh = refresh
        self._on_refreshed = on_refreshed
        self._lock = threading.Lock()
        self._endpoint: Optional["weakref.ReferenceType[T]"] = None
        self._stopped = False
        self._unsubscribing = False
        self._unsubscribed = False

    @property
    def lock(self) -> threading.Lock:
        """Held while a context is built and published. Not reentrant."""
        return self._lock

    def start(self, create: Callable[[], T]) -> T:
        """Subscribes to the source, then returns create()'s endpoint.

        create runs with the lock held. If start raises, the subscription is removed.
        """
        try:
            with self._lock:
                self._source.subscribe_for_updates(self._on_update)
                endpoint = create()
                self._endpoint = weakref.ref(endpoint)
            return endpoint
        except BaseException:
            # An interruption can arrive before or after the callback is registered.
            # Unsubscribing one that isn't registered does nothing.
            self._source.unsubscribe_for_updates(self._on_update)
            raise

    def stop(self) -> None:
        """Ends the subscription: an update that arrives later doesn't refresh the endpoint.

        Doesn't take the lock, so it doesn't wait for a refresh that is already running.
        """
        # Set as well, because the source may already be about to call _on_update.
        self._stopped = True
        if self._unsubscribing or self._unsubscribed:
            # A signal handler may call this while its thread is unsubscribing. The
            # source's lock isn't reentrant, so unsubscribing again could deadlock.
            return
        try:
            self._unsubscribing = True
            self._source.unsubscribe_for_updates(self._on_update)
            self._unsubscribed = True
        finally:
            # If it was interrupted, the next call tries again.
            self._unsubscribing = False

    def _on_update(self) -> None:
        error: Optional[Exception] = None
        with self._lock:
            if self._endpoint is None:
                return
            endpoint = None if self._stopped else self._endpoint()
            if endpoint is None:
                self._source.unsubscribe_for_updates(self._on_update)
                return
            try:
                self._refresh(endpoint)
            except Exception as err:
                error = err
        if error is not None:
            _logger.error(f"Keeping the previous SSL context, the update failed: {error}")
        elif self._on_refreshed is not None:
            self._on_refreshed()
