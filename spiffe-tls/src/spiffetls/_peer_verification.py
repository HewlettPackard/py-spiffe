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

"""Mandatory SPIFFE authentication of TLS peer certificates.

OpenSSL first checks the peer chain against the SSL context's certificate store,
which accumulates the authorities of every bundle. That check can only reject.
A peer is authenticated only if its leaf also meets the X509-SVID leaf profile and
its chain validates against the bundle of the leaf's own trust domain alone.
"""

import logging
import weakref
from typing import Callable, Dict, List, Optional

from OpenSSL import SSL, crypto
from cryptography import x509
from cryptography.x509.oid import ExtensionOID

from spiffe.spiffe_id.spiffe_id import SCHEME_PREFIX, SpiffeId, SpiffeIdError
from spiffe.utils.errors import X509CertificateError
from spiffe.workloadapi.x509_source import X509Source

_logger: logging.Logger = logging.getLogger(__name__)

VerifyCallback = Callable[[SSL.Connection, crypto.X509, int, int, int], bool]


def peer_verify_callback(
    x509_source: X509Source,
    authorize_fn: Optional[Callable[[crypto.X509], bool]],
) -> VerifyCallback:
    """Returns the OpenSSL verify callback for an SSL context.

    authorize_fn runs only for a peer that has already been authenticated; it can
    narrow the set of accepted peers but never widen it. Only a return value of True
    accepts; any other value or an exception rejects the peer.
    """
    # OpenSSL does not expose the peer's intermediates to a server while it verifies,
    # so they are collected per connection from the calls for depths above the leaf.
    chains: "weakref.WeakKeyDictionary[SSL.Connection, Dict[int, crypto.X509]]" = (
        weakref.WeakKeyDictionary()
    )

    def verify_callback(
        connection: SSL.Connection,
        cert: crypto.X509,
        errno: int,
        depth: int,
        preverify_ok: int,
    ) -> bool:
        if not preverify_ok:
            return False
        if depth > 0:
            chains.setdefault(connection, {})[depth] = cert
            return True

        try:
            intermediates = list(chains.get(connection, {}).values())
            _authenticate_peer(x509_source, cert, intermediates)
        except Exception as err:
            # Fail closed: any failure to complete verification rejects the peer.
            _log_rejection("{}", err)
            return False

        if authorize_fn is None:
            return True
        # pyOpenSSL keeps an exception raised here on the SSL context and raises it from
        # the next failing call of any connection made from that context, so none may
        # escape. Only True authorizes: a coroutine or an error string is truthy.
        try:
            authorized = authorize_fn(cert)
        except Exception as err:
            _log_rejection("authorize_fn raised {!r}", err)
            return False
        if authorized is not True:
            if authorized is not False:
                _log_rejection("authorize_fn returned {}, not bool", type(authorized).__name__)
            return False
        return True

    return verify_callback


MAX_LOG_MESSAGE = 512


def bounded(message: str) -> str:
    """Cuts a log message that may hold text chosen by the peer to MAX_LOG_MESSAGE
    characters, followed by the original length."""
    if len(message) <= MAX_LOG_MESSAGE:
        return message
    return f"{message[:MAX_LOG_MESSAGE]}... ({len(message)} characters)"


def _log_rejection(reason: str, *args: object) -> None:
    """Logs why a peer was rejected.

    Formatting happens here so that nothing raised while building or logging the message,
    for example by an exception's __repr__, leaves the verify callback.
    """
    try:
        _logger.error(bounded("Rejected peer certificate: " + reason.format(*args)))
    except Exception:
        pass


def spiffe_id_from_cert(cert: x509.Certificate) -> SpiffeId:
    """Returns the SPIFFE ID in the single URI SAN of a certificate.

    Raises:
        X509CertificateError: If there is not exactly one URI SAN or it is not a
        valid SPIFFE ID.
    """
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
    except x509.ExtensionNotFound as e:
        raise X509CertificateError(
            'Certificate does not contain a Subject Alternative Name extension'
        ) from e

    san_value = ext.value
    if not isinstance(san_value, x509.SubjectAlternativeName):
        raise X509CertificateError(
            'Certificate does not contain a valid Subject Alternative Name extension'
        )

    uri_sans = san_value.get_values_for_type(x509.UniformResourceIdentifier)
    if len(uri_sans) == 0:
        raise X509CertificateError(
            'Certificate does not contain a URI SAN (expected exactly one SPIFFE ID)'
        )

    if len(uri_sans) != 1:
        raise X509CertificateError(
            'Certificate contains multiple URI SAN entries (expected exactly one SPIFFE ID)'
        )

    uri = uri_sans[0]
    # The scheme is case-insensitive; SpiffeId normalizes it.
    if uri[: len(SCHEME_PREFIX)].lower() != SCHEME_PREFIX:
        raise X509CertificateError('Certificate URI SAN is not a SPIFFE ID')

    try:
        return SpiffeId(uri)
    except SpiffeIdError as e:
        raise X509CertificateError(
            f'Certificate contains a malformed SPIFFE ID in the URI SAN: {uri!r}'
        ) from e


def _authenticate_peer(
    x509_source: X509Source,
    cert: crypto.X509,
    intermediates: List[crypto.X509],
) -> None:
    """Raises unless cert is an X509-SVID issued under its own trust domain's bundle."""
    leaf = cert.to_cryptography()
    spiffe_id = spiffe_id_from_cert(leaf)
    if not spiffe_id.path:
        raise X509CertificateError(f"Leaf SPIFFE ID has no path: '{spiffe_id}'")
    _check_leaf_constraints(leaf)

    # Read from the source on every handshake so that the decision follows its
    # current state. Raises if the source is closed or has failed.
    bundle = x509_source.get_bundle_for_trust_domain(spiffe_id.trust_domain)
    if bundle is None:
        raise X509CertificateError(
            f"No X.509 bundle for trust domain '{spiffe_id.trust_domain}'"
        )

    # A new store holds only these authorities: no other bundle and no system roots.
    store = crypto.X509Store()
    for authority in bundle.x509_authorities:
        store.add_cert(crypto.X509.from_cryptography(authority))
    try:
        crypto.X509StoreContext(store, cert, intermediates).verify_certificate()
    except crypto.X509StoreContextError as e:
        # The ID is read from a certificate that has not been authenticated.
        raise X509CertificateError(
            f"Peer chain for claimed SPIFFE ID '{spiffe_id}' does not validate against "
            f"the bundle of trust domain '{spiffe_id.trust_domain}': {e}"
        ) from e


def _check_leaf_constraints(leaf: x509.Certificate) -> None:
    """Applies the X509-SVID section 5.2 basic constraints and key usage rules."""
    try:
        basic_constraints = leaf.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
    except x509.ExtensionNotFound:
        pass
    else:
        if basic_constraints.ca:
            raise X509CertificateError('Leaf certificate has the CA flag set')

    try:
        key_usage = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        pass
    else:
        if key_usage.key_cert_sign or key_usage.crl_sign:
            raise X509CertificateError(
                "Leaf certificate has 'keyCertSign' or 'cRLSign' key usage"
            )
