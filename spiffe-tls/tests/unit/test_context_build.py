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

# How one SSL context is built from the source.

from __future__ import annotations

import warnings
from typing import Any, List

import pytest
from OpenSSL import SSL, crypto
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from spiffetls import ListenOptions, listen
from spiffetls.mode import ServerTlsMode
from spiffetls._context_generation import build_context
from spiffetls.errors import SslContextError

from peer_harness import AcceptLoop, ScriptedSource, fetch_presented_chain, x509_response
from peer_pki import authority, leaf

OWN_ID = "spiffe://a.test/server"

CA = authority("CA a.test", "spiffe://a.test")
CA_NEW = authority("CA a.test rotated", "spiffe://a.test")
INTERMEDIATE = authority("CA a.test intermediate", "spiffe://a.test", parent=CA)


def _der(obj: Any) -> bytes:
    """DER of a certificate given as a cryptography or a pyOpenSSL object."""
    cert: x509.Certificate = obj.to_cryptography() if isinstance(obj, crypto.X509) else obj
    return cert.public_bytes(serialization.Encoding.DER)


def test_context_comes_from_one_source_snapshot(monkeypatch: pytest.MonkeyPatch) -> None:
    old = leaf(CA, [OWN_ID])
    new = leaf(CA_NEW, [OWN_ID])
    scripted = ScriptedSource(x509_response(old, OWN_ID, [CA]))
    leaves: List[bytes] = []
    authorities: List[bytes] = []
    use_certificate = SSL.Context.use_certificate
    use_privatekey = SSL.Context.use_privatekey
    add_cert = crypto.X509Store.add_cert
    updated: List[bool] = []

    def recording_use_certificate(self: SSL.Context, cert: Any) -> None:
        leaves.append(_der(cert))
        use_certificate(self, cert)

    def update_while_loading(self: SSL.Context, key: Any) -> None:
        # The source changes after the credentials were read and before the bundles.
        if not updated:
            updated.append(True)
            scripted.update(x509_response(new, OWN_ID, [CA_NEW]))
        use_privatekey(self, key)

    def recording_add_cert(self: crypto.X509Store, cert: crypto.X509) -> None:
        authorities.append(_der(cert))
        add_cert(self, cert)

    monkeypatch.setattr(SSL.Context, "use_certificate", recording_use_certificate)
    monkeypatch.setattr(SSL.Context, "use_privatekey", update_while_loading)
    monkeypatch.setattr(crypto.X509Store, "add_cert", recording_add_cert)
    try:
        build_context(SSL.TLS_SERVER_METHOD, scripted.source, None, SSL.VERIFY_NONE)
    finally:
        scripted.source.close()

    assert updated, "the source was not updated during the build"
    assert leaves == [_der(old.cert)]
    assert authorities == [_der(CA.cert)]


def test_building_and_rotating_a_context_passes_no_deprecated_pyopenssl_arguments() -> None:
    first = leaf(INTERMEDIATE, [OWN_ID])
    second = leaf(INTERMEDIATE, [OWN_ID])
    scripted = ScriptedSource(x509_response(first, OWN_ID, [CA]))
    try:
        with warnings.catch_warnings():
            # An update that raised the warning would be logged and not published.
            warnings.simplefilter("error", DeprecationWarning)
            build_context(SSL.TLS_SERVER_METHOD, scripted.source, None, SSL.VERIFY_NONE)
            server = listen(
                "127.0.0.1:0", scripted.source, ListenOptions(tls_mode=ServerTlsMode.TLS)
            )
            server.settimeout(0.1)
            loop = AcceptLoop(lambda: server.accept()[0])
            try:
                scripted.update(x509_response(second, OWN_ID, [CA]))

                assert fetch_presented_chain(server.getsockname()[:2]) == [
                    _der(second.cert),
                    _der(INTERMEDIATE.cert),
                ]
            finally:
                server.close()
                loop.stop()
    finally:
        scripted.source.close()


# A setup failure names the stage that failed and keeps the original error.


def _build(source: ScriptedSource) -> None:
    build_context(SSL.TLS_SERVER_METHOD, source.source, None, SSL.VERIFY_PEER)


def _scripted() -> ScriptedSource:
    return ScriptedSource(x509_response(leaf(INTERMEDIATE, [OWN_ID]), OWN_ID, [CA]))


@pytest.mark.parametrize(
    "method,injected,stage",
    [
        ("use_privatekey", SSL.Error([("SSL routines", "", "scripted")]), "loading the SVID"),
        ("use_privatekey", RuntimeError("scripted"), "loading the SVID"),
        (
            "set_verify",
            SSL.Error([("SSL routines", "", "scripted")]),
            "configuring peer verification",
        ),
        ("set_options", RuntimeError("scripted"), "disabling TLS renegotiation"),
        (
            "set_session_cache_mode",
            RuntimeError("scripted"),
            "disabling TLS session resumption",
        ),
    ],
    ids=[
        "key-openssl-error",
        "key-other-error",
        "verify-openssl-error",
        "options-other-error",
        "session-cache-other-error",
    ],
)
def test_setup_failure_names_its_stage_and_keeps_the_cause(
    monkeypatch: pytest.MonkeyPatch, method: str, injected: Exception, stage: str
) -> None:
    def fail(*args: object, **kwargs: object) -> None:
        raise injected

    scripted = _scripted()
    monkeypatch.setattr(SSL.Context, method, fail)
    try:
        with pytest.raises(SslContextError) as caught:
            _build(scripted)
    finally:
        scripted.source.close()

    assert stage in str(caught.value)
    assert caught.value.cause is injected
    assert caught.value.__cause__ is injected


def test_certificate_store_failure_names_the_authorities_stage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    injected = RuntimeError("scripted")

    def fail(*args: object, **kwargs: object) -> None:
        raise injected

    scripted = _scripted()
    monkeypatch.setattr(crypto.X509Store, "add_cert", fail)
    try:
        with pytest.raises(SslContextError) as caught:
            _build(scripted)
    finally:
        scripted.source.close()

    assert "loading the trusted authorities" in str(caught.value)
    assert caught.value.cause is injected


def test_closed_source_names_the_source_stage() -> None:
    scripted = _scripted()
    scripted.source.close()

    with pytest.raises(SslContextError) as caught:
        _build(scripted)

    assert "reading the X509Source" in str(caught.value)
    assert caught.value.cause is not None


def test_context_creation_failure_is_reported_as_a_setup_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scripted = _scripted()
    try:
        with pytest.raises(SslContextError) as caught:
            build_context(-1, scripted.source, None, SSL.VERIFY_PEER)
    finally:
        scripted.source.close()

    assert "creating the SSL context" in str(caught.value)
