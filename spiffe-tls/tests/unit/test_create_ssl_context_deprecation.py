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

# create_ssl_context returns a context that is updated in place. It warns, and the
# supported entry points do not.

from __future__ import annotations

import socket
import warnings
from typing import Callable, Iterator, List

import pytest
from OpenSSL import SSL
from cryptography.hazmat.primitives import serialization

from spiffe import X509Source
from spiffetls import SpiffeSSLContext, create_ssl_context, dial, listen

from peer_harness import (
    AcceptLoop,
    ScriptedSource,
    ServerResult,
    connect_to_server,
    fetch_presented_chain,
    peer_context,
    peer_server,
    x509_response,
)
from peer_pki import Leaf, authority, leaf

CA = authority("CA a.test", "spiffe://a.test")
OWN_ID = "spiffe://a.test/victim"
PEER = leaf(CA, ["spiffe://a.test/peer"])


@pytest.fixture
def source() -> Iterator[X509Source]:
    scripted = ScriptedSource(x509_response(leaf(CA, [OWN_ID]), OWN_ID, [CA]))
    yield scripted.source
    scripted.source.close()


def _warnings_naming_the_function(use: Callable[[], None]) -> List[warnings.WarningMessage]:
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        use()
    return [
        w
        for w in caught
        if issubclass(w.category, DeprecationWarning)
        and "create_ssl_context" in str(w.message)
    ]


@pytest.mark.parametrize("method", [SSL.TLS_SERVER_METHOD, SSL.TLS_CLIENT_METHOD])
def test_create_ssl_context_warns_once_at_the_caller(source: X509Source, method: int) -> None:
    def use() -> None:
        create_ssl_context(method, source)

    caught = _warnings_naming_the_function(use)

    assert len(caught) == 1
    assert caught[0].filename == __file__
    message = str(caught[0].message)
    # The replacements differ: two follow the source, dial builds one context per call.
    assert "listen()" in message and "SpiffeSSLContext" in message
    assert "dial(), which builds one context per call" in message


# The deprecated factory keeps its promises while it is exported: peer verification,
# the presented credentials and following the source (in place).

CA_B = authority("CA b.test", "spiffe://b.test")
INTERMEDIATE = authority("CA a.test intermediate", "spiffe://a.test", parent=CA)


def _deprecated_context(source: X509Source, verify_mode: int) -> SSL.Context:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        return create_ssl_context(SSL.TLS_SERVER_METHOD, source, None, verify_mode)


@pytest.fixture
def federated_source() -> Iterator[ScriptedSource]:
    own = leaf(INTERMEDIATE, [OWN_ID])
    scripted = ScriptedSource(x509_response(own, OWN_ID, [CA], {"b.test": [CA_B]}))
    yield scripted
    scripted.source.close()


def _server_verdict(context: SSL.Context, presented: Leaf) -> ServerResult:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    def accept() -> SSL.Connection:
        sock, _ = listener.accept()
        conn = SSL.Connection(context, sock)
        conn.set_accept_state()
        return conn

    try:
        result, _ = connect_to_server(
            accept, listener.getsockname()[:2], peer_context(SSL.TLS_CLIENT_METHOD, presented)
        )
    finally:
        listener.close()
    return result


def test_deprecated_factory_accepts_a_peer_of_the_matching_domain(
    federated_source: ScriptedSource,
) -> None:
    context = _deprecated_context(
        federated_source.source, SSL.VERIFY_PEER | SSL.VERIFY_FAIL_IF_NO_PEER_CERT
    )

    result = _server_verdict(context, leaf(INTERMEDIATE, ["spiffe://a.test/peer"]))

    assert result.accepted, result.error


@pytest.mark.parametrize(
    "presented",
    [leaf(CA_B, ["spiffe://a.test/peer"]), leaf(CA, ["spiffe://b.test/peer"])],
    ids=["local-id-from-federated-ca", "federated-id-from-local-ca"],
)
def test_deprecated_factory_rejects_a_peer_of_the_wrong_trust_scope(
    federated_source: ScriptedSource, presented: Leaf
) -> None:
    context = _deprecated_context(
        federated_source.source, SSL.VERIFY_PEER | SSL.VERIFY_FAIL_IF_NO_PEER_CERT
    )

    result = _server_verdict(context, presented)

    assert not result.accepted
    assert "certificate verify failed" in result.error, result.error


def test_deprecated_factory_presents_the_replacement_svid_after_an_update(
    federated_source: ScriptedSource,
) -> None:
    context = _deprecated_context(federated_source.source, SSL.VERIFY_PEER)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    listener.settimeout(0.1)

    def accept() -> SSL.Connection:
        sock, _ = listener.accept()
        conn = SSL.Connection(context, sock)
        conn.set_accept_state()
        return conn

    loop = AcceptLoop(accept)
    address = listener.getsockname()[:2]
    replacement = leaf(INTERMEDIATE, [OWN_ID])
    try:
        before = fetch_presented_chain(address)[0]

        federated_source.update(x509_response(replacement, OWN_ID, [CA]))
        after = fetch_presented_chain(address)[0]
    finally:
        listener.close()
        loop.stop()

    assert before != after
    assert after == replacement.cert.public_bytes(serialization.Encoding.DER)


def test_supported_entry_points_do_not_warn(source: X509Source) -> None:
    def use() -> None:
        listen("127.0.0.1:0", source).close()
        SpiffeSSLContext(source)
        with peer_server(PEER) as (host, port):
            dial(f"{host}:{port}", source).close()

    assert not _warnings_naming_the_function(use)
