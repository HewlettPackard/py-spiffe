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

# create_ssl_context returns a context that is updated in place, which pyOpenSSL 26.2
# and later refuse once a connection has been created from it. It warns, and the
# supported entry points do not.

from __future__ import annotations

import gc
import logging
import socket
import subprocess
import sys
import textwrap
import warnings
import weakref
from importlib.metadata import version
from pathlib import Path
from typing import Callable, Iterator, List, Tuple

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


def _pyopenssl_version() -> Tuple[int, int]:
    major, minor = version("pyOpenSSL").split(".")[:2]
    return int(major), int(minor)


# pyOpenSSL 26.2 made changing a context that a connection was created from raise
# ValueError. Earlier 26.x releases only emit a DeprecationWarning.
CONTEXT_FROZEN_AFTER_USE = _pyopenssl_version() >= (26, 2)


def _warnings_naming_the_function(
    use: Callable[[], None],
) -> List[warnings.WarningMessage]:
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        use()
    return [w for w in caught if "create_ssl_context" in str(w.message)]


@pytest.mark.parametrize("method", [SSL.TLS_SERVER_METHOD, SSL.TLS_CLIENT_METHOD])
def test_create_ssl_context_warns_once_at_the_caller(source: X509Source, method: int) -> None:
    def use() -> None:
        create_ssl_context(method, source)

    caught = _warnings_naming_the_function(use)

    # A FutureWarning, because the default filters show it to end users.
    assert [w.category for w in caught] == [FutureWarning]
    assert caught[0].filename == __file__
    message = str(caught[0].message)
    # It states the limitation and what to do instead. The source itself still
    # updates; only this context keeps its previous SVID.
    assert "pyOpenSSL 26.2 or later" in message
    assert "keeps presenting its previous SVID" in message
    # The replacements differ: two follow the source, dial builds one context per call.
    assert "listen()" in message and "SpiffeSSLContext" in message
    assert "dial(), which builds one context per call" in message


LEGACY_CALLER = textwrap.dedent(
    """
    from OpenSSL import SSL

    from spiffetls import create_ssl_context


    def use():
        try:
            create_ssl_context(SSL.TLS_CLIENT_METHOD, None)
        except Exception:
            # The warning is issued before the arguments are used.
            pass
    """
)


def test_create_ssl_context_warning_is_shown_under_the_default_filters(
    tmp_path: Path,
) -> None:
    helper_dir = tmp_path / "app"
    helper_dir.mkdir()
    (helper_dir / "legacy_caller.py").write_text(LEGACY_CALLER)
    script = f"import sys; sys.path.insert(0, {str(helper_dir)!r}); import legacy_caller; legacy_caller.use()"

    # -I ignores the environment, so no PYTHONWARNINGS filter applies.
    completed = subprocess.run(
        [sys.executable, "-I", "-c", script], capture_output=True, text=True, check=True
    )

    assert "legacy_caller.py" in completed.stderr
    assert "FutureWarning: create_ssl_context is deprecated" in completed.stderr


# The deprecated factory keeps its promises while it is exported: peer verification,
# the presented credentials and following the source (in place), as far as the
# installed pyOpenSSL allows.

CA_B = authority("CA b.test", "spiffe://b.test")
INTERMEDIATE = authority("CA a.test intermediate", "spiffe://a.test", parent=CA)


def _deprecated_context(source: X509Source, verify_mode: int) -> SSL.Context:
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", "create_ssl_context", FutureWarning)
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


def _presented_before_and_after_an_update(
    scripted: ScriptedSource, replacement: Leaf
) -> Tuple[bytes, bytes, bytes]:
    """The leaf a server context presents before and after an update, and the leaf
    the source holds after it.

    The first handshake creates a connection from the context before the update.
    """
    context = _deprecated_context(scripted.source, SSL.VERIFY_PEER)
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
    try:
        before = fetch_presented_chain(address)[0]
        scripted.update(x509_response(replacement, OWN_ID, [CA]))
        after = fetch_presented_chain(address)[0]
        held = scripted.source.get_x509_context().default_svid.leaf
    finally:
        listener.close()
        loop.stop()
    return before, after, held.public_bytes(serialization.Encoding.DER)


@pytest.mark.skipif(
    CONTEXT_FROZEN_AFTER_USE, reason="pyOpenSSL 26.2+ refuses to change a used context"
)
def test_deprecated_factory_presents_the_replacement_svid_after_an_update(
    federated_source: ScriptedSource,
) -> None:
    replacement = leaf(INTERMEDIATE, [OWN_ID])

    before, after, held = _presented_before_and_after_an_update(federated_source, replacement)

    assert before != after
    assert after == held == replacement.cert.public_bytes(serialization.Encoding.DER)


# Pins the limitation that the warning and the documentation describe, so a run
# against pyOpenSSL 26.2 or later does not report it as a new regression.
@pytest.mark.skipif(
    not CONTEXT_FROZEN_AFTER_USE, reason="pyOpenSSL < 26.2 still changes a used context"
)
def test_deprecated_factory_keeps_its_first_svid_once_used_with_pyopenssl_26_2(
    federated_source: ScriptedSource, caplog: pytest.LogCaptureFixture
) -> None:
    replacement = leaf(INTERMEDIATE, [OWN_ID])

    with caplog.at_level(logging.ERROR, logger="spiffe.workloadapi.x509_source"):
        before, after, held = _presented_before_and_after_an_update(
            federated_source, replacement
        )

    # The source holds the replacement, while the context keeps presenting the
    # previous SVID.
    assert held == replacement.cert.public_bytes(serialization.Encoding.DER)
    assert after == before
    assert after != held
    # The failure only reaches the source's log, once per update.
    failures = [
        r
        for r in caplog.records
        if r.name == "spiffe.workloadapi.x509_source" and r.levelno == logging.ERROR
    ]
    assert len(failures) == 1
    assert failures[0].exc_info is not None
    assert isinstance(failures[0].exc_info[1], ValueError)


CA_2 = authority("CA 2 a.test", "spiffe://a.test")


def test_deprecated_factory_trusts_an_added_authority_after_its_first_connection() -> None:
    # Holds with every pyOpenSSL 26.x: authorities are added to the context's store,
    # which pyOpenSSL lets change after use, before the SVID is replaced.
    scripted = ScriptedSource(x509_response(leaf(CA, [OWN_ID]), OWN_ID, [CA]))
    try:
        context = _deprecated_context(
            scripted.source, SSL.VERIFY_PEER | SSL.VERIFY_FAIL_IF_NO_PEER_CERT
        )
        peer_of_ca_2 = leaf(CA_2, ["spiffe://a.test/peer"])

        before = _server_verdict(context, peer_of_ca_2)
        scripted.update(x509_response(leaf(CA_2, [OWN_ID]), OWN_ID, [CA, CA_2]))
        after = _server_verdict(context, peer_of_ca_2)
    finally:
        scripted.source.close()

    assert not before.accepted
    assert after.accepted, after.error


def _subscription_count(source: X509Source) -> int:
    # Read on every call: the source replaces the collection when subscriptions change.
    return len(source._subscribers)  # pyright: ignore[reportPrivateUsage]


def test_deprecated_factory_releases_dropped_contexts(
    federated_source: ScriptedSource,
) -> None:
    source = federated_source.source
    before = _subscription_count(source)
    kept = _deprecated_context(source, SSL.VERIFY_PEER)
    dropped = [weakref.ref(_deprecated_context(source, SSL.VERIFY_PEER)) for _ in range(10)]
    replacement = leaf(INTERMEDIATE, [OWN_ID])

    gc.collect()
    federated_source.update(x509_response(replacement, OWN_ID, [CA]))

    # (dropped contexts still alive, subscriptions added): only the kept one remains.
    alive = sum(ref() is not None for ref in dropped)
    assert (alive, _subscription_count(source) - before) == (0, 1)
    presented = SSL.Connection(kept, None).get_certificate()
    assert presented is not None
    assert presented.to_cryptography() == replacement.cert


def test_supported_entry_points_do_not_warn(source: X509Source) -> None:
    def use() -> None:
        listen("127.0.0.1:0", source).close()
        SpiffeSSLContext(source)
        with peer_server(PEER) as (host, port):
            dial(f"{host}:{port}", source).close()

    assert not _warnings_naming_the_function(use)
