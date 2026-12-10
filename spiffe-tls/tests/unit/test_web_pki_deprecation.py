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

# The web PKI options are accepted but have no effect. Each use warns once with a
# FutureWarning, attributed to the caller: Python's default filters show a FutureWarning
# wherever it is attributed, but show a DeprecationWarning only for code in __main__.

import subprocess
import sys
import textwrap
import warnings
from pathlib import Path
from typing import Callable, Iterator, List, Tuple

import pytest
from OpenSSL import SSL

from spiffe import X509Source
from spiffetls import ListenOptions, SpiffeSSLContext, create_ssl_context, dial, listen
from spiffetls.mode import ClientTlsMode, ServerTlsMode

from peer_harness import ScriptedSource, peer_server, x509_response
from peer_pki import authority, leaf

CA = authority("CA a.test", "spiffe://a.test")
OWN_ID = "spiffe://a.test/victim"
PEER = leaf(CA, ["spiffe://a.test/peer"])


@pytest.fixture
def source() -> Iterator[X509Source]:
    scripted = ScriptedSource(x509_response(leaf(CA, [OWN_ID]), OWN_ID, [CA]))
    yield scripted.source
    scripted.source.close()


def _web_option_warnings(use: Callable[[], None]) -> List[warnings.WarningMessage]:
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        use()
    # The source and pyOpenSSL emit unrelated deprecation warnings of their own.
    options = ("TLS_WEB", "use_system_trusted_cas")  # "TLS_WEB" also matches MTLS_WEB
    return [
        w
        for w in caught
        if issubclass(w.category, FutureWarning)
        and any(option in str(w.message) for option in options)
    ]


def _dial(source: X509Source, mode: ClientTlsMode) -> None:
    with peer_server(PEER) as (host, port):
        dial(f"{host}:{port}", source, mode).close()


def _listen(source: X509Source, mode: ServerTlsMode) -> None:
    listen("127.0.0.1:0", source, ListenOptions(tls_mode=mode)).close()


def _create_ssl_context(source: X509Source, use_system_trusted_cas: bool) -> None:
    create_ssl_context(
        SSL.TLS_CLIENT_METHOD, source, use_system_trusted_cas=use_system_trusted_cas
    )


def _adapter(source: X509Source, use_system_trusted_cas: bool) -> None:
    SpiffeSSLContext(source, use_system_trusted_cas=use_system_trusted_cas)


Use = Callable[[X509Source], None]

WEB_OPTION_USES: List[Tuple[str, Use, str]] = [
    (
        "dial-tls-web",
        lambda s: _dial(s, ClientTlsMode.TLS_WEB),
        "ClientTlsMode.TLS_WEB",
    ),
    (
        "listen-mtls-web",
        lambda s: _listen(s, ServerTlsMode.MTLS_WEB),
        "ServerTlsMode.MTLS_WEB",
    ),
    (
        "create-ssl-context",
        lambda s: _create_ssl_context(s, True),
        "use_system_trusted_cas",
    ),
    ("adapter", lambda s: _adapter(s, True), "use_system_trusted_cas"),
]

OTHER_USES: List[Tuple[str, Use]] = [
    ("dial-tls", lambda s: _dial(s, ClientTlsMode.TLS)),
    ("listen-tls", lambda s: _listen(s, ServerTlsMode.TLS)),
    ("listen-mtls", lambda s: _listen(s, ServerTlsMode.MTLS)),
    ("create-ssl-context", lambda s: _create_ssl_context(s, False)),
    ("adapter", lambda s: _adapter(s, False)),
]


@pytest.mark.parametrize(
    "use,option",
    [(use, option) for _, use, option in WEB_OPTION_USES],
    ids=[name for name, _, _ in WEB_OPTION_USES],
)
def test_web_pki_option_warns_once_at_the_caller(
    source: X509Source, use: Use, option: str
) -> None:
    caught = _web_option_warnings(lambda: use(source))

    assert len(caught) == 1, [str(w.message) for w in caught]
    assert option in str(caught[0].message)
    # The helpers above stand in for application code.
    assert caught[0].filename == __file__


@pytest.mark.parametrize(
    "use", [use for _, use in OTHER_USES], ids=[name for name, _ in OTHER_USES]
)
def test_other_options_do_not_warn(source: X509Source, use: Use) -> None:
    assert not _web_option_warnings(lambda: use(source))


HELPER = textwrap.dedent(
    """
    from OpenSSL import SSL

    from spiffetls import ListenOptions, SpiffeSSLContext, create_ssl_context, dial, listen
    from spiffetls.mode import ClientTlsMode, ServerTlsMode


    def use(name):
        try:
            if name == "dial":
                dial("not-an-address", None, ClientTlsMode.TLS_WEB)
            elif name == "listen":
                listen("not-an-address", None, ListenOptions(tls_mode=ServerTlsMode.MTLS_WEB))
            elif name == "adapter":
                SpiffeSSLContext(None, use_system_trusted_cas=True)
            else:
                create_ssl_context(SSL.TLS_CLIENT_METHOD, None, use_system_trusted_cas=True)
        except Exception:
            # The warning is issued before the arguments are used.
            pass
    """
)


@pytest.mark.parametrize(
    "name,option",
    [
        ("dial", "ClientTlsMode.TLS_WEB"),
        ("listen", "ServerTlsMode.MTLS_WEB"),
        ("adapter", "use_system_trusted_cas"),
        ("create-ssl-context", "use_system_trusted_cas"),
    ],
)
def test_web_pki_option_is_shown_under_the_default_filters(
    tmp_path: Path, name: str, option: str
) -> None:
    helper_dir = tmp_path / "app"
    helper_dir.mkdir()
    (helper_dir / "web_pki_caller.py").write_text(HELPER)
    script = f"import sys; sys.path.insert(0, {str(helper_dir)!r}); import web_pki_caller; web_pki_caller.use({name!r})"

    # -I ignores the environment, so no PYTHONWARNINGS filter applies.
    completed = subprocess.run(
        [sys.executable, "-I", "-c", script], capture_output=True, text=True, check=True
    )

    assert "web_pki_caller.py" in completed.stderr
    assert "FutureWarning" in completed.stderr
    assert option in completed.stderr
