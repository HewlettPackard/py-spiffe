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

# Runs the example under "Validate a token you receive" in the package README, read from the
# README itself, against a Workload API server in this process.

import json
import re
import tempfile
import threading
from collections.abc import Callable, Iterator
from concurrent import futures
from pathlib import Path
from typing import Any
from unittest.mock import patch

import grpc
import pytest
from jwt.algorithms import RSAAlgorithm

from spiffe import JwtSource, SpiffeId
from spiffe._proto import workload_pb2, workload_pb2_grpc
from spiffe.workloadapi.errors import JwtSourceError
from testutils.bundle_selection import CASES as BUNDLE_CASES
from testutils.jwt import TEST_KEY, TEST_KEY_ID, generate_test_jwt_token

README = Path(__file__).parents[4] / 'README.md'
HEADING = '#### Validate a token you receive'
JWT_SVID_MANIFEST = Path(__file__).parent / 'conformance' / 'jwt-svid.json'

BUNDLE_INPUTS = {case['id']: case['input'] for case in BUNDLE_CASES}
EXPIRED = next(
    case['input']
    for case in json.loads(JWT_SVID_MANIFEST.read_text())['cases']
    if case['id'] == 'V-JSVID-031'
)

# Both tokens are valid for the audience 'reports'.
TOKEN = BUNDLE_INPUTS['V-BNDL-001']['token']
CALLER = 'spiffe://example.org/workload'
OTHER_DOMAIN_TOKEN = BUNDLE_INPUTS['V-BNDL-002']['token']
OTHER_DOMAIN_CALLER = 'spiffe://example.com/workload'


def _readme_example() -> str:
    """Returns the Python block of the README section, and fails if there isn't exactly one."""
    _, found, rest = README.read_text(encoding='utf-8').partition(f'\n{HEADING}\n')
    assert found, f'{README} has no section {HEADING!r}'
    section = rest.partition('\n### ')[0]
    blocks = re.findall(r'^```python\n(.*?)^```$', section, flags=re.M | re.S)
    assert len(blocks) == 1, f'{HEADING!r} has {len(blocks)} Python blocks'
    return str(blocks[0])


def _bundles() -> dict[str, bytes]:
    """The bundles of V-BNDL-001, plus the keys of the other tokens in example.org."""
    bundles = {
        trust_domain: list(jwks['keys'])
        for trust_domain, jwks in BUNDLE_INPUTS['V-BNDL-001']['bundles'].items()
    }
    test_key = json.loads(RSAAlgorithm.to_jwk(TEST_KEY.public_key()))
    bundles['example.org'] += [
        *EXPIRED['jwt_authorities']['keys'],
        {**test_key, 'kid': TEST_KEY_ID, 'use': 'jwt-svid'},
    ]
    return {
        f'spiffe://{trust_domain}': json.dumps({'keys': keys}).encode()
        for trust_domain, keys in bundles.items()
    }


# Built here, so that a failure is reported at once and not as a Workload API that never answers.
BUNDLES = _bundles()


class _WorkloadApi(workload_pb2_grpc.SpiffeWorkloadAPIServicer):
    def FetchJWTBundles(
        self, request: workload_pb2.JWTBundlesRequest, context: grpc.ServicerContext
    ) -> Iterator[workload_pb2.JWTBundlesResponse]:
        yield workload_pb2.JWTBundlesResponse(bundles=BUNDLES)
        done = threading.Event()
        if context.add_callback(done.set):
            done.wait(30)


@pytest.fixture(autouse=True)
def workload_api(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=4))
    workload_pb2_grpc.add_SpiffeWorkloadAPIServicer_to_server(_WorkloadApi(), server)  # type: ignore[no-untyped-call]
    # A short directory: Unix socket paths are limited to about 100 bytes.
    with tempfile.TemporaryDirectory(prefix='spiffe') as directory:
        address = f'unix:{directory}/agent.sock'
        server.add_insecure_port(address)
        server.start()
        monkeypatch.setenv('SPIFFE_ENDPOINT_SOCKET', address)
        try:
            yield
        finally:
            server.stop(grace=None)


def _run_example(received: Callable[[dict[str, Any]], str]) -> dict[str, Any]:
    """Runs the whole example and returns its names. `received` gives the token it reads."""
    names: dict[str, Any] = {'__name__': 'readme_example'}
    # The example reads the token without echoing it.
    with patch('getpass.getpass', lambda prompt: received(names)):
        exec(compile(_readme_example(), str(README), 'exec'), names)
    return names


@pytest.fixture
def authorize_caller() -> Callable[[str, str, SpiffeId, JwtSource], None]:
    function: Callable[[str, str, SpiffeId, JwtSource], None] = _run_example(lambda names: '')[
        'authorize_caller'
    ]
    return function


@pytest.fixture
def source() -> Iterator[JwtSource]:
    with JwtSource(timeout_in_seconds=10) as jwt_source:
        yield jwt_source


@pytest.mark.parametrize(
    'spiffe_id, output',
    [
        ('spiffe://example.org/frontend', 'Accepted\n'),
        (
            'spiffe://example.org/other',
            'Rejected: spiffe://example.org/other is not allowed\n',
        ),
    ],
)
def test_example_as_shown(
    spiffe_id: str, output: str, capsys: pytest.CaptureFixture[str]
) -> None:
    names = _run_example(
        lambda names: generate_test_jwt_token(
            spiffe_id=spiffe_id, audience={'https://api.example.org'}
        )
    )

    assert capsys.readouterr().out == output
    assert names['source'].is_closed()


def test_example_does_not_report_a_closed_source_as_a_bad_token(
    capsys: pytest.CaptureFixture[str],
) -> None:
    def close_source(names: dict[str, Any]) -> str:
        names['source'].close()
        return generate_test_jwt_token(
            spiffe_id='spiffe://example.org/frontend', audience={'https://api.example.org'}
        )

    with pytest.raises(JwtSourceError):
        _run_example(close_source)

    assert capsys.readouterr().out == ''


def test_accepts_the_allowed_caller(
    authorize_caller: Callable[..., None], source: JwtSource
) -> None:
    authorize_caller(TOKEN, 'reports', SpiffeId(CALLER), source)
    # An ID of a federated trust domain needs nothing else.
    authorize_caller(OTHER_DOMAIN_TOKEN, 'reports', SpiffeId(OTHER_DOMAIN_CALLER), source)


@pytest.mark.parametrize(
    'token, audience, allowed, reason',
    [
        pytest.param(TOKEN, 'billing', CALLER, 'Audience', id='wrong audience'),
        pytest.param(
            TOKEN,
            'reports',
            'spiffe://example.org/another',
            f'{CALLER} is not allowed',
            id='another ID of the same trust domain',
        ),
        pytest.param(
            OTHER_DOMAIN_TOKEN, 'reports', CALLER, 'key-b', id='valid in another trust domain'
        ),
        pytest.param(
            TOKEN,
            'reports',
            'spiffe://example.net/workload',
            'no JWT bundle for example.net',
            id='no bundle for the allowed ID',
        ),
        pytest.param(
            generate_test_jwt_token(spiffe_id=CALLER, audience={'reports'}, kid='unknown'),
            'reports',
            CALLER,
            'Authority not found for key ID: unknown',
            id='unknown kid',
        ),
        pytest.param(EXPIRED['token'], 'reports', CALLER, 'expired', id='expired'),
        pytest.param('', 'reports', CALLER, 'token cannot be empty', id='empty'),
        pytest.param('not-a-token', 'reports', CALLER, 'segments', id='malformed'),
    ],
)
def test_rejects(
    authorize_caller: Callable[..., None],
    source: JwtSource,
    token: str,
    audience: str,
    allowed: str,
    reason: str,
) -> None:
    with pytest.raises(PermissionError, match=f'(?i){re.escape(reason)}'):
        authorize_caller(token, audience, SpiffeId(allowed), source)
