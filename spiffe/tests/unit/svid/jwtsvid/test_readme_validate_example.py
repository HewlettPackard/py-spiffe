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

# Tests authorize_caller from the README example "Validate a token you receive" with tokens that it
# has to accept or reject. tests/unit/test_readme.py runs the example as shown.

import json
import re
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from spiffe import JwtSource, SpiffeId
from spiffe.workloadapi.errors import JwtSourceError
from testutils.bundle_selection import CASES as BUNDLE_CASES
from testutils.jwt import TEST_JWK, generate_test_jwt_token
from testutils.readme import python_blocks
from testutils.workload_api import workload_api

README = Path(__file__).parents[4] / 'README.md'
JWT_SVID_MANIFEST = Path(__file__).parent / 'conformance' / 'jwt-svid.json'

BUNDLE_INPUTS = {case['id']: case['input'] for case in BUNDLE_CASES}
EXPIRED = next(
    case['input']
    for case in json.loads(JWT_SVID_MANIFEST.read_text())['cases']
    if case['id'] == 'V-JSVID-031'
)


class Token(str):
    """A token that pytest doesn't print when a test fails."""

    def __repr__(self) -> str:
        return '<token>'


# Both tokens are valid for the audience 'reports'.
TOKEN = Token(BUNDLE_INPUTS['V-BNDL-001']['token'])
CALLER = 'spiffe://example.org/workload'
OTHER_DOMAIN_TOKEN = Token(BUNDLE_INPUTS['V-BNDL-002']['token'])
OTHER_DOMAIN_CALLER = 'spiffe://example.com/workload'


def _bundles() -> dict[str, bytes]:
    """The bundles of V-BNDL-001, plus the keys of the other tokens in example.org."""
    bundles = {
        trust_domain: list(jwks['keys'])
        for trust_domain, jwks in BUNDLE_INPUTS['V-BNDL-001']['bundles'].items()
    }
    bundles['example.org'] += [
        *EXPIRED['jwt_authorities']['keys'],
        TEST_JWK,
    ]
    return {
        f'spiffe://{trust_domain}': json.dumps({'keys': keys}).encode()
        for trust_domain, keys in bundles.items()
    }


# Built here, so that a failure is reported at once and not as a Workload API that never answers.
BUNDLES = _bundles()


@pytest.fixture(autouse=True)
def agent() -> Iterator[None]:
    with workload_api(jwt_bundles=BUNDLES):
        yield


def _run_example(received: Callable[[dict[str, Any]], str]) -> dict[str, Any]:
    """Runs the whole example and returns its names. `received` gives the token it reads."""
    names: dict[str, Any] = {}
    # The example reads the token without echoing it.
    with patch('getpass.getpass', lambda prompt: received(names)):
        return python_blocks(README)['Validate a token you receive'].run(names)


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
            Token(
                generate_test_jwt_token(spiffe_id=CALLER, audience={'reports'}, kid='unknown')
            ),
            'reports',
            CALLER,
            'Authority not found for key ID: unknown',
            id='unknown kid',
        ),
        pytest.param(Token(EXPIRED['token']), 'reports', CALLER, 'expired', id='expired'),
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
