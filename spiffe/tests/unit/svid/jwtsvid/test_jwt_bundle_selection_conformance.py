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

# Runs the JWT-SVID cases of the spiffe-conformance bundle-selection group: a validator
# with the bundles of several trust domains must authenticate a token only with the
# bundle of its subject's trust domain. testutils.bundle_selection has the vectors.
#
# parse_and_validate takes one bundle, so each case calls it once with each of its
# bundles and combines the results. The test never chooses a bundle itself.

import json
from typing import Any, List

import pytest
from jwt import PyJWTError

from spiffe import JwtBundle, JwtSvid, TrustDomain
from spiffe.bundle.jwt_bundle.errors import AuthorityNotFoundError
from spiffe.errors import ArgumentError
from spiffe.svid.errors import JwtSvidError
from testutils.bundle_selection import CASES, MANIFEST
from testutils.utils import run_with_time_limit

OPERATION = "validate_jwt_with_bundles"
SETUP_CASE_IDS = ("V-BNDL-001", "V-BNDL-002")

assert OPERATION in MANIFEST["operations"], f"unknown operation {OPERATION}"
assert any(
    case["operation"] == OPERATION and case["expected"] is not None for case in CASES
), f"no scored case for operation {OPERATION}"


def _is_verdict_on_token(error: JwtSvidError) -> bool:
    """Whether the error is a verdict on the token.

    parse_and_validate also raises InvalidTokenError for a runtime exception that escapes
    PyJWT, with that exception as the cause. It could come from a defect, so it isn't
    taken for a rejection.
    """
    cause = error.__cause__
    return cause is None or isinstance(cause, (PyJWTError, ArgumentError))


def _validate(token: str, audience: str, trust_domain: str, jwks: dict[str, Any]) -> str:
    """Validates the token with one bundle and returns "accept" or "reject".

    Any other failure propagates, that of a bundle the SDK refuses and of a call that
    exceeds its time limit included.
    """
    bundle = run_with_time_limit(
        lambda: JwtBundle.parse(TrustDomain(trust_domain), json.dumps(jwks).encode())
    )
    try:
        run_with_time_limit(lambda: JwtSvid.parse_and_validate(token, bundle, {audience}))
    except AuthorityNotFoundError:
        # The bundle has no key with the token's kid.
        return "reject"
    except JwtSvidError as error:
        if _is_verdict_on_token(error):
            return "reject"
        raise
    return "accept"


def _run(case: dict[str, Any]) -> str:
    """Returns "accept" if the token is accepted with any bundle of the case, else "reject".

    A failure with one bundle fails the case, whatever the result with the others.
    """
    case_input = case["input"]
    outcomes: List[str] = []
    errors: List[Exception] = []
    for trust_domain, jwks in case_input["bundles"].items():
        try:
            outcomes.append(
                _validate(case_input["token"], case_input["audience"], trust_domain, jwks)
            )
        except Exception as error:
            errors.append(error)
    if errors:
        raise errors[0]
    return "accept" if "accept" in outcomes else "reject"


@pytest.fixture(scope="module")
def setup_check() -> None:
    """Checks that a token of each trust domain is accepted.

    A setup that refuses every token, or lacks one of the bundles, would pass scored cases
    for the wrong reason, so if it doesn't accept both, no case runs.
    """
    for case_id in SETUP_CASE_IDS:
        setup_case = next(case for case in CASES if case["id"] == case_id)
        assert _run(setup_case) == "accept", f"setup check failed: {case_id} wasn't accepted"


@pytest.mark.usefixtures("setup_check")
@pytest.mark.parametrize("case", [pytest.param(case, id=case["id"]) for case in CASES])
def test_jwt_bundle_selection_conformance(case: dict[str, Any]) -> None:
    if case["operation"] != OPERATION:
        pytest.skip(f"unsupported: operation {case['operation']} isn't declared")
    if case["expected"] is None:
        pytest.skip(f"unscored: {case['ambiguity']}")

    assert _run(case) == case["expected"]
