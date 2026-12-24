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


# JWT-SVID test vectors from spiffe-conformance, an independent corpus of SPIFFE
# test vectors: https://github.com/maxlambrecht/spiffe-conformance
#
# conformance/jwt-svid.json is vectors/jwt-svid.json at the tag below, vendored
# unmodified. MANIFEST_SHA256 is its digest in vectors/SHA256SUMS at that tag.
# docs/integration.md at the tag defines how the cases are run, and its "Upgrade
# to a new tag" section how to move to a newer one.

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from jwt import PyJWTError

from spiffe import JwtBundle, JwtSvid, TrustDomain
from spiffe.errors import ArgumentError
from spiffe.svid.errors import JwtSvidError
from testutils.utils import run_with_time_limit

CORPUS_TAG = "v0.6.0"
CORPUS_COMMIT = "337afeb7577a1da553b61563778fa5824d1e2826"
MANIFEST_PATH = Path(__file__).parent / "conformance" / "jwt-svid.json"
MANIFEST_SHA256 = "fd305364865dc5b302430c45dbcdf4b302b2b2b21d28e5d006e09960c75e5b1d"
SETUP_CASE_ID = "V-JSVID-001"
OPERATIONS = {"validate_jwt_svid"}

# Verify the vendored manifest before any case is collected, so a drifted copy
# fails the run instead of running different cases.
_manifest_bytes = MANIFEST_PATH.read_bytes()
assert hashlib.sha256(_manifest_bytes).hexdigest() == MANIFEST_SHA256, (
    f"{MANIFEST_PATH.name} doesn't match spiffe-conformance {CORPUS_TAG}"
)
MANIFEST: dict[str, Any] = json.loads(_manifest_bytes)
assert MANIFEST["format_version"] == 1, "unsupported manifest format_version"

CASES: list[dict[str, Any]] = [case for case in MANIFEST["cases"] if "retired" not in case]

assert OPERATIONS, "no conformance operations declared"
for _operation in OPERATIONS:
    assert _operation in MANIFEST["operations"], f"unknown operation {_operation}"
    assert any(
        case["operation"] == _operation and case["expected"] is not None for case in CASES
    ), f"no scored case for operation {_operation}"


def _is_verdict_on_token(error: JwtSvidError) -> bool:
    """Whether the error is a verdict on the token.

    parse_and_validate also raises InvalidTokenError for a runtime exception that escapes
    PyJWT, with that exception as the cause. No scored case needs one, so it isn't taken
    for a rejection: it could come from a defect. ArgumentError is the cause when the
    token's header has no 'alg' or 'kid'.
    """
    cause = error.__cause__
    return cause is None or isinstance(cause, (PyJWTError, ArgumentError))


def _run(case: dict[str, Any]) -> str:
    """Returns "accept" or "reject", the values of a case's `expected`.

    Any other failure propagates and fails the case, a call that exceeds its time limit
    included.
    """
    case_input = case["input"]
    bundle = run_with_time_limit(
        lambda: JwtBundle.parse(
            TrustDomain(case_input["trust_domain"]),
            json.dumps(case_input["jwt_authorities"]).encode(),
        )
    )
    try:
        run_with_time_limit(
            lambda: JwtSvid.parse_and_validate(
                case_input["token"], bundle, {case_input["audience"]}
            )
        )
    except JwtSvidError as error:
        if _is_verdict_on_token(error):
            return "reject"
        raise
    return "accept"


@pytest.fixture(scope="module")
def setup_check() -> None:
    """Checks that the conforming token is accepted.

    A setup that refuses every token would pass every scored case, so if it doesn't
    accept this one, no case runs.
    """
    setup_case = next(case for case in CASES if case["id"] == SETUP_CASE_ID)
    assert _run(setup_case) == "accept", f"setup check failed: {SETUP_CASE_ID} wasn't accepted"


@pytest.mark.usefixtures("setup_check")
@pytest.mark.parametrize("case", [pytest.param(case, id=case["id"]) for case in CASES])
def test_jwt_svid_conformance(case: dict[str, Any]) -> None:
    if case["operation"] not in OPERATIONS:
        pytest.skip(f"unsupported: operation {case['operation']} isn't declared")
    if case["expected"] is None:
        pytest.skip(f"unscored: {case['ambiguity']}")

    assert _run(case) == case["expected"]
