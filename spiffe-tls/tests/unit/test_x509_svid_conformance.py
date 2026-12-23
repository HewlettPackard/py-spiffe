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

# X509-SVID test vectors from spiffe-conformance, an independent corpus of SPIFFE
# test vectors: https://github.com/maxlambrecht/spiffe-conformance
#
# conformance/x509-svid.json is vectors/x509-svid.json at the tag below, vendored
# unmodified. MANIFEST_SHA256 is its digest in vectors/SHA256SUMS at that tag.
# docs/integration.md at the tag defines how the cases are run, and its "Upgrade
# to a new tag" section how to move to a newer one.
#
# Each case is a loopback handshake. The cases run once through dial and once through
# listen, each run with its own setup check. peer_verdict tells a rejection of the
# peer's certificate from any other failure.

import hashlib
import json
from pathlib import Path
from typing import Any, cast

import pytest

from peer_verdict import ROLES, Role, authenticate

CORPUS_TAG = "v0.5.0"
CORPUS_COMMIT = "e627b1bc31ef7cb9d0b07becff1aa1d74dad31a5"
MANIFEST_PATH = Path(__file__).parent / "conformance" / "x509-svid.json"
MANIFEST_SHA256 = "2cd3782e562637a5bdc5bccfdbaf4cf88bd19d936e53cbc41e55f86d38c70f7e"
SETUP_CASE_ID = "V-XSVID-001"
OPERATIONS = {"validate_svid"}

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


def _run(role: Role, case: dict[str, Any]) -> str:
    case_input = case["input"]
    bundles = {case_input["trust_domain"]: case_input["authorities"]}
    return authenticate(role, case_input["chain"], case_input["private_key"], bundles)


@pytest.fixture(scope="module", params=list(ROLES.values()), ids=list(ROLES))
def role(request: pytest.FixtureRequest) -> Role:
    """A side under test that passed the setup check.

    A side that refuses every certificate would pass every scored case, so if it
    doesn't accept the conforming leaf, none of its cases run.
    """
    under_test = cast(Role, request.param)
    setup_case = next(case for case in CASES if case["id"] == SETUP_CASE_ID)
    assert _run(under_test, setup_case) == "accept", (
        f"setup check failed: {SETUP_CASE_ID} wasn't accepted"
    )
    return under_test


@pytest.mark.parametrize("case", [pytest.param(case, id=case["id"]) for case in CASES])
def test_x509_svid_conformance(role: Role, case: dict[str, Any]) -> None:
    if case["operation"] not in OPERATIONS:
        pytest.skip(f"unsupported: operation {case['operation']} isn't declared")
    if case["expected"] is None:
        pytest.skip(f"unscored: {case['ambiguity']}")

    assert _run(role, case) == case["expected"]
