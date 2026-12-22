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

# Runs the X509-SVID cases of the spiffe-conformance bundle-selection group: a validator
# with the bundles of several trust domains must authenticate a peer only with the bundle
# of the peer's own trust domain. testutils.bundle_selection has the vectors.
#
# Each case is a loopback handshake, once through dial and once through listen, with an
# X509Source that holds all the bundles of the case. peer_verdict tells a rejection of
# the peer's certificate from any other failure.

from typing import Any, cast

import pytest

from testutils.bundle_selection import CASES, MANIFEST

from peer_verdict import ROLES, Role, authenticate

OPERATION = "validate_x509_with_bundles"
SETUP_CASE_IDS = ("V-BNDL-050", "V-BNDL-051")

assert OPERATION in MANIFEST["operations"], f"unknown operation {OPERATION}"
assert any(
    case["operation"] == OPERATION and case["expected"] is not None for case in CASES
), f"no scored case for operation {OPERATION}"


def _run(role: Role, case: dict[str, Any]) -> str:
    case_input = case["input"]
    return authenticate(
        role, case_input["chain"], case_input["private_key"], case_input["bundles"]
    )


@pytest.fixture(scope="module", params=list(ROLES.values()), ids=list(ROLES))
def role(request: pytest.FixtureRequest) -> Role:
    """A side under test that passed the setup check.

    A side that refuses every certificate, or lacks one of the bundles, would pass scored
    cases for the wrong reason, so if it doesn't accept the leaf of each trust domain, none
    of its cases run.
    """
    under_test = cast(Role, request.param)
    for case_id in SETUP_CASE_IDS:
        setup_case = next(case for case in CASES if case["id"] == case_id)
        assert _run(under_test, setup_case) == "accept", (
            f"setup check failed: {case_id} wasn't accepted"
        )
    return under_test


@pytest.mark.parametrize("case", [pytest.param(case, id=case["id"]) for case in CASES])
def test_x509_bundle_selection_conformance(role: Role, case: dict[str, Any]) -> None:
    if case["operation"] != OPERATION:
        pytest.skip(f"unsupported: operation {case['operation']} isn't declared")
    if case["expected"] is None:
        pytest.skip(f"unscored: {case['ambiguity']}")

    assert _run(role, case) == case["expected"]
