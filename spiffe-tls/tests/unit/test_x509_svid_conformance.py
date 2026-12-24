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
# The x509-svid group has the rules for the leaf certificate, and x509-path the validation
# of the path from the leaf to an authority. conformance/<group>.json is
# vectors/<group>.json at the tag below, vendored unmodified, and its digest in GROUPS is
# the one in vectors/SHA256SUMS at that tag. docs/integration.md at the tag defines how
# the cases are run, and its "Upgrade to a new tag" section how to move to a newer one.
#
# Each case is a loopback handshake. The cases of each group run once through dial and
# once through listen, each run with its own setup check. peer_verdict tells a rejection
# of the peer's certificate from any other failure.

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import pytest

from peer_verdict import ROLES, Role, authenticate

CORPUS_TAG = "v0.6.0"
CORPUS_COMMIT = "337afeb7577a1da553b61563778fa5824d1e2826"
MANIFEST_DIR = Path(__file__).parent / "conformance"
OPERATION = "validate_svid"


@dataclass(frozen=True)
class Group:
    name: str
    manifest_sha256: str
    setup_case_ids: tuple[str, ...]


GROUPS = (
    Group(
        "x509-svid",
        "2cd3782e562637a5bdc5bccfdbaf4cf88bd19d936e53cbc41e55f86d38c70f7e",
        ("V-XSVID-001",),
    ),
    Group(
        "x509-path",
        "df1eb83d941738ca263071e3f0b681f79fb45fc0de70d53c7e0a9633036b19fe",
        ("V-XPATH-001", "V-XPATH-002"),
    ),
)


def _load_cases(group: Group) -> list[dict[str, Any]]:
    """The cases of a group that aren't retired, from its verified manifest."""
    path = MANIFEST_DIR / f"{group.name}.json"
    manifest_bytes = path.read_bytes()
    assert hashlib.sha256(manifest_bytes).hexdigest() == group.manifest_sha256, (
        f"{path.name} doesn't match spiffe-conformance {CORPUS_TAG}"
    )
    manifest: dict[str, Any] = json.loads(manifest_bytes)
    assert manifest["format_version"] == 1, "unsupported manifest format_version"
    assert OPERATION in manifest["operations"], f"unknown operation {OPERATION}"
    cases = [case for case in manifest["cases"] if "retired" not in case]
    assert any(
        case["operation"] == OPERATION and case["expected"] is not None for case in cases
    ), f"no scored case for operation {OPERATION} in {path.name}"
    return cases


# Verify the vendored manifests before any case is collected, so a drifted copy
# fails the run instead of running different cases.
CASES = {group: _load_cases(group) for group in GROUPS}


def _run(role: Role, case: dict[str, Any]) -> str:
    case_input = case["input"]
    bundles = {case_input["trust_domain"]: case_input["authorities"]}
    return authenticate(role, case_input["chain"], case_input["private_key"], bundles)


@pytest.fixture(scope="module")
def role(request: pytest.FixtureRequest) -> Role:
    """A side under test that passed the setup check of a group.

    A side that refuses every certificate, or every intermediate, would pass scored cases
    for the wrong reason, so if it doesn't accept the group's setup cases, none of the
    group's cases run.
    """
    group, under_test = cast("tuple[Group, Role]", request.param)
    for case_id in group.setup_case_ids:
        setup_case = next(case for case in CASES[group] if case["id"] == case_id)
        assert _run(under_test, setup_case) == "accept", (
            f"setup check failed: {case_id} wasn't accepted"
        )
    return under_test


# Without the scope, pytest would run the role fixture, and its setup check, for every case.
@pytest.mark.parametrize(
    ("role", "case"),
    [
        pytest.param((group, under_test), case, id=f"{name}-{case['id']}")
        for group in GROUPS
        for name, under_test in ROLES.items()
        for case in CASES[group]
    ],
    indirect=["role"],
    scope="module",
)
def test_x509_svid_conformance(role: Role, case: dict[str, Any]) -> None:
    if case["operation"] != OPERATION:
        pytest.skip(f"unsupported: operation {case['operation']} isn't declared")
    if case["expected"] is None:
        pytest.skip(f"unscored: {case['ambiguity']}")

    assert _run(role, case) == case["expected"]
