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

# SPIFFE ID and trust domain test vectors from spiffe-conformance, an
# independent corpus of SPIFFE test vectors:
# https://github.com/maxlambrecht/spiffe-conformance
#
# conformance/spiffe-id.json is vectors/spiffe-id.json at the tag below,
# vendored unmodified. MANIFEST_SHA256 is its digest in vectors/SHA256SUMS at
# that tag. docs/integration.md at the tag defines how the cases are run, and
# its "Upgrade to a new tag" section how to move to a newer one.

import hashlib
import json
from pathlib import Path
from typing import Any, Callable, Optional

import pytest

from spiffe import SpiffeId, TrustDomain
from spiffe.spiffe_id.spiffe_id import SpiffeIdError, TrustDomainError
from testutils.utils import run_with_time_limit

CORPUS_TAG = "v0.6.0"
CORPUS_COMMIT = "337afeb7577a1da553b61563778fa5824d1e2826"
MANIFEST_PATH = Path(__file__).parent / "conformance" / "spiffe-id.json"
MANIFEST_SHA256 = "b9ee0a4bc92e4943dcadfadfa8dc1acde39a0590810de71d82f6f256984111e3"


# Each operation returns the case's value on accept, or None when the API
# raises its documented invalid-input exception. Any other exception
# propagates and fails the case, the TimeoutError of a call that exceeds its
# time limit included.
def parse_id(input: str) -> Optional[dict[str, str]]:
    try:
        spiffe_id = run_with_time_limit(lambda: SpiffeId(input))
    except SpiffeIdError:
        return None
    return {"trust_domain": spiffe_id.trust_domain.name, "path": spiffe_id.path}


def parse_trust_domain(input: str) -> Optional[dict[str, str]]:
    try:
        trust_domain = run_with_time_limit(lambda: TrustDomain(input))
    except TrustDomainError:
        return None
    return {"trust_domain": trust_domain.name}


OPERATIONS: dict[str, Callable[[str], Optional[dict[str, str]]]] = {
    "parse_id": parse_id,
    "parse_trust_domain": parse_trust_domain,
}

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


@pytest.mark.parametrize("case", [pytest.param(case, id=case["id"]) for case in CASES])
def test_spiffe_id_conformance(case: dict[str, Any]) -> None:
    operation = OPERATIONS.get(case["operation"])
    if operation is None:
        pytest.skip(f"unsupported: operation {case['operation']} isn't declared")
    if case["expected"] is None:
        pytest.skip(f"unscored: {case['ambiguity']}")

    value = operation(case["input"])

    if case["expected"] == "reject":
        assert value is None, f"expected reject, accepted as {value}"
    else:
        assert value is not None, "expected accept, rejected"
        assert value == case["value"]
