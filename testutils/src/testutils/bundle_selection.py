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

# Bundle selection test vectors from spiffe-conformance, an independent corpus of
# SPIFFE test vectors: https://github.com/maxlambrecht/spiffe-conformance
#
# conformance/bundle-selection.json is vectors/bundle-selection.json at the tag below,
# vendored unmodified. MANIFEST_SHA256 is its digest in vectors/SHA256SUMS at that tag.
# docs/integration.md at the tag defines how the cases are run, and its "Upgrade to a
# new tag" section how to move to a newer one.
#
# The group has one operation for JWT-SVIDs, which the spiffe tests run, and one for
# X509-SVIDs, which the spiffe-tls tests run. Both read this copy.

import hashlib
import json
from pathlib import Path
from typing import Any

CORPUS_TAG = "v0.5.0"
CORPUS_COMMIT = "e627b1bc31ef7cb9d0b07becff1aa1d74dad31a5"
MANIFEST_PATH = Path(__file__).parent / "conformance" / "bundle-selection.json"
MANIFEST_SHA256 = "c0116ecd288cc62745c6077e5f95658c58d5c16822dfe1ceac124f93d180a98f"

# Verify the vendored manifest on import, before any case is collected, so a drifted
# copy fails the run instead of running different cases. These aren't asserts, because
# python -O removes those outside test modules.
_manifest_bytes = MANIFEST_PATH.read_bytes()
if hashlib.sha256(_manifest_bytes).hexdigest() != MANIFEST_SHA256:
    raise ValueError(f"{MANIFEST_PATH.name} doesn't match spiffe-conformance {CORPUS_TAG}")
MANIFEST: dict[str, Any] = json.loads(_manifest_bytes)
if MANIFEST["format_version"] != 1:
    raise ValueError("unsupported manifest format_version")

CASES: list[dict[str, Any]] = [case for case in MANIFEST["cases"] if "retired" not in case]
