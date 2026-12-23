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

import doctest

import pytest

from spiffe.spiffe_id import spiffe_id as spiffe_id_module
from spiffe.spiffe_id.spiffe_id import SpiffeId, SpiffeIdError, TrustDomain


@pytest.mark.parametrize(
    "id_str",
    [
        "spiffe://example.org",
        "spiffe://example.org/path/to/service",
        "spiffe://example.org/another/path",
        "spiffe://domain.test/a/b/c/d/e/f/g",
        "spiffe://1.2.3.4/service",
        "spiffe://a",
        "spiffe://a_b.example/foo",
        "spiffe://example.org/foo-bar",
        "spiffe://example.org/foo_bar",
        "spiffe://example.org/foo.bar",
        "spiffe://example.com/9eebccd2-12bf-40a6-b262-65fe0487d453",
        "spiffe://example..org/path",
        "spiffe://.example.org/path",
        "spiffe://example.org./path",
        "spiffe://-example.org/path",
        "spiffe://example-.org/path",
    ],
)
def test_spiffe_id_valid(id_str: str) -> None:
    spiffe_id = SpiffeId(id_str)
    assert str(spiffe_id) == id_str


@pytest.mark.parametrize(
    "id_str, expected_error",
    [
        ("", "Invalid SPIFFE ID: cannot be empty"),
        (
            "notspiffe://example.org",
            "Invalid SPIFFE ID 'notspiffe://example.org': does not start with 'spiffe://'",
        ),
        (
            "spiffe://",
            "Invalid SPIFFE ID 'spiffe://': Invalid trust domain: cannot be empty",
        ),
        (
            "spiffe://example.org?query=123",
            "Invalid SPIFFE ID 'spiffe://example.org?query=123': Invalid trust domain 'example.org?query=123': contains disallowed characters",
        ),
        (
            "spiffe://example.org/..",
            "Invalid SPIFFE ID 'spiffe://example.org/..': path segments '.' and '..' are not allowed",
        ),
        (
            "spiffe://example.org//service",
            "Invalid SPIFFE ID 'spiffe://example.org//service': path cannot contain empty segments",
        ),
        (
            "spiffe://example.org/service/",
            "Invalid SPIFFE ID 'spiffe://example.org/service/': path cannot contain empty segments",
        ),
        (
            "spiffe://user@example.org/service",
            "Invalid SPIFFE ID 'spiffe://user@example.org/service': Invalid trust domain 'user@example.org': contains disallowed characters",
        ),
        (
            "spiffe://user:pass@example.org/service",
            "Invalid SPIFFE ID 'spiffe://user:pass@example.org/service': Invalid trust domain 'user:pass@example.org': contains disallowed characters",
        ),
        (
            "spiffe://example.org:8080/service",
            "Invalid SPIFFE ID 'spiffe://example.org:8080/service': Invalid trust domain 'example.org:8080': contains disallowed characters",
        ),
        (
            "spiffe://1.2.3.4:8443/service",
            "Invalid SPIFFE ID 'spiffe://1.2.3.4:8443/service': Invalid trust domain '1.2.3.4:8443': contains disallowed characters",
        ),
        (
            "spiffe://[::1]/service",
            "Invalid SPIFFE ID 'spiffe://[::1]/service': Invalid trust domain '[::1]': contains disallowed characters",
        ),
        (
            "spiffe://[2001:db8::1]/service",
            "Invalid SPIFFE ID 'spiffe://[2001:db8::1]/service': Invalid trust domain '[2001:db8::1]': contains disallowed characters",
        ),
        (
            "spiffe://example%2eorg/service",
            "Invalid SPIFFE ID 'spiffe://example%2eorg/service': Invalid trust domain 'example%2eorg': contains disallowed characters",
        ),
        (
            "spiffe://example.org/foo%2Fbar",
            "Invalid SPIFFE ID 'spiffe://example.org/foo%2Fbar': invalid character in path segment",
        ),
        (
            "spiffe://example.org/%61pi",
            "Invalid SPIFFE ID 'spiffe://example.org/%61pi': invalid character in path segment",
        ),
        (
            "spiffe://example.org/service?x=1",
            "Invalid SPIFFE ID 'spiffe://example.org/service?x=1': invalid character in path segment",
        ),
        (
            "spiffe://example.org/service#frag",
            "Invalid SPIFFE ID 'spiffe://example.org/service#frag': invalid character in path segment",
        ),
        (
            "spiffe://example.org/foo/./bar",
            "Invalid SPIFFE ID 'spiffe://example.org/foo/./bar': path segments '.' and '..' are not allowed",
        ),
        (
            "spiffe://example.org/foo/../bar",
            "Invalid SPIFFE ID 'spiffe://example.org/foo/../bar': path segments '.' and '..' are not allowed",
        ),
        (
            "spiffe://example.org/foo//bar",
            "Invalid SPIFFE ID 'spiffe://example.org/foo//bar': path cannot contain empty segments",
        ),
        (
            "spiffe://example.org/foo;bar",
            "Invalid SPIFFE ID 'spiffe://example.org/foo;bar': invalid character in path segment",
        ),
        (
            "spiffe://example.org/foo:bar",
            "Invalid SPIFFE ID 'spiffe://example.org/foo:bar': invalid character in path segment",
        ),
        (
            "spiffe://example.org/foo@bar",
            "Invalid SPIFFE ID 'spiffe://example.org/foo@bar': invalid character in path segment",
        ),
        (
            "spiffe://example.org/foo bar",
            "Invalid SPIFFE ID 'spiffe://example.org/foo bar': invalid character in path segment",
        ),
        (
            "spiffe://example.org/service\n",
            "Invalid SPIFFE ID 'spiffe://example.org/service\n': invalid character in path segment",
        ),
        (
            "spiffe://example.org\n",
            "Invalid SPIFFE ID 'spiffe://example.org\n': Invalid trust domain 'example.org\n': contains disallowed characters",
        ),
    ],
)
def test_spiffe_id_invalid(id_str: str, expected_error: str) -> None:
    with pytest.raises(SpiffeIdError) as exc:
        SpiffeId(id_str)
    assert str(exc.value) == expected_error


@pytest.mark.parametrize(
    "id_str, trust_domain, path",
    [
        ("spiffe://example.org", "example.org", ""),
        ("spiffe://example.org/path/to/service", "example.org", "/path/to/service"),
    ],
)
def test_spiffe_id_components(id_str: str, trust_domain: str, path: str) -> None:
    spiffe_id = SpiffeId(id_str)
    assert spiffe_id.trust_domain._name == trust_domain
    assert spiffe_id.path == path


def test_spiffe_id_equality() -> None:
    id1 = SpiffeId("spiffe://example.org/path")
    id2 = SpiffeId("spiffe://example.org/path")
    assert id1 == id2
    assert id1 == "spiffe://example.org/path"


def test_spiffe_id_inequality() -> None:
    id1 = SpiffeId("spiffe://example.org/path")
    id2 = SpiffeId("spiffe://example.org/different/path")
    assert id1 != id2
    assert id1 != "spiffe://example.org/different/path"


def test_spiffe_id_hash_equality() -> None:
    id1 = SpiffeId("spiffe://example.org/path")
    id2 = SpiffeId("spiffe://example.org/path")
    assert hash(id1) == hash(id2)


def test_spiffe_id_string_representation() -> None:
    id = SpiffeId("spiffe://example.org/path")
    assert str(id) == "spiffe://example.org/path"


@pytest.mark.parametrize(
    "id_input, expected_str, expected_td",
    [
        (
            "SPIFFE://example.org/service",
            "spiffe://example.org/service",
            "example.org",
        ),
        (
            "spiffe://EXAMPLE.ORG/service",
            "spiffe://example.org/service",
            "example.org",
        ),
        (
            "SpIfFe://Example.Org/service",
            "spiffe://example.org/service",
            "example.org",
        ),
    ],
)
def test_spiffe_id_scheme_and_trust_domain_case_insensitive(
    id_input: str, expected_str: str, expected_td: str
) -> None:
    sid = SpiffeId(id_input)
    assert str(sid) == expected_str
    assert sid.trust_domain.name == expected_td


def test_spiffe_id_path_case_preserved() -> None:
    sid = SpiffeId("SPIFFE://example.org/Service/API")
    assert sid.path == "/Service/API"
    assert str(sid) == "spiffe://example.org/Service/API"


def test_spiffe_id_equivalent_inputs_equal() -> None:
    assert SpiffeId("spiffe://example.org/p") == SpiffeId("SPIFFE://EXAMPLE.ORG/p")
    assert SpiffeId("SPIFFE://EXAMPLE.ORG/p") == "spiffe://example.org/p"
    assert SpiffeId("SPIFFE://EXAMPLE.ORG/p") != "SPIFFE://EXAMPLE.ORG/p"
    assert SpiffeId("spiffe://example.org/Service") != SpiffeId("spiffe://example.org/service")


def test_spiffe_id_invalid_trust_domain_chars_after_normalization() -> None:
    with pytest.raises(SpiffeIdError):
        SpiffeId("SPIFFE://Example$.Org/path")


# U+212A KELVIN SIGN lowercases to ASCII 'k'; U+0130 lowercases to 'i' plus a
# combining dot; U+017F (long s) casefolds to 's'; fullwidth letters fold to
# their fullwidth lowercase forms. None of them may reach an ASCII identity.
@pytest.mark.parametrize(
    "id_str, trust_domain",
    [
        ("spiffe://Kube.org/service", "Kube.org"),
        ("spiffe://examKle.org", "examKle.org"),
        ("spiffe://İstio.org/service", "İstio.org"),
        ("spiffe://ſpiffe.org/service", "ſpiffe.org"),
        ("spiffe://Ｅｘample.org/service", "Ｅｘample.org"),
        ("spiffe://ｅxample.org/service", "ｅxample.org"),
        ("SPIFFE://EXAMPLE.K/service", "EXAMPLE.K"),
    ],
)
def test_spiffe_id_rejects_non_ascii_trust_domain(id_str: str, trust_domain: str) -> None:
    with pytest.raises(SpiffeIdError) as exc:
        SpiffeId(id_str)
    assert str(exc.value) == (
        f"Invalid SPIFFE ID '{id_str}': "
        f"Invalid trust domain '{trust_domain}': contains disallowed characters"
    )


def test_spiffe_id_kelvin_sign_does_not_alias_ascii_trust_domain() -> None:
    with pytest.raises(SpiffeIdError):
        SpiffeId("spiffe://Kube.org/service")
    assert SpiffeId("spiffe://kube.org/service") != "spiffe://Kube.org/service"


@pytest.mark.parametrize(
    "id_str",
    [
        "ſpiffe://example.org/service",
        "ｓpiffe://example.org/service",
        "SPİFFE://example.org/service",
        "spiffe：//example.org/service",
    ],
)
def test_spiffe_id_rejects_non_ascii_scheme(id_str: str) -> None:
    with pytest.raises(SpiffeIdError) as exc:
        SpiffeId(id_str)
    assert str(exc.value) == f"Invalid SPIFFE ID '{id_str}': does not start with 'spiffe://'"


@pytest.mark.parametrize(
    "id_str",
    [
        "spiffe://example.org/K",
        "spiffe://example.org/İstio",
        "spiffe://example.org/ſervice",
        "spiffe://example.org/ｓervice",
        "spiffe://example.org/café",
        "spiffe://example.org/service/K8s",
    ],
)
def test_spiffe_id_rejects_non_ascii_path(id_str: str) -> None:
    with pytest.raises(SpiffeIdError) as exc:
        SpiffeId(id_str)
    assert str(exc.value) == f"Invalid SPIFFE ID '{id_str}': invalid character in path segment"


def test_spiffe_id_equal_to_string_hashes_like_string() -> None:
    sid = SpiffeId("spiffe://example.org/service")
    s = "spiffe://example.org/service"

    assert sid == s
    assert hash(sid) == hash(s)
    assert s in {sid}
    assert sid in {s}
    by_id: dict[object, str] = {sid: "v"}
    by_str: dict[object, str] = {s: "v"}
    assert by_id[s] == "v"
    assert by_str[sid] == "v"


def test_spiffe_id_trust_domain_and_string_eq_hash_invariant() -> None:
    """Whenever two values compare equal, in either order, their hashes agree."""
    values: list[object] = [
        SpiffeId("spiffe://example.org/service"),
        SpiffeId("SPIFFE://EXAMPLE.ORG/service"),
        SpiffeId("spiffe://example.org/Service"),
        SpiffeId("spiffe://example.org"),
        SpiffeId("spiffe://example.com/service"),
        TrustDomain("example.org"),
        TrustDomain("EXAMPLE.ORG"),
        TrustDomain("spiffe://example.org/service"),
        TrustDomain("example.com"),
        "spiffe://example.org/service",
        "SPIFFE://EXAMPLE.ORG/service",
        "spiffe://example.org/Service",
        "spiffe://example.org",
        "example.org",
        "EXAMPLE.ORG",
        "example.com",
    ]

    equal_pairs = 0
    for a in values:
        for b in values:
            if a == b:
                equal_pairs += 1
                assert b == a, (a, b)
                assert hash(a) == hash(b), (a, b)
                assert b in {a}, (a, b)
                assert {a: True}.get(b) is True, (a, b)

    # Sanity check that the loop exercised cross-type equality.
    assert SpiffeId("spiffe://example.org/service") == "spiffe://example.org/service"
    assert TrustDomain("example.org") == "example.org"
    assert SpiffeId("spiffe://example.org") != TrustDomain("example.org")
    assert equal_pairs > len(values)


def test_docstring_examples_are_doctests() -> None:
    """`./dev test` runs the doctests in src, but doesn't notice when one is gone."""
    doctests = doctest.DocTestFinder().find(spiffe_id_module)
    documented = {test.name.rpartition('.')[2] for test in doctests if test.examples}

    assert documented == {'SpiffeId', 'TrustDomain'}
