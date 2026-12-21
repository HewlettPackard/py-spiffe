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

# Trust material returned by X509Source and JwtSource.
#
# X509Source returns the bundles it holds, not copies, from get_bundle_for_trust_domain,
# the deprecated bundles property and get_x509_context. X509Bundle has public mutators,
# so a caller can change the authorities the source trusts. spiffe 0.5.0 is to return
# copies or immutable views. The tests whose names start with "test_characterization_"
# pin today's behavior so that change shows up as a failing test. They are not the
# intended contract: when they fail after that change, replace them with tests that
# assert the opposite.
#
# JwtBundle has no public mutator and returns copies of its authorities, so there is no
# trust-changing aliasing to pin on JwtSource. Its tests assert isolation that must keep
# holding.

from collections.abc import Callable, Iterator
from typing import Optional, Set, cast

import pytest
from cryptography.x509 import Certificate

from spiffe import JwtBundle, JwtBundleSet, X509Bundle, X509BundleSet, X509Svid
from spiffe.spiffe_id.spiffe_id import TrustDomain
from spiffe.workloadapi.jwt_source import JwtSource
from spiffe.workloadapi.workload_api_client import WorkloadApiClient
from spiffe.workloadapi.x509_context import X509Context
from spiffe.workloadapi.x509_source import X509Source
from testutils.certs import BUNDLE, CHAIN1, FEDERATED_BUNDLE, KEY1
from testutils.jwt import JWKS_1_EC_KEY, JWKS_2_EC_1_RSA_KEYS

OWN = TrustDomain('example.org')
FEDERATED = TrustDomain('domain.test')


class _FakeClient:
    """Delivers one update to the source's watcher and records nothing else."""

    def __init__(
        self,
        x509_context: Optional[X509Context] = None,
        jwt_bundle_set: Optional[JwtBundleSet] = None,
    ) -> None:
        self._x509_context = x509_context
        self._jwt_bundle_set = jwt_bundle_set

    def stream_x509_contexts(
        self, on_success: Callable[[X509Context], None], on_error: Callable[[Exception], None]
    ) -> '_FakeCancelHandler':
        assert self._x509_context is not None
        on_success(self._x509_context)
        return _FakeCancelHandler()

    def stream_jwt_bundles(
        self, on_success: Callable[[JwtBundleSet], None], on_error: Callable[[Exception], None]
    ) -> '_FakeCancelHandler':
        assert self._jwt_bundle_set is not None
        on_success(self._jwt_bundle_set)
        return _FakeCancelHandler()

    def close(self) -> None:
        pass


class _FakeCancelHandler:
    def cancel(self) -> None:
        pass


def _extra_authority() -> Certificate:
    """An authority that the example.org bundle does not hold."""
    (authority,) = X509Bundle.parse_raw(
        TrustDomain('other.test'), FEDERATED_BUNDLE
    ).x509_authorities
    assert authority not in X509Bundle.parse_raw(OWN, BUNDLE).x509_authorities
    return authority


@pytest.fixture
def x509_source() -> Iterator[X509Source]:
    bundles = [
        X509Bundle.parse_raw(OWN, BUNDLE),
        X509Bundle.parse_raw(FEDERATED, FEDERATED_BUNDLE),
    ]
    context = X509Context([X509Svid.parse_raw(CHAIN1, KEY1)], X509BundleSet.of(bundles))
    source = X509Source(cast(WorkloadApiClient, _FakeClient(x509_context=context)))
    yield source
    source.close()


@pytest.fixture
def jwt_source() -> Iterator[JwtSource]:
    bundle_set = JwtBundleSet.of(
        [
            JwtBundle.parse(FEDERATED, JWKS_1_EC_KEY),
            JwtBundle.parse(TrustDomain('domain.prod'), JWKS_2_EC_1_RSA_KEYS),
        ]
    )
    source = JwtSource(cast(WorkloadApiClient, _FakeClient(jwt_bundle_set=bundle_set)))
    yield source
    source.close()


def _held_authorities(source: X509Source, trust_domain: TrustDomain) -> Set[Certificate]:
    bundle = source.get_x509_context().x509_bundle_set.get_bundle_for_trust_domain(
        trust_domain
    )
    assert bundle is not None
    return bundle.x509_authorities


# X509Source: characterization of the aliasing.


def test_characterization_adding_an_authority_to_get_bundle_for_trust_domain_result_changes_source_trust(
    x509_source: X509Source,
) -> None:
    extra = _extra_authority()
    returned = x509_source.get_bundle_for_trust_domain(OWN)
    assert returned is not None

    returned.add_authority(extra)

    # Characterizes today's behavior, which spiffe 0.5.0 is to change: the source now
    # trusts an authority that the Workload API never delivered.
    assert extra in _held_authorities(x509_source, OWN)
    again = x509_source.get_bundle_for_trust_domain(OWN)
    assert again is not None
    assert extra in again.x509_authorities


def test_characterization_removing_an_authority_from_get_bundle_for_trust_domain_result_changes_source_trust(
    x509_source: X509Source,
) -> None:
    returned = x509_source.get_bundle_for_trust_domain(OWN)
    assert returned is not None
    (authority,) = returned.x509_authorities

    returned.remove_authority(authority)

    # Characterizes today's behavior, which spiffe 0.5.0 is to change.
    assert _held_authorities(x509_source, OWN) == set()


def test_characterization_adding_an_authority_to_a_bundles_member_changes_source_trust(
    x509_source: X509Source,
) -> None:
    extra = _extra_authority()
    with pytest.warns(DeprecationWarning, match='X509Source.bundles is deprecated'):
        returned = x509_source.bundles
    own = next(b for b in returned if b.trust_domain == OWN)

    own.add_authority(extra)

    # Characterizes today's behavior, which spiffe 0.5.0 is to change. The frozenset is
    # a new object on every call, but its members are the source's bundles.
    assert extra in _held_authorities(x509_source, OWN)


def test_characterization_adding_an_authority_to_a_context_bundle_changes_source_trust(
    x509_source: X509Source,
) -> None:
    extra = _extra_authority()
    context = x509_source.get_x509_context()
    own = context.x509_bundle_set.get_bundle_for_trust_domain(OWN)
    assert own is not None

    own.add_authority(extra)

    # Characterizes today's behavior, which spiffe 0.5.0 is to change: the context is
    # a snapshot of the source's bundle set, but it shares the bundles themselves.
    assert extra in _held_authorities(x509_source, OWN)
    bundle = x509_source.get_bundle_for_trust_domain(OWN)
    assert bundle is not None
    assert extra in bundle.x509_authorities


def test_characterization_a_bundle_changed_through_one_context_is_changed_in_another(
    x509_source: X509Source,
) -> None:
    extra = _extra_authority()
    first = x509_source.get_x509_context()
    second = x509_source.get_x509_context()
    own = first.x509_bundle_set.get_bundle_for_trust_domain(OWN)
    assert own is not None

    own.add_authority(extra)

    # Characterizes today's behavior, which spiffe 0.5.0 is to change: contexts that
    # were handed out earlier or to other callers change too.
    other = second.x509_bundle_set.get_bundle_for_trust_domain(OWN)
    assert other is not None
    assert extra in other.x509_authorities


# X509Source: isolation that holds today and must keep holding.


def test_context_bundle_set_is_a_separate_set_from_the_sources(
    x509_source: X509Source,
) -> None:
    replacement = X509Bundle.parse_raw(OWN, FEDERATED_BUNDLE)
    context = x509_source.get_x509_context()

    context.x509_bundle_set.put(replacement)

    bundle = x509_source.get_bundle_for_trust_domain(OWN)
    assert bundle is not None
    assert bundle.x509_authorities == X509Bundle.parse_raw(OWN, BUNDLE).x509_authorities
    fresh = x509_source.get_x509_context().x509_bundle_set.get_bundle_for_trust_domain(OWN)
    assert fresh is not None
    assert fresh.x509_authorities == bundle.x509_authorities


def test_changing_the_returned_authorities_set_does_not_change_source_trust(
    x509_source: X509Source,
) -> None:
    bundle = x509_source.get_bundle_for_trust_domain(OWN)
    assert bundle is not None
    before = bundle.x509_authorities

    bundle.x509_authorities.add(_extra_authority())
    bundle.x509_authorities.clear()

    assert bundle.x509_authorities == before
    assert len(before) == 1


def test_changing_the_returned_svid_chain_does_not_change_the_sources_svid(
    x509_source: X509Source,
) -> None:
    svid = x509_source.get_x509_context().default_svid
    chain = svid.cert_chain

    chain.clear()

    assert x509_source.get_x509_context().default_svid.cert_chain == svid.cert_chain
    assert len(svid.cert_chain) > 0


# JwtSource.


def test_changing_the_authorities_of_a_get_bundle_for_trust_domain_result_does_not_change_the_source(
    jwt_source: JwtSource,
) -> None:
    bundle = jwt_source.get_bundle_for_trust_domain(FEDERATED)
    assert bundle is not None
    before = dict(bundle.jwt_authorities)
    assert before

    bundle.jwt_authorities.clear()
    bundle.jwt_authorities['injected'] = next(iter(before.values()))

    again = jwt_source.get_bundle_for_trust_domain(FEDERATED)
    assert again is not None
    assert again.jwt_authorities == before


def test_changing_the_authorities_of_a_bundles_member_does_not_change_the_source(
    jwt_source: JwtSource,
) -> None:
    members = {b.trust_domain: b for b in jwt_source.bundles}
    before = {td: dict(b.jwt_authorities) for td, b in members.items()}
    assert all(before.values())

    for bundle in members.values():
        bundle.jwt_authorities.clear()

    after = {b.trust_domain: b.jwt_authorities for b in jwt_source.bundles}
    assert after == before
