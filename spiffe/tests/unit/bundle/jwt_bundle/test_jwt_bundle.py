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

import subprocess
import sys
from pathlib import Path

import pytest
from typing import Dict, Optional, get_args, get_type_hints
from pytest_mock import MockerFixture
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.backends import default_backend
from jwt.exceptions import InvalidKeyError, PyJWKSetError
from spiffe.bundle.jwt_bundle.jwt_bundle import JwtBundle, _PUBLIC_KEY_TYPES
from spiffe.bundle.jwt_bundle.errors import ParseJWTBundleError
from spiffe.errors import ArgumentError
from spiffe.spiffe_id.spiffe_id import TrustDomain, TrustDomainError
from testutils.jwt import (
    JWKS_1_EC_KEY,
    JWKS_2_EC_1_RSA_KEYS,
    JWKS_MISSING_X,
    JWKS_MISSING_KEY_ID,
)

# Default trust domain to run test cases.
trust_domain = TrustDomain("spiffe://any.domain")

# Default authorities to run test cases.
ec_key = ec.generate_private_key(ec.SECP384R1(), default_backend())
rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
authorities: Dict[str, _PUBLIC_KEY_TYPES] = {
    'kid1': ec_key.public_key(),
    'kid2': rsa_key.public_key(),
}


def test_create_jwt_bundle() -> None:
    jwt_bundle = JwtBundle(trust_domain, authorities)

    assert jwt_bundle.trust_domain == trust_domain
    assert len(jwt_bundle.jwt_authorities.keys()) == len(authorities.keys())


def test_create_jwt_bundle_no_authorities() -> None:
    jwt_bundle = JwtBundle(trust_domain, {})

    assert jwt_bundle.trust_domain == trust_domain
    assert isinstance(jwt_bundle.jwt_authorities, dict)
    assert len(jwt_bundle.jwt_authorities.keys()) == 0


def test_get_jwt_authority_valid_input() -> None:
    jwt_bundle = JwtBundle(trust_domain, authorities)

    authority_key = jwt_bundle.get_jwt_authority('kid2')

    assert rsa_key.public_key() == authority_key


def test_get_jwt_authority_invalid_key_id_not_found() -> None:
    jwt_bundle = JwtBundle(trust_domain, authorities)

    response = jwt_bundle.get_jwt_authority('p0')

    assert response is None


def test_get_jwt_authority_invalid_input() -> None:
    jwt_bundle = JwtBundle(trust_domain, authorities)

    with pytest.raises(ArgumentError) as exception:
        jwt_bundle.get_jwt_authority('')

    assert str(exception.value) == 'key_id cannot be empty'


def test_get_jwt_authority_empty_authority_dict() -> None:
    invalid_authorities: Dict[str, _PUBLIC_KEY_TYPES] = {}
    jwt_bundle = JwtBundle(trust_domain, invalid_authorities)

    response = jwt_bundle.get_jwt_authority(key_id='p1')

    assert response is None


@pytest.mark.parametrize(
    'test_bytes, expected_authorities',
    [(JWKS_1_EC_KEY, 1), (JWKS_2_EC_1_RSA_KEYS, 3)],
)
def test_parse(test_bytes: bytes, expected_authorities: int) -> None:
    jwt_bundle = JwtBundle.parse(trust_domain, test_bytes)

    assert jwt_bundle
    assert len(jwt_bundle.jwt_authorities) == expected_authorities


def test_parse_invalid_trust_domain() -> None:
    with pytest.raises(TrustDomainError) as exception:
        TrustDomain('')

    assert str(exception.value) == 'Invalid trust domain: cannot be empty'


def test_parse_missing_bundle_bytes() -> None:
    with pytest.raises(ArgumentError) as exception:
        JwtBundle.parse(trust_domain, b'')

    assert str(exception.value) == 'Bundle bytes cannot be empty'


@pytest.mark.parametrize(
    'test_bytes',
    [b'1211', b'invalid bytes', b'[]', b'null', b'"keys"'],
)
def test_parse_invalid_bytes(test_bytes: bytes) -> None:
    with pytest.raises(ParseJWTBundleError) as exception:
        JwtBundle.parse(trust_domain, test_bytes)

    assert (
        str(exception.value)
        == 'Error parsing JWT bundle: "bundle_bytes" does not represent a valid jwks'
    )


def test_parse_bundle_bytes_invalid_key(mocker: MockerFixture) -> None:
    mocker.patch(
        'spiffe.bundle.jwt_bundle.jwt_bundle.PyJWKSet.from_dict',
        side_effect=InvalidKeyError('Invalid Key'),
        autospec=True,
    )

    with pytest.raises(ParseJWTBundleError) as err:
        JwtBundle.parse(trust_domain, JWKS_MISSING_X)

    assert str(err.value) == 'Error parsing JWT bundle: Invalid Key'


def test_parse_corrupted_key_missing_key_id() -> None:
    with pytest.raises(ParseJWTBundleError) as exception:
        JwtBundle.parse(trust_domain, JWKS_MISSING_KEY_ID)

    assert (
        str(exception.value)
        == 'Error parsing JWT bundle: Error adding authority from JWKS: "keyID" cannot be empty'
    )


def test_parse_jwks_with_empty_keys_array() -> None:
    jwks_empty_keys_bytes = '{"keys": []}'.encode('utf-8')
    bundle = JwtBundle.parse(trust_domain, jwks_empty_keys_bytes)

    assert bundle
    assert len(bundle.jwt_authorities) == 0


def test_parse_jwks_with_null_keys_field() -> None:
    jwks_null_keys_bytes = '{"keys": null}'.encode('utf-8')
    bundle = JwtBundle.parse(trust_domain, jwks_null_keys_bytes)

    assert bundle
    assert len(bundle.jwt_authorities) == 0


# RFC 7517 section 5: "keys" is a required member whose value is an array. Only an empty
# array, and null for compatibility, give an empty bundle. On PyJWT 2.5.0 and later a
# missing "keys" and the values {}, "", 0 and false used to give an empty bundle too.
@pytest.mark.parametrize(
    'test_bytes',
    [
        b'{}',
        b'{"spiffe_refresh_hint": 10}',
        b'{"keys": {}}',
        b'{"keys": ""}',
        b'{"keys": 0}',
        b'{"keys": false}',
        b'{"keys": "abc"}',
        b'{"keys": 1}',
        b'{"keys": true}',
        b'{"keys": {"kty": "EC"}}',
    ],
)
def test_parse_jwks_with_missing_or_non_array_keys(test_bytes: bytes) -> None:
    with pytest.raises(ParseJWTBundleError) as exception:
        JwtBundle.parse(trust_domain, test_bytes)

    assert (
        str(exception.value)
        == 'Error parsing JWT bundle: "bundle_bytes" does not represent a valid jwks'
    )


def test_parse_jwks_with_empty_keys_array_and_other_members() -> None:
    bundle = JwtBundle.parse(trust_domain, b'{"keys": [], "spiffe_refresh_hint": 10}')

    assert bundle.trust_domain == trust_domain
    assert bundle.jwt_authorities == {}


def test_parse_jwks_with_only_unusable_keys() -> None:
    jwks = b'{"keys": [{"kty": "XYZ", "kid": "kid1"}]}'

    # The message comes from PyJWT and differs across versions.
    with pytest.raises(ParseJWTBundleError):
        JwtBundle.parse(trust_domain, jwks)


def test_parse_does_not_treat_pyjwt_empty_set_error_as_empty_bundle(
    mocker: MockerFixture,
) -> None:
    mocker.patch(
        'spiffe.bundle.jwt_bundle.jwt_bundle.PyJWKSet.from_dict',
        side_effect=PyJWKSetError('The JWK Set did not contain any keys'),
        autospec=True,
    )

    with pytest.raises(ParseJWTBundleError) as exception:
        JwtBundle.parse(trust_domain, JWKS_1_EC_KEY)

    assert (
        str(exception.value)
        == 'Error parsing JWT bundle: "bundle_bytes" does not represent a valid jwks'
    )


def test_import_emits_no_cryptography_deprecation_warning() -> None:
    # A new interpreter, so that spiffe isn't already imported. Without the source
    # directory, it could import the repository's `spiffe/` as a namespace package.
    source_dir = Path(__file__).parents[4] / 'src'
    code = (
        'import sys, warnings\n'
        'sys.path.insert(0, sys.argv[1])\n'
        'from cryptography.utils import CryptographyDeprecationWarning\n'
        'warnings.simplefilter("error", CryptographyDeprecationWarning)\n'
        'import spiffe\n'
        'spiffe.JwtBundle\n'
    )

    result = subprocess.run(
        [sys.executable, '-c', code, str(source_dir)], capture_output=True, text=True
    )

    assert result.returncode == 0, result.stderr


def test_public_key_type_hints_resolve_at_runtime() -> None:
    init_hints = get_type_hints(JwtBundle.__init__)
    property_getter = JwtBundle.__dict__['jwt_authorities'].fget

    key_types = get_args(_PUBLIC_KEY_TYPES)
    assert sorted(key_type.__name__ for key_type in key_types) == [
        'DSAPublicKey',
        'Ed25519PublicKey',
        'Ed448PublicKey',
        'EllipticCurvePublicKey',
        'RSAPublicKey',
    ]
    assert init_hints['jwt_authorities'] == Dict[str, _PUBLIC_KEY_TYPES]
    assert get_type_hints(property_getter)['return'] == Dict[str, _PUBLIC_KEY_TYPES]
    assert get_type_hints(JwtBundle.get_jwt_authority)['return'] == Optional[_PUBLIC_KEY_TYPES]
