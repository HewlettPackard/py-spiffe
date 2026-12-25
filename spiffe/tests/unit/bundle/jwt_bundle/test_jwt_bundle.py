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

import base64
import json
import logging
import subprocess
import sys
import traceback
from pathlib import Path

import pytest
from typing import Any, Dict, List, Optional, get_args, get_type_hints
from pytest_mock import MockerFixture
from cryptography.exceptions import InternalError, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.backends import default_backend
from jwt.exceptions import InvalidKeyError, PyJWKError
from spiffe.bundle.jwt_bundle.jwt_bundle import JwtBundle, _PUBLIC_KEY_TYPES
from spiffe.bundle.jwt_bundle.errors import ParseJWTBundleError
from spiffe.errors import ArgumentError
from spiffe.spiffe_id.spiffe_id import TrustDomain, TrustDomainError
from testutils.jwt import (
    JWKS_1_EC_KEY,
    JWKS_2_EC_1_RSA_KEYS,
    JWKS_MISSING_KEY_ID,
    JWKS_MISSING_X,
    TEST_JWK,
    TEST_KEY,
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


# That these keys, which have no "use", become authorities is current behavior; not a decided
# contract.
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


# Current behavior for a usable key without a "kid"; not a decided contract.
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


def _jwks(*keys: object) -> bytes:
    return json.dumps({'keys': keys}).encode()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def _number(value: int, size: int = 32) -> str:
    return _b64(value.to_bytes(size, 'big'))


def _changed(jwk: dict[str, Any], **members: Any) -> dict[str, Any]:
    """Returns the JWK with the members replaced, or removed if the value is `...`."""
    return {name: value for name, value in {**jwk, **members}.items() if value is not ...}


_EC_KEY = ec.derive_private_key(7, ec.SECP256R1())
_EC_NUMBERS = _EC_KEY.public_key().public_numbers()
_EC = {
    'kty': 'EC',
    'crv': 'P-256',
    'x': _number(_EC_NUMBERS.x),
    'y': _number(_EC_NUMBERS.y),
    'use': 'jwt-svid',
    'kid': 'ec',
}
_RSA = _changed(TEST_JWK, key_ops=..., kid='rsa')
_ED25519_KEY = ed25519.Ed25519PrivateKey.from_private_bytes(b'\1' * 32)
_OKP = {
    'kty': 'OKP',
    'crv': 'Ed25519',
    'x': _b64(_ED25519_KEY.public_key().public_bytes_raw()),
    'use': 'jwt-svid',
    'kid': 'okp',
}
_OCT = {'kty': 'oct', 'k': 'c2VjcmV0', 'use': 'jwt-svid', 'kid': 'oct'}
_GOOD = {**_RSA, 'kid': 'good'}

_UNUSABLE_KEYS = {
    'no kty': _changed(_EC, kty=...),
    'unknown kty': _changed(_EC, kty='XYZ'),
    'array kty': _changed(_EC, kty=['EC']),
    'no crv': _changed(_EC, crv=...),
    'unknown crv': _changed(_EC, crv='P-999'),
    'number crv': _changed(_EC, crv=256),
    'unsupported OKP crv': _changed(_OKP, crv='X25519'),
    'no y': _changed(_EC, y=...),
    'null x': _changed(_EC, x=None),
    'number x': _changed(_EC, x=5),
    'array x': _changed(_EC, x=['a']),
    'empty x': _changed(_EC, x=''),
    'short x': _changed(_EC, x='AQ'),
    'x of invalid length in base64url': _changed(_EC, x='AAAAA'),
    'x with a non-ASCII character': _changed(_EC, x=_EC['x'] + '\u00e9'),
    'x with a lone surrogate': _changed(_EC, x=_EC['x'] + '\ud800'),
    'point off the curve': _changed(_EC, x=_number(1), y=_number(1)),
    'no n': _changed(_RSA, n=...),
    'number n': _changed(_RSA, n=5),
    'empty n': _changed(_RSA, n=''),
    'even e': _changed(_RSA, e=_number(4, 1)),
    'no OKP x': _changed(_OKP, x=...),
    'short OKP x': _changed(_OKP, x='AQ'),
}


def _assert_skipped(jwk: dict[str, Any], caplog: pytest.LogCaptureFixture) -> None:
    """Asserts that a set is parsed without this key, whatever else it has, with one warning."""
    for keys, expected in (
        ((_GOOD, jwk), {'good'}),
        ((jwk, _GOOD), {'good'}),
        ((jwk,), set()),
    ):
        caplog.clear()

        bundle = JwtBundle.parse(trust_domain, _jwks(*keys))

        assert bundle.trust_domain == trust_domain
        assert set(bundle.jwt_authorities) == expected
        assert [(record.levelname, record.getMessage()) for record in caplog.records] == [
            (
                'WARNING',
                'Skipped 1 unusable key(s) in the JWT bundle of trust domain '
                + str(trust_domain),
            )
        ]


@pytest.mark.parametrize('jwk', _UNUSABLE_KEYS.values(), ids=_UNUSABLE_KEYS.keys())
def test_parse_skips_an_unusable_key(
    jwk: dict[str, Any], caplog: pytest.LogCaptureFixture
) -> None:
    _assert_skipped(jwk, caplog)


@pytest.mark.parametrize(
    'crv, curve, prime, x, member',
    [
        ('P-256', ec.SECP256R1(), 2**256 - 2**224 + 2**192 + 2**96 - 1, 5, 'x'),
        ('P-384', ec.SECP384R1(), 2**384 - 2**128 - 2**96 + 2**32 - 1, 2, 'x'),
        ('P-521', ec.SECP521R1(), 2**521 - 1, 1, 'x'),
        ('P-521', ec.SECP521R1(), 2**521 - 1, 1, 'y'),
        ('secp256k1', ec.SECP256K1(), 2**256 - 2**32 - 977, 1, 'x'),
    ],
    ids=['P-256 x', 'P-384 x', 'P-521 x', 'P-521 y', 'secp256k1 x'],
)
def test_parse_skips_a_coordinate_that_is_not_below_the_field_prime(
    crv: str, curve: ec.EllipticCurve, prime: int, x: int, member: str
) -> None:
    size = (curve.key_size + 7) // 8
    point = ec.EllipticCurvePublicKey.from_encoded_point(
        curve, b'\2' + x.to_bytes(size, 'big')
    )
    coordinates = {'x': x, 'y': point.public_numbers().y}

    def key_ids() -> set[str]:
        numbers = {name: _number(value, size) for name, value in coordinates.items()}
        jwk = {'kty': 'EC', 'crv': crv, 'use': 'jwt-svid', 'kid': 'ec', **numbers}
        return set(JwtBundle.parse(trust_domain, _jwks(jwk, _GOOD)).jwt_authorities)

    assert key_ids() == {'ec', 'good'}

    # cryptography reduces it to the same point.
    coordinates[member] += prime
    assert key_ids() == {'good'}


def test_parse_only_a_key_without_x() -> None:
    assert JwtBundle.parse(trust_domain, JWKS_MISSING_X).jwt_authorities == {}


def test_parse_logs_one_warning_with_the_number_of_skipped_keys(
    caplog: pytest.LogCaptureFixture,
) -> None:
    bundle = JwtBundle.parse(trust_domain, _jwks(_GOOD, *_UNUSABLE_KEYS.values(), _EC))

    assert set(bundle.jwt_authorities) == {'good', 'ec'}
    assert len(caplog.records) == 1
    assert f'Skipped {len(_UNUSABLE_KEYS)} unusable key(s)' in caplog.records[0].getMessage()


def test_parse_without_unusable_keys_logs_nothing(caplog: pytest.LogCaptureFixture) -> None:
    for document in (_jwks(_GOOD, _EC, _OKP), b'{"keys": []}', b'{"keys": null}'):
        JwtBundle.parse(trust_domain, document)

    assert caplog.records == []


def test_parse_ignores_an_error_from_a_log_handler() -> None:
    class FailingHandler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            messages.append(record.getMessage())
            raise ValueError('from the handler')

    messages: list[str] = []
    handler = FailingHandler()
    logger = logging.getLogger('spiffe.bundle.jwt_bundle.jwt_bundle')
    logger.addHandler(handler)
    try:
        bundle = JwtBundle.parse(trust_domain, _jwks(_GOOD, _changed(_EC, y=...)))
    finally:
        logger.removeHandler(handler)

    assert len(messages) == 1
    assert set(bundle.jwt_authorities) == {'good'}


@pytest.mark.parametrize('entry', [None, 5, 'key', [], [_EC]])
def test_parse_rejects_a_set_with_an_entry_that_is_not_an_object(entry: object) -> None:
    for keys in ((entry,), (_GOOD, entry), (entry, _changed(_EC, y=...), _GOOD)):
        with pytest.raises(ParseJWTBundleError, match='does not represent a valid jwks'):
            JwtBundle.parse(trust_domain, _jwks(*keys))


@pytest.mark.parametrize(
    'document',
    [
        pytest.param(b'\xff', id='invalid UTF-8'),
        pytest.param(b'[' * 200_000, id='unclosed arrays'),
        pytest.param(b'{"keys": ' * 200_000, id='unclosed objects'),
    ],
)
def test_parse_rejects_a_document_that_json_cannot_load(document: bytes) -> None:
    with pytest.raises(ParseJWTBundleError, match='does not represent a valid jwks') as error:
        JwtBundle.parse(trust_domain, document)

    assert error.value.__cause__ is not None


def test_parse_rejects_a_document_for_which_json_raises_recursion_error(
    too_deep_json: List[object],
) -> None:
    with pytest.raises(ParseJWTBundleError, match='does not represent a valid jwks') as error:
        JwtBundle.parse(trust_domain, b'{"keys": [], "x": "too-deep"}')

    assert isinstance(error.value.__cause__, RecursionError)
    assert len(too_deep_json) == 1


def test_parse_rejects_an_integer_with_too_many_digits() -> None:
    document = b'{"keys": [], "a": ' + b'1' * 5000 + b'}'
    limit = sys.get_int_max_str_digits()
    try:
        sys.set_int_max_str_digits(4300)
        with pytest.raises(ParseJWTBundleError, match='does not represent a valid jwks'):
            JwtBundle.parse(trust_domain, document)

        sys.set_int_max_str_digits(0)
        assert JwtBundle.parse(trust_domain, document).jwt_authorities == {}
    finally:
        sys.set_int_max_str_digits(limit)


def _wrapped_type_error() -> InvalidKeyError:
    # How PyJWT 2.15.0 and later report a TypeError.
    error = InvalidKeyError('Unable to construct key from JWK: from the runtime')
    error.__cause__ = TypeError('from the runtime')
    return error


@pytest.mark.parametrize(
    'error',
    [
        RuntimeError('from the runtime'),
        TypeError('from the runtime'),
        AttributeError('from the runtime'),
        OSError('from the runtime'),
        InternalError('from the runtime', []),
        UnsupportedAlgorithm('from the runtime'),
        _wrapped_type_error(),
    ],
    ids=lambda error: type(error).__name__,
)
def test_parse_does_not_skip_a_key_after_a_runtime_failure(
    error: Exception, mocker: MockerFixture, caplog: pytest.LogCaptureFixture
) -> None:
    mocker.patch('spiffe.bundle.jwt_bundle.jwt_bundle.PyJWK', side_effect=error)

    with pytest.raises(ParseJWTBundleError) as raised:
        JwtBundle.parse(trust_domain, _jwks(_GOOD))

    assert raised.value.__cause__ is error
    assert type(error).__name__ in str(raised.value)
    assert caplog.records == []


# That these keys are processed at all is current behavior; not a decided contract. That an error
# doesn't show their secret holds in any case.
@pytest.mark.parametrize(
    'jwk, secret',
    [
        pytest.param(_OCT, _OCT['k'], id='symmetric'),
        pytest.param(_changed(_EC, d=_number(7)), _number(7), id='private EC'),
        pytest.param(_changed(_OKP, d=_b64(b'\1' * 32)), _b64(b'\1' * 32), id='private OKP'),
        pytest.param(_changed(_RSA, d=_number(5)), _number(5), id='private RSA'),
    ],
)
def test_parse_does_not_show_a_secret_after_a_runtime_failure(
    jwk: dict[str, Any], secret: str, mocker: MockerFixture
) -> None:
    def fail(members: dict[str, Any]) -> None:
        try:
            raise TypeError(f'inner: {members}')
        except TypeError as error:
            raise RuntimeError(f'outer: {members}') from error

    mocker.patch('spiffe.bundle.jwt_bundle.jwt_bundle.PyJWK', side_effect=fail)

    with pytest.raises(ParseJWTBundleError, match='RuntimeError') as raised:
        JwtBundle.parse(trust_domain, _jwks(jwk))

    assert secret not in ''.join(traceback.format_exception(raised.value))
    # Tools that report errors can also follow a context that a traceback doesn't show.
    assert raised.value.__cause__ is None
    assert raised.value.__context__ is None


def test_parse_does_not_skip_keys_if_pyjwt_has_no_cryptography(mocker: MockerFixture) -> None:
    mocker.patch('spiffe.bundle.jwt_bundle.jwt_bundle.has_crypto', False)
    mocker.patch(
        'spiffe.bundle.jwt_bundle.jwt_bundle.PyJWK',
        side_effect=PyJWKError(f'Unable to find an algorithm for key: {_GOOD}'),
    )

    with pytest.raises(ParseJWTBundleError) as raised:
        JwtBundle.parse(trust_domain, _jwks(_GOOD))

    assert _GOOD['n'] not in str(raised.value)


def test_parse_does_not_convert_memory_error(mocker: MockerFixture) -> None:
    mocker.patch('spiffe.bundle.jwt_bundle.jwt_bundle.PyJWK', side_effect=MemoryError)

    with pytest.raises(MemoryError):
        JwtBundle.parse(trust_domain, _jwks(_GOOD))


# ---- Current behavior; not a decided contract
#
# How to treat private and symmetric keys, "use", "alg", "key_ops", a repeated "kid" and a "kid"
# that is missing or isn't a string is undecided. The tests up to the next heading show what
# happens today, so that a change is noticed. They don't say that it's right.


def test_parse_currently_keeps_symmetric_and_private_keys() -> None:
    rsa_d = TEST_KEY.private_numbers().d
    keys = [
        _OCT,
        _changed(_EC, d=_number(7)),
        _changed(_OKP, d=_b64(b'\1' * 32)),
        _changed(_RSA, d=_number(rsa_d, 256)),
    ]

    authorities: dict[str, Any] = JwtBundle.parse(trust_domain, _jwks(*keys)).jwt_authorities

    assert authorities['oct'] == b'secret'
    assert authorities['ec'].private_numbers() == _EC_KEY.private_numbers()
    assert authorities['okp'].private_bytes_raw() == b'\1' * 32
    assert authorities['rsa'].private_numbers().d == rsa_d


_CURRENTLY_SKIPPED_KEYS = {
    'EC d of another key': _changed(_EC, d=_number(9)),
    'null EC d': _changed(_EC, d=None),
    'RSA d of another key': _changed(_RSA, d=_number(5, 1)),
    'null RSA d': _changed(_RSA, d=None),
    'OKP d of another key': _changed(_OKP, d=_b64(b'\2' * 32)),
    'no k': _changed(_OCT, k=...),
    'null k': _changed(_OCT, k=None),
    'empty k': _changed(_OCT, k=''),
    'k of invalid length in base64url': _changed(_OCT, k='A'),
    'alg none': _changed(_EC, alg='none'),
    'unknown alg': _changed(_EC, alg='XYZ'),
    'array alg': _changed(_EC, alg=['ES256']),
    'alg of another type of key': _changed(_EC, alg='RS256'),
    'number kid': _changed(_EC, kid=5),
    'array kid': _changed(_EC, kid=['ec']),
    'zero kid': _changed(_EC, kid=0),
    'false kid': _changed(_EC, kid=False),
    'empty array kid': _changed(_EC, kid=[]),
    'empty object kid': _changed(_EC, kid={}),
    'unusable key without kid': _changed(_EC, crv='P-999', kid=...),
}


@pytest.mark.parametrize(
    'jwk', _CURRENTLY_SKIPPED_KEYS.values(), ids=_CURRENTLY_SKIPPED_KEYS.keys()
)
def test_parse_currently_skips(jwk: dict[str, Any], caplog: pytest.LogCaptureFixture) -> None:
    _assert_skipped(jwk, caplog)


@pytest.mark.parametrize(
    'members',
    [
        pytest.param({'use': ...}, id='no use'),
        pytest.param({'use': 'x509-svid'}, id='use for another type of SVID'),
        pytest.param({'use': 5}, id='number use'),
        pytest.param({'key_ops': ['sign']}, id='key_ops without verify'),
        pytest.param({'key_ops': 5}, id='number key_ops'),
        pytest.param({'alg': 'ES256'}, id='alg of the key'),
        pytest.param({'alg': 'ES384'}, id='alg of another curve'),
        pytest.param({'alg': ''}, id='empty alg'),
    ],
)
def test_parse_currently_accepts(
    members: dict[str, Any], caplog: pytest.LogCaptureFixture
) -> None:
    bundle = JwtBundle.parse(trust_domain, _jwks(_changed(_EC, **members)))

    assert set(bundle.jwt_authorities) == {'ec'}
    assert caplog.records == []


def test_parse_currently_takes_the_last_usable_key_of_a_repeated_kid() -> None:
    ec_key_of_kid, rsa_key_of_kid = {**_EC, 'kid': 'same'}, {**_RSA, 'kid': 'same'}
    unusable = _changed(ec_key_of_kid, y=...)

    authorities = JwtBundle.parse(
        trust_domain, _jwks(ec_key_of_kid, rsa_key_of_kid, unusable)
    ).jwt_authorities

    assert set(authorities) == {'same'}
    assert isinstance(authorities['same'], rsa.RSAPublicKey)


@pytest.mark.parametrize('kid', [..., None, ''])
def test_parse_currently_rejects_a_set_with_a_usable_key_without_kid(
    kid: object, caplog: pytest.LogCaptureFixture
) -> None:
    for others in ((), (_GOOD,), (_changed(_EC, y=...), _GOOD)):
        with pytest.raises(ParseJWTBundleError, match='"keyID" cannot be empty'):
            JwtBundle.parse(trust_domain, _jwks(*others, _changed(_EC, kid=kid)))

    assert caplog.records == []


# ---- Other tests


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
