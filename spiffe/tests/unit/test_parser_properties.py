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


# Sends changed valid input and other input to the parsers, which have to return an object or raise
# an error that they document. A failure prints a reduced example, which can become an ordinary
# test next to the others of the parser.
#
# Where a test asserts more than that, it's only for input whose result is decided. Input whose
# result isn't, such as a private key in a JWK Set, is only sent to check the errors.

import base64
import json
import time
from collections.abc import Callable
from typing import Any
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from hypothesis import given, settings
from hypothesis import strategies as st

from spiffe import JwtBundle, JwtSvid, X509Bundle, X509Svid
from spiffe.bundle.jwt_bundle.errors import AuthorityNotFoundError, ParseJWTBundleError
from spiffe.bundle.x509_bundle.errors import ParseX509BundleError
from spiffe.errors import ArgumentError
from spiffe.spiffe_id.spiffe_id import SpiffeIdError, TrustDomain
from spiffe.svid.errors import (
    InvalidAlgorithmError,
    InvalidClaimError,
    InvalidIntermediateCertificateError,
    InvalidLeafCertificateError,
    InvalidTokenError,
    InvalidTypeError,
    MissingClaimError,
    TokenExpiredError,
)
from spiffe.utils.errors import ParseCertificateError, ParsePrivateKeyError
from testutils.certs import BUNDLE, CHAIN1, KEY1, TEST_CERTS_DIR
from testutils.utils import read_file_bytes

# The same cases on every run with the same version of Hypothesis. For others, set derandomize to
# False and run pytest with --hypothesis-seed=<number>.
_SETTINGS = settings(derandomize=True, max_examples=300, deadline=None, database=None)

_TRUST_DOMAIN = TrustDomain('example.org')


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def _number(value: int, size: int) -> str:
    return _b64(value.to_bytes(size, 'big'))


def _rsa_key() -> rsa.RSAPrivateKey:
    # A key from a file, because the cases depend on it.
    key = serialization.load_pem_private_key(
        read_file_bytes(TEST_CERTS_DIR / '3-key-pkcs8-rsa.pem'), None
    )
    assert isinstance(key, rsa.RSAPrivateKey)
    return key


_RSA_KEY = _rsa_key()
_EC_KEY = ec.derive_private_key(7, ec.SECP256R1())
_ED25519_KEY = ed25519.Ed25519PrivateKey.from_private_bytes(b'\1' * 32)

# ---- JSON

_text = st.text(max_size=8) | st.sampled_from(['', '\ud800', 'é', 'AQAB', 'none', 'ES256'])
_json = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats() | _text,
    lambda inner: st.lists(inner, max_size=3) | st.dictionaries(_text, inner, max_size=3),
    max_leaves=5,
)
_undecodable = st.sampled_from([b'[' * 200_000, b'{"a":' * 200_000, b'1' * 5000])


@st.composite
def _changed(
    draw: st.DrawFn, base: dict[str, Any], names: list[str], values: st.SearchStrategy[Any]
) -> dict[str, Any]:
    """The base with up to two members replaced, added or removed."""
    result = dict(base)
    for name in draw(st.lists(st.sampled_from(names), unique=True, max_size=2)):
        if draw(st.integers(0, 3)):
            result[name] = draw(values)
        else:
            result.pop(name, None)
    return result


# ---- JWK Sets

_RSA_NUMBERS = _RSA_KEY.public_key().public_numbers()
_EC_NUMBERS = _EC_KEY.public_key().public_numbers()
_RSA_JWK = {
    'kty': 'RSA',
    'n': _number(_RSA_NUMBERS.n, 256),
    'e': 'AQAB',
    'use': 'jwt-svid',
    'kid': 'rsa',
}
_EC_JWK = {
    'kty': 'EC',
    'crv': 'P-256',
    'x': _number(_EC_NUMBERS.x, 32),
    'y': _number(_EC_NUMBERS.y, 32),
    'use': 'jwt-svid',
    'kid': 'ec',
}
_OKP_JWK = {
    'kty': 'OKP',
    'crv': 'Ed25519',
    'x': _b64(_ED25519_KEY.public_key().public_bytes_raw()),
    'use': 'jwt-svid',
    'kid': 'okp',
}
# Without a private RSA key, which takes about 0.2 s to load.
_JWKS: list[dict[str, Any]] = [
    _RSA_JWK,
    _EC_JWK,
    _OKP_JWK,
    {'kty': 'oct', 'k': 'c2VjcmV0', 'kid': 'oct'},
    {**_EC_JWK, 'd': _number(7, 32), 'kid': 'private ec'},
    {**_OKP_JWK, 'd': _b64(b'\1' * 32), 'kid': 'private okp'},
]
# A value of another key can have the right size and still be wrong for this one.
_member = _json | st.sampled_from(sorted({value for jwk in _JWKS for value in jwk.values()}))
_jwk = st.sampled_from(_JWKS).flatmap(
    lambda jwk: _changed(jwk, [*jwk, 'alg', 'use', 'key_ops', 'd', 'p'], _member)
)


def _document(keys: object) -> bytes:
    return json.dumps({'keys': keys}).encode()


@_SETTINGS
@given(
    st.binary(max_size=40)
    | _undecodable
    | _json.map(lambda value: json.dumps(value).encode())
    | _json.map(_document)
)
def test_jwt_bundle_parse_any_document(document: bytes) -> None:
    try:
        bundle = JwtBundle.parse(_TRUST_DOMAIN, document)
    except (ArgumentError, ParseJWTBundleError):
        return
    assert bundle.trust_domain == _TRUST_DOMAIN


_GOOD_JWK = {**_EC_JWK, 'kid': 'a good key'}


@_SETTINGS
@given(_jwk | _jwk | _json)
def test_jwt_bundle_parse_with_a_changed_key(entry: object) -> None:
    """If the set isn't rejected, the good key in it is an authority, whatever the other one is."""
    try:
        bundle = JwtBundle.parse(_TRUST_DOMAIN, _document([_GOOD_JWK, entry]))
    except ParseJWTBundleError:
        return
    authority = bundle.get_jwt_authority('a good key')
    assert _material(authority) == _material(_EC_KEY.public_key())


def _material(key: Any) -> bytes | None:
    """What a public key consists of, with its type. None if it isn't a public key."""
    if not hasattr(key, 'public_bytes'):
        return None
    der: bytes = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return der


# The keys below are the ones that the result is decided for: public keys for JWT-SVIDs, each with
# its own "kid". So they have no "alg", "key_ops" or "d", and "use" is what SPIFFE requires.

_CURVES = {
    'P-256': (ec.SECP256R1(), 32),
    'P-384': (ec.SECP384R1(), 48),
    'P-521': (ec.SECP521R1(), 66),
}
_Entry = tuple[dict[str, Any], bytes | None]


@st.composite
def _usable(draw: st.DrawFn) -> _Entry:
    """A JWK without a "kid", made from a public key, and the material of that key."""
    kty = draw(st.sampled_from(['RSA', 'EC', 'EC', 'OKP']))
    jwk: dict[str, Any] = {'kty': kty, 'use': 'jwt-svid'}
    key: Any
    if kty == 'RSA':
        exponent = draw(st.sampled_from([17, 257, 65537]))
        key = rsa.RSAPublicNumbers(exponent, _RSA_NUMBERS.n).public_key()
        jwk |= {'n': _number(_RSA_NUMBERS.n, 256), 'e': _number(exponent, 3)}
    elif kty == 'EC':
        crv = draw(st.sampled_from(sorted(_CURVES)))
        curve, size = _CURVES[crv]
        key = ec.derive_private_key(draw(st.integers(1, 2**250)), curve).public_key()
        numbers = key.public_numbers()
        jwk |= {'crv': crv, 'x': _number(numbers.x, size), 'y': _number(numbers.y, size)}
    else:
        seed = draw(st.binary(min_size=32, max_size=32))
        key = ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key()
        jwk |= {'crv': 'Ed25519', 'x': _b64(key.public_bytes_raw())}
    # RFC 7517 section 4: members that aren't understood must be ignored.
    unknown = st.dictionaries(st.sampled_from(['other', 'Kid', 'example.org/note']), _json)
    return {**draw(unknown), **jwk}, _material(key)


_not_a_string = _json.filter(lambda value: not isinstance(value, str))


@st.composite
def _unusable(draw: st.DrawFn) -> _Entry:
    """A JWK without a "kid", with one defect in its type, curve or key."""
    jwk, _ = draw(_usable())
    defects = ['kty', 'missing member', 'invalid member']
    if jwk['kty'] in ('EC', 'OKP'):
        defects += ['crv', 'size']
    if jwk['kty'] == 'EC':
        defects += ['point']
    if jwk.get('crv') == 'P-521':
        defects += ['field']
    needed = {'RSA': ['n', 'e'], 'EC': ['crv', 'x', 'y'], 'OKP': ['crv', 'x']}
    member = draw(st.sampled_from(needed[jwk['kty']]))
    match draw(st.sampled_from(defects)):
        case 'kty':
            jwk['kty'] = draw(_not_a_string | st.sampled_from(['', 'ec', 'XYZ']))
        case 'missing member':
            del jwk[member]
        case 'invalid member':
            jwk[member] = draw(_not_a_string | st.sampled_from(['', 'é', jwk[member] + 'é']))
        case 'crv':
            jwk['crv'] = draw(_not_a_string | st.sampled_from(['', 'X25519', 'P-999']))
        case 'size':
            jwk['x'] = _b64(b'\0' + base64.urlsafe_b64decode(jwk['x'] + '=='))
        case 'point':
            # With the same x, only y and its negative are on the curve, and they differ in the
            # last bit.
            y = bytearray(base64.urlsafe_b64decode(jwk['y'] + '=='))
            y[-1] ^= 2
            jwk['y'] = _b64(bytes(y))
        case 'field':
            coordinate = draw(st.sampled_from(['x', 'y']))
            value = int.from_bytes(base64.urlsafe_b64decode(jwk[coordinate] + '=='), 'big')
            jwk[coordinate] = _number(value + 2**521 - 1, 66)
    return jwk, None


_not_an_object = _json.filter(lambda value: not isinstance(value, dict))


@_SETTINGS
@given(
    st.lists(_usable() | _unusable(), min_size=1, max_size=5),
    st.none() | st.none() | st.none() | st.tuples(st.integers(0, 5), _not_an_object),
)
def test_jwt_bundle_parse_known_keys(
    entries: list[_Entry], not_an_object: tuple[int, object] | None
) -> None:
    document: list[object] = [{**jwk, 'kid': f'key {i}'} for i, (jwk, _) in enumerate(entries)]
    expected = {f'key {i}': key for i, (_, key) in enumerate(entries) if key is not None}

    if not_an_object is not None:
        document.insert(*not_an_object)
        with pytest.raises(ParseJWTBundleError):
            JwtBundle.parse(_TRUST_DOMAIN, _document(document))
        return

    with patch('spiffe.bundle.jwt_bundle.jwt_bundle._logger') as logger:
        authorities = JwtBundle.parse(_TRUST_DOMAIN, _document(document)).jwt_authorities

    assert {key_id: _material(key) for key_id, key in authorities.items()} == expected
    # The first argument of the message is the number of skipped keys.
    warnings = [call.args[1] for call in logger.warning.call_args_list]
    skipped = len(entries) - len(expected)
    assert warnings == ([skipped] if skipped else [])


# ---- tokens, signed as sent

# Not parsed from a JWK Set, because which of these keys a set can have isn't decided.
_KEYS: dict[str, Any] = {
    'rsa': _RSA_KEY.public_key(),
    'ec': _EC_KEY.public_key(),
    'okp': _ED25519_KEY.public_key(),
    'oct': b'secret',
    'private rsa': _RSA_KEY,
    'private ec': _EC_KEY,
}
_bundle = JwtBundle(_TRUST_DOMAIN, _KEYS)
_claim = _json | st.sampled_from(
    [['test'], ['test', 5], 'test', 0, 1e400, 10**400, '4102444800']
)
_header = _changed(
    {'alg': 'RS256', 'kid': 'rsa', 'typ': 'JWT'},
    ['alg', 'kid', 'kid', 'typ', 'crit', 'b64'],
    _json | st.sampled_from([*_KEYS, 'RS256', 'PS256', 'JOSE', ['b64']]),
)
_claims = _changed(
    {'aud': ['test'], 'sub': 'spiffe://example.org/workload', 'exp': 4102444800},
    ['aud', 'sub', 'exp', 'nbf', 'iat', 'iss', 'jti'],
    _claim,
)
_segment = (
    st.binary(max_size=20) | _undecodable | _json.map(lambda value: json.dumps(value).encode())
)


def _signed(header: bytes, claims: bytes) -> str:
    content = f'{_b64(header)}.{_b64(claims)}'
    signature = _RSA_KEY.sign(content.encode(), padding.PKCS1v15(), hashes.SHA256())
    return f'{content}.{_b64(signature)}'


def _changed_token(header: dict[str, Any], claims: dict[str, Any]) -> str:
    return _signed(json.dumps(header).encode(), json.dumps(claims).encode())


@st.composite
def _edited_text(draw: st.DrawFn, text: str) -> str:
    position = draw(st.integers(0, len(text)))
    removed = draw(st.integers(0, 2))
    return text[:position] + draw(_text | st.just('.')) + text[position + removed :]


_VALID_HEADER = b'{"alg": "RS256", "kid": "rsa"}'
_VALID_CLAIMS = b'{"aud": "test", "sub": "spiffe://example.org/workload", "exp": 4102444800}'
_token = (
    st.builds(_changed_token, _header, _claims)
    | st.builds(_changed_token, _header, _claims)
    | st.builds(_signed, _segment, st.just(_VALID_CLAIMS))
    | st.builds(_signed, st.just(_VALID_HEADER), _segment)
    | _edited_text(_signed(_VALID_HEADER, _VALID_CLAIMS))
    | _text
)


@_SETTINGS
@given(_token)
def test_jwt_svid_parse_and_validate(token: str) -> None:
    try:
        svid = JwtSvid.parse_and_validate(token, _bundle, {'test'})
    except (
        ArgumentError,
        AuthorityNotFoundError,
        InvalidAlgorithmError,
        InvalidTokenError,
        InvalidTypeError,
    ):
        return
    header = json.loads(base64.urlsafe_b64decode(token.split('.')[0] + '=='))
    assert header['alg'] == 'RS256'
    # The "kid" is optional in a JWT-SVID, so only one that names another key is wrong here.
    assert (header.get('kid') or 'rsa') == 'rsa', 'not the key that signed it'
    assert svid.spiffe_id.trust_domain == _TRUST_DOMAIN
    assert 'test' in svid.audience
    assert int(svid.expiry) > time.time()


@_SETTINGS
@given(_token)
def test_jwt_svid_parse_insecure(token: str) -> None:
    try:
        svid = JwtSvid.parse_insecure(token, {'test'})
    except (
        ArgumentError,
        InvalidAlgorithmError,
        InvalidClaimError,
        InvalidTokenError,
        InvalidTypeError,
        MissingClaimError,
        SpiffeIdError,
        TokenExpiredError,
    ):
        return
    assert 'test' in svid.audience


# ---- certificates and private keys


def _pem(der: bytes, label: str) -> bytes:
    body = base64.encodebytes(der).decode()
    return f'-----BEGIN {label}-----\n{body}-----END {label}-----\n'.encode()


def _der(name: str) -> bytes:
    label = 'PRIVATE KEY' if 'key' in name else 'CERTIFICATE'
    pem = read_file_bytes(TEST_CERTS_DIR / name).decode()
    start = pem.index(f'-----BEGIN {label}-----') + len(f'-----BEGIN {label}-----')
    return base64.b64decode(pem[start : pem.index(f'-----END {label}-----')])


@st.composite
def _edited(draw: st.DrawFn, data: bytes) -> bytes:
    """The data with up to three bytes replaced, and often cut or with more data at the end."""
    result = bytearray(data)
    for _ in range(draw(st.integers(1, 3))):
        result[draw(st.integers(0, len(result) - 1))] = draw(st.integers(0, 255))
    end = draw(st.sampled_from(['same', 'same', 'cut', 'longer']))
    if end == 'cut':
        del result[draw(st.integers(0, len(result))) :]
    elif end == 'longer':
        result += draw(st.binary(max_size=8))
    return bytes(result)


_LEAF, _LEAF_KEY = _der('3-good-leaf-only.pem'), _der('3-key-pkcs8-rsa.pem')
_X509_SVID_ERRORS = (
    InvalidIntermediateCertificateError,
    InvalidLeafCertificateError,
    ParseCertificateError,
    ParsePrivateKeyError,
    SpiffeIdError,
)


def _check_x509_svid(
    parse: Callable[[bytes, bytes], X509Svid], chain: bytes, key: bytes
) -> None:
    try:
        svid = parse(chain, key)
    except _X509_SVID_ERRORS:
        return
    assert svid.spiffe_id.path
    assert svid.cert_chain


@_SETTINGS
@given(
    st.tuples(_edited(CHAIN1), st.just(KEY1))
    | st.tuples(_edited(_LEAF), st.just(_LEAF_KEY))
    | st.tuples(st.just(CHAIN1), _edited(KEY1))
    | st.tuples(st.binary(), st.binary())
)
def test_x509_svid_parse_raw(files: tuple[bytes, bytes]) -> None:
    _check_x509_svid(X509Svid.parse_raw, *files)


_LEAF_PEM = _pem(_LEAF, 'CERTIFICATE')
_LEAF_KEY_PEM = _pem(_LEAF_KEY, 'PRIVATE KEY')


@_SETTINGS
@given(
    st.tuples(_edited(_LEAF).map(lambda der: _pem(der, 'CERTIFICATE')), st.just(_LEAF_KEY_PEM))
    | st.tuples(
        _edited(_LEAF).map(lambda der: _LEAF_PEM + _pem(der, 'CERTIFICATE')), st.just(b'')
    )
    | st.tuples(_edited(_LEAF_PEM), st.just(_LEAF_KEY_PEM))
    | st.tuples(st.just(_LEAF_PEM), _edited(_LEAF_KEY_PEM))
    | st.tuples(st.binary(), st.binary())
)
def test_x509_svid_parse(files: tuple[bytes, bytes]) -> None:
    _check_x509_svid(X509Svid.parse, *files)


@_SETTINGS
@given(_edited(BUNDLE) | st.binary())
def test_x509_bundle_parse_raw(bundle: bytes) -> None:
    try:
        parsed = X509Bundle.parse_raw(_TRUST_DOMAIN, bundle)
    except ParseX509BundleError:
        return
    assert parsed.trust_domain == _TRUST_DOMAIN


@_SETTINGS
@given(
    _edited(BUNDLE).map(lambda der: _pem(der, 'CERTIFICATE'))
    | _edited(_pem(BUNDLE, 'CERTIFICATE'))
    | st.binary()
)
def test_x509_bundle_parse(bundle: bytes) -> None:
    try:
        parsed = X509Bundle.parse(_TRUST_DOMAIN, bundle)
    except ParseX509BundleError:
        return
    assert parsed.trust_domain == _TRUST_DOMAIN


def test_the_unchanged_input_is_valid() -> None:
    """Otherwise the tests above would only see input that is rejected for another reason."""
    for jwk in (_RSA_JWK, _EC_JWK, _OKP_JWK):
        bundle = JwtBundle.parse(_TRUST_DOMAIN, _document([jwk]))
        assert set(bundle.jwt_authorities) == {jwk['kid']}
    JwtSvid.parse_and_validate(_signed(_VALID_HEADER, _VALID_CLAIMS), _bundle, {'test'})
    JwtSvid.parse_insecure(_signed(_VALID_HEADER, _VALID_CLAIMS), {'test'})
    X509Svid.parse_raw(CHAIN1, KEY1)
    X509Svid.parse(_LEAF_PEM, _LEAF_KEY_PEM)
    assert X509Bundle.parse_raw(_TRUST_DOMAIN, BUNDLE).x509_authorities
    with pytest.raises(AuthorityNotFoundError):
        JwtSvid.parse_and_validate(
            _signed(b'{"alg": "RS256", "kid": "other"}', _VALID_CLAIMS), _bundle, {'test'}
        )
