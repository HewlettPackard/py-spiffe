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

"""
Tests for tokens that are malformed or carry claims of the wrong type.

The tokens are signed as sent, so parse_and_validate rejects them for the defect under
test and not for the signature.
"""

import base64
import itertools
import json
from typing import Callable, Dict, Iterator, List, Tuple, Type

import jwt
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from jwt.algorithms import RSAAlgorithm

from spiffe.bundle.jwt_bundle.errors import AuthorityNotFoundError
from spiffe.bundle.jwt_bundle.jwt_bundle import JwtBundle
from spiffe.errors import PySpiffeError
from spiffe.spiffe_id.spiffe_id import SpiffeIdError
from spiffe.svid.errors import (
    InvalidAlgorithmError,
    InvalidClaimError,
    InvalidTokenError,
    InvalidTypeError,
    MissingClaimError,
    TokenExpiredError,
)
from spiffe.svid.jwt_svid import JwtSvid
from testutils.jwt import (
    TEST_EXPIRY,
    TEST_KEY,
    TEST_KEY_ID,
    TEST_SPIFFE_ID,
    TEST_TRUST_DOMAIN,
    extract_key_pair_pems,
    generate_test_jwt_token,
)

JWT_BUNDLE = JwtBundle(TEST_TRUST_DOMAIN, {TEST_KEY_ID: TEST_KEY.public_key()})
AUDIENCE = {'test'}

HEADER: Dict[str, object] = {'alg': 'RS256', 'kid': TEST_KEY_ID, 'typ': 'JWT'}
CLAIMS: Dict[str, object] = {'aud': ['test'], 'sub': TEST_SPIFFE_ID, 'exp': TEST_EXPIRY}

Edit = Callable[[str], str]
Segments = Tuple[str, str, str]


def _encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def _unchanged(segment: str) -> str:
    return segment


def _sign(
    claims: Dict[str, object],
    header: Dict[str, object] = HEADER,
    *,
    edit_header: Edit = _unchanged,
    edit_payload: Edit = _unchanged,
) -> Segments:
    """Returns the segments of a token whose signature covers the edited header and payload."""
    header_segment = edit_header(_encode(json.dumps(header).encode()))
    payload_segment = edit_payload(_encode(json.dumps(claims).encode()))
    signature = TEST_KEY.sign(
        f'{header_segment}.{payload_segment}'.encode(), padding.PKCS1v15(), hashes.SHA256()
    )
    return header_segment, payload_segment, _encode(signature)


def _token(claims: Dict[str, object], header: Dict[str, object] = HEADER) -> str:
    return '.'.join(_sign(claims, header))


def _ec_token(claims: Dict[str, object], alg: str, key: ec.EllipticCurvePrivateKey) -> str:
    """Returns a token signed with the hash of the algorithm, also if the key is on another curve."""
    header_segment, payload_segment, _ = _sign(claims, {**HEADER, 'alg': alg})
    hash_algorithm = {
        'ES256': hashes.SHA256(),
        'ES384': hashes.SHA384(),
        'ES512': hashes.SHA512(),
    }[alg]
    der = key.sign(f'{header_segment}.{payload_segment}'.encode(), ec.ECDSA(hash_algorithm))
    size = (key.curve.key_size + 7) // 8
    signature = b''.join(number.to_bytes(size, 'big') for number in decode_dss_signature(der))
    return f'{header_segment}.{payload_segment}.{_encode(signature)}'


def _without(claim: str) -> Dict[str, object]:
    return {name: value for name, value in CLAIMS.items() if name != claim}


def _pad(segment: str) -> str:
    return segment + '=' * (-len(segment) % 4 or 4)


def _pad_signature(token: str) -> str:
    signed, signature = token.rsplit('.', 1)
    return f'{signed}.{_pad(signature)}'


def _skip_if_pyjwt_rejects_padding(token: str) -> None:
    """Skips a test of what JwtSvid checks before the segments if PyJWT already rejects them."""
    try:
        jwt.get_unverified_header(token)
    except jwt.DecodeError:
        pytest.skip('PyJWT rejects the padding before the other checks')


# Up to 2.13.0, PyJWT decodes every edited segment: it ignores the added characters or reads
# '+' and '/' as '-' and '_'. Later versions reject some or all of them themselves.
SEGMENT_EDITS = [
    pytest.param(_pad, id='padding'),
    pytest.param(lambda s: s.replace('-', '+'), id='plus'),
    pytest.param(lambda s: s.replace('_', '/'), id='slash'),
    pytest.param(lambda s: s + '!!!!', id='other characters at the end'),
    pytest.param(lambda s: s[:8] + '!!!!' + s[8:], id='other characters inside'),
    pytest.param(lambda s: s + 'éé', id='non-ASCII'),
    pytest.param(lambda s: '    ' + s, id='leading spaces'),
    pytest.param(lambda s: s[:8] + '    ' + s[8:], id='spaces inside'),
    pytest.param(lambda s: s + '    ', id='trailing spaces'),
    pytest.param(lambda s: '\n\n\n\n' + s, id='leading line feeds'),
    pytest.param(lambda s: s[:8] + '\n\n\n\n' + s[8:], id='line feeds inside'),
    pytest.param(lambda s: s + '\n\n\n\n', id='trailing line feeds'),
]


def _token_with_edited_segment(segment: str, edit: Edit) -> str:
    # The filler varies the segments until the edited one has a character to replace.
    for length in itertools.count():
        filler = 'a' * length + '~?>~?>'
        claims, header = {**CLAIMS, 'x': filler}, {**HEADER, 'x': filler}
        original = _sign(claims, header)
        if segment == 'header':
            edited = _sign(claims, header, edit_header=edit)
            changed = edited[0] != original[0]
        elif segment == 'payload':
            edited = _sign(claims, header, edit_payload=edit)
            changed = edited[1] != original[1]
        else:
            edited = (original[0], original[1], edit(original[2]))
            changed = edited[2] != original[2]
        if changed:
            return '.'.join(edited)
    raise AssertionError('unreachable')


@pytest.mark.parametrize('segment', ['header', 'payload', 'signature'])
@pytest.mark.parametrize('edit', SEGMENT_EDITS)
def test_rejects_segment_outside_base64url(segment: str, edit: Edit) -> None:
    token = _token_with_edited_segment(segment, edit)

    with pytest.raises(InvalidTokenError):
        JwtSvid.parse_insecure(token, AUDIENCE)
    with pytest.raises(InvalidTokenError):
        JwtSvid.parse_and_validate(token, JWT_BUNDLE, AUDIENCE)


def test_rejects_single_trailing_line_feed() -> None:
    # An ES384 signature takes 128 characters, so PyJWT up to 2.13.0 also decodes it with one more.
    key = ec.generate_private_key(ec.SECP384R1())
    token = generate_test_jwt_token(extract_key_pair_pems(key)[0], alg='ES384')
    bundle = JwtBundle(TEST_TRUST_DOMAIN, {TEST_KEY_ID: key.public_key()})
    assert JwtSvid.parse_and_validate(token, bundle, AUDIENCE).token == token

    with pytest.raises(InvalidTokenError):
        JwtSvid.parse_insecure(token + '\n', AUDIENCE)
    with pytest.raises(InvalidTokenError):
        JwtSvid.parse_and_validate(token + '\n', bundle, AUDIENCE)


def test_rejects_more_than_three_segments() -> None:
    token = '.'.join(_sign(CLAIMS, edit_payload=lambda s: s[:8] + '....' + s[8:]))

    with pytest.raises(InvalidTokenError):
        JwtSvid.parse_insecure(token, AUDIENCE)
    with pytest.raises(InvalidTokenError):
        JwtSvid.parse_and_validate(token, JWT_BUNDLE, AUDIENCE)


def test_rejects_lone_surrogate() -> None:
    token = _token(CLAIMS) + '\ud800'

    with pytest.raises(InvalidTokenError):
        JwtSvid.parse_insecure(token, AUDIENCE)
    with pytest.raises(InvalidTokenError):
        JwtSvid.parse_and_validate(token, JWT_BUNDLE, AUDIENCE)


@pytest.mark.parametrize(
    'claims, header, insecure_error, validate_error',
    [
        pytest.param(
            CLAIMS,
            {**HEADER, 'alg': 'HS256'},
            InvalidAlgorithmError,
            InvalidAlgorithmError,
            id='unsupported alg',
        ),
        pytest.param(
            CLAIMS,
            {**HEADER, 'typ': 'other'},
            InvalidTypeError,
            InvalidTypeError,
            id='unsupported typ',
        ),
        pytest.param(
            _without('aud'), HEADER, MissingClaimError, InvalidTokenError, id='missing aud'
        ),
        pytest.param(
            {**CLAIMS, 'aud': ['other']},
            HEADER,
            InvalidClaimError,
            InvalidTokenError,
            id='other aud',
        ),
        pytest.param(
            {**CLAIMS, 'exp': 1}, HEADER, TokenExpiredError, InvalidTokenError, id='expired'
        ),
        pytest.param(
            {**CLAIMS, 'sub': 'https://test.com'},
            HEADER,
            SpiffeIdError,
            InvalidTokenError,
            id='invalid sub',
        ),
    ],
)
def test_other_defect_takes_precedence_over_segment_check(
    claims: Dict[str, object],
    header: Dict[str, object],
    insecure_error: Type[PySpiffeError],
    validate_error: Type[PySpiffeError],
) -> None:
    token = _pad_signature(_token(claims, header))
    _skip_if_pyjwt_rejects_padding(token)

    with pytest.raises(insecure_error) as insecure:
        JwtSvid.parse_insecure(token, AUDIENCE)
    with pytest.raises(validate_error) as validate:
        JwtSvid.parse_and_validate(token, JWT_BUNDLE, AUDIENCE)

    assert type(insecure.value) is insecure_error
    assert type(validate.value) is validate_error


def test_unknown_authority_takes_precedence_over_segment_check() -> None:
    token = _pad_signature(_token(CLAIMS, {**HEADER, 'kid': 'unknown'}))
    _skip_if_pyjwt_rejects_padding(token)

    with pytest.raises(AuthorityNotFoundError):
        JwtSvid.parse_and_validate(token, JWT_BUNDLE, AUDIENCE)


@pytest.mark.parametrize(
    'claims, insecure_error',
    [
        pytest.param(_without('exp'), MissingClaimError, id='no exp'),
        pytest.param({**CLAIMS, 'exp': None}, MissingClaimError, id='null exp'),
        pytest.param({**CLAIMS, 'exp': []}, MissingClaimError, id='empty array exp'),
        pytest.param({**CLAIMS, 'exp': [TEST_EXPIRY]}, InvalidClaimError, id='array exp'),
        pytest.param({**CLAIMS, 'exp': {'a': 1}}, InvalidClaimError, id='object exp'),
        pytest.param({**CLAIMS, 'exp': float('inf')}, InvalidClaimError, id='infinite exp'),
        pytest.param({**CLAIMS, 'exp': float('nan')}, InvalidClaimError, id='NaN exp'),
        pytest.param({**CLAIMS, 'aud': [['test']]}, InvalidClaimError, id='nested aud'),
        pytest.param({**CLAIMS, 'sub': 5}, SpiffeIdError, id='number sub'),
        pytest.param({**CLAIMS, 'sub': {'a': 1}}, SpiffeIdError, id='object sub'),
        pytest.param({**CLAIMS, 'sub': ['a'] * 9}, SpiffeIdError, id='array sub'),
    ],
)
def test_claim_of_wrong_type(
    claims: Dict[str, object], insecure_error: Type[PySpiffeError]
) -> None:
    token = _token(claims)

    with pytest.raises(insecure_error) as insecure:
        JwtSvid.parse_insecure(token, AUDIENCE)
    with pytest.raises(InvalidTokenError):
        JwtSvid.parse_and_validate(token, JWT_BUNDLE, AUDIENCE)

    assert type(insecure.value) is insecure_error


@pytest.mark.parametrize('nbf', [None, [], float('inf')])
def test_parse_and_validate_rejects_non_numeric_nbf(nbf: object) -> None:
    token = _token({**CLAIMS, 'nbf': nbf})

    with pytest.raises(InvalidTokenError):
        JwtSvid.parse_and_validate(token, JWT_BUNDLE, AUDIENCE)


@pytest.mark.parametrize('part', ['header', 'payload'])
def test_rejects_a_token_whose_json_raises_recursion_error(
    part: str, too_deep_json: List[object]
) -> None:
    marked: Dict[str, object] = {'x': 'too-deep'}
    claims = {**CLAIMS, **marked} if part == 'payload' else CLAIMS
    header = {**HEADER, **marked} if part == 'header' else HEADER
    token = _token(claims, header)

    with pytest.raises(InvalidTokenError):
        JwtSvid.parse_insecure(token, AUDIENCE)
    assert len(too_deep_json) == 1
    with pytest.raises(InvalidTokenError):
        JwtSvid.parse_and_validate(token, JWT_BUNDLE, AUDIENCE)
    assert len(too_deep_json) == 2


@pytest.mark.parametrize('alg', ['ES256', 'RS256'])
def test_parse_and_validate_rejects_alg_for_another_key_type(alg: str) -> None:
    # PyJWT 2.2.0 doesn't check that the key fits the algorithm.
    ec_key = ec.generate_private_key(ec.SECP256R1())
    public_key = ec_key.public_key() if alg == 'RS256' else TEST_KEY.public_key()
    bundle = JwtBundle(TEST_TRUST_DOMAIN, {TEST_KEY_ID: public_key})
    token = _token(CLAIMS, {**HEADER, 'alg': alg})

    with pytest.raises(InvalidTokenError):
        JwtSvid.parse_and_validate(token, bundle, AUDIENCE)


UNSUPPORTED_CRIT = [
    pytest.param({'crit': ['x'], 'x': 1}, id='unknown extension'),
    pytest.param({'crit': ['x']}, id='unknown extension absent from the header'),
    pytest.param({'crit': ['b64', 'x'], 'b64': True, 'x': 1}, id='b64 and unknown extension'),
    pytest.param({'crit': ['b64']}, id='b64 absent from the header'),
    pytest.param({'crit': ['alg']}, id='registered name'),
    pytest.param({'crit': None}, id='null'),
    pytest.param({'crit': []}, id='empty array'),
    pytest.param({'crit': 'b64', 'b64': True}, id='string'),
    pytest.param({'crit': {'b64': True}, 'b64': True}, id='object'),
    pytest.param({'crit': [1]}, id='number in array'),
    pytest.param({'crit': [['b64']], 'b64': True}, id='nested array'),
]
UNENCODED_PAYLOAD = {'crit': ['b64'], 'b64': False}


def _detached_token(header: Dict[str, object]) -> str:
    """Returns a token without a payload, the only kind that PyJWT 2.13.0 and later read if 'b64' is false."""
    return '.'.join(
        _sign(CLAIMS, {**HEADER, **header, **UNENCODED_PAYLOAD}, edit_payload=lambda _: '')
    )


@pytest.mark.parametrize(
    'crit', [*UNSUPPORTED_CRIT, pytest.param(UNENCODED_PAYLOAD, id='b64 false')]
)
def test_rejects_unsupported_crit(crit: Dict[str, object]) -> None:
    token = _token(CLAIMS, {**HEADER, **crit})

    with pytest.raises(InvalidTokenError):
        JwtSvid.parse_insecure(token, AUDIENCE)
    with pytest.raises(InvalidTokenError):
        JwtSvid.parse_and_validate(token, JWT_BUNDLE, AUDIENCE)


@pytest.mark.parametrize(
    'crit',
    [
        pytest.param({'crit': ['b64'], 'b64': True}, id='b64 true'),
        # Unusual, but PyJWT accepts them and they don't change the encoding.
        pytest.param({'crit': ['b64', 'b64'], 'b64': True}, id='repeated b64'),
        pytest.param({'crit': ['b64'], 'b64': None}, id='null b64'),
    ],
)
def test_accepts_crit_with_default_payload_encoding(crit: Dict[str, object]) -> None:
    token = _token(CLAIMS, {**HEADER, **crit})

    assert JwtSvid.parse_insecure(token, AUDIENCE).token == token
    assert JwtSvid.parse_and_validate(token, JWT_BUNDLE, AUDIENCE).token == token


@pytest.mark.parametrize(
    'claims, header',
    [
        pytest.param(CLAIMS, {'alg': 'HS256'}, id='unsupported alg'),
        pytest.param(CLAIMS, {'alg': ''}, id='empty alg'),
        pytest.param(CLAIMS, {'typ': 'other'}, id='unsupported typ'),
        pytest.param(CLAIMS, {'kid': 'unknown'}, id='unknown authority'),
        pytest.param({**CLAIMS, 'exp': 1}, {}, id='expired'),
        pytest.param({**CLAIMS, 'aud': ['other']}, {}, id='other aud'),
        pytest.param({**CLAIMS, 'sub': 'https://test.com'}, {}, id='invalid sub'),
    ],
)
def test_unsupported_crit_takes_precedence_over_other_defect(
    claims: Dict[str, object], header: Dict[str, object]
) -> None:
    token = _token(claims, {**HEADER, **header, 'crit': ['x'], 'x': 1})

    with pytest.raises(InvalidTokenError):
        JwtSvid.parse_insecure(token, AUDIENCE)
    with pytest.raises(InvalidTokenError):
        JwtSvid.parse_and_validate(token, JWT_BUNDLE, AUDIENCE)


@pytest.mark.parametrize(
    'header, error',
    [
        pytest.param({'alg': 'HS256'}, InvalidAlgorithmError, id='unsupported alg'),
        pytest.param({'typ': 'other'}, InvalidTypeError, id='unsupported typ'),
    ],
)
def test_other_header_defect_takes_precedence_over_unencoded_payload(
    header: Dict[str, object], error: Type[PySpiffeError]
) -> None:
    token = _detached_token(header)

    with pytest.raises(error):
        JwtSvid.parse_insecure(token, AUDIENCE)
    with pytest.raises(error):
        JwtSvid.parse_and_validate(token, JWT_BUNDLE, AUDIENCE)


def test_unknown_authority_takes_precedence_over_unencoded_payload() -> None:
    token = _detached_token({'kid': 'unknown'})

    with pytest.raises(AuthorityNotFoundError):
        JwtSvid.parse_and_validate(token, JWT_BUNDLE, AUDIENCE)


def test_unencoded_payload_takes_precedence_over_claims() -> None:
    token = _token({**CLAIMS, 'exp': 1}, {**HEADER, **UNENCODED_PAYLOAD})

    with pytest.raises(InvalidTokenError):
        JwtSvid.parse_insecure(token, AUDIENCE)


@pytest.mark.parametrize(
    'curve',
    [ec.SECP256R1(), ec.SECP384R1(), ec.SECP521R1(), ec.SECP256K1()],
    ids=lambda curve: curve.name,
)
@pytest.mark.parametrize(
    'alg, alg_curve', [('ES256', 'secp256r1'), ('ES384', 'secp384r1'), ('ES512', 'secp521r1')]
)
def test_parse_and_validate_requires_key_on_the_curve_of_alg(
    alg: str, alg_curve: str, curve: ec.EllipticCurve
) -> None:
    key = ec.generate_private_key(curve)
    bundle = JwtBundle(TEST_TRUST_DOMAIN, {TEST_KEY_ID: key.public_key()})
    token = _ec_token(CLAIMS, alg, key)

    # Without a key, there is no curve to check.
    assert JwtSvid.parse_insecure(token, AUDIENCE).token == token
    if curve.name == alg_curve:
        assert JwtSvid.parse_and_validate(token, bundle, AUDIENCE).token == token
    else:
        with pytest.raises(InvalidTokenError):
            JwtSvid.parse_and_validate(token, bundle, AUDIENCE)


def test_parse_and_validate_invalid_audience_argument_is_not_a_token_error() -> None:
    with pytest.raises(TypeError):
        JwtSvid.parse_and_validate(_token(CLAIMS), JWT_BUNDLE, 5)  # type: ignore[arg-type]


def test_parse_and_validate_without_audience_argument() -> None:
    with pytest.raises(InvalidTokenError):
        JwtSvid.parse_and_validate(_token(CLAIMS), JWT_BUNDLE, None)  # type: ignore[arg-type]


@pytest.mark.parametrize('error', [TypeError, SpiffeIdError])
def test_parse_and_validate_error_from_audience_argument_is_not_a_token_error(
    error: Type[Exception],
) -> None:
    def audience() -> Iterator[str]:
        yield 'other'
        raise error('from the caller')

    with pytest.raises(error, match='from the caller'):
        JwtSvid.parse_and_validate(_token(CLAIMS), JWT_BUNDLE, audience())  # type: ignore[arg-type]


@pytest.mark.parametrize('audience', ['test', iter(['test']), ['other', 'test']])
def test_parse_and_validate_accepts_other_audience_arguments(audience: object) -> None:
    svid = JwtSvid.parse_and_validate(_token(CLAIMS), JWT_BUNDLE, audience)  # type: ignore[arg-type]

    assert svid.audience == {'test'}


@pytest.mark.parametrize('claims', [_without('aud'), {**CLAIMS, 'aud': None}])
def test_parse_and_validate_requires_aud_without_audience_argument(
    claims: Dict[str, object],
) -> None:
    with pytest.raises(InvalidTokenError):
        JwtSvid.parse_and_validate(_token(claims), JWT_BUNDLE, None)  # type: ignore[arg-type]


def test_accepts_bytes_token() -> None:
    token = _token(CLAIMS).encode()

    insecure = JwtSvid.parse_insecure(token, AUDIENCE)  # type: ignore[arg-type]
    validated = JwtSvid.parse_and_validate(token, JWT_BUNDLE, AUDIENCE)  # type: ignore[arg-type]

    assert str(insecure.spiffe_id) == str(validated.spiffe_id) == TEST_SPIFFE_ID


def test_rejects_padded_bytes_token() -> None:
    token = _pad_signature(_token(CLAIMS)).encode()

    with pytest.raises(InvalidTokenError):
        JwtSvid.parse_insecure(token, AUDIENCE)  # type: ignore[arg-type]
    with pytest.raises(InvalidTokenError):
        JwtSvid.parse_and_validate(token, JWT_BUNDLE, AUDIENCE)  # type: ignore[arg-type]


def test_accepts_exp_as_numeric_string() -> None:
    token = _token({**CLAIMS, 'exp': str(TEST_EXPIRY)})

    assert str(JwtSvid.parse_insecure(token, AUDIENCE).expiry) == str(TEST_EXPIRY)
    validated = JwtSvid.parse_and_validate(token, JWT_BUNDLE, AUDIENCE)
    assert str(validated.expiry) == str(TEST_EXPIRY)


def test_parse_insecure_accepts_empty_signature() -> None:
    header, payload, _ = _sign(CLAIMS)
    token = f'{header}.{payload}.'

    assert JwtSvid.parse_insecure(token, AUDIENCE).token == token


_EC_PRIVATE_KEY = ec.derive_private_key(7, ec.SECP256R1())


# That JwtBundle.parse makes these keys authorities is current behavior; not a decided contract.
@pytest.mark.parametrize('alg', ['RS256', 'PS256', 'ES256'])
@pytest.mark.parametrize(
    'jwk',
    [
        pytest.param({'kty': 'oct', 'k': 'c2VjcmV0'}, id='symmetric key'),
        pytest.param(json.loads(RSAAlgorithm.to_jwk(TEST_KEY)), id='private RSA key'),
        pytest.param(
            {
                'kty': 'EC',
                'crv': 'P-256',
                **{
                    name: _encode(number.to_bytes(32, 'big'))
                    for name, number in (
                        ('x', _EC_PRIVATE_KEY.public_key().public_numbers().x),
                        ('y', _EC_PRIVATE_KEY.public_key().public_numbers().y),
                        ('d', 7),
                    )
                },
            },
            id='private EC key',
        ),
    ],
)
def test_parse_and_validate_rejects_the_kid_of_a_key_that_is_not_public(
    jwk: Dict[str, object], alg: str
) -> None:
    bundle = JwtBundle.parse(
        TEST_TRUST_DOMAIN, json.dumps({'keys': [{**jwk, 'kid': TEST_KEY_ID}]}).encode()
    )
    assert bundle.get_jwt_authority(TEST_KEY_ID)

    with pytest.raises(InvalidTokenError, match='is not a public key'):
        JwtSvid.parse_and_validate(_token(CLAIMS, {**HEADER, 'alg': alg}), bundle, AUDIENCE)
