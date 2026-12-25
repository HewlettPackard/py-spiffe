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
This module manages JWT SVID objects.
"""

import re
import jwt
from contextlib import contextmanager
from jwt import PyJWTError
from typing import Dict, Iterator, Mapping, Set, Union
from spiffe.errors import ArgumentError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.types import PublicKeyTypes
from spiffe.spiffe_id.spiffe_id import SpiffeId, SpiffeIdError
from spiffe.bundle.jwt_bundle.jwt_bundle import JwtBundle
from spiffe.bundle.jwt_bundle.errors import AuthorityNotFoundError
from spiffe.svid.jwt_svid_validator import JwtSvidValidator
from spiffe.svid.errors import InvalidTokenError

# The JWS compact serialization, with segments in base64url as RFC 7515 section 2 defines it.
_COMPACT_JWS = re.compile(rb'[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*')

# The curve that RFC 7518 section 3.4 requires for each ECDSA algorithm.
_ECDSA_CURVES = {'ES256': ec.SECP256R1, 'ES384': ec.SECP384R1, 'ES512': ec.SECP521R1}


@contextmanager
def _runtime_errors_as_invalid_token() -> Iterator[None]:
    """Raises InvalidTokenError for the runtime exceptions PyJWT lets escape on a malformed token.

    They come from claims of the wrong type, lone surrogates and deeply nested JSON and, in
    older PyJWT versions, from an 'alg' that doesn't fit the type of the key.
    """
    try:
        yield
    except (AttributeError, OverflowError, RecursionError, TypeError, ValueError) as err:
        raise InvalidTokenError(f'token is malformed: {err}') from err


def _check_segments(token: Union[str, bytes]) -> None:
    """Rejects what PyJWT's lenient base64 decoding accepts beyond base64url.

    Call it after every other check, so that a token with another defect is reported for that one.
    """
    data = token.encode() if isinstance(token, str) else token
    if not _COMPACT_JWS.fullmatch(data):
        raise InvalidTokenError('token must have three base64url segments without padding')


def _check_crit(header: Mapping[str, object]) -> None:
    """Rejects a 'crit' that isn't a non-empty array, or names an extension that is unsupported or
    missing from the header. Only 'b64' is supported, and it may be repeated.

    See RFC 7515 section 4.1.11, which leaves some of these cases to the recipient.

    PyJWT makes this check from 2.12.0. Call it right after reading the header, as PyJWT does,
    so that the same defect is reported with every version.
    """
    if 'crit' not in header:
        return
    crit = header['crit']
    if not isinstance(crit, list) or not crit:
        raise InvalidTokenError('header crit must be a non-empty array')
    if any(name != 'b64' for name in crit):
        raise InvalidTokenError('header crit has an unsupported extension')
    if 'b64' not in header:
        raise InvalidTokenError('header crit has an extension that is not in the header')


def _check_payload_encoding(header: Mapping[str, object]) -> None:
    """Rejects a critical 'b64' set to false, which RFC 7797 section 7 forbids in a JWT.

    PyJWT ignores 'b64' before 2.4.0, and later versions reject this in jwt.decode at the latest.
    Call it right before that, so that a token with another defect in the header is reported for
    that one.
    """
    if 'crit' in header and header.get('b64') is False:
        raise InvalidTokenError('header b64 cannot be false')


def _check_curve(alg: str, key: PublicKeyTypes) -> None:
    """Rejects a key that is not on the curve of an ECDSA algorithm. PyJWT does so from 2.11.0."""
    curve = _ECDSA_CURVES.get(alg)
    if curve is None:
        return
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, curve):
        raise InvalidTokenError(f'the key of the authority does not fit the algorithm {alg}')


def _parse_subject(claims: Mapping[str, object]) -> SpiffeId:
    sub_claim = claims.get('sub')
    if not sub_claim:
        raise InvalidTokenError('JWT token must contain a non-empty \'sub\' claim')
    if not isinstance(sub_claim, str):
        raise SpiffeIdError('\'sub\' claim must be a string')
    return SpiffeId(sub_claim)


class JwtSvid(object):
    """Represents a SPIFFE JWT SVID as defined in the SPIFFE standard.
    See `SPIFFE JWT-SVID standard <https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md>`

    """

    def __init__(
        self,
        spiffe_id: SpiffeId,
        audience: Union[str, Set[str]],
        expiry: int,
        claims: Dict[str, str],
        token: str,
        *,
        hint: str = '',
    ) -> None:
        """Creates a JwtSvid instance.

        Args:
            spiffe_id: A valid SpiffeId instance.
            audience: The intended recipients of JWT-SVID as present in the 'aud' claims.
            expiry: Expiry of the JwtSvid as Unix time in seconds.
            claims: Key-value pairs with all the claims present in the token.
            token: Encoded token.
            hint: An operator-specified string provided by the Workload API to guide which SVID
                  a workload should use when more than one is returned. Empty when not set.
        """
        self._spiffe_id = spiffe_id
        self._audience = {audience} if isinstance(audience, str) else set(audience)
        self._expiry = expiry
        self._claims = claims
        self._token = token
        self._hint = hint

    @property
    def spiffe_id(self) -> SpiffeId:
        """Returns the SpiffeId."""
        return self._spiffe_id

    @property
    def audience(self) -> Set[str]:
        """Returns the Audience."""
        return self._audience

    @property
    def expiry(self) -> int:
        """Returns the Expiry."""
        return self._expiry

    @property
    def token(self) -> str:
        """Returns the token."""
        return self._token

    @property
    def hint(self) -> str:
        """Returns the hint, or an empty string if the SVID has no hint.

        The hint is unauthenticated metadata attached by the local Workload API to help a
        workload choose among its own SVIDs. It is not part of the token and must not be
        used for authorization decisions. SVIDs from parse_and_validate() always have an
        empty hint.
        """
        return self._hint

    @classmethod
    def parse_insecure(cls, token: str, audience: Set[str], *, hint: str = '') -> 'JwtSvid':
        """Parses a JWT-SVID without verifying its signature, and returns it as a JwtSvid.

        It checks the header, the expiry, the audience and the SPIFFE ID in the 'sub' claim. Anyone can forge a
        token that passes, so don't use it to accept a token from another workload: use parse_and_validate.

        Args:
            token: The encoded token.
            audience: The expected audiences. The token's 'aud' claim must contain all of them, while
                parse_and_validate requires only one.
            hint: Optional hint to attach to the parsed SVID, as provided by the Workload API.

        Returns:
            An instance of JwtSvid with a SPIFFE ID parsed from the 'sub', audience from 'aud', and expiry
            from 'exp' claim.

        Raises:
            ArgumentError: If the token or the audience is empty, or the header has no 'alg'.
            SpiffeIdError: If the 'sub' claim is not a valid SPIFFE ID.
            InvalidAlgorithmError: In case specified 'alg' is not supported as specified by the SPIFFE standard.
            InvalidTypeError: If 'typ' is present in header and not empty, but is not set to 'JWT' or 'JOSE'.
            MissingClaimError: If a required claim ('exp', 'aud', 'sub') is missing or empty.
            InvalidClaimError: If 'exp' or 'aud' has an invalid value or 'aud' lacks one of the expected audiences.
            TokenExpiredError: If token is expired.
            InvalidTokenError: If the token is malformed in another way, such as an invalid serialization, base64url encoding, JSON or 'kid',
                or if its 'crit' header isn't a non-empty array, or names an extension that is unsupported or missing from the header.
        """
        if not token:
            raise ArgumentError('token cannot be empty')
        try:
            with _runtime_errors_as_invalid_token():
                header_params = jwt.get_unverified_header(token)
            _check_crit(header_params)
            validator = JwtSvidValidator()
            validator.validate_header(header_params)
            _check_payload_encoding(header_params)
            with _runtime_errors_as_invalid_token():
                claims = jwt.decode(token, options={'verify_signature': False})
            validator.validate_claims(claims, audience)
            spiffe_id = _parse_subject(claims)
            _check_segments(token)
            return JwtSvid(spiffe_id, claims['aud'], claims['exp'], claims, token, hint=hint)
        except PyJWTError as err:
            raise InvalidTokenError(str(err)) from err

    @classmethod
    def parse_and_validate(
        cls, token: str, jwt_bundle: JwtBundle, audience: Set[str]
    ) -> 'JwtSvid':
        """Validates a JWT-SVID received from another workload, and returns it as a JwtSvid.

        It checks the signature against the bundle, the expiry, the 'nbf' claim if present, the audience, and that
        the SPIFFE ID in the 'sub' claim is in the bundle's trust domain.

        A valid token shows which SPIFFE ID it was issued to, not that this ID is allowed to call you. The caller
        has to compare the spiffe_id of the result with the IDs it accepts.

        Choose the bundle by the trust domain of the SPIFFE ID you accept, for example with
        JwtSource.get_bundle_for_trust_domain, and not by the token, which isn't verified yet.

        Args:
            token: The encoded token.
            jwt_bundle: The JWT bundle of the trust domain to accept the token from.
            audience: The expected audiences. The token's 'aud' claim must contain at least one of them, while
                parse_insecure requires all.

        Returns:
            An instance of JwtSvid with a SPIFFE ID parsed from the 'sub', audience from 'aud', and expiry
            from 'exp' claim.

        Raises:
            PySpiffeError: The common base of the errors below. AuthorityNotFoundError and ArgumentError are not
                JwtSvidErrors, so catching only JwtSvidError misses some bad tokens.
            InvalidTokenError: If the token is malformed or expired, 'nbf' is in the future, a required claim or
                the 'alg' or 'kid' header is missing, the signature is invalid, the 'aud' claim has none of the
                expected audiences, or 'sub' is not a SPIFFE ID in the trust domain of jwt_bundle. Also if the
                'crit' header isn't a non-empty array, or names an extension that is unsupported or missing from
                the header, or if the authority is not a public key, or not on the curve of the token's ES256, ES384
                or ES512 algorithm.
            InvalidAlgorithmError: If the 'alg' header is not an algorithm that the SPIFFE standard supports.
            InvalidTypeError: If the 'typ' header is present and not empty, but is not 'JWT' or 'JOSE'.
            AuthorityNotFoundError: If the bundle has no authority for the 'kid' header.
            ArgumentError: If the token is empty or jwt_bundle is None.
        """
        if not token:
            raise ArgumentError('token cannot be empty')

        if not jwt_bundle:
            raise ArgumentError('jwt_bundle cannot be empty')

        # Iterate audience here, so that an error from the caller's argument isn't reported as
        # a malformed token.
        expected_audience = (
            audience if audience is None or isinstance(audience, str) else list(audience)
        )

        try:
            with _runtime_errors_as_invalid_token():
                header_params = jwt.get_unverified_header(token)
            _check_crit(header_params)
            validator = JwtSvidValidator()
            validator.validate_header(header_params)
            alg = header_params.get('alg')
            if not alg:
                raise ArgumentError('header alg cannot be empty')
            key_id = header_params.get('kid')
            signing_key = jwt_bundle.get_jwt_authority(key_id)
            if not signing_key:
                raise AuthorityNotFoundError(key_id if key_id else '')
            # A JWK Set can also have symmetric and private keys.
            if not hasattr(signing_key, 'public_bytes'):
                raise InvalidTokenError('the authority of the token is not a public key')
            _check_payload_encoding(header_params)
            _check_curve(alg, signing_key)

            public_key_pem = signing_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            ).decode('UTF-8')

            with _runtime_errors_as_invalid_token():
                claims = jwt.decode(
                    token,
                    algorithms=[alg],
                    key=public_key_pem,
                    audience=expected_audience,
                    options={
                        'require': ['aud', 'exp'],
                        'verify_signature': True,
                        'verify_aud': True,
                        'verify_exp': True,
                        'verify_iat': False,
                    },
                )

            spiffe_id = _parse_subject(claims)

            if spiffe_id.trust_domain != jwt_bundle.trust_domain:
                raise InvalidTokenError(
                    f"JWT-SVID subject trust domain '{spiffe_id.trust_domain}' does not match "
                    f"the trust domain '{jwt_bundle.trust_domain}' of the supplied JwtBundle"
                )

            _check_segments(token)
            return JwtSvid(spiffe_id, claims['aud'], claims['exp'], claims, token)
        except PyJWTError as err:
            raise InvalidTokenError(str(err)) from err
        except ArgumentError as err:
            raise InvalidTokenError(str(err)) from err
        except SpiffeIdError as err:
            raise InvalidTokenError(str(err)) from err
