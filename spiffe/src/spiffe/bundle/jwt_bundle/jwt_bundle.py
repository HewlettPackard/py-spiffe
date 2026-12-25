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
JwtBundle module manages JwtBundle objects.
"""

import json
import threading
from jwt.algorithms import has_crypto
from jwt.api_jwk import PyJWK
from jwt.exceptions import InvalidKeyError, PyJWKError
from jwt.utils import from_base64url_uint
from typing import TYPE_CHECKING, Any, Dict, Union, Optional, cast, get_args
from cryptography.hazmat.primitives.asymmetric import ec, rsa, ed25519, ed448
from cryptography.hazmat.primitives.asymmetric.types import PublicKeyTypes

from spiffe._logging import ContainedLogger
from spiffe.spiffe_id.spiffe_id import TrustDomain
from spiffe.bundle.jwt_bundle.errors import JwtBundleError, ParseJWTBundleError
from spiffe.errors import ArgumentError

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric import dsa

    _PUBLIC_KEY_TYPES = Union[
        dsa.DSAPublicKey,
        rsa.RSAPublicKey,
        ec.EllipticCurvePublicKey,
        ed25519.Ed25519PublicKey,
        ed448.Ed448PublicKey,
    ]
else:
    # cryptography 51 warns when `dsa.DSAPublicKey` is accessed. Take the same
    # class from `PublicKeyTypes`, so `get_type_hints` still sees it.
    _DSA_TYPES = [t for t in get_args(PublicKeyTypes) if t.__name__ == "DSAPublicKey"]
    _PUBLIC_KEY_TYPES = Union[
        (
            *_DSA_TYPES,
            rsa.RSAPublicKey,
            ec.EllipticCurvePublicKey,
            ed25519.Ed25519PublicKey,
            ed448.Ed448PublicKey,
        )
    ]


_logger = ContainedLogger(__name__)

# For each key type, the members that a public key needs, and the others that PyJWT reads if the
# key has a "d", which makes it a private key.
_KEY_MEMBERS = {
    'EC': (('crv', 'x', 'y'), ('d',)),
    'OKP': (('crv', 'x'), ('d',)),
    'RSA': (('n', 'e'), ('d', 'p', 'q', 'dp', 'dq', 'qi', 'oth')),
    'oct': (('k',), ()),
}

# The primes of the fields that the coordinates on each curve belong to.
_FIELD_PRIMES = {
    'P-256': 2**256 - 2**224 + 2**192 + 2**96 - 1,
    'P-384': 2**384 - 2**128 - 2**96 + 2**32 - 1,
    'P-521': 2**521 - 1,
    'secp256k1': 2**256 - 2**32 - 977,
}


def _parse_key(jwk: Dict[str, Any]) -> Optional[_PUBLIC_KEY_TYPES]:
    """Returns the key of a JWK, or None if its type, curve or members make it unusable.

    Every supported PyJWT version gives the same result. They differ in the exceptions they raise
    for an unusable key and in some keys they accept, so the members are checked here first, and
    PyJWT gets only the ones it needs.

    Raises:
        ParseJWTBundleError: In case of any other failure of PyJWT or cryptography. It says nothing
            about the key, so the key must not be skipped. The cause is set only for a public key.
    """
    kty = jwk.get('kty')
    if not isinstance(kty, str) or kty not in _KEY_MEMBERS:
        return None
    required, private = _KEY_MEMBERS[kty]
    names = [*required, *(name for name in private if 'd' in jwk and name in jwk)]
    members: Dict[str, Any] = {name: jwk.get(name) for name in names}
    # PyJWT 2.7.0 and later ignore non-ASCII characters in base64url.
    if not all(isinstance(value, str) and value.isascii() for value in members.values()):
        return None
    members['kty'] = kty

    alg = jwk.get('alg')
    if alg:
        if not isinstance(alg, str) or alg == 'none':
            return None
        members['alg'] = alg

    try:
        key = PyJWK(members).key
        if kty == 'EC':
            # cryptography reduces a larger coordinate and accepts the key.
            prime = _FIELD_PRIMES[members['crv']]
            if any(from_base64url_uint(members[name]) >= prime for name in ('x', 'y')):
                return None
        if isinstance(key, (ed25519.Ed25519PrivateKey, ed448.Ed448PrivateKey)):
            # Only PyJWT 2.15.0 and later compare "x" with the private key.
            del members['d']
            if PyJWK(members).key != key.public_key():
                return None
    except MemoryError:
        raise
    except Exception as err:
        if _is_unusable_key_error(err):
            return None
        # Not the message of err, which can contain the key.
        failure = ParseJWTBundleError(f'Error processing a key: {type(err).__name__}')
        if kty != 'oct' and 'd' not in jwk:
            raise failure from err
    else:
        # Only PyJWT 2.14.0 and later reject an empty symmetric key.
        return None if key == b'' else cast(_PUBLIC_KEY_TYPES, key)
    # The key has a secret. Raise outside the except block, so that nothing refers to err.
    raise failure


def _is_unusable_key_error(err: Exception) -> bool:
    """Returns whether PyJWT or cryptography raised err for the key, and not for another reason."""
    # Without cryptography, PyJWT reports every asymmetric key as one it has no algorithm for.
    if not has_crypto:
        return False
    if isinstance(err, InvalidKeyError):
        # PyJWT 2.15.0 and later also raise it from a TypeError. The members have the right type,
        # so that isn't about the key.
        return err.__cause__ is None or isinstance(err.__cause__, ValueError)
    return isinstance(err, (PyJWKError, ValueError))


class JwtBundle(object):
    """Represents a JWT Bundle.

    JwtBundle is a collection of trusted JWT public keys for a trust domain.
    """

    def __init__(
        self, trust_domain: TrustDomain, jwt_authorities: Dict[str, _PUBLIC_KEY_TYPES]
    ) -> None:
        """Creates a JwtBundle instance.

        Args:
            trust_domain: The TrustDomain to associate with the JwtBundle instance.
            jwt_authorities: A dictionary with key_id->PublicKey valid for the given TrustDomain.

        Raises:
            JwtBundleError: In case the trust_domain is empty.
        """
        self._lock = threading.Lock()

        if not trust_domain:
            raise JwtBundleError("Trust domain cannot be empty")

        self._trust_domain = trust_domain
        self._jwt_authorities = jwt_authorities.copy() if jwt_authorities else {}

    @property
    def trust_domain(self) -> TrustDomain:
        """Returns the trust domain of the bundle."""
        return self._trust_domain

    @property
    def jwt_authorities(self) -> Dict[str, _PUBLIC_KEY_TYPES]:
        """Returns a copy of JWT authorities in the bundle."""
        with self._lock:
            return self._jwt_authorities.copy()

    def get_jwt_authority(self, key_id: Optional[str]) -> Optional[_PUBLIC_KEY_TYPES]:
        """Returns the authority for the specified key_id.

        Args:
            key_id: Key id of the token to return the correspondent authority.

        Returns:
            The authority associated with the supplied key_id.
            None if the key_id is not found.

        Raises:
            ArgumentError: When key_id is not valid (empty or None).
        """
        if not key_id:
            raise ArgumentError('key_id cannot be empty')

        with self._lock:
            return self._jwt_authorities.get(key_id)

    @classmethod
    def parse(cls, trust_domain: TrustDomain, bundle_bytes: bytes) -> 'JwtBundle':
        """Parses a bundle from bytes. The data must be a standard RFC 7517 JWKS document.

        Args:
            trust_domain: A TrustDomain to associate to the bundle.
            bundle_bytes: An array of bytes that represents a set of JWKs.

        Returns:
            An instance of 'JWTBundle' with the JWT authorities associated to the given trust domain.
            An empty or null "keys" member gives a bundle with no JWT authorities.
            A key that cannot be used because of its type, curve or members is skipped, and a warning is logged
            with the number of skipped keys. If all keys are skipped, the bundle has no JWT authorities.

        Raises:
            ArgumentError: In case the trust_domain is empty or bundle_bytes is empty.
            ParseJWTBundleError: In case the bundle_bytes are not a JWKS document: they are not JSON, or the "keys"
                member is missing, is neither an array nor null, or has an entry that is not an object.
                Also if a usable key has no "kid", or a null or empty one, or if a key cannot be processed for a
                reason other than the key itself, such as a known curve that the local OpenSSL doesn't support.
        """

        if not trust_domain:
            raise ArgumentError("Trust domain cannot be empty")

        if not bundle_bytes:
            raise ArgumentError('Bundle bytes cannot be empty')

        invalid_jwks = '"bundle_bytes" does not represent a valid jwks'
        try:
            jwks_dict = json.loads(bundle_bytes.decode('utf-8'))
        except (AttributeError, RecursionError, ValueError) as err:
            # RecursionError comes from deeply nested JSON. ValueError includes invalid UTF-8,
            # invalid JSON and an integer with too many digits.
            raise ParseJWTBundleError(invalid_jwks) from err

        if not isinstance(jwks_dict, dict) or 'keys' not in jwks_dict:
            raise ParseJWTBundleError(invalid_jwks)

        # RFC 7517 section 5: "keys" is an array of JWKs, and an empty array is valid.
        # A null "keys" is not valid RFC 7517; it's accepted for compatibility with
        # earlier releases. Both give a bundle with no JWT authorities.
        keys = jwks_dict['keys']
        if keys is None:
            keys = []
        if not isinstance(keys, list) or not all(isinstance(jwk, dict) for jwk in keys):
            raise ParseJWTBundleError(invalid_jwks)

        jwt_authorities: Dict[str, _PUBLIC_KEY_TYPES] = {}
        skipped = 0
        for jwk in keys:
            key = _parse_key(jwk)
            if key is None:
                skipped += 1
                continue

            key_id = jwk.get('kid')
            if key_id is None or key_id == '':
                raise ParseJWTBundleError(
                    'Error adding authority from JWKS: "keyID" cannot be empty'
                )
            if not isinstance(key_id, str):
                skipped += 1
                continue

            jwt_authorities[key_id] = key

        if skipped:
            _logger.warning(
                'Skipped %d unusable key(s) in the JWT bundle of trust domain %s',
                skipped,
                trust_domain,
            )
        return JwtBundle(trust_domain, jwt_authorities)

    def __eq__(self, o: object) -> bool:
        if not isinstance(o, JwtBundle):
            return False
        with self._lock:
            return (
                self._trust_domain.__eq__(o._trust_domain)
                and self._jwt_authorities == o._jwt_authorities
            )

    def __hash__(self) -> int:
        trust_domain_hash = hash(self.trust_domain)
        authorities_hash = hash(tuple(hash(authority) for authority in self._jwt_authorities))
        return hash((trust_domain_hash, authorities_hash))
