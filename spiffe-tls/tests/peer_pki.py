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

# In-memory synthetic PKI for peer-verification tests.

from __future__ import annotations

import datetime
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple, Union

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

_NOW = datetime.datetime.now(datetime.timezone.utc)

LeafKey = Union[ec.EllipticCurvePrivateKey, rsa.RSAPrivateKey]


@dataclass(frozen=True)
class Authority:
    cert: x509.Certificate
    key: ec.EllipticCurvePrivateKey
    # Intermediates, starting with this authority; empty for a root.
    chain: Tuple[x509.Certificate, ...] = ()

    def der(self) -> bytes:
        return self.cert.public_bytes(serialization.Encoding.DER)


@dataclass(frozen=True)
class Leaf:
    cert: x509.Certificate
    key: LeafKey
    chain: Tuple[x509.Certificate, ...] = ()

    def chain_der(self) -> bytes:
        return b"".join(
            c.public_bytes(serialization.Encoding.DER) for c in (self.cert, *self.chain)
        )

    def key_der(self) -> bytes:
        return self.key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _builder(
    subject: x509.Name,
    issuer: x509.Name,
    key: LeafKey,
    not_after: Optional[datetime.datetime] = None,
    not_before: Optional[datetime.datetime] = None,
) -> x509.CertificateBuilder:
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or _NOW - datetime.timedelta(hours=1))
        .not_valid_after(not_after or _NOW + datetime.timedelta(days=1))
    )


def _key_usage(digital_signature: bool, key_cert_sign: bool, crl_sign: bool) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=digital_signature,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=key_cert_sign,
        crl_sign=crl_sign,
        encipher_only=False,
        decipher_only=False,
    )


def authority(
    common_name: str, uri: Optional[str] = None, parent: Optional[Authority] = None
) -> Authority:
    """Creates a root CA, or an intermediate CA when a parent is given."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = _name(common_name)
    issuer = parent.cert.subject if parent else subject
    signer = parent.key if parent else key
    builder = (
        _builder(subject, issuer, key)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(_key_usage(False, True, True), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()),
            critical=False,
        )
    )
    if uri:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri)]),
            critical=False,
        )
    cert = builder.sign(signer, hashes.SHA256())
    chain = (cert, *parent.chain) if parent else ()
    return Authority(cert, key, chain)


def leaf(
    issuer: Authority,
    uris: Sequence[str] = (),
    dns: Sequence[str] = (),
    ca: bool = False,
    key_cert_sign: bool = False,
    crl_sign: bool = False,
    eku: Optional[Sequence[x509.ObjectIdentifier]] = (
        ExtendedKeyUsageOID.SERVER_AUTH,
        ExtendedKeyUsageOID.CLIENT_AUTH,
    ),
    rsa_key: bool = False,
    not_after: Optional[datetime.datetime] = None,
    not_before: Optional[datetime.datetime] = None,
    basic_constraints: bool = True,
    key_usage: bool = True,
) -> Leaf:
    """Creates a leaf certificate.

    With eku=None it has no extended key usage. With rsa_key it has an RSA key. It
    is valid from an hour ago for a day unless not_before or not_after is given. With
    basic_constraints=False it has no Basic Constraints extension, and with
    key_usage=False no Key Usage extension.
    """
    key: LeafKey = (
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        if rsa_key
        else ec.generate_private_key(ec.SECP256R1())
    )
    builder = _builder(
        _name("test-leaf"), issuer.cert.subject, key, not_after, not_before
    ).add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.key.public_key()),
        critical=False,
    )
    if basic_constraints:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=ca, path_length=None), critical=True
        )
    if key_usage:
        builder = builder.add_extension(
            _key_usage(True, key_cert_sign, crl_sign), critical=True
        )
    if eku is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    names: List[x509.GeneralName] = [x509.UniformResourceIdentifier(u) for u in uris]
    names += [x509.DNSName(d) for d in dns]
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    return Leaf(builder.sign(issuer.key, hashes.SHA256()), key, issuer.chain)


def cross_sign(subject: Authority, issuer: Authority) -> Authority:
    """Certifies an authority's name and key under another issuer."""
    builder = (
        _builder(subject.cert.subject, issuer.cert.subject, subject.key)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(_key_usage(False, True, True), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(subject.key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.key.public_key()),
            critical=False,
        )
    )
    cert = builder.sign(issuer.key, hashes.SHA256())
    return Authority(cert, subject.key, (cert, *issuer.chain))
