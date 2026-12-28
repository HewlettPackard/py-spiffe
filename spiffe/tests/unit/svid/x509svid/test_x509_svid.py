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

from collections.abc import Iterator
from typing import List

import datetime
import os
import stat

import pytest
from pytest_mock import MockerFixture
from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.x509 import Certificate
from cryptography.x509.oid import ExtensionOID, NameOID, ObjectIdentifier

from spiffe.spiffe_id.spiffe_id import SpiffeId, SpiffeIdError, TrustDomainError
from spiffe.errors import ArgumentError
from spiffe.svid.errors import (
    InvalidLeafCertificateError,
    InvalidIntermediateCertificateError,
)
from spiffe.utils.errors import (
    LoadCertificateError,
    LoadPrivateKeyError,
    StoreCertificateError,
    StorePrivateKeyError,
    ParseCertificateError,
    ParsePrivateKeyError,
)
from spiffe.svid.x509_svid import (
    X509Svid,
    _extract_spiffe_id,
    _validate_leaf_certificate,
    _validate_intermediate_certificate,
)
from spiffe.utils.certificate_utils import parse_der_certificates, parse_der_private_key
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from testutils.certs import TEST_CERTS_DIR
from testutils.utils import run_with_time_limit


@pytest.fixture
def clean_files() -> Iterator[List[str]]:
    files_to_clean: List[str] = []

    yield files_to_clean

    # Cleanup code
    for file_path in files_to_clean:
        if os.path.exists(file_path):
            os.remove(file_path)


def test_create_x509_svid(mocker: MockerFixture) -> None:
    fake_spiffe_id = mocker.Mock()
    fake_cert_chain = [mocker.Mock()]
    fake_private_key = mocker.Mock()

    res = X509Svid(
        spiffe_id=fake_spiffe_id,
        cert_chain=fake_cert_chain,
        private_key=fake_private_key,
    )

    assert res.spiffe_id == fake_spiffe_id
    assert len(res.cert_chain) == len(fake_cert_chain)
    assert res.private_key == fake_private_key
    assert res.hint == ''


def test_create_x509_svid_with_hint(mocker: MockerFixture) -> None:
    res = X509Svid(
        spiffe_id=mocker.Mock(),
        cert_chain=[mocker.Mock()],
        private_key=mocker.Mock(),
        hint='internal',
    )

    assert res.hint == 'internal'


def test_create_x509_svid_hint_is_keyword_only(mocker: MockerFixture) -> None:
    with pytest.raises(TypeError):
        X509Svid(mocker.Mock(), [mocker.Mock()], mocker.Mock(), 'internal')  # type: ignore[misc]


def test_create_x509_svid_no_cert_chain(mocker: MockerFixture) -> None:
    with pytest.raises(ArgumentError) as exc_info:
        X509Svid(spiffe_id=mocker.Mock(), cert_chain=[], private_key=mocker.Mock())

    assert str(exc_info.value) == "cert_chain cannot be empty"


def test_parse_raw_chain_and_ec_key() -> None:
    chain_bytes = read_bytes('1-chain.der')
    key_bytes = read_bytes('1-key.der')

    x509_svid = X509Svid.parse_raw(chain_bytes, key_bytes)

    expected_spiffe_id = SpiffeId('spiffe://example.org/service')
    assert x509_svid.spiffe_id == expected_spiffe_id
    assert len(x509_svid.cert_chain) == 2
    assert isinstance(x509_svid.leaf, Certificate)
    assert isinstance(x509_svid.private_key, ec.EllipticCurvePrivateKey)
    assert _extract_spiffe_id(x509_svid.leaf) == expected_spiffe_id
    assert x509_svid.hint == ''


def test_parse_raw_with_hint() -> None:
    chain_bytes = read_bytes('1-chain.der')
    key_bytes = read_bytes('1-key.der')

    x509_svid = X509Svid.parse_raw(chain_bytes, key_bytes, hint='external')

    assert x509_svid.hint == 'external'
    assert x509_svid.spiffe_id == SpiffeId('spiffe://example.org/service')


def test_parse_chain_and_ec_key() -> None:
    chain_bytes = read_bytes('2-chain.pem')
    key_bytes = read_bytes('2-key.pem')

    x509_svid = X509Svid.parse(chain_bytes, key_bytes)

    expected_spiffe_id = SpiffeId('spiffe://example.org/service')
    assert x509_svid.spiffe_id == SpiffeId('spiffe://example.org/service')
    assert len(x509_svid.cert_chain) == 2
    assert isinstance(x509_svid.leaf, Certificate)
    assert isinstance(x509_svid.cert_chain[1], Certificate)
    assert isinstance(x509_svid.private_key, ec.EllipticCurvePrivateKey)
    assert _extract_spiffe_id(x509_svid.leaf) == expected_spiffe_id


def test_parse_leaf_only_and_rsa_key() -> None:
    chain_bytes = read_bytes('3-good-leaf-only.pem')
    key_bytes = read_bytes('3-key-pkcs8-rsa.pem')

    x509_svid = X509Svid.parse(chain_bytes, key_bytes)

    expected_spiffe_id = SpiffeId('spiffe://example.org/workload-1')
    assert x509_svid.spiffe_id == expected_spiffe_id
    assert len(x509_svid.cert_chain) == 1
    assert isinstance(x509_svid.leaf, Certificate)
    assert isinstance(x509_svid.private_key, rsa.RSAPrivateKey)
    assert _extract_spiffe_id(x509_svid.leaf) == expected_spiffe_id


def test_parse_raw_missing_certificate() -> None:
    chain_bytes = read_bytes('1-key.der')
    key_bytes = read_bytes('1-key.der')

    with pytest.raises(ParseCertificateError) as exception:
        X509Svid.parse_raw(chain_bytes, key_bytes)

    assert (
        str(exception.value)
        == 'Error parsing certificate: Unable to parse DER X.509 certificate'
    )


def test_parse_missing_certificate() -> None:
    chain_bytes = read_bytes('2-key.pem')
    key_bytes = read_bytes('2-key.pem')

    with pytest.raises(ParseCertificateError) as exception:
        X509Svid.parse(chain_bytes, key_bytes)

    assert (
        str(exception.value)
        == 'Error parsing certificate: Unable to parse PEM X.509 certificate'
    )


def test_parse_raw_missing_key() -> None:
    chain_bytes = read_bytes('1-chain.der')
    key_bytes = read_bytes('1-chain.der')

    with pytest.raises(ParsePrivateKeyError) as exception:
        X509Svid.parse_raw(chain_bytes, key_bytes)

    assert exception is not None
    assert "Could not deserialize key data" in str(exception.value)
    assert "ASN.1 parsing error" in str(exception.value)


def test_parse_missing_key() -> None:
    chain_bytes = read_bytes('2-chain.pem')
    key_bytes = read_bytes('2-chain.pem')

    with pytest.raises(ParsePrivateKeyError) as exception:
        X509Svid.parse(chain_bytes, key_bytes)

    assert exception is not None
    assert "Error parsing private key" in str(exception.value)


def test_parse_raw_corrupted_certificate() -> None:
    chain_bytes = read_bytes('corrupted')
    key_bytes = read_bytes('1-key.der')

    with pytest.raises(ParseCertificateError) as exception:
        X509Svid.parse_raw(chain_bytes, key_bytes)

    assert (
        str(exception.value)
        == "Error parsing certificate: Unable to parse DER X.509 certificate"
    )


def test_parse_corrupted_certificate() -> None:
    chain_bytes = read_bytes('corrupted')
    key_bytes = read_bytes('2-key.pem')

    with pytest.raises(ParseCertificateError) as exception:
        X509Svid.parse(chain_bytes, key_bytes)

    assert (
        str(exception.value)
        == 'Error parsing certificate: Unable to parse PEM X.509 certificate'
    )


def test_parse_raw_corrupted_private_key() -> None:
    chain_bytes = read_bytes('1-chain.der')
    key_bytes = read_bytes('corrupted')

    with pytest.raises(ParsePrivateKeyError) as exception:
        X509Svid.parse_raw(chain_bytes, key_bytes)

    assert exception is not None
    assert "Could not deserialize key data" in str(exception.value)
    assert "ASN.1 parsing error" in str(exception.value)


def test_parse_corrupted_private_key() -> None:
    chain_bytes = read_bytes('2-chain.pem')
    key_bytes = read_bytes('corrupted')

    with pytest.raises(ParsePrivateKeyError) as exception:
        X509Svid.parse(chain_bytes, key_bytes)

    assert exception is not None
    assert "Unable to load PEM file" in str(exception.value)


def test_parse_invalid_spiffe_id() -> None:
    chain_bytes = read_bytes('wrong-empty-spiffe-id.pem')
    key_bytes = read_bytes('2-key.pem')

    with pytest.raises(InvalidLeafCertificateError) as exception:
        X509Svid.parse(chain_bytes, key_bytes)

    assert (
        str(exception.value)
        == 'Invalid leaf certificate: Certificate does not contain a URI SAN (expected exactly one SPIFFE ID)'
    )


def test_parse_leaf_ca_true() -> None:
    chain_bytes = read_bytes('wrong-leaf-ca-true.pem')
    key_bytes = read_bytes('2-key.pem')

    with pytest.raises(InvalidLeafCertificateError) as exception:
        X509Svid.parse(chain_bytes, key_bytes)

    assert (
        str(exception.value)
        == 'Invalid leaf certificate: Leaf certificate must not have CA flag set to true'
    )


def test_parse_no_digital_signature() -> None:
    chain_bytes = read_bytes('wrong-leaf-no-digital-signature.pem')
    key_bytes = read_bytes('2-key.pem')

    with pytest.raises(InvalidLeafCertificateError) as exception:
        X509Svid.parse(chain_bytes, key_bytes)

    assert (
        str(exception.value)
        == 'Invalid leaf certificate: Leaf certificate must have \'digitalSignature\' as key usage'
    )


def test_parse_key_cert_sign() -> None:
    chain_bytes = read_bytes('wrong-leaf-cert-sign.pem')
    key_bytes = read_bytes('2-key.pem')

    with pytest.raises(InvalidLeafCertificateError) as exception:
        X509Svid.parse(chain_bytes, key_bytes)

    assert (
        str(exception.value)
        == 'Invalid leaf certificate: Leaf certificate must not have \'keyCertSign\' as key usage'
    )


def test_parse_crl_sign() -> None:
    chain_bytes = read_bytes('wrong-leaf-crl-sign.pem')
    key_bytes = read_bytes('2-key.pem')

    with pytest.raises(InvalidLeafCertificateError) as exception:
        X509Svid.parse(chain_bytes, key_bytes)

    assert (
        str(exception.value)
        == 'Invalid leaf certificate: Leaf certificate must not have \'cRLSign\' as key usage'
    )


def test_parse_intermediate_no_ca() -> None:
    chain_bytes = read_bytes('wrong-intermediate-no-ca.pem')
    key_bytes = read_bytes('2-key.pem')

    with pytest.raises(InvalidIntermediateCertificateError) as exception:
        X509Svid.parse(chain_bytes, key_bytes)

    assert (
        str(exception.value)
        == 'Invalid intermediate certificate: Signing certificate must have CA flag set to true'
    )


def test_parse_intermediate_no_key_cert_sign() -> None:
    chain_bytes = read_bytes('wrong-intermediate-no-key-cert-sign.pem')
    key_bytes = read_bytes('2-key.pem')

    with pytest.raises(InvalidIntermediateCertificateError) as exception:
        X509Svid.parse(chain_bytes, key_bytes)

    assert (
        str(exception.value)
        == 'Invalid intermediate certificate: Signing certificate must have \'keyCertSign\' as key usage'
    )


def test_load_from_pem_files() -> None:
    chain_path = TEST_CERTS_DIR / '2-chain.pem'
    key_path = TEST_CERTS_DIR / '2-key.pem'

    x509_svid = X509Svid.load(str(chain_path), str(key_path), serialization.Encoding.PEM)

    expected_spiffe_id = SpiffeId('spiffe://example.org/service')
    assert x509_svid.spiffe_id == expected_spiffe_id
    assert len(x509_svid.cert_chain) == 2
    assert isinstance(x509_svid.leaf, Certificate)
    assert isinstance(x509_svid.cert_chain[1], Certificate)
    assert isinstance(x509_svid.private_key, ec.EllipticCurvePrivateKey)
    assert _extract_spiffe_id(x509_svid.leaf) == expected_spiffe_id


def test_extract_spiffe_id_missing_san_extension(mocker: MockerFixture) -> None:
    """Regression test: Missing SubjectAlternativeName extension should raise InvalidLeafCertificateError."""
    mock_cert = mocker.Mock()
    mock_extensions = mocker.Mock()
    mock_extensions.get_extension_for_oid.side_effect = x509.ExtensionNotFound(
        "SubjectAlternativeName extension not found",
        ExtensionOID.SUBJECT_ALTERNATIVE_NAME,
    )
    mock_cert.extensions = mock_extensions

    with pytest.raises(InvalidLeafCertificateError) as exception:
        _extract_spiffe_id(mock_cert)

    assert 'SubjectAlternativeName extension' in str(exception.value)


def test_validate_leaf_missing_basic_constraints_extension(mocker: MockerFixture) -> None:
    """Regression test: Missing BasicConstraints extension in leaf should raise InvalidLeafCertificateError."""
    mock_cert = mocker.Mock()
    mock_extensions = mocker.Mock()
    mock_extensions.get_extension_for_oid.side_effect = x509.ExtensionNotFound(
        "BasicConstraints extension not found", ExtensionOID.BASIC_CONSTRAINTS
    )
    mock_cert.extensions = mock_extensions

    with pytest.raises(InvalidLeafCertificateError) as exception:
        _validate_leaf_certificate(mock_cert)

    assert 'BasicConstraints extension' in str(exception.value)


def test_validate_leaf_missing_key_usage_extension(mocker: MockerFixture) -> None:
    """Regression test: Missing KeyUsage extension in leaf should raise InvalidLeafCertificateError."""
    mock_cert = mocker.Mock()
    mock_extensions = mocker.Mock()

    # First call (BasicConstraints) succeeds, second call (KeyUsage) fails
    basic_constraints = mocker.Mock()
    basic_constraints.value = mocker.Mock()
    basic_constraints.value.ca = False

    def get_extension_side_effect(oid: ObjectIdentifier) -> object:
        if oid == ExtensionOID.BASIC_CONSTRAINTS:
            return basic_constraints
        if oid == ExtensionOID.KEY_USAGE:
            raise x509.ExtensionNotFound("KeyUsage extension not found", oid)
        raise AssertionError(f"Unexpected oid: {oid}")

    mock_extensions.get_extension_for_oid.side_effect = get_extension_side_effect
    mock_cert.extensions = mock_extensions

    with pytest.raises(InvalidLeafCertificateError) as exception:
        _validate_leaf_certificate(mock_cert)

    assert 'KeyUsage extension' in str(exception.value)


def test_validate_intermediate_missing_basic_constraints_extension(
    mocker: MockerFixture,
) -> None:
    """Regression test: Missing BasicConstraints extension in intermediate should raise InvalidIntermediateCertificateError."""
    mock_cert = mocker.Mock()
    mock_extensions = mocker.Mock()
    mock_extensions.get_extension_for_oid.side_effect = x509.ExtensionNotFound(
        "BasicConstraints extension not found", ExtensionOID.BASIC_CONSTRAINTS
    )
    mock_cert.extensions = mock_extensions

    with pytest.raises(InvalidIntermediateCertificateError) as exception:
        _validate_intermediate_certificate(mock_cert)

    assert 'BasicConstraints extension' in str(exception.value)


def test_validate_intermediate_missing_key_usage_extension(mocker: MockerFixture) -> None:
    """Regression test: Missing KeyUsage extension in intermediate should raise InvalidIntermediateCertificateError."""
    mock_cert = mocker.Mock()
    mock_extensions = mocker.Mock()

    # First call (BasicConstraints) succeeds, second call (KeyUsage) fails
    basic_constraints = mocker.Mock()
    basic_constraints.value = mocker.Mock()
    basic_constraints.value.ca = True

    def get_extension_side_effect(oid: ObjectIdentifier) -> object:
        if oid == ExtensionOID.BASIC_CONSTRAINTS:
            return basic_constraints
        if oid == ExtensionOID.KEY_USAGE:
            raise x509.ExtensionNotFound("KeyUsage extension not found", oid)
        raise AssertionError(f"Unexpected oid: {oid}")

    mock_extensions.get_extension_for_oid.side_effect = get_extension_side_effect
    mock_cert.extensions = mock_extensions

    with pytest.raises(InvalidIntermediateCertificateError) as exception:
        _validate_intermediate_certificate(mock_cert)

    assert 'KeyUsage extension' in str(exception.value)


def test_load_from_der_files() -> None:
    chain_path = TEST_CERTS_DIR / '1-chain.der'
    key_path = TEST_CERTS_DIR / '1-key.der'

    x509_svid = X509Svid.load(str(chain_path), str(key_path), serialization.Encoding.DER)

    expected_spiffe_id = SpiffeId('spiffe://example.org/service')
    assert x509_svid.spiffe_id == expected_spiffe_id
    assert len(x509_svid.cert_chain) == 2
    assert isinstance(x509_svid.leaf, Certificate)
    assert isinstance(x509_svid.cert_chain[1], Certificate)
    assert isinstance(x509_svid.private_key, ec.EllipticCurvePrivateKey)
    assert _extract_spiffe_id(x509_svid.leaf) == expected_spiffe_id


def test_load_non_existent_cert_file() -> None:
    chain_path = 'no-exists'
    key_path = '2-key.pem'

    with pytest.raises(LoadCertificateError) as exception:
        X509Svid.load(chain_path, key_path, serialization.Encoding.PEM)

    assert (
        str(exception.value)
        == 'Error loading certificate from file: File not found: no-exists'
    )


def test_load_non_existent_key_bytes() -> None:
    chain_path = TEST_CERTS_DIR / '2-chain.pem'
    key_path = 'no-exists'

    with pytest.raises(LoadPrivateKeyError) as exception:
        X509Svid.load(str(chain_path), key_path, serialization.Encoding.PEM)

    assert (
        str(exception.value)
        == 'Error loading private key from file: File not found: no-exists'
    )


def test_load_cannot_read_key_bytes(mocker: MockerFixture) -> None:
    mocker.patch(
        'spiffe.svid.x509_svid.load_certificates_bytes_from_file',
        return_value=b'bytes',
        autospec=True,
    )
    mocker.patch('builtins.open', side_effect=Exception('Error msg'), autospec=True)

    with pytest.raises(LoadPrivateKeyError) as err:
        X509Svid.load('chain_path', 'key-no-exists', serialization.Encoding.PEM)

    assert 'Error loading private key from file: File could not be read: Error msg' == str(
        err.value
    )


def test_save_chain_and_ec_key_as_pem(tmpdir: str, clean_files: List[str]) -> None:
    chain_bytes = read_bytes('2-chain.pem')
    key_bytes = read_bytes('2-key.pem')

    # create the X509Svid to be saved
    x509_svid = X509Svid.parse(chain_bytes, key_bytes)
    # temp files to store the certs and private_key

    chain_pem_file = tmpdir.join('chain.pem')
    key_pem_file = tmpdir.join('key.pem')

    # Add files to the cleanup list
    clean_files.extend([chain_pem_file, key_pem_file])

    x509_svid.save(chain_pem_file, key_pem_file, serialization.Encoding.PEM)

    # now load the saved svid, and check that everything was stored correctly
    saved_svid = X509Svid.load(chain_pem_file, key_pem_file, serialization.Encoding.PEM)
    expected_spiffe_id = SpiffeId('spiffe://example.org/service')
    assert saved_svid.spiffe_id == expected_spiffe_id
    assert len(saved_svid.cert_chain) == 2
    assert isinstance(saved_svid.leaf, Certificate)
    assert isinstance(x509_svid.cert_chain[1], Certificate)
    assert isinstance(saved_svid.private_key, ec.EllipticCurvePrivateKey)
    assert _extract_spiffe_id(saved_svid.leaf) == expected_spiffe_id


@pytest.mark.skipif(os.name != "posix", reason="POSIX file mode assertion")
def test_save_private_key_file_mode_is_restrictive(
    tmpdir: str, clean_files: List[str]
) -> None:
    chain_bytes = read_bytes('2-chain.pem')
    key_bytes = read_bytes('2-key.pem')
    x509_svid = X509Svid.parse(chain_bytes, key_bytes)

    chain_file = tmpdir.join('chain.pem')
    key_file = tmpdir.join('key.pem')
    clean_files.extend([chain_file, key_file])

    x509_svid.save(chain_file, key_file, serialization.Encoding.PEM)

    assert stat.S_IMODE(os.stat(key_file).st_mode) == 0o600


@pytest.mark.skipif(os.name != "posix", reason="POSIX file mode assertion")
def test_save_private_key_file_mode_is_restrictive_when_file_exists(
    tmpdir: str, clean_files: List[str]
) -> None:
    chain_bytes = read_bytes('2-chain.pem')
    key_bytes = read_bytes('2-key.pem')
    x509_svid = X509Svid.parse(chain_bytes, key_bytes)

    chain_file = tmpdir.join('chain.pem')
    key_file = tmpdir.join('key.pem')
    clean_files.extend([chain_file, key_file])

    with open(key_file, "wb") as f:
        f.write(b"existing key")
    os.chmod(key_file, 0o644)

    x509_svid.save(chain_file, key_file, serialization.Encoding.PEM)

    assert stat.S_IMODE(os.stat(key_file).st_mode) == 0o600


def test_save_chain_and_rsa_key_as_der(tmpdir: str, clean_files: List[str]) -> None:
    chain_bytes = read_bytes('3-good-leaf-only.pem')
    key_bytes = read_bytes('3-key-pkcs8-rsa.pem')

    # create the X509Svid to be saved
    x509_svid = X509Svid.parse(chain_bytes, key_bytes)

    # temp files to store the certs and private_key
    chain_file = tmpdir.join('chain.der')
    key_file = tmpdir.join('key.der')

    # Add files to the cleanup list
    clean_files.extend([chain_file, key_file])

    x509_svid.save(chain_file, key_file, serialization.Encoding.DER)

    # now load the saved svid, and check that everything was stored correctly
    saved_svid = X509Svid.load(chain_file, key_file, serialization.Encoding.DER)
    expected_spiffe_id = SpiffeId('spiffe://example.org/workload-1')
    assert saved_svid.spiffe_id == expected_spiffe_id
    assert len(saved_svid.cert_chain) == 1
    assert isinstance(saved_svid.leaf, Certificate)
    assert isinstance(saved_svid.private_key, rsa.RSAPrivateKey)
    assert _extract_spiffe_id(saved_svid.leaf) == expected_spiffe_id


def test_save_non_supported_encoding(tmpdir: str, clean_files: List[str]) -> None:
    chain_bytes = read_bytes('3-good-leaf-only.pem')
    key_bytes = read_bytes('3-key-pkcs8-rsa.pem')

    # create the X509Svid to be saved
    x509_svid = X509Svid.parse(chain_bytes, key_bytes)

    chain_file = tmpdir.join('chain_file')
    key_file = tmpdir.join('key_file')

    # Add files to the cleanup list
    clean_files.extend([chain_file, key_file])

    with pytest.raises(ArgumentError) as err:
        x509_svid.save(chain_file, key_file, serialization.Encoding.Raw)

    assert (
        str(err.value) == 'Encoding not supported: Encoding.Raw. Expected \'PEM\' or \'DER\''
    )


def test_save_error_writing_x509_svid_to_file(
    mocker: MockerFixture, tmpdir: str, clean_files: List[str]
) -> None:
    chain_bytes = read_bytes('3-good-leaf-only.pem')
    key_bytes = read_bytes('3-key-pkcs8-rsa.pem')

    # create the X509Svid to be saved
    x509_svid = X509Svid.parse(chain_bytes, key_bytes)

    chain_file = tmpdir.join('chain_file')
    key_file = tmpdir.join('key_file')

    # Add files to the cleanup list
    clean_files.extend([chain_file, key_file])

    mocker.patch('builtins.open', side_effect=Exception('Error msg'), autospec=True)
    with pytest.raises(StoreCertificateError) as exception:
        x509_svid.save(chain_file, key_file, serialization.Encoding.PEM)

    assert str(exception.value) == 'Error saving certificate to file: Error msg'


def test_save_error_extracting_private_key(
    mocker: MockerFixture, tmpdir: str, clean_files: List[str]
) -> None:
    chain_bytes = read_bytes('3-good-leaf-only.pem')
    key_bytes = read_bytes('3-key-pkcs8-rsa.pem')

    # create the X509Svid to be saved
    x509_svid = X509Svid.parse(chain_bytes, key_bytes)

    mock_private_key = mocker.Mock()
    mock_private_key.private_bytes.side_effect = Exception('Error msg')
    x509_svid._private_key = mock_private_key

    chain_file = tmpdir.join('chain_file')
    key_file = tmpdir.join('key_file')

    # Add files to the cleanup list
    clean_files.extend([chain_file, key_file])

    with pytest.raises(StorePrivateKeyError) as exception:
        x509_svid.save(chain_file, key_file, serialization.Encoding.PEM)

    assert (
        str(exception.value)
        == 'Error saving private key to file: Could not serialize private key from '
        'bytes: Error msg'
    )


def test_load_non_supported_encoding() -> None:
    chain_path = TEST_CERTS_DIR / '2-chain.pem'
    key_path = TEST_CERTS_DIR / '2-key.pem'
    with pytest.raises(ArgumentError) as err:
        X509Svid.load(str(chain_path), str(key_path), serialization.Encoding.OpenSSH)

    assert (
        str(err.value) == "Encoding not supported: Encoding.OpenSSH. Expected 'PEM' or 'DER'"
    )


def test_get_chain_returns_a_copy() -> None:
    chain_bytes = read_bytes('1-chain.der')
    key_bytes = read_bytes('1-key.der')

    x509_svid = X509Svid.parse_raw(chain_bytes, key_bytes)

    assert x509_svid.cert_chain is not x509_svid._cert_chain


def test_extract_spiffe_id_rejects_multiple_uri_sans() -> None:
    """
    SPIFFE X.509-SVID profile: MUST contain exactly one URI SAN total.
    Reject when there are multiple URI SANs even if exactly one is SPIFFE.
    """
    cert, _key = _make_cert(
        uri_sans=["spiffe://example.org/service", "https://example.org/"],
        dns_sans=[],
    )
    with pytest.raises(InvalidLeafCertificateError) as exc:
        _extract_spiffe_id(cert)

    assert (
        'Invalid leaf certificate: Certificate contains multiple URI SAN entries (expected exactly one SPIFFE ID)'
        in str(exc.value)
    )


def test_extract_spiffe_id_rejects_single_uri_san_non_spiffe() -> None:
    """
    Exactly one URI SAN is present, but it's not a SPIFFE ID.
    """
    cert, _key = _make_cert(
        uri_sans=["https://example.org/"],
        dns_sans=[],
    )
    with pytest.raises(InvalidLeafCertificateError) as exc:
        _extract_spiffe_id(cert)

    assert "SPIFFE ID" in str(exc.value)


def test_extract_spiffe_id_allows_dns_sans_with_single_spiffe_uri_san() -> None:
    """
    DNS SANs are not URI SANs; allow them in addition to the single SPIFFE URI SAN.
    """
    cert, _key = _make_cert(
        uri_sans=["spiffe://example.org/service"],
        dns_sans=["example.org", "workload.example.org"],
    )

    assert _extract_spiffe_id(cert) == SpiffeId("spiffe://example.org/service")


def test_parse_rejects_root_path_spiffe_id_in_leaf() -> None:
    """
    Leaf SPIFFE ID must not be the trust domain root (empty path).
    """
    cert, key = _make_cert(
        uri_sans=["spiffe://example.org"],
        dns_sans=[],
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    with pytest.raises(InvalidLeafCertificateError) as exc:
        X509Svid.parse(cert_pem, key_pem)

    assert (
        str(exc.value)
        == 'Invalid leaf certificate: Leaf certificate SPIFFE ID must not be a trust domain root (a path component is required)'
    )


def test_parse_raw_rejects_root_path_spiffe_id_in_leaf() -> None:
    """
    DER parse path must enforce the same non-root SPIFFE ID rule for leaf certificates.
    """
    cert, key = _make_cert(
        uri_sans=["spiffe://example.org"],
        dns_sans=[],
    )
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    key_der = key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    with pytest.raises(InvalidLeafCertificateError) as exc:
        X509Svid.parse_raw(cert_der, key_der)

    assert (
        str(exc.value)
        == 'Invalid leaf certificate: Leaf certificate SPIFFE ID must not be a trust domain root (a path component is required)'
    )


def test_load_rejects_root_path_spiffe_id_in_leaf(tmpdir: str) -> None:
    """
    Load path should reject leaf SPIFFE IDs that point to the trust domain root.
    """
    cert, key = _make_cert(
        uri_sans=["spiffe://example.org"],
        dns_sans=[],
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    chain_file = tmpdir.join('chain.pem')
    key_file = tmpdir.join('key.pem')
    with open(chain_file, "wb") as f:
        f.write(cert_pem)
    with open(key_file, "wb") as f:
        f.write(key_pem)

    with pytest.raises(InvalidLeafCertificateError) as exc:
        X509Svid.load(chain_file, key_file, serialization.Encoding.PEM)

    assert (
        str(exc.value)
        == 'Invalid leaf certificate: Leaf certificate SPIFFE ID must not be a trust domain root (a path component is required)'
    )


def test_parse_rejects_multiple_uri_sans_even_if_one_is_spiffe() -> None:
    """
    End-to-end parse path should enforce the same URI SAN cardinality rule.
    """
    cert, key = _make_cert(
        uri_sans=["spiffe://example.org/service", "https://example.org/"],
        dns_sans=[],
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    with pytest.raises(InvalidLeafCertificateError) as exc:
        X509Svid.parse(cert_pem, key_pem)

    assert "URI SAN" in str(exc.value)


def test_extract_spiffe_id_rejects_non_ascii_uri_san() -> None:
    """
    U+212A KELVIN SIGN lowercases to ASCII 'k'; a URI SAN carrying it as raw
    UTF-8 must not parse as 'spiffe://kube.org/service'.
    """
    cert_der, _key_der = _make_cert_der_with_raw_uri_san(
        "spiffe://QQQube.org/service", b"QQQ", "\u212a".encode("utf-8")
    )
    cert = x509.load_der_x509_certificate(cert_der)
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.UniformResourceIdentifier) == [
        "spiffe://\u212aube.org/service"
    ]

    with pytest.raises(SpiffeIdError) as exc:
        _extract_spiffe_id(cert)
    assert isinstance(exc.value.__context__, TrustDomainError)


def test_parse_raw_rejects_non_ascii_uri_san() -> None:
    cert_der, key_der = _make_cert_der_with_raw_uri_san(
        "spiffe://QQQube.org/service", b"QQQ", "\u212a".encode("utf-8")
    )

    with pytest.raises(SpiffeIdError) as exc:
        X509Svid.parse_raw(cert_der, key_der)
    assert isinstance(exc.value.__context__, TrustDomainError)


def _der_chain_with_extension(value: bytes, *, ca: bool, oid: str) -> tuple[bytes, bytes]:
    """
    Returns a DER chain and DER key. The leaf (or an intermediate, if ca) has an
    additional extension with this OID and value.
    """
    leaf, key = _make_cert(uri_sans=['spiffe://example.org/service'], dns_sans=[])
    # The builder refuses a second extension with the same OID, so replace the OID of the
    # basic constraints afterwards. Parsing doesn't check the signature.
    duplicate = oid == ExtensionOID.BASIC_CONSTRAINTS.dotted_string
    placeholder = ObjectIdentifier('2.5.29.127' if duplicate else oid)
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(leaf.subject)
        .issuer_name(leaf.issuer)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(x509.UnrecognizedExtension(placeholder, value), critical=False)
    )
    certificate = builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
    if duplicate:
        assert certificate.count(b'\x06\x03\x55\x1d\x7f') == 1
        certificate = certificate.replace(b'\x06\x03\x55\x1d\x7f', b'\x06\x03\x55\x1d\x13')
    key_der = key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    if ca:
        return leaf.public_bytes(serialization.Encoding.DER) + certificate, key_der
    return certificate, key_der


@pytest.mark.parametrize(
    'oid, value, cause',
    [
        pytest.param('2.5.29.17', b'not ASN.1', ValueError, id='malformed SAN'),
        pytest.param(
            '2.5.29.17',
            b'\x30\x02\xa3\x00',
            x509.UnsupportedGeneralNameType,
            id='SAN with an x400Address',
        ),
        pytest.param('2.5.29.19', b'\x30\x00', x509.DuplicateExtension, id='duplicate'),
        pytest.param(
            '2.5.29.30',
            bytes.fromhex('300aa008300687047f000001'),
            TypeError,
            id='name constraint with an address without a mask',
        ),
        pytest.param('1.3.6.1.5.5.7.1.24', b'\x30\x00', TypeError, id='no TLS features'),
        pytest.param(
            '1.3.6.1.5.5.7.1.24',
            bytes.fromhex('3003020107'),
            # Depends on the version of cryptography.
            (KeyError, ValueError),
            id='unknown TLS feature',
        ),
    ],
)
@pytest.mark.parametrize(
    'ca, expected',
    [(False, InvalidLeafCertificateError), (True, InvalidIntermediateCertificateError)],
)
def test_parse_rejects_extensions_that_cannot_be_parsed(
    oid: str,
    value: bytes,
    cause: type[Exception] | tuple[type[Exception], ...],
    ca: bool,
    expected: type[Exception],
) -> None:
    chain, key = _der_chain_with_extension(value, ca=ca, oid=oid)
    chain_pem = b''.join(
        cert.public_bytes(serialization.Encoding.PEM) for cert in parse_der_certificates(chain)
    )
    key_pem = parse_der_private_key(key).private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    with pytest.raises(expected, match='extensions cannot be parsed') as raw_error:
        X509Svid.parse_raw(chain, key)
    with pytest.raises(expected, match='extensions cannot be parsed') as pem_error:
        X509Svid.parse(chain_pem, key_pem)

    assert isinstance(raw_error.value.__cause__, cause)
    assert isinstance(pem_error.value.__cause__, cause)


def test_parse_der_certificate_with_long_extension_oid_in_bounded_time() -> None:
    size = 200_000
    certificate, _ = _der_chain_with_extension(bytes(size), ca=False, oid='2.5.29.127')
    # The builder can't encode an OID this long, so replace the OID and value of the extension
    # with a long OID and an empty value of the same total length.
    extension = b'\x06\x03\x55\x1d\x7f' + b'\x04\x83' + size.to_bytes(3, 'big') + bytes(size)
    oid = b'\x2b' + b'\x01' * (size + 2)
    long_oid = b'\x06\x83' + len(oid).to_bytes(3, 'big') + oid + b'\x04\x00'
    assert len(long_oid) == len(extension)
    assert certificate.count(extension) == 1
    certificate = certificate.replace(extension, long_oid)

    # Takes milliseconds, but most of a minute if the time grows quadratically with the length.
    with pytest.raises(ParseCertificateError) as error:
        run_with_time_limit(lambda: parse_der_certificates(certificate))

    # From cryptography, which refuses the OID after pyasn1 has decoded the whole certificate.
    assert isinstance(error.value.__cause__, ValueError)


def test_parse_extensions_does_not_convert_memory_error(mocker: MockerFixture) -> None:
    cert = mocker.Mock()
    type(cert).extensions = mocker.PropertyMock(side_effect=MemoryError)

    for validate in (_validate_leaf_certificate, _validate_intermediate_certificate):
        with pytest.raises(MemoryError):
            validate(cert)


@pytest.mark.parametrize(
    'function',
    ['x509.load_pem_x509_certificate', 'load_pem_private_key'],
)
def test_parse_does_not_convert_memory_error(function: str, mocker: MockerFixture) -> None:
    chain, key = read_bytes('2-chain.pem'), read_bytes('2-key.pem')
    mocker.patch(f'spiffe.utils.certificate_utils.{function}', side_effect=MemoryError)

    with pytest.raises(MemoryError):
        X509Svid.parse(chain, key)


@pytest.mark.parametrize(
    'function',
    ['x509.load_der_x509_certificate', 'load_der_private_key'],
)
def test_parse_raw_does_not_convert_memory_error(function: str, mocker: MockerFixture) -> None:
    chain, key = read_bytes('1-chain.der'), read_bytes('1-key.der')
    mocker.patch(f'spiffe.utils.certificate_utils.{function}', side_effect=MemoryError)

    with pytest.raises(MemoryError):
        X509Svid.parse_raw(chain, key)


# ---------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------


def _make_cert(
    *, uri_sans: List[str], dns_sans: List[str]
) -> tuple[Certificate, ec.EllipticCurvePrivateKey]:
    """
    Generates a self-signed leaf certificate with SAN entries. This is only for tests.
    """
    key = ec.generate_private_key(ec.SECP256R1())

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "test"),
            x509.NameAttribute(NameOID.COMMON_NAME, "leaf"),
        ]
    )

    san_entries: List[x509.GeneralName] = []
    for u in uri_sans:
        san_entries.append(x509.UniformResourceIdentifier(u))
    for d in dns_sans:
        san_entries.append(x509.DNSName(d))

    now = datetime.datetime.now(datetime.timezone.utc)

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=True,  # common for ECDSA leafs
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
    )

    cert = builder.sign(private_key=key, algorithm=hashes.SHA256())
    return cert, key


def read_bytes(filename: str) -> bytes:
    path = TEST_CERTS_DIR / filename
    with open(path, "rb") as file:
        return file.read()


def _make_cert_der_with_raw_uri_san(
    placeholder_uri: str, placeholder: bytes, replacement: bytes
) -> tuple[bytes, bytes]:
    """
    Returns a DER certificate and DER PKCS#8 key whose single URI SAN has
    ``placeholder`` replaced by raw ``replacement`` bytes. cryptography refuses
    to build non-ASCII URI SANs, but parses them, so this is how a peer could
    present one. The signature no longer verifies; parsing does not check it.
    """
    assert len(placeholder) == len(replacement)
    cert, key = _make_cert(uri_sans=[placeholder_uri], dns_sans=[])
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    assert cert_der.count(placeholder) == 1
    key_der = key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return cert_der.replace(placeholder, replacement), key_der
