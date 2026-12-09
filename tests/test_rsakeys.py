"""Експорт/імпорт ключів RSA: SPKI, PKCS#8, PBES2, перевірка профілю, сумісність із PyCryptodome."""
import hashlib
import os
import stat

import pytest
from Crypto.PublicKey import RSA as PyRSA
from Crypto.PublicKey import ECC

from descrypto import asn1, rsa, rsakeys

FAST = 2000  # кількість ітерацій PBKDF2 у тестах


def test_public_pem_der_roundtrip(rsa_alice):
    pub = rsa_alice.public
    pem = rsakeys.export_public(pub, "pem")
    der = rsakeys.export_public(pub, "der")
    assert pem.startswith(b"-----BEGIN PUBLIC KEY-----")
    assert rsakeys.import_public(pem) == pub == rsakeys.import_public(der)


def test_public_matches_library_encoding(rsa_alice):
    lib = PyRSA.construct((rsa_alice.n, rsa_alice.e))
    assert rsakeys.export_public(rsa_alice.public, "der") == lib.export_key(format="DER")
    assert rsakeys.import_public(lib.export_key(format="PEM")) == rsa_alice.public


def test_private_roundtrip_and_library(rsa_alice):
    pem = rsakeys.export_private(rsa_alice)
    assert rsakeys.import_private(pem) == rsa_alice
    lib = PyRSA.import_key(pem)
    assert lib.d == rsa_alice.d
    assert rsakeys.import_private(lib.export_key(format="PEM", pkcs=8)) == rsa_alice


def test_encrypted_private_key(rsa_alice, tmp_path):
    path = str(tmp_path / "alice.key.pem")
    rsakeys.save_private(rsa_alice, path, "correct horse", iterations=FAST)
    data = open(path, "rb").read()
    assert b"ENCRYPTED PRIVATE KEY" in data
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert rsakeys.load_private(path, "correct horse") == rsa_alice
    assert PyRSA.import_key(data, passphrase="correct horse").d == rsa_alice.d


def test_wrong_or_missing_password(rsa_alice):
    data = rsakeys.export_private(rsa_alice, "pw", iterations=FAST)
    with pytest.raises(rsakeys.KeyFormatError):
        rsakeys.import_private(data, "wrong")
    with pytest.raises(rsakeys.KeyFormatError):
        rsakeys.import_private(data, None)


@pytest.mark.parametrize("protection", [
    "PBKDF2WithHMAC-SHA256AndAES256-CBC",
    "PBKDF2WithHMAC-SHA1AndAES128-CBC",
    "PBKDF2WithHMAC-SHA512AndAES192-CBC",
])
def test_import_library_encrypted_pkcs8(rsa_alice, protection):
    lib = PyRSA.construct((rsa_alice.n, rsa_alice.e, rsa_alice.d, rsa_alice.p, rsa_alice.q))
    data = lib.export_key(format="PEM", pkcs=8, passphrase="x", protection=protection,
                          prot_params={"iteration_count": FAST})
    assert rsakeys.import_private(data, "x") == rsa_alice


def test_fingerprint_is_sha256_of_spki(rsa_alice):
    der = rsakeys.export_public(rsa_alice.public, "der")
    assert rsakeys.key_id(rsa_alice.public) == hashlib.sha256(der).digest()
    fp = rsakeys.format_fingerprint(rsakeys.key_id(rsa_alice.public))
    assert len(fp.replace(" ", "")) == 64


def test_wrong_modulus_size_rejected(rsa_small):
    pem = rsakeys.export_public(rsa_small.public)
    with pytest.raises(rsakeys.KeyFormatError, match="3072"):
        rsakeys.import_public(pem)
    assert rsakeys.import_public(pem, bits=1024) == rsa_small.public


def test_wrong_exponent_rejected(rsa_alice):
    bad = rsa.RSAPublicKey(rsa_alice.n, 3)
    with pytest.raises(rsakeys.KeyFormatError, match="65537"):
        rsakeys.import_public(rsakeys.export_public(bad))


def test_wrong_key_type_rejected():
    ec = ECC.generate(curve="P-256").public_key().export_key(format="PEM")
    with pytest.raises(rsakeys.KeyFormatError, match="RSA"):
        rsakeys.import_public(ec.encode())


def test_private_given_as_public_rejected(rsa_alice):
    with pytest.raises(rsakeys.KeyFormatError):
        rsakeys.import_public(rsakeys.export_private(rsa_alice))


def test_inconsistent_private_key_rejected(rsa_alice):
    k = rsa_alice
    broken = rsa.RSAPrivateKey(k.n, k.e, k.d + 2, k.p, k.q, k.dp, k.dq, k.qinv)
    with pytest.raises(rsakeys.KeyFormatError):
        rsakeys.import_private(rsakeys.export_private(broken))


def test_corrupted_and_trailing_der(rsa_alice):
    der = rsakeys.export_public(rsa_alice.public, "der")
    with pytest.raises(rsakeys.KeyFormatError):
        rsakeys.import_public(der + b"\0")
    with pytest.raises(rsakeys.KeyFormatError):
        rsakeys.import_public(der[:-5])
    with pytest.raises(rsakeys.KeyFormatError):
        rsakeys.import_public(b"-----BEGIN PUBLIC KEY-----\n@@@@\n-----END PUBLIC KEY-----\n")


def test_der_strictness():
    with pytest.raises(asn1.DERError):
        asn1.decode_integer(b"\x00\x01")  # не мінімальне
    with pytest.raises(asn1.DERError):
        asn1.read_tlv(b"\x30\x80\x00\x00")  # невизначена довжина
    with pytest.raises(asn1.DERError):
        asn1.read_tlv(b"\x30\x81\x05" + bytes(5))  # не мінімальна довжина
    assert asn1.decode_oid(asn1.oid(rsakeys.OID_RSA)[2:]) == rsakeys.OID_RSA
