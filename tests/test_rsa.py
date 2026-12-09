"""Власне ядро RSA / OAEP: прості числа, CRT, I2OSP, OAEP і звірка з PyCryptodome."""
import hashlib

import pytest
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA as PyRSA

from descrypto import rsa


def _py_pub(key):
    return PyRSA.construct((key.n, key.e))


def _py_priv(key):
    return PyRSA.construct((key.n, key.e, key.d, key.p, key.q))


@pytest.mark.parametrize("n", [2, 3, 5, 7919, 104729, 2**61 - 1, 2**127 - 1])
def test_known_primes(n):
    assert rsa.is_probable_prime(n)


@pytest.mark.parametrize("n", [0, 1, 4, 561, 1105, 1729, 2465, 2821, 6601, 8911, 2**61 + 1, (2**31 - 1) * (2**61 - 1)])
def test_composites_and_carmichael(n):
    assert not rsa.is_probable_prime(n)


def test_generate_prime_exact_bits():
    p = rsa.generate_prime(256)
    assert p.bit_length() == 256 and p >> 254 == 0b11 and rsa.is_probable_prime(p)


def test_keypair_profile(rsa_alice):
    k = rsa_alice
    assert k.n.bit_length() == 3072 and k.e == 65537
    assert k.p * k.q == k.n and k.p != k.q
    rsa.check_private_consistency(k)
    assert abs(k.p - k.q) > 1 << (1536 - 100)
    assert k.d > 1 << 1536


def test_raw_rsa_roundtrip_and_library(rsa_small):
    k = rsa_small
    m = 0x1234567890ABCDEF
    c = rsa.rsaep(k.public, m)
    assert c == pow(m, k.e, k.n)
    assert rsa.rsadp(k, c) == m
    with pytest.raises(rsa.RSAError):
        rsa.rsaep(k.public, k.n)


def test_i2osp_keeps_leading_zeros():
    assert rsa.i2osp(1, 4) == b"\0\0\0\1"
    assert rsa.os2ip(b"\0\0\0\1") == 1
    with pytest.raises(rsa.RSAError):
        rsa.i2osp(256, 1)


def test_mgf1_definition():
    seed = b"seed"
    expected = hashlib.sha256(seed + b"\0\0\0\0").digest() + hashlib.sha256(seed + b"\0\0\0\1").digest()
    assert rsa.mgf1(seed, 40) == expected[:40]


@pytest.mark.parametrize("fek", [
    bytes(16), bytes(32), b"\x00\x00\x01" + bytes(range(29)), bytes(range(1, 9)),
    b"\xff" * 24, b"\x00" + b"\xab" * 15,
])
def test_oaep_roundtrip_all_fek_sizes(rsa_alice, fek):
    c = rsa.oaep_encrypt(rsa_alice.public, fek, b"label")
    assert len(c) == 384
    assert rsa.oaep_decrypt(rsa_alice, c, b"label") == fek


def test_oaep_deterministic_vector_matches_pycryptodome(rsa_alice):
    """Із тим самим seed шифротекст збігається з бібліотечним байт у байт."""
    seed = bytes(range(32))
    fek = b"\x00" * 3 + bytes(range(29))
    ours = rsa.oaep_encrypt(rsa_alice.public, fek, b"L", seed=seed)
    lib = PKCS1_OAEP.new(_py_pub(rsa_alice), hashAlgo=SHA256, label=b"L", randfunc=lambda n: seed).encrypt(fek)
    assert ours == lib


def test_oaep_interop_both_directions(rsa_alice):
    fek = bytes(range(32))
    ours = rsa.oaep_encrypt(rsa_alice.public, fek, b"ctx")
    assert PKCS1_OAEP.new(_py_priv(rsa_alice), hashAlgo=SHA256, label=b"ctx").decrypt(ours) == fek
    lib = PKCS1_OAEP.new(_py_pub(rsa_alice), hashAlgo=SHA256, label=b"ctx").encrypt(fek)
    assert rsa.oaep_decrypt(rsa_alice, lib, b"ctx") == fek


def test_oaep_fresh_randomness(rsa_alice):
    fek = bytes(32)
    a = rsa.oaep_encrypt(rsa_alice.public, fek)
    b = rsa.oaep_encrypt(rsa_alice.public, fek)
    assert a != b
    assert rsa.oaep_decrypt(rsa_alice, a) == rsa.oaep_decrypt(rsa_alice, b) == fek


def test_oaep_message_too_long(rsa_alice):
    with pytest.raises(rsa.RSAError):
        rsa.oaep_encrypt(rsa_alice.public, bytes(rsa.max_message_length(rsa_alice) + 1))
    rsa.oaep_encrypt(rsa_alice.public, bytes(rsa.max_message_length(rsa_alice)))


def test_oaep_wrong_private_key(rsa_alice, rsa_bob):
    c = rsa.oaep_encrypt(rsa_alice.public, bytes(16))
    with pytest.raises(rsa.DecryptionError):
        rsa.oaep_decrypt(rsa_bob, c)


def test_oaep_wrong_label(rsa_alice):
    c = rsa.oaep_encrypt(rsa_alice.public, bytes(16), b"a")
    with pytest.raises(rsa.DecryptionError):
        rsa.oaep_decrypt(rsa_alice, c, b"b")


@pytest.mark.parametrize("pos", [0, 1, 100, 383])
def test_oaep_corrupted_ciphertext(rsa_alice, pos):
    c = bytearray(rsa.oaep_encrypt(rsa_alice.public, bytes(16)))
    c[pos] ^= 0x01
    with pytest.raises(rsa.DecryptionError):
        rsa.oaep_decrypt(rsa_alice, bytes(c))


def test_oaep_bad_lengths_and_range(rsa_alice):
    with pytest.raises(rsa.DecryptionError):
        rsa.oaep_decrypt(rsa_alice, bytes(383))
    with pytest.raises(rsa.DecryptionError):
        rsa.oaep_decrypt(rsa_alice, b"\xff" * 384)


def test_oaep_rejects_invalid_encoding(rsa_alice):
    """EM з ненульовим першим байтом / без роздільника 0x01 — відмова."""
    k = rsa_alice
    for em in (b"\x01" + bytes(383), bytes(384)):
        c = rsa.i2osp(rsa.rsaep(k.public, rsa.os2ip(em)), 384)
        with pytest.raises(rsa.DecryptionError):
            rsa.oaep_decrypt(k, c)


def test_private_repr_hides_secrets(rsa_small):
    text = repr(rsa_small)
    assert str(rsa_small.d) not in text and str(rsa_small.p) not in text
