import os

import pytest

from descrypto import gcm
from descrypto.aes import AES
from descrypto.des import DES
from descrypto.gcm import AuthenticationError, GCMDecryptor, GCMEncryptor, GHash, gf128_mul

Crypto = pytest.importorskip("Crypto.Cipher.AES")

K3 = "feffe9928665731c6d6a8f9467308308"
IV3 = "cafebabefacedbaddecaf888"
P3 = (
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
    "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"
)
C3 = (
    "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
    "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985"
)
AAD4 = "feedfacedeadbeeffeedfacedeadbeefabaddad2"

NIST_VECTORS = [
    ("00" * 16, "00" * 12, "", "", "", "58e2fccefa7e3061367f1d57a4e7455a"),
    ("00" * 16, "00" * 12, "00" * 16, "", "0388dace60b6a392f328c2b971b2fe78",
     "ab6e47d42cec13bdf53a67b21257bddf"),
    (K3, IV3, P3, "", C3, "4d5c2af327cd64a62cf35abd2ba6fab4"),
    (K3, IV3, P3[:120], AAD4, C3[:120], "5bc94fbc3221a5db94fae95ae7121a47"),
    ("00" * 32, "00" * 12, "", "", "", "530f8afbc74536b9a963b4f1c4cb738b"),
    ("00" * 32, "00" * 12, "00" * 16, "", "cea7403d4d606b6e074ec5d3baf39d18",
     "d0d1c8a799996bf0265b98b5d48ab919"),
]


@pytest.mark.parametrize("key,nonce,plain,aad,ct,tag", NIST_VECTORS)
def test_nist_vectors(key, nonce, plain, aad, ct, tag):
    cipher = AES(bytes.fromhex(key))
    _, got_ct, got_tag = gcm.encrypt(cipher, bytes.fromhex(plain), bytes.fromhex(nonce), bytes.fromhex(aad))
    assert got_ct.hex() == ct
    assert got_tag.hex() == tag
    back = gcm.decrypt(cipher, bytes.fromhex(nonce), got_ct, got_tag, bytes.fromhex(aad))
    assert back.hex() == plain


@pytest.mark.parametrize("key_size", [16, 24, 32])
@pytest.mark.parametrize("length", [0, 1, 15, 16, 17, 100, 4097])
def test_matches_pycryptodome(key_size, length):
    key = os.urandom(key_size)
    data, aad = os.urandom(length), os.urandom(length % 41)
    nonce, ct, tag = gcm.encrypt(AES(key), data, aad=aad)
    lib = Crypto.new(key, Crypto.MODE_GCM, nonce=nonce)
    lib.update(aad)
    assert lib.encrypt_and_digest(data) == (ct, tag)


def test_table_multiplication_matches_bitwise():
    h = os.urandom(16)
    ghash = GHash(h)
    for _ in range(50):
        x = int.from_bytes(os.urandom(16), "big")
        assert ghash._mul_h(x) == gf128_mul(x, int.from_bytes(h, "big"))


def test_nonce_is_random_and_96_bit():
    cipher = AES(os.urandom(16))
    nonces = {gcm.encrypt(cipher, b"same")[0] for _ in range(50)}
    assert len(nonces) == 50
    assert all(len(n) == 12 for n in nonces)


def test_no_padding_ciphertext_length_equals_plaintext():
    cipher = AES(os.urandom(16))
    for length in (0, 1, 16, 33):
        _, ct, tag = gcm.encrypt(cipher, os.urandom(length))
        assert len(ct) == length and len(tag) == 16


@pytest.fixture
def sealed():
    key = os.urandom(16)
    data, aad = os.urandom(200), b"header-as-aad"
    nonce, ct, tag = gcm.encrypt(AES(key), data, aad=aad)
    return key, data, aad, nonce, ct, tag


def _flip(value: bytes, index: int = 0) -> bytes:
    changed = bytearray(value)
    changed[index] ^= 0x01
    return bytes(changed)


def test_rejects_modified_ciphertext(sealed):
    key, _, aad, nonce, ct, tag = sealed
    with pytest.raises(AuthenticationError):
        gcm.decrypt(AES(key), nonce, _flip(ct, 100), tag, aad)


def test_rejects_modified_nonce(sealed):
    key, _, aad, nonce, ct, tag = sealed
    with pytest.raises(AuthenticationError):
        gcm.decrypt(AES(key), _flip(nonce), ct, tag, aad)


def test_rejects_modified_tag(sealed):
    key, _, aad, nonce, ct, tag = sealed
    with pytest.raises(AuthenticationError):
        gcm.decrypt(AES(key), nonce, ct, _flip(tag, 15), aad)


def test_rejects_modified_aad(sealed):
    key, _, aad, nonce, ct, tag = sealed
    with pytest.raises(AuthenticationError):
        gcm.decrypt(AES(key), nonce, ct, tag, aad + b"!")


def test_rejects_wrong_key(sealed):
    _, _, aad, nonce, ct, tag = sealed
    with pytest.raises(AuthenticationError):
        gcm.decrypt(AES(os.urandom(16)), nonce, ct, tag, aad)


def test_rejects_truncated_tag(sealed):
    key, _, aad, nonce, ct, tag = sealed
    with pytest.raises(AuthenticationError):
        gcm.decrypt(AES(key), nonce, ct, tag[:12], aad)


def test_plaintext_unavailable_before_verify(sealed):
    key, _, aad, nonce, ct, tag = sealed
    dec = GCMDecryptor(AES(key), nonce, tag, aad)
    dec.authenticate(ct)
    with pytest.raises(RuntimeError):
        dec.decrypt(ct)


def test_streaming_matches_oneshot(sealed):
    key, data, aad, nonce, ct, tag = sealed
    enc = GCMEncryptor(AES(key), nonce, aad)
    out = b"".join(enc.update(data[i:i + 7]) for i in range(0, len(data), 7))
    assert out == ct and enc.finalize() == tag

    dec = GCMDecryptor(AES(key), nonce, tag, aad)
    for i in range(0, len(ct), 13):
        dec.authenticate(ct[i:i + 13])
    dec.verify()
    assert b"".join(dec.decrypt(ct[i:i + 5]) for i in range(0, len(ct), 5)) == data


def test_rejects_bad_nonce_length():
    with pytest.raises(ValueError, match="96 біт"):
        gcm.encrypt(AES(os.urandom(16)), b"data", nonce=os.urandom(8))


def test_rejects_des(tables):
    with pytest.raises(ValueError, match="лише з 128-бітовим"):
        gcm.encrypt(DES(os.urandom(8), tables), b"data")
