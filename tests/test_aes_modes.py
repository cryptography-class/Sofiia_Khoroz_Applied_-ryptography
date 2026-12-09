import os

import pytest

from descrypto import ciphers
from descrypto.aes import BLOCK_SIZE, AES
from descrypto.modes import (
    MODES,
    cbc_decrypt_parallel,
    decrypt,
    ecb_decrypt_parallel,
    ecb_encrypt_parallel,
    encrypt,
)
from descrypto.padding import PaddingError

Crypto = pytest.importorskip("Crypto.Cipher.AES")

DATA_LENGTHS = [0, 1, 15, 16, 17, 31, 32, 33, 100, 4096, 4097]
AES_SCHEMES = ["pkcs7", "x923"]


@pytest.mark.parametrize("key_size", [16, 24, 32])
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("scheme", AES_SCHEMES)
@pytest.mark.parametrize("length", DATA_LENGTHS)
def test_roundtrip_all_lengths(key_size, mode, scheme, length):
    cipher = AES(os.urandom(key_size))
    data = os.urandom(length)
    iv, ct = encrypt(cipher, data, mode, BLOCK_SIZE, scheme)
    assert len(ct) % BLOCK_SIZE == 0
    assert len(ct) == (length // BLOCK_SIZE + 1) * BLOCK_SIZE
    assert decrypt(cipher, ct, mode, BLOCK_SIZE, scheme, iv) == data


@pytest.mark.parametrize("mode", MODES)
def test_matches_pycryptodome(mode):
    key, data = os.urandom(16), os.urandom(1000)
    iv, ct = encrypt(AES(key), data, mode, BLOCK_SIZE, "pkcs7")
    lib = Crypto.new(key, Crypto.MODE_ECB) if mode == "ecb" else Crypto.new(key, Crypto.MODE_CBC, iv=iv)
    pad_len = BLOCK_SIZE - len(data) % BLOCK_SIZE
    assert lib.encrypt(data + bytes([pad_len]) * pad_len) == ct


def test_cbc_iv_is_random_and_block_sized():
    cipher = AES(os.urandom(16))
    ivs = {encrypt(cipher, b"same", "cbc", BLOCK_SIZE, "pkcs7")[0] for _ in range(20)}
    assert len(ivs) == 20 and all(len(iv) == 16 for iv in ivs)


def test_ecb_reveals_patterns():
    cipher = AES(os.urandom(16))
    _, ct = encrypt(cipher, b"SIXTEEN-BYTE-BLK" * 4, "ecb", BLOCK_SIZE, "pkcs7")
    assert len({ct[i:i + 16] for i in range(0, 64, 16)}) == 1


def test_corrupted_padding_rejected():
    cipher = AES(os.urandom(16))
    iv, ct = encrypt(cipher, os.urandom(40), "cbc", BLOCK_SIZE, "pkcs7")
    broken = bytearray(ct)
    broken[-1] ^= 0xFF
    with pytest.raises(PaddingError):
        decrypt(cipher, bytes(broken), "cbc", BLOCK_SIZE, "pkcs7", iv)


def test_pkcs5_not_allowed_for_aes():
    with pytest.raises(ValueError, match="PKCS#5"):
        ciphers.check_params("AES", "cbc", "pkcs5")
    with pytest.raises(ValueError):
        encrypt(AES(os.urandom(16)), b"x", "cbc", BLOCK_SIZE, "pkcs5")


def test_gcm_only_for_aes_and_without_padding():
    assert ciphers.check_params("AES", "gcm", "pkcs7") == ("AES", "gcm", "none")
    with pytest.raises(ValueError, match="недоступний для DES"):
        ciphers.check_params("DES", "gcm", "pkcs7")


def test_parallel_matches_sequential():
    cipher = AES(os.urandom(32))
    data = os.urandom(16 * 500)
    seq = b"".join(cipher.encrypt_block(data[i:i + 16]) for i in range(0, len(data), 16))
    assert ecb_encrypt_parallel(cipher, data, BLOCK_SIZE, workers=8) == seq
    assert ecb_decrypt_parallel(cipher, seq, BLOCK_SIZE, workers=8) == data
    iv, ct = encrypt(cipher, data, "cbc", BLOCK_SIZE, "pkcs7")
    assert cbc_decrypt_parallel(cipher, ct, iv, BLOCK_SIZE, workers=8)[:len(data)] == data
