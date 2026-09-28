"""Обов'язкові тести 2, 4-7, 10: режими, межові довжини даних, пошкоджений ciphertext."""

import os

import pytest

from descrypto.des import BLOCK_SIZE, DES
from descrypto.modes import (
    MODES,
    StreamDecryptor,
    StreamEncryptor,
    cbc_decrypt_parallel,
    decrypt,
    ecb_decrypt_parallel,
    ecb_encrypt_parallel,
    encrypt,
)
from descrypto.padding import SCHEMES, PaddingError

DATA_LENGTHS = [0, 1, 7, 8, 9, 15, 16, 17, 100, 4096, 4097]


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("scheme", SCHEMES)
@pytest.mark.parametrize("length", DATA_LENGTHS)
def test_roundtrip_all_lengths(tables, mode, scheme, length):
    if scheme == "pkcs5" and BLOCK_SIZE != 8:
        pytest.skip("pkcs5 лише для 8-байтового блока")
    cipher = DES(os.urandom(8), tables)
    data = os.urandom(length)
    iv, ct = encrypt(cipher, data, mode, BLOCK_SIZE, scheme)
    assert len(ct) % BLOCK_SIZE == 0
    assert len(ct) >= length + 1  # padding завжди додає >= 1 блок
    out = decrypt(cipher, ct, mode, BLOCK_SIZE, scheme, iv)
    assert out == data


@pytest.mark.parametrize("mode", MODES)
def test_streaming_matches_oneshot(tables, mode):
    cipher = DES(os.urandom(8), tables)
    data = os.urandom(10_000)
    iv, ref = encrypt(cipher, data, mode, BLOCK_SIZE, "pkcs7")

    enc = StreamEncryptor(cipher, mode, BLOCK_SIZE, "pkcs7", iv=iv or None)
    chunks = b""
    for i in range(0, len(data), 512):
        chunks += enc.update(data[i:i + 512])
    chunks += enc.finalize()
    assert chunks == ref

    dec = StreamDecryptor(cipher, mode, BLOCK_SIZE, "pkcs7", iv=iv or None)
    got = b""
    for i in range(0, len(ref), 333):
        got += dec.update(ref[i:i + 333])
    got += dec.finalize()
    assert got == data


def test_cbc_generates_random_iv(tables):
    cipher = DES(os.urandom(8), tables)
    ivs = {encrypt(cipher, b"same data here!!", "cbc", BLOCK_SIZE, "pkcs7")[0] for _ in range(20)}
    assert len(ivs) == 20  # усі IV різні


def test_cbc_same_plaintext_different_ciphertext(tables):
    cipher = DES(os.urandom(8), tables)
    _, c1 = encrypt(cipher, b"A" * 64, "cbc", BLOCK_SIZE, "pkcs7")
    _, c2 = encrypt(cipher, b"A" * 64, "cbc", BLOCK_SIZE, "pkcs7")
    assert c1 != c2


def test_ecb_reveals_patterns(tables):
    cipher = DES(os.urandom(8), tables)
    _, ct = encrypt(cipher, b"BLOCKAAA" * 8, "ecb", BLOCK_SIZE, "pkcs7")
    blocks = {ct[i:i + 8] for i in range(0, 64, 8)}
    assert len(blocks) == 1  # однакові вхідні блоки -> однакові вихідні


def test_corrupted_ciphertext_detected_by_padding(tables):
    cipher = DES(os.urandom(8), tables)
    iv, ct = encrypt(cipher, os.urandom(50), "cbc", BLOCK_SIZE, "pkcs7")
    broken = bytearray(ct)
    broken[-1] ^= 0xFF  # ламаємо останній блок -> некоректний padding
    with pytest.raises(PaddingError):
        decrypt(cipher, bytes(broken), "cbc", BLOCK_SIZE, "pkcs7", iv)


def test_truncated_ciphertext_rejected(tables):
    cipher = DES(os.urandom(8), tables)
    iv, ct = encrypt(cipher, os.urandom(64), "cbc", BLOCK_SIZE, "pkcs7")
    with pytest.raises(PaddingError):
        decrypt(cipher, ct[:-3], "cbc", BLOCK_SIZE, "pkcs7", iv)


def test_parallel_ecb_matches_sequential(tables):
    cipher = DES(os.urandom(8), tables)
    data = os.urandom(8 * 1000)
    seq = b"".join(cipher.encrypt_block(data[i:i + 8]) for i in range(0, len(data), 8))
    assert ecb_encrypt_parallel(cipher, data, BLOCK_SIZE, workers=8) == seq
    assert ecb_decrypt_parallel(cipher, seq, BLOCK_SIZE, workers=8) == data


def test_parallel_cbc_decrypt_matches(tables):
    cipher = DES(os.urandom(8), tables)
    data = os.urandom(8 * 1000)
    iv, ct = encrypt(cipher, data, "cbc", BLOCK_SIZE, "pkcs7")
    # прибираємо доданий padding-блок для «сирого» порівняння
    plain = cbc_decrypt_parallel(cipher, ct, iv, BLOCK_SIZE, workers=8)
    assert plain[:len(data)] == data
