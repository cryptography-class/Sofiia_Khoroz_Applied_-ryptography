import os

import pytest

from descrypto import aes
from descrypto.aes import AES, INV_SBOX, SBOX

Crypto = pytest.importorskip("Crypto.Cipher.AES")

FIPS197_PLAIN = "00112233445566778899aabbccddeeff"
FIPS197_VECTORS = [
    ("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"),
    ("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"),
    (
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "8ea2b7ca516745bfeafc49904b496089",
    ),
]


@pytest.mark.parametrize("key_hex,ct_hex", FIPS197_VECTORS)
def test_fips197_encrypt(key_hex, ct_hex):
    cipher = AES(bytes.fromhex(key_hex))
    assert cipher.encrypt_block(bytes.fromhex(FIPS197_PLAIN)).hex() == ct_hex
    assert cipher.encrypt_block_reference(bytes.fromhex(FIPS197_PLAIN)).hex() == ct_hex


@pytest.mark.parametrize("key_hex,ct_hex", FIPS197_VECTORS)
def test_fips197_decrypt(key_hex, ct_hex):
    cipher = AES(bytes.fromhex(key_hex))
    assert cipher.decrypt_block(bytes.fromhex(ct_hex)).hex() == FIPS197_PLAIN
    assert cipher.decrypt_block_reference(bytes.fromhex(ct_hex)).hex() == FIPS197_PLAIN


def test_fips197_appendix_b():
    cipher = AES(bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"))
    block = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
    assert cipher.encrypt_block(block).hex() == "3925841d02dc09fbdc118597196a0b32"


@pytest.mark.parametrize("key_size,rounds", [(16, 10), (24, 12), (32, 14)])
def test_key_expansion_size(key_size, rounds):
    cipher = AES(os.urandom(key_size))
    assert cipher.rounds == rounds
    assert len(cipher.round_keys) == rounds + 1
    assert all(len(rk) == 16 for rk in cipher.round_keys)


def test_key_expansion_fips197_appendix_a():
    keys = AES(bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")).round_keys
    assert keys[1].hex() == "a0fafe1788542cb123a339392a6c7605"
    assert keys[10].hex() == "d014f9a8c9ee2589e13f0cc8b6630ca6"
    keys256 = AES(bytes.fromhex(
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"
    )).round_keys
    assert keys256[14].hex() == "fe4890d1e6188d0b046df344706c631e"


def test_sbox_known_values():
    assert SBOX[0x00] == 0x63 and SBOX[0x53] == 0xED and SBOX[0xFF] == 0x16
    assert sorted(SBOX) == list(range(256))
    assert all(INV_SBOX[SBOX[x]] == x for x in range(256))


def test_round_steps_are_inverse():
    state = list(os.urandom(16))
    assert aes.inv_sub_bytes(aes.sub_bytes(state)) == state
    assert aes.inv_shift_rows(aes.shift_rows(state)) == state
    assert aes.inv_mix_columns(aes.mix_columns(state)) == state
    key = list(os.urandom(16))
    assert aes.add_round_key(aes.add_round_key(state, key), key) == state


def test_shift_rows_layout():
    state = list(range(16))
    assert aes.shift_rows(state) == [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11]


def test_mix_columns_known_column():
    column = [0xDB, 0x13, 0x53, 0x45] * 4
    assert aes.mix_columns(column)[:4] == [0x8E, 0x4D, 0xA1, 0xBC]


@pytest.mark.parametrize("key_size", [16, 24, 32])
def test_matches_pycryptodome(key_size):
    key = os.urandom(key_size)
    own = AES(key)
    lib = Crypto.new(key, Crypto.MODE_ECB)
    for _ in range(100):
        block = os.urandom(16)
        assert own.encrypt_block(block) == lib.encrypt(block)
        assert own.decrypt_block(block) == lib.decrypt(block)
        assert own.encrypt_block_reference(block) == own.encrypt_block(block)


@pytest.mark.parametrize("bad_len", [0, 8, 15, 17, 20, 31, 33])
def test_rejects_wrong_key_length(bad_len):
    with pytest.raises(ValueError, match="довжина ключа AES"):
        AES(os.urandom(bad_len))


def test_rejects_wrong_block_length():
    cipher = AES(os.urandom(16))
    with pytest.raises(ValueError):
        cipher.encrypt_block(b"short")


def test_wipe_clears_round_keys():
    cipher = AES(os.urandom(16))
    cipher.wipe()
    assert all(rk == bytes(16) for rk in cipher.round_keys)
