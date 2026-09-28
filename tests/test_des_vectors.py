"""Обов'язковий тест 1: відомі тестові вектори DES + звірка з PyCryptodome (тест 15)."""

import pytest

from descrypto.des import DES, check_key_parity, set_key_parity

# (key_hex, plaintext_hex, ciphertext_hex) — класичні вектори DES.
KNOWN_VECTORS = [
    ("133457799BBCDFF1", "0123456789ABCDEF", "85E813540F0AB405"),  # підручниковий приклад
    ("0000000000000000", "0000000000000000", "8CA64DE9C1B123A7"),
    ("FFFFFFFFFFFFFFFF", "FFFFFFFFFFFFFFFF", "7359B2163E4EDC58"),
    ("3000000000000000", "1000000000000001", "958E6E627A05557B"),
    ("1111111111111111", "1111111111111111", "F40379AB9E0EC533"),
    ("0123456789ABCDEF", "1111111111111111", "17668DFC7292532D"),
    ("FEDCBA9876543210", "0123456789ABCDEF", "ED39D950FA74BCC4"),
]


@pytest.mark.parametrize("key_hex,pt_hex,ct_hex", KNOWN_VECTORS)
def test_known_vectors_encrypt(tables, key_hex, pt_hex, ct_hex):
    des = DES(bytes.fromhex(key_hex), tables)
    assert des.encrypt_block(bytes.fromhex(pt_hex)).hex().upper() == ct_hex


@pytest.mark.parametrize("key_hex,pt_hex,ct_hex", KNOWN_VECTORS)
def test_known_vectors_decrypt(tables, key_hex, pt_hex, ct_hex):
    des = DES(bytes.fromhex(key_hex), tables)
    assert des.decrypt_block(bytes.fromhex(ct_hex)).hex().upper() == pt_hex


def test_roundtrip_random(tables):
    import os

    des = DES(os.urandom(8), tables)
    for _ in range(200):
        block = os.urandom(8)
        assert des.decrypt_block(des.encrypt_block(block)) == block


def test_sixteen_round_keys(tables, des_key):
    des = DES(des_key, tables)
    assert len(des.round_keys) == 16
    assert all(0 <= k < (1 << 48) for k in des.round_keys)


def test_parity_helpers():
    key = bytes.fromhex("0000000000000000")
    withp = set_key_parity(key)
    assert check_key_parity(withp)
    assert not check_key_parity(bytes.fromhex("0000000000000000"))


@pytest.mark.parametrize("key_hex,pt_hex,ct_hex", KNOWN_VECTORS)
def test_compare_with_pycryptodome(tables, key_hex, pt_hex, ct_hex):
    pyDES = pytest.importorskip("Crypto.Cipher.DES")
    ref = pyDES.new(bytes.fromhex(key_hex), pyDES.MODE_ECB)
    own = DES(bytes.fromhex(key_hex), tables)
    assert own.encrypt_block(bytes.fromhex(pt_hex)) == ref.encrypt(bytes.fromhex(pt_hex))


def test_fast_expand_matches_generic(tables):
    import os

    from descrypto.des import _apply_perm, _fast_expand, _perm_shifts

    shifts = _perm_shifts(32, tables.E)
    for _ in range(2000):
        r = int.from_bytes(os.urandom(4), "big")
        assert _fast_expand(r) == _apply_perm(r, shifts)


def test_fast_expand_disabled_for_nonstandard_E(des_key):
    # Переставлена E -> швидкий шлях має вимкнутись, шифр лишитись коректним.
    import dataclasses

    from descrypto.des import DES
    from descrypto.des_tables import load_tables

    base = load_tables()
    swapped_E = list(base.E)
    swapped_E[0], swapped_E[6] = swapped_E[6], swapped_E[0]  # групи 0 і 1 більше не стандартні
    custom = dataclasses.replace(base, E=tuple(swapped_E))
    des = DES(des_key, custom)
    assert des._expand_fast is False
    block = b"testdata"
    assert des.decrypt_block(des.encrypt_block(block)) == block


def test_compare_with_pycryptodome_bulk(tables):
    import os

    pyDES = pytest.importorskip("Crypto.Cipher.DES")
    key = os.urandom(8)
    data = os.urandom(8 * 500)
    own = DES(key, tables)
    ref = pyDES.new(key, pyDES.MODE_ECB)
    own_ct = b"".join(own.encrypt_block(data[i:i + 8]) for i in range(0, len(data), 8))
    assert own_ct == ref.encrypt(data)
