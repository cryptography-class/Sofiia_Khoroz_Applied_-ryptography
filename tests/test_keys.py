import os

import pytest

from descrypto.des import DES, SEMI_WEAK_KEY_PAIRS, WEAK_KEYS, is_weak_key, weak_key_kind
from descrypto.keys import (
    KeyError_,
    check_not_weak,
    generate_key,
    load_key,
    load_key_encrypted,
    save_key,
    save_key_encrypted,
)


def test_generate_key_has_parity():
    from descrypto.des import check_key_parity

    key = generate_key(with_parity=True)
    assert len(key) == 8
    assert check_key_parity(key)


def test_save_and_load_binary(tmp_path):
    key = generate_key()
    path = str(tmp_path / "k.bin")
    save_key(key, path)
    assert os.path.getsize(path) == 8
    assert load_key(path) == key


@pytest.mark.parametrize("bad", [b"", b"short", b"toolongkey123456"])
def test_load_key_wrong_length(tmp_path, bad):
    path = str(tmp_path / "bad.bin")
    with open(path, "wb") as fh:
        fh.write(bad)
    with pytest.raises(KeyError_):
        load_key(path)


@pytest.mark.parametrize("bad_len", [0, 7, 9, 16])
def test_des_rejects_wrong_key_length(tables, bad_len):
    with pytest.raises(ValueError):
        DES(os.urandom(bad_len), tables)


def test_load_key_parity_check(tmp_path):
    path = str(tmp_path / "np.bin")
    save_key(bytes(8), path)
    assert load_key(path, allow_weak=True) == bytes(8)
    with pytest.raises(KeyError_):
        load_key(path, require_parity=True, allow_weak=True)


def test_password_protected_store_roundtrip(tmp_path):
    key = generate_key()
    path = str(tmp_path / "k.enc")
    save_key_encrypted(key, path, "correct horse battery staple")
    assert load_key_encrypted(path, "correct horse battery staple") == key


def test_password_protected_store_wrong_password(tmp_path):
    key = generate_key()
    path = str(tmp_path / "k.enc")
    save_key_encrypted(key, path, "right-password")
    with pytest.raises(KeyError_):
        load_key_encrypted(path, "wrong-password")


def test_password_protected_store_tamper_detected(tmp_path):
    key = generate_key()
    path = str(tmp_path / "k.enc")
    save_key_encrypted(key, path, "pw")
    blob = bytearray(open(path, "rb").read())
    blob[-1] ^= 0x01
    open(path, "wb").write(blob)
    with pytest.raises(KeyError_):
        load_key_encrypted(path, "pw")


ALL_SEMI_WEAK = [k for pair in SEMI_WEAK_KEY_PAIRS for k in pair]


@pytest.mark.parametrize("key", WEAK_KEYS)
def test_weak_key_encrypt_is_decrypt(tables, key):
    cipher = DES(key, tables)
    block = b"HELLO123"
    assert weak_key_kind(key) == "weak"
    assert cipher.encrypt_block(cipher.encrypt_block(block)) == block


@pytest.mark.parametrize("pair", SEMI_WEAK_KEY_PAIRS)
def test_semi_weak_pair_undoes_each_other(tables, pair):
    first, second = (DES(k, tables) for k in pair)
    block = b"HELLO123"
    assert all(weak_key_kind(k) == "semi-weak" for k in pair)
    assert second.encrypt_block(first.encrypt_block(block)) == block


def test_weak_key_detected_without_parity_bits():
    assert is_weak_key(bytes(8))
    assert is_weak_key(bytes.fromhex("FFFFFFFFFFFFFFFF"))
    assert is_weak_key(bytes.fromhex("00FE00FE00FE00FE"))


def test_ordinary_key_is_not_weak():
    assert not is_weak_key(bytes.fromhex("133457799BBCDFF1"))
    check_not_weak(bytes.fromhex("133457799BBCDFF1"))


def test_generate_key_skips_weak_keys(monkeypatch):
    weak = WEAK_KEYS[0]
    good = bytes.fromhex("133457799BBCDFF1")
    supply = iter([weak, ALL_SEMI_WEAK[0], good])
    monkeypatch.setattr("descrypto.keys.os.urandom", lambda n: next(supply))
    assert generate_key() == good


@pytest.mark.parametrize("key", list(WEAK_KEYS) + ALL_SEMI_WEAK)
def test_load_key_rejects_weak(tmp_path, key):
    path = str(tmp_path / "weak.bin")
    save_key(key, path)
    with pytest.raises(KeyError_, match="слабкий"):
        load_key(path)
    assert load_key(path, allow_weak=True) == key


def test_password_store_rejects_weak(tmp_path):
    path = str(tmp_path / "weak.enc")
    save_key_encrypted(WEAK_KEYS[1], path, "pw")
    with pytest.raises(KeyError_, match="слабкий"):
        load_key_encrypted(path, "pw")
    assert load_key_encrypted(path, "pw", allow_weak=True) == WEAK_KEYS[1]


@pytest.mark.parametrize("variant,size", [("AES-128", 16), ("AES-192", 24), ("AES-256", 32)])
def test_generate_aes_key(tmp_path, variant, size):
    keys_seen = {generate_key(algorithm=variant) for _ in range(10)}
    assert len(keys_seen) == 10 and all(len(k) == size for k in keys_seen)
    path = str(tmp_path / "aes.bin")
    key = keys_seen.pop()
    save_key(key, path, variant)
    assert os.path.getsize(path) == size
    assert load_key(path, algorithm=variant) == key
    assert load_key(path, algorithm="AES") == key
    assert load_key(path, algorithm=None) == key


@pytest.mark.parametrize("bad", [0, 8, 15, 17, 20, 33])
def test_load_aes_key_wrong_length(tmp_path, bad):
    path = str(tmp_path / "bad.bin")
    with open(path, "wb") as fh:
        fh.write(os.urandom(bad))
    with pytest.raises(KeyError_, match="довжина ключа"):
        load_key(path, algorithm="AES")


def test_load_key_variant_mismatch(tmp_path):
    path = str(tmp_path / "k.bin")
    save_key(generate_key(algorithm="AES-128"), path)
    with pytest.raises(KeyError_, match="AES-256"):
        load_key(path, algorithm="AES-256")
    with pytest.raises(KeyError_):
        load_key(path)


def test_save_key_rejects_unknown_length(tmp_path):
    with pytest.raises(KeyError_):
        save_key(os.urandom(10), str(tmp_path / "k.bin"))
    with pytest.raises(KeyError_):
        save_key(os.urandom(16), str(tmp_path / "k.bin"), "AES-256")


@pytest.mark.parametrize("variant", ["AES-128", "AES-192", "AES-256"])
def test_password_store_aes_roundtrip(tmp_path, variant):
    key = generate_key(algorithm=variant)
    path = str(tmp_path / "k.enc")
    save_key_encrypted(key, path, "pw")
    assert load_key_encrypted(path, "pw") == key
    assert load_key_encrypted(path, "pw", algorithm="AES") == key
    with pytest.raises(KeyError_):
        load_key_encrypted(path, "wrong")
