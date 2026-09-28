"""Обов'язковий тест 9: некоректна довжина ключа; генерація/збереження/завантаження ключів."""

import os

import pytest

from descrypto.des import DES
from descrypto.keys import (
    KeyError_,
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
    save_key(bytes(8), path)  # усі нулі -> парність парна, перевірка має впасти
    assert load_key(path) == bytes(8)
    with pytest.raises(KeyError_):
        load_key(path, require_parity=True)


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
