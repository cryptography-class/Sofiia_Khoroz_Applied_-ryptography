from __future__ import annotations

import hashlib
import hmac
import os

from .des import KEY_SIZE, check_key_parity, set_key_parity


class KeyError_(ValueError):
    pass


def generate_key(with_parity: bool = True) -> bytes:
    key = os.urandom(KEY_SIZE)
    return set_key_parity(key) if with_parity else key


def save_key(key: bytes, path: str) -> None:
    if len(key) != KEY_SIZE:
        raise KeyError_(f"Ключ DES має бути {KEY_SIZE} байтів, отримано {len(key)}")
    with open(path, "wb") as fh:
        fh.write(key)


def load_key(path: str, require_parity: bool = False) -> bytes:
    if not os.path.isfile(path):
        raise KeyError_(f"Файл ключа не знайдено: {path}")
    with open(path, "rb") as fh:
        key = fh.read()
    if len(key) != KEY_SIZE:
        raise KeyError_(
            f"Некоректна довжина ключа у {path}: {len(key)} байтів (потрібно {KEY_SIZE})"
        )
    if require_parity and not check_key_parity(key):
        raise KeyError_("Ключ не проходить перевірку бітів парності")
    return key


_KS_MAGIC = b"DESKS1"
_SCRYPT = dict(n=2**15, r=8, p=1, dklen=64, maxmem=128 * 1024 * 1024)


def _derive(password: str, salt: bytes) -> tuple[bytes, bytes]:
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, **_SCRYPT)
    return dk[:32], dk[32:]


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(enc_key + nonce + counter.to_bytes(8, "big")).digest()
        counter += 1
    return bytes(out[:length])


def save_key_encrypted(key: bytes, path: str, password: str) -> None:
    if len(key) != KEY_SIZE:
        raise KeyError_(f"Ключ DES має бути {KEY_SIZE} байтів, отримано {len(key)}")
    if not password:
        raise KeyError_("Порожній пароль неприпустимий")
    salt = os.urandom(16)
    nonce = os.urandom(16)
    enc_key, mac_key = _derive(password, salt)
    ct = bytes(k ^ s for k, s in zip(key, _keystream(enc_key, nonce, KEY_SIZE)))
    mac = hmac.new(mac_key, salt + nonce + ct, hashlib.sha256).digest()
    with open(path, "wb") as fh:
        fh.write(_KS_MAGIC + salt + nonce + ct + mac)


def load_key_encrypted(path: str, password: str, require_parity: bool = False) -> bytes:
    if not os.path.isfile(path):
        raise KeyError_(f"Файл сховища ключа не знайдено: {path}")
    with open(path, "rb") as fh:
        blob = fh.read()
    expected = len(_KS_MAGIC) + 16 + 16 + KEY_SIZE + 32
    if len(blob) != expected or blob[: len(_KS_MAGIC)] != _KS_MAGIC:
        raise KeyError_("Пошкоджений або чужий файл сховища ключа")
    off = len(_KS_MAGIC)
    salt, nonce = blob[off : off + 16], blob[off + 16 : off + 32]
    ct = blob[off + 32 : off + 32 + KEY_SIZE]
    mac = blob[off + 32 + KEY_SIZE :]
    enc_key, mac_key = _derive(password, salt)
    if not hmac.compare_digest(
        mac, hmac.new(mac_key, salt + nonce + ct, hashlib.sha256).digest()
    ):
        raise KeyError_("Невірний пароль або пошкоджене сховище (MAC не збігається)")
    key = bytes(c ^ s for c, s in zip(ct, _keystream(enc_key, nonce, KEY_SIZE)))
    if require_parity and not check_key_parity(key):
        raise KeyError_("Ключ не проходить перевірку бітів парності")
    return key
