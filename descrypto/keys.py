from __future__ import annotations

import hashlib
import hmac
import os

from .ciphers import KEY_SIZES, algorithm_for_key, check_key, parse_algorithm
from .des import KEY_SIZE, check_key_parity, set_key_parity, weak_key_kind


class KeyError_(ValueError):
    pass


_WEAK_KIND_NAMES = {"weak": "слабкий", "semi-weak": "напівслабкий"}


def check_not_weak(key: bytes) -> None:
    kind = weak_key_kind(key)
    if kind is not None:
        raise KeyError_(
            f"Ключ {key.hex().upper()} — {_WEAK_KIND_NAMES[kind]} ключ DES; використайте інший"
        )


def generate_key(with_parity: bool = True, algorithm: str = "DES") -> bytes:
    algorithm, size = parse_algorithm(algorithm)
    if algorithm == "AES":
        return os.urandom(size or 16)
    while True:
        key = os.urandom(KEY_SIZE)
        if weak_key_kind(key) is None:
            return set_key_parity(key) if with_parity else key


def _valid_sizes() -> tuple[int, ...]:
    return tuple(sorted({s for sizes in KEY_SIZES.values() for s in sizes}))


def _check_length(key: bytes, algorithm: str | None, where: str = "") -> str:
    try:
        if algorithm is None:
            return algorithm_for_key(key)
        algorithm, size = parse_algorithm(algorithm)
        check_key(algorithm, key, size)
        return algorithm
    except ValueError as exc:
        raise KeyError_(f"Некоректна довжина ключа{where}: {exc}") from exc


def _check_des_key(key: bytes, require_parity: bool, allow_weak: bool) -> None:
    if require_parity and not check_key_parity(key):
        raise KeyError_("Ключ не проходить перевірку бітів парності")
    if not allow_weak:
        check_not_weak(key)


def save_key(key: bytes, path: str, algorithm: str | None = None) -> None:
    _check_length(key, algorithm)
    with open(path, "wb") as fh:
        fh.write(key)


def load_key(
    path: str,
    require_parity: bool = False,
    allow_weak: bool = False,
    algorithm: str | None = "DES",
) -> bytes:
    if not os.path.isfile(path):
        raise KeyError_(f"Файл ключа не знайдено: {path}")
    with open(path, "rb") as fh:
        key = fh.read()
    if _check_length(key, algorithm, f" у {path}") == "DES":
        _check_des_key(key, require_parity, allow_weak)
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


_KS_OVERHEAD = len(_KS_MAGIC) + 16 + 16 + 32


def save_key_encrypted(key: bytes, path: str, password: str) -> None:
    _check_length(key, None)
    if not password:
        raise KeyError_("Порожній пароль неприпустимий")
    salt = os.urandom(16)
    nonce = os.urandom(16)
    enc_key, mac_key = _derive(password, salt)
    ct = bytes(k ^ s for k, s in zip(key, _keystream(enc_key, nonce, len(key))))
    mac = hmac.new(mac_key, salt + nonce + ct, hashlib.sha256).digest()
    with open(path, "wb") as fh:
        fh.write(_KS_MAGIC + salt + nonce + ct + mac)


def load_key_encrypted(
    path: str,
    password: str,
    require_parity: bool = False,
    allow_weak: bool = False,
    algorithm: str | None = None,
) -> bytes:
    if not os.path.isfile(path):
        raise KeyError_(f"Файл сховища ключа не знайдено: {path}")
    with open(path, "rb") as fh:
        blob = fh.read()
    key_len = len(blob) - _KS_OVERHEAD
    if key_len not in _valid_sizes() or blob[: len(_KS_MAGIC)] != _KS_MAGIC:
        raise KeyError_("Пошкоджений або чужий файл сховища ключа")
    off = len(_KS_MAGIC)
    salt, nonce = blob[off : off + 16], blob[off + 16 : off + 32]
    ct = blob[off + 32 : off + 32 + key_len]
    mac = blob[off + 32 + key_len :]
    enc_key, mac_key = _derive(password, salt)
    if not hmac.compare_digest(
        mac, hmac.new(mac_key, salt + nonce + ct, hashlib.sha256).digest()
    ):
        raise KeyError_("Невірний пароль або пошкоджене сховище (MAC не збігається)")
    key = bytes(c ^ s for c, s in zip(ct, _keystream(enc_key, nonce, key_len)))
    if _check_length(key, algorithm, f" у {path}") == "DES":
        _check_des_key(key, require_parity, allow_weak)
    return key
