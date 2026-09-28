from __future__ import annotations

import os

SCHEMES = ("pkcs7", "pkcs5", "x923")


class PaddingError(ValueError):
    pass


def _validate_block_size(block_size: int, scheme: str) -> None:
    if block_size < 1 or block_size > 255:
        raise ValueError("Розмір блока має бути в діапазоні 1..255")
    if scheme == "pkcs5" and block_size != 8:
        raise ValueError("PKCS#5 визначено лише для 8-байтового блока (DES)")


def pad(data: bytes, block_size: int, scheme: str = "pkcs7") -> bytes:
    scheme = scheme.lower()
    if scheme not in SCHEMES:
        raise ValueError(f"Невідома схема padding: {scheme!r}")
    _validate_block_size(block_size, scheme)

    pad_len = block_size - (len(data) % block_size)
    if pad_len == 0:
        pad_len = block_size

    if scheme in ("pkcs7", "pkcs5"):
        return data + bytes([pad_len]) * pad_len
    return data + os.urandom(pad_len - 1) + bytes([pad_len])


def unpad(data: bytes, block_size: int, scheme: str = "pkcs7") -> bytes:
    scheme = scheme.lower()
    if scheme not in SCHEMES:
        raise ValueError(f"Невідома схема padding: {scheme!r}")
    _validate_block_size(block_size, scheme)

    if len(data) == 0 or len(data) % block_size != 0:
        raise PaddingError("Довжина даних не кратна розміру блока")

    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise PaddingError(f"Некоректне значення довжини padding: {pad_len}")
    if pad_len > len(data):
        raise PaddingError("Довжина padding перевищує обсяг даних")

    if scheme in ("pkcs7", "pkcs5"):
        if data[-pad_len:] != bytes([pad_len]) * pad_len:
            raise PaddingError("Байти PKCS#5/#7 padding не збігаються з довжиною")
    return data[:-pad_len]
