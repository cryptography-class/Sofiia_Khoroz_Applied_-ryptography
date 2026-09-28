from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from typing import Protocol

from .padding import PaddingError, pad, unpad

MODES = ("ecb", "cbc")


class BlockCipher(Protocol):
    def encrypt_block(self, block: bytes) -> bytes: ...
    def decrypt_block(self, block: bytes) -> bytes: ...


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


class StreamEncryptor:
    def __init__(
        self,
        cipher: BlockCipher,
        mode: str,
        block_size: int,
        padding_scheme: str = "pkcs7",
        iv: bytes | None = None,
    ):
        mode = mode.lower()
        if mode not in MODES:
            raise ValueError(f"Невідомий режим: {mode!r}")
        self.cipher = cipher
        self.mode = mode
        self.block_size = block_size
        self.padding_scheme = padding_scheme
        self._buf = bytearray()
        self._finalized = False
        if mode == "cbc":
            self.iv = iv if iv is not None else os.urandom(block_size)
            if len(self.iv) != block_size:
                raise ValueError(f"IV має бути {block_size} байтів, отримано {len(self.iv)}")
            self._prev = self.iv
        else:
            self.iv = b""
            self._prev = None

    def _encrypt_blocks(self, data: bytes) -> bytes:
        bs = self.block_size
        out = bytearray()
        if self.mode == "ecb":
            for i in range(0, len(data), bs):
                out += self.cipher.encrypt_block(data[i : i + bs])
        else:
            prev = self._prev
            for i in range(0, len(data), bs):
                block = data[i : i + bs]
                ct = self.cipher.encrypt_block(_xor(block, prev))
                out += ct
                prev = ct
            self._prev = prev
        return bytes(out)

    def update(self, data: bytes) -> bytes:
        if self._finalized:
            raise RuntimeError("update() після finalize()")
        self._buf += data
        bs = self.block_size
        full = (len(self._buf) // bs) * bs
        chunk, self._buf = bytes(self._buf[:full]), bytearray(self._buf[full:])
        return self._encrypt_blocks(chunk)

    def finalize(self) -> bytes:
        if self._finalized:
            raise RuntimeError("Повторний finalize()")
        self._finalized = True
        padded = pad(bytes(self._buf), self.block_size, self.padding_scheme)
        self._buf = bytearray()
        return self._encrypt_blocks(padded)


class StreamDecryptor:
    def __init__(
        self,
        cipher: BlockCipher,
        mode: str,
        block_size: int,
        padding_scheme: str = "pkcs7",
        iv: bytes | None = None,
    ):
        mode = mode.lower()
        if mode not in MODES:
            raise ValueError(f"Невідомий режим: {mode!r}")
        self.cipher = cipher
        self.mode = mode
        self.block_size = block_size
        self.padding_scheme = padding_scheme
        self._buf = bytearray()
        self._finalized = False
        if mode == "cbc":
            if iv is None or len(iv) != block_size:
                raise ValueError(f"CBC потребує IV завдовжки {block_size} байтів")
            self._prev = iv
        else:
            self._prev = None

    def _decrypt_blocks(self, data: bytes) -> bytes:
        bs = self.block_size
        out = bytearray()
        if self.mode == "ecb":
            for i in range(0, len(data), bs):
                out += self.cipher.decrypt_block(data[i : i + bs])
        else:
            prev = self._prev
            for i in range(0, len(data), bs):
                ct = data[i : i + bs]
                out += _xor(self.cipher.decrypt_block(ct), prev)
                prev = ct
            self._prev = prev
        return bytes(out)

    def update(self, data: bytes) -> bytes:
        if self._finalized:
            raise RuntimeError("update() після finalize()")
        self._buf += data
        bs = self.block_size
        if len(self._buf) <= bs:
            return b""
        keep = ((len(self._buf) - 1) % bs) + 1
        process = len(self._buf) - keep
        chunk, self._buf = bytes(self._buf[:process]), bytearray(self._buf[process:])
        return self._decrypt_blocks(chunk)

    def finalize(self) -> bytes:
        if self._finalized:
            raise RuntimeError("Повторний finalize()")
        self._finalized = True
        if len(self._buf) != self.block_size:
            raise PaddingError(
                "Пошкоджений або обрізаний ciphertext: залишок не дорівнює одному блоку"
            )
        last = self._decrypt_blocks(bytes(self._buf))
        self._buf = bytearray()
        return unpad(last, self.block_size, self.padding_scheme)


def encrypt(
    cipher: BlockCipher,
    data: bytes,
    mode: str,
    block_size: int,
    padding_scheme: str = "pkcs7",
    iv: bytes | None = None,
) -> tuple[bytes, bytes]:
    enc = StreamEncryptor(cipher, mode, block_size, padding_scheme, iv)
    body = enc.update(data) + enc.finalize()
    return enc.iv, body


def decrypt(
    cipher: BlockCipher,
    ciphertext: bytes,
    mode: str,
    block_size: int,
    padding_scheme: str = "pkcs7",
    iv: bytes | None = None,
) -> bytes:
    dec = StreamDecryptor(cipher, mode, block_size, padding_scheme, iv)
    return dec.update(ciphertext) + dec.finalize()


def ecb_encrypt_parallel(
    cipher: BlockCipher, data: bytes, block_size: int, workers: int = 4
) -> bytes:
    if len(data) % block_size != 0:
        raise ValueError("Довжина даних має бути кратна розміру блока")
    blocks = [data[i : i + block_size] for i in range(0, len(data), block_size)]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return b"".join(pool.map(cipher.encrypt_block, blocks))


def ecb_decrypt_parallel(
    cipher: BlockCipher, data: bytes, block_size: int, workers: int = 4
) -> bytes:
    if len(data) % block_size != 0:
        raise ValueError("Довжина даних має бути кратна розміру блока")
    blocks = [data[i : i + block_size] for i in range(0, len(data), block_size)]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return b"".join(pool.map(cipher.decrypt_block, blocks))


def cbc_decrypt_parallel(
    cipher: BlockCipher, data: bytes, iv: bytes, block_size: int, workers: int = 4
) -> bytes:
    if len(data) % block_size != 0:
        raise ValueError("Довжина даних має бути кратна розміру блока")
    blocks = [data[i : i + block_size] for i in range(0, len(data), block_size)]
    prevs = [iv] + blocks[:-1]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        decrypted = list(pool.map(cipher.decrypt_block, blocks))
    return b"".join(_xor(d, p) for d, p in zip(decrypted, prevs))
