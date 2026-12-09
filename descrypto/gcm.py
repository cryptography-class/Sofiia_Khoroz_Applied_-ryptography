from __future__ import annotations

import hmac
import os

from .modes import BlockCipher

BLOCK_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
MAX_BLOCKS = (1 << 32) - 2

_R = 0xE1 << 120
_MASK128 = (1 << 128) - 1


class AuthenticationError(ValueError):
    pass


def gf128_mul(x: int, y: int) -> int:
    result = 0
    for bit in range(127, -1, -1):
        if (x >> bit) & 1:
            result ^= y
        y = (y >> 1) ^ _R if y & 1 else y >> 1
    return result


class GHash:
    def __init__(self, h: bytes):
        powers = []
        value = int.from_bytes(h, "big")
        for _ in range(128):
            powers.append(value)
            value = (value >> 1) ^ _R if value & 1 else value >> 1
        self._tables = []
        for i in range(16):
            table = [0] * 256
            for b in range(1, 256):
                high = 1 << (b.bit_length() - 1)
                table[b] = table[b ^ high] ^ powers[8 * i + 8 - b.bit_length()]
            self._tables.append(table)
        self._tables.reverse()
        self._y = 0
        self._buf = b""

    def _mul_h(self, x: int) -> int:
        result = 0
        for table in self._tables:
            result ^= table[x & 0xFF]
            x >>= 8
        return result

    def update(self, data: bytes) -> None:
        data = self._buf + data
        full = len(data) - len(data) % BLOCK_SIZE
        y, mul = self._y, self._mul_h
        for i in range(0, full, BLOCK_SIZE):
            y = mul(y ^ int.from_bytes(data[i : i + BLOCK_SIZE], "big"))
        self._y = y
        self._buf = data[full:]

    def pad(self) -> None:
        if self._buf:
            self._y = self._mul_h(self._y ^ int.from_bytes(self._buf.ljust(BLOCK_SIZE, b"\0"), "big"))
            self._buf = b""

    def digest(self, aad_len: int, data_len: int) -> int:
        self.pad()
        lengths = ((aad_len * 8) << 64) | (data_len * 8)
        return self._mul_h(self._y ^ lengths)


class _Counter:
    def __init__(self, cipher: BlockCipher, j0: bytes):
        self._cipher = cipher
        self._prefix = j0[:12]
        self._counter = int.from_bytes(j0[12:], "big")
        self._left = b""
        self._blocks = 0

    def _next_block(self) -> bytes:
        self._blocks += 1
        if self._blocks > MAX_BLOCKS:
            raise ValueError("GCM: перевищено максимальний обсяг даних для одного nonce")
        self._counter = (self._counter + 1) & 0xFFFFFFFF
        return self._cipher.encrypt_block(self._prefix + self._counter.to_bytes(4, "big"))

    def xor(self, data: bytes) -> bytes:
        need = len(data) - len(self._left)
        stream = [self._left]
        for _ in range(0, max(need, 0), BLOCK_SIZE):
            stream.append(self._next_block())
        stream = b"".join(stream)
        self._left = stream[len(data) :]
        if not data:
            return b""
        mixed = int.from_bytes(data, "big") ^ int.from_bytes(stream[: len(data)], "big")
        return mixed.to_bytes(len(data), "big")


class _GCMBase:
    def __init__(self, cipher: BlockCipher, nonce: bytes, aad: bytes):
        if len(nonce) != NONCE_SIZE:
            raise ValueError(f"Nonce GCM має бути {NONCE_SIZE} байтів (96 біт), отримано {len(nonce)}")
        try:
            probe = cipher.encrypt_block(bytes(BLOCK_SIZE))
        except ValueError:
            probe = b""
        if len(probe) != BLOCK_SIZE:
            raise ValueError("GCM застосовується лише з 128-бітовим блоковим шифром (AES)")
        self.nonce = bytes(nonce)
        self._j0 = self.nonce + b"\0\0\0\1"
        self._tag_mask = int.from_bytes(cipher.encrypt_block(self._j0), "big")
        self._ghash = GHash(probe)
        self._ghash.update(aad)
        self._ghash.pad()
        self._aad_len = len(aad)
        self._data_len = 0
        self._ctr = _Counter(cipher, self._j0)

    def _tag(self) -> bytes:
        s = self._ghash.digest(self._aad_len, self._data_len)
        return (s ^ self._tag_mask).to_bytes(TAG_SIZE, "big")


class GCMEncryptor(_GCMBase):
    def __init__(self, cipher: BlockCipher, nonce: bytes | None = None, aad: bytes = b""):
        super().__init__(cipher, os.urandom(NONCE_SIZE) if nonce is None else nonce, aad)
        self.tag: bytes | None = None

    def update(self, data: bytes) -> bytes:
        if self.tag is not None:
            raise RuntimeError("update() після finalize()")
        ct = self._ctr.xor(data)
        self._ghash.update(ct)
        self._data_len += len(ct)
        return ct

    def finalize(self) -> bytes:
        if self.tag is not None:
            raise RuntimeError("Повторний finalize()")
        self.tag = self._tag()
        return self.tag


class GCMDecryptor(_GCMBase):
    def __init__(self, cipher: BlockCipher, nonce: bytes, tag: bytes, aad: bytes = b""):
        super().__init__(cipher, nonce, aad)
        if len(tag) != TAG_SIZE:
            raise AuthenticationError(f"Tag GCM має бути {TAG_SIZE} байтів, отримано {len(tag)}")
        self._expected = bytes(tag)
        self.verified = False

    def authenticate(self, ciphertext: bytes) -> None:
        if self.verified:
            raise RuntimeError("authenticate() після verify()")
        self._ghash.update(ciphertext)
        self._data_len += len(ciphertext)

    def verify(self) -> None:
        if not hmac.compare_digest(self._tag(), self._expected):
            raise AuthenticationError(
                "Автентифікація GCM не пройшла: змінено ciphertext, nonce, tag або AAD, або ключ неправильний"
            )
        self.verified = True

    def decrypt(self, ciphertext: bytes) -> bytes:
        if not self.verified:
            raise RuntimeError("Спочатку потрібно перевірити tag (verify())")
        return self._ctr.xor(ciphertext)


def encrypt(
    cipher: BlockCipher, data: bytes, nonce: bytes | None = None, aad: bytes = b""
) -> tuple[bytes, bytes, bytes]:
    enc = GCMEncryptor(cipher, nonce, aad)
    ct = enc.update(data)
    return enc.nonce, ct, enc.finalize()


def decrypt(cipher: BlockCipher, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    dec = GCMDecryptor(cipher, nonce, tag, aad)
    dec.authenticate(ciphertext)
    dec.verify()
    return dec.decrypt(ciphertext)
