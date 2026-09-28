from __future__ import annotations

from .des_tables import DESTables, load_tables

BLOCK_SIZE = 8
KEY_SIZE = 8
ROUNDS = 16

_MASK28 = (1 << 28) - 1
_MASK32 = (1 << 32) - 1
_MASK48 = (1 << 48) - 1


def _permute(value: int, in_bits: int, table) -> int:
    out = 0
    for pos in table:
        out = (out << 1) | ((value >> (in_bits - pos)) & 1)
    return out


def _perm_shifts(in_bits: int, table) -> tuple[tuple[int, int], ...]:
    n = len(table)
    return tuple((n - 1 - i, in_bits - pos) for i, pos in enumerate(table))


def _apply_perm(value: int, shifts: tuple[tuple[int, int], ...]) -> int:
    out = 0
    for out_shift, in_shift in shifts:
        out |= ((value >> in_shift) & 1) << out_shift
    return out


def _rotl28(value: int, amount: int) -> int:
    return ((value << amount) | (value >> (28 - amount))) & _MASK28


def _fast_expand(r: int) -> int:
    return (
        ((((r & 1) << 5) | (r >> 27)) << 42)
        | (((r >> 23) & 0x3F) << 36)
        | (((r >> 19) & 0x3F) << 30)
        | (((r >> 15) & 0x3F) << 24)
        | (((r >> 11) & 0x3F) << 18)
        | (((r >> 7) & 0x3F) << 12)
        | (((r >> 3) & 0x3F) << 6)
        | (((r & 0x1F) << 1) | (r >> 31))
    )


def set_key_parity(key: bytes) -> bytes:
    if len(key) != KEY_SIZE:
        raise ValueError(f"Ключ DES має бути {KEY_SIZE} байтів, отримано {len(key)}")
    out = bytearray(KEY_SIZE)
    for i, byte in enumerate(key):
        top7 = byte & 0xFE
        ones = bin(top7).count("1")
        out[i] = top7 | (0 if ones % 2 == 1 else 1)
    return bytes(out)


def check_key_parity(key: bytes) -> bool:
    if len(key) != KEY_SIZE:
        raise ValueError(f"Ключ DES має бути {KEY_SIZE} байтів, отримано {len(key)}")
    return all(bin(byte).count("1") % 2 == 1 for byte in key)


class DES:
    def __init__(self, key: bytes, tables: DESTables | None = None):
        if not isinstance(key, (bytes, bytearray)):
            raise TypeError("Ключ DES має бути bytes")
        if len(key) != KEY_SIZE:
            raise ValueError(
                f"Некоректна довжина ключа DES: {len(key)} байтів (потрібно {KEY_SIZE})"
            )
        self.tables = tables or load_tables()
        self._build_derived(self.tables)
        self._round_keys = self._key_schedule(bytes(key))
        self._round_keys_rev = self._round_keys[::-1]

    def _build_derived(self, t: DESTables) -> None:
        self._ip = _perm_shifts(64, t.IP)
        self._fp = _perm_shifts(64, t.FP)
        self._e = _perm_shifts(32, t.E)
        self._pc1 = _perm_shifts(64, t.PC1)
        self._pc2 = _perm_shifts(56, t.PC2)

        e_shifts = self._e
        self._expand_fast = all(
            _fast_expand(r) == _apply_perm(r, e_shifts)
            for r in (0, _MASK32, 0x01234567, 0x89ABCDEF, 0xDEADBEEF, 0x0F0F0F0F, 0x80000001)
        )

        p_shifts = _perm_shifts(32, t.P)
        self._sp = []
        for i in range(8):
            box = t.SBOXES[i]
            table = []
            for x in range(64):
                row = ((x >> 5) << 1) | (x & 1)
                col = (x >> 1) & 0x0F
                sval = box[row][col]
                nibble_word = sval << (28 - 4 * i)
                table.append(_apply_perm(nibble_word, p_shifts))
            self._sp.append(tuple(table))
        self._sp = tuple(self._sp)

    def _key_schedule(self, key: bytes) -> list[int]:
        k64 = int.from_bytes(key, "big")
        k56 = _apply_perm(k64, self._pc1)
        c = (k56 >> 28) & _MASK28
        d = k56 & _MASK28
        round_keys: list[int] = []
        for shift in self.tables.SHIFTS:
            c = _rotl28(c, shift)
            d = _rotl28(d, shift)
            cd = (c << 28) | d
            round_keys.append(_apply_perm(cd, self._pc2) & _MASK48)
        return round_keys

    @property
    def round_keys(self) -> tuple[int, ...]:
        return tuple(self._round_keys)

    def _feistel(self, r: int, subkey: int) -> int:
        x = (_fast_expand(r) if self._expand_fast else _apply_perm(r, self._e)) ^ subkey
        sp = self._sp
        return (
            sp[0][(x >> 42) & 0x3F]
            | sp[1][(x >> 36) & 0x3F]
            | sp[2][(x >> 30) & 0x3F]
            | sp[3][(x >> 24) & 0x3F]
            | sp[4][(x >> 18) & 0x3F]
            | sp[5][(x >> 12) & 0x3F]
            | sp[6][(x >> 6) & 0x3F]
            | sp[7][x & 0x3F]
        )

    def _crypt_block(self, block: bytes, round_keys) -> bytes:
        if len(block) != BLOCK_SIZE:
            raise ValueError(f"Блок DES має бути {BLOCK_SIZE} байтів, отримано {len(block)}")
        x = _apply_perm(int.from_bytes(block, "big"), self._ip)
        left = (x >> 32) & _MASK32
        right = x & _MASK32
        feistel = self._feistel
        for subkey in round_keys:
            left, right = right, left ^ feistel(right, subkey)
        preoutput = (right << 32) | left
        return _apply_perm(preoutput, self._fp).to_bytes(BLOCK_SIZE, "big")

    def encrypt_block(self, block: bytes) -> bytes:
        return self._crypt_block(block, self._round_keys)

    def decrypt_block(self, block: bytes) -> bytes:
        return self._crypt_block(block, self._round_keys_rev)
