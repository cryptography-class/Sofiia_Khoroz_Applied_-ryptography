from __future__ import annotations

BLOCK_SIZE = 16
KEY_SIZES = (16, 24, 32)
ROUNDS = {16: 10, 24: 12, 32: 14}


def xtime(a: int) -> int:
    a <<= 1
    return (a ^ 0x11B) if a & 0x100 else a


def gf_mul(a: int, b: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = xtime(a)
        b >>= 1
    return result


def gf_inverse(a: int) -> int:
    if a == 0:
        return 0
    result, power, exponent = 1, a, 254
    while exponent:
        if exponent & 1:
            result = gf_mul(result, power)
        power = gf_mul(power, power)
        exponent >>= 1
    return result


def _affine(b: int) -> int:
    out = 0x63
    for shift in range(5):
        out ^= ((b << shift) | (b >> (8 - shift))) & 0xFF
    return out


SBOX = tuple(_affine(gf_inverse(x)) for x in range(256))
INV_SBOX = tuple(SBOX.index(y) for y in range(256))


def _rcon(count: int) -> tuple[int, ...]:
    values, r = [], 1
    for _ in range(count):
        values.append(r)
        r = xtime(r)
    return tuple(values)


RCON = _rcon(10)


def sub_bytes(state: list[int]) -> list[int]:
    return [SBOX[b] for b in state]


def inv_sub_bytes(state: list[int]) -> list[int]:
    return [INV_SBOX[b] for b in state]


def shift_rows(state: list[int]) -> list[int]:
    return [state[r + 4 * ((c + r) % 4)] for c in range(4) for r in range(4)]


def inv_shift_rows(state: list[int]) -> list[int]:
    return [state[r + 4 * ((c - r) % 4)] for c in range(4) for r in range(4)]


def _mix_column(col, coeffs) -> list[int]:
    return [
        gf_mul(col[0], coeffs[(0 - r) % 4])
        ^ gf_mul(col[1], coeffs[(1 - r) % 4])
        ^ gf_mul(col[2], coeffs[(2 - r) % 4])
        ^ gf_mul(col[3], coeffs[(3 - r) % 4])
        for r in range(4)
    ]


_MIX = (2, 3, 1, 1)
_INV_MIX = (14, 11, 13, 9)


def mix_columns(state: list[int]) -> list[int]:
    out: list[int] = []
    for c in range(4):
        out += _mix_column(state[4 * c : 4 * c + 4], _MIX)
    return out


def inv_mix_columns(state: list[int]) -> list[int]:
    out: list[int] = []
    for c in range(4):
        out += _mix_column(state[4 * c : 4 * c + 4], _INV_MIX)
    return out


def add_round_key(state: list[int], round_key: list[int]) -> list[int]:
    return [s ^ k for s, k in zip(state, round_key)]


def expand_key(key: bytes) -> list[list[int]]:
    nk = len(key) // 4
    rounds = ROUNDS[len(key)]
    words = [list(key[4 * i : 4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (rounds + 1)):
        temp = list(words[i - 1])
        if i % nk == 0:
            temp = temp[1:] + temp[:1]
            temp = [SBOX[b] for b in temp]
            temp[0] ^= RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            temp = [SBOX[b] for b in temp]
        words.append([a ^ b for a, b in zip(words[i - nk], temp)])
    return [sum(words[4 * r : 4 * r + 4], []) for r in range(rounds + 1)]


def _column_table(column) -> tuple[tuple[int, ...], ...]:
    base = tuple(int.from_bytes(bytes(column(x)), "big") for x in range(256))
    tables = [base]
    for shift in (8, 16, 24):
        tables.append(tuple(((w >> shift) | (w << (32 - shift))) & 0xFFFFFFFF for w in base))
    return tuple(tables)


_TE = _column_table(lambda x: mix_columns([SBOX[x], 0, 0, 0] + [0] * 12)[:4])
_TD = _column_table(lambda x: inv_mix_columns([INV_SBOX[x], 0, 0, 0] + [0] * 12)[:4])


def _words(round_key: list[int]) -> tuple[int, int, int, int]:
    return tuple(int.from_bytes(bytes(round_key[4 * c : 4 * c + 4]), "big") for c in range(4))


class AES:
    def __init__(self, key: bytes):
        if not isinstance(key, (bytes, bytearray)):
            raise TypeError("Ключ AES має бути bytes")
        if len(key) not in KEY_SIZES:
            raise ValueError(
                f"Некоректна довжина ключа AES: {len(key)} байтів (потрібно 16, 24 або 32)"
            )
        self.key_size = len(key)
        self.rounds = ROUNDS[self.key_size]
        self._round_keys = expand_key(bytes(key))
        self._enc_words = [_words(rk) for rk in self._round_keys]
        self._dec_words = [self._enc_words[self.rounds]]
        for rk in self._round_keys[self.rounds - 1 : 0 : -1]:
            self._dec_words.append(_words(inv_mix_columns(rk)))
        self._dec_words.append(self._enc_words[0])

    @property
    def round_keys(self) -> tuple[bytes, ...]:
        return tuple(bytes(rk) for rk in self._round_keys)

    def wipe(self) -> None:
        for rk in self._round_keys:
            rk[:] = [0] * len(rk)
        self._enc_words = [(0, 0, 0, 0)] * len(self._enc_words)
        self._dec_words = [(0, 0, 0, 0)] * len(self._dec_words)

    def encrypt_block_reference(self, block: bytes) -> bytes:
        self._check_block(block)
        state = add_round_key(list(block), self._round_keys[0])
        for r in range(1, self.rounds):
            state = sub_bytes(state)
            state = shift_rows(state)
            state = mix_columns(state)
            state = add_round_key(state, self._round_keys[r])
        state = sub_bytes(state)
        state = shift_rows(state)
        state = add_round_key(state, self._round_keys[self.rounds])
        return bytes(state)

    def decrypt_block_reference(self, block: bytes) -> bytes:
        self._check_block(block)
        state = add_round_key(list(block), self._round_keys[self.rounds])
        for r in range(self.rounds - 1, 0, -1):
            state = inv_shift_rows(state)
            state = inv_sub_bytes(state)
            state = add_round_key(state, self._round_keys[r])
            state = inv_mix_columns(state)
        state = inv_shift_rows(state)
        state = inv_sub_bytes(state)
        state = add_round_key(state, self._round_keys[0])
        return bytes(state)

    @staticmethod
    def _check_block(block: bytes) -> None:
        if len(block) != BLOCK_SIZE:
            raise ValueError(f"Блок AES має бути {BLOCK_SIZE} байтів, отримано {len(block)}")

    def encrypt_block(self, block: bytes) -> bytes:
        self._check_block(block)
        t0, t1, t2, t3 = _TE
        rk = self._enc_words
        k0, k1, k2, k3 = rk[0]
        n = int.from_bytes(block, "big")
        s0 = (n >> 96) ^ k0
        s1 = ((n >> 64) & 0xFFFFFFFF) ^ k1
        s2 = ((n >> 32) & 0xFFFFFFFF) ^ k2
        s3 = (n & 0xFFFFFFFF) ^ k3
        for r in range(1, self.rounds):
            k0, k1, k2, k3 = rk[r]
            s0, s1, s2, s3 = (
                t0[s0 >> 24] ^ t1[(s1 >> 16) & 255] ^ t2[(s2 >> 8) & 255] ^ t3[s3 & 255] ^ k0,
                t0[s1 >> 24] ^ t1[(s2 >> 16) & 255] ^ t2[(s3 >> 8) & 255] ^ t3[s0 & 255] ^ k1,
                t0[s2 >> 24] ^ t1[(s3 >> 16) & 255] ^ t2[(s0 >> 8) & 255] ^ t3[s1 & 255] ^ k2,
                t0[s3 >> 24] ^ t1[(s0 >> 16) & 255] ^ t2[(s1 >> 8) & 255] ^ t3[s2 & 255] ^ k3,
            )
        return self._last_round(s0, s1, s2, s3, SBOX, rk[self.rounds], (1, 2, 3))

    def decrypt_block(self, block: bytes) -> bytes:
        self._check_block(block)
        t0, t1, t2, t3 = _TD
        rk = self._dec_words
        k0, k1, k2, k3 = rk[0]
        n = int.from_bytes(block, "big")
        s0 = (n >> 96) ^ k0
        s1 = ((n >> 64) & 0xFFFFFFFF) ^ k1
        s2 = ((n >> 32) & 0xFFFFFFFF) ^ k2
        s3 = (n & 0xFFFFFFFF) ^ k3
        for r in range(1, self.rounds):
            k0, k1, k2, k3 = rk[r]
            s0, s1, s2, s3 = (
                t0[s0 >> 24] ^ t1[(s3 >> 16) & 255] ^ t2[(s2 >> 8) & 255] ^ t3[s1 & 255] ^ k0,
                t0[s1 >> 24] ^ t1[(s0 >> 16) & 255] ^ t2[(s3 >> 8) & 255] ^ t3[s2 & 255] ^ k1,
                t0[s2 >> 24] ^ t1[(s1 >> 16) & 255] ^ t2[(s0 >> 8) & 255] ^ t3[s3 & 255] ^ k2,
                t0[s3 >> 24] ^ t1[(s2 >> 16) & 255] ^ t2[(s1 >> 8) & 255] ^ t3[s0 & 255] ^ k3,
            )
        return self._last_round(s0, s1, s2, s3, INV_SBOX, rk[self.rounds], (3, 2, 1))

    @staticmethod
    def _last_round(s0, s1, s2, s3, box, key_words, order) -> bytes:
        s = (s0, s1, s2, s3)
        a, b, c = order
        out = 0
        for col in range(4):
            word = (
                (box[s[col] >> 24] << 24)
                | (box[(s[(col + a) % 4] >> 16) & 255] << 16)
                | (box[(s[(col + b) % 4] >> 8) & 255] << 8)
                | box[s[(col + c) % 4] & 255]
            ) ^ key_words[col]
            out = (out << 32) | word
        return out.to_bytes(BLOCK_SIZE, "big")
