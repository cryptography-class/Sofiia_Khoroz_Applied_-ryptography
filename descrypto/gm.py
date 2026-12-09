"""Власна реалізація ймовірнісної криптосистеми Goldwasser–Micali (1984).

Ключі: n = p·q, де p ≡ q ≡ 3 (mod 4) — прості Блюма; y — квадратичний
нелишок за модулем p і за модулем q (символ Якобі (y/n) = +1). Для простих
Блюма y = n − 1. Відкритий ключ (n, y), закритий — (p, q).

Шифрування біта b: випадковий x ∈ Z*_n, c = y^b · x² mod n.
Дешифрування: b = 0, якщо c — квадратичний лишок mod p, інакше b = 1;
символ Лежандра (c/p) обчислюється алгоритмом символу Якобі (без піднесення до
степеня), (c/q) — для перевірки, що c має (c/n) = +1 і належить Z*_n. Кожен біт перетворюється на число довжиною |n|.

Із бібліотек використано лише цілі числа Python і secrets (CSPRNG); тест
простоти — власний з rsa.py.
"""
from __future__ import annotations

import math
import secrets
from dataclasses import dataclass

from .rsa import is_probable_prime

DEFAULT_BITS = 3072


class GMError(ValueError):
    pass


class DecryptionError(GMError):
    def __init__(self, message: str = "Помилка дешифрування Goldwasser–Micali: неправильний ключ або пошкоджений шифротекст"):
        super().__init__(message)


def jacobi(a: int, n: int) -> int:
    if n <= 0 or n % 2 == 0:
        raise GMError("Символ Якобі визначено лише для непарного n > 0")
    a %= n
    result = 1
    while a:
        while a % 2 == 0:
            a //= 2
            if n % 8 in (3, 5):
                result = -result
        a, n = n, a
        if a % 4 == 3 and n % 4 == 3:
            result = -result
        a %= n
    return result if n == 1 else 0


def legendre(a: int, p: int) -> int:
    r = pow(a, (p - 1) // 2, p)
    return -1 if r == p - 1 else r


def generate_blum_prime(bits: int) -> int:
    if bits < 16:
        raise GMError("Замалий розмір простого числа")
    while True:
        candidate = secrets.randbits(bits) | (0b11 << (bits - 2)) | 0b11
        if is_probable_prime(candidate):
            return candidate


@dataclass(frozen=True)
class GMPublicKey:
    n: int
    y: int

    @property
    def bits(self) -> int:
        return self.n.bit_length()

    @property
    def size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8


@dataclass(frozen=True, repr=False)
class GMPrivateKey:
    n: int
    y: int
    p: int
    q: int

    def __repr__(self) -> str:
        return f"GMPrivateKey(bits={self.n.bit_length()})"

    @property
    def public(self) -> GMPublicKey:
        return GMPublicKey(self.n, self.y)

    @property
    def bits(self) -> int:
        return self.n.bit_length()

    @property
    def size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8


def find_pseudosquare(p: int, q: int) -> int:
    n = p * q
    if p % 4 == 3 and q % 4 == 3:
        return n - 1
    while True:
        y = 2 + secrets.randbelow(n - 3)
        if legendre(y, p) == -1 and legendre(y, q) == -1:
            return y


def private_from_primes(p: int, q: int, y: int | None = None) -> GMPrivateKey:
    if p == q:
        raise GMError("p і q мають бути різними")
    if p < q:
        p, q = q, p
    key = GMPrivateKey(p * q, find_pseudosquare(p, q) if y is None else y, p, q)
    check_private_consistency(key)
    return key


def generate_keypair(bits: int = DEFAULT_BITS) -> GMPrivateKey:
    if bits % 2 or bits < 512:
        raise GMError("Розмір модуля має бути парним і не меншим за 512 біт")
    half = bits // 2
    while True:
        p = generate_blum_prime(half)
        q = generate_blum_prime(half)
        if abs(p - q) <= 1 << (half - 100):
            continue
        if (p * q).bit_length() == bits:
            return private_from_primes(p, q)


def check_public(key: GMPublicKey) -> None:
    n, y = key.n, key.y
    if n < 15 or n % 2 == 0:
        raise GMError("Некоректний модуль n")
    if math.isqrt(n) ** 2 == n:
        raise GMError("Модуль n є повним квадратом")
    if not 1 < y < n:
        raise GMError("y має належати проміжку (1, n)")
    if jacobi(y, n) != 1:
        raise GMError("Символ Якобі (y/n) має дорівнювати +1")


def check_private_consistency(key: GMPrivateKey, prime_rounds: int = 8) -> None:
    p, q = key.p, key.q
    if p == q or p * q != key.n:
        raise GMError("Закритий ключ пошкоджено: p·q ≠ n")
    if not (is_probable_prime(p, prime_rounds) and is_probable_prime(q, prime_rounds)):
        raise GMError("Закритий ключ пошкоджено: p або q не прості")
    if legendre(key.y, p) != -1 or legendre(key.y, q) != -1:
        raise GMError("Закритий ключ пошкоджено: y не є квадратичним нелишком за модулем p і q")


def random_unit(n: int) -> int:
    while True:
        x = 1 + secrets.randbelow(n - 1)
        if math.gcd(x, n) == 1:
            return x


def encrypt_bit(key: GMPublicKey, bit: int, x: int | None = None) -> int:
    if bit not in (0, 1):
        raise GMError("Біт має бути 0 або 1")
    if x is None:
        x = random_unit(key.n)
    elif not 0 < x < key.n or math.gcd(x, key.n) != 1:
        raise GMError("x має бути оборотним елементом Z*_n")
    c = x * x % key.n
    return c * key.y % key.n if bit else c


def decrypt_bit(key: GMPrivateKey, c: int) -> int:
    if not 0 < c < key.n:
        raise DecryptionError()
    lp = jacobi(c, key.p)
    if lp == 0 or lp != jacobi(c, key.q):
        raise DecryptionError()
    return 0 if lp == 1 else 1


def _bits(data: bytes):
    for byte in data:
        for shift in range(7, -1, -1):
            yield (byte >> shift) & 1


def ciphertext_length(key: GMPublicKey | GMPrivateKey, message_length: int) -> int:
    return message_length * 8 * key.size_bytes


def encrypt(key: GMPublicKey, message: bytes) -> bytes:
    k = key.size_bytes
    return b"".join(encrypt_bit(key, b).to_bytes(k, "big") for b in _bits(message))


def decrypt(key: GMPrivateKey, ciphertext: bytes) -> bytes:
    k = key.size_bytes
    if not ciphertext or len(ciphertext) % (8 * k):
        raise DecryptionError()
    out = bytearray()
    acc = 0
    for i in range(0, len(ciphertext), k):
        acc = (acc << 1) | decrypt_bit(key, int.from_bytes(ciphertext[i:i + k], "big"))
        if (i // k) % 8 == 7:
            out.append(acc)
            acc = 0
    return bytes(out)
