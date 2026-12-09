"""Власна реалізація RSA та RSAES-OAEP (RFC 8017) з SHA-256 і MGF1-SHA-256.

Із бібліотек використано лише цілі числа Python (довга арифметика), hashlib
(SHA-256) та secrets/os.urandom (CSPRNG). Генерація простих чисел, тест
Міллера–Рабіна, CRT, MGF1, кодування/декодування OAEP — власні.
"""
from __future__ import annotations

import hashlib
import hmac
import math
import secrets
from dataclasses import dataclass

DEFAULT_BITS = 3072
DEFAULT_E = 65537
HASH_NAME = "sha256"
HLEN = 32
MR_ROUNDS = 40


class RSAError(ValueError):
    pass


class DecryptionError(RSAError):
    """Єдина помилка дешифрування OAEP — без уточнення причини (RFC 8017, 7.1.2)."""

    def __init__(self, message: str = "Помилка дешифрування OAEP: неправильний ключ, мітка або пошкоджений wrapped_fek"):
        super().__init__(message)


def _small_primes(limit: int = 2000) -> tuple[int, ...]:
    sieve = bytearray([1]) * limit
    sieve[0:2] = b"\0\0"
    for i in range(2, int(limit ** 0.5) + 1):
        if sieve[i]:
            sieve[i * i::i] = bytes(len(sieve[i * i::i]))
    return tuple(i for i, v in enumerate(sieve) if v)


SMALL_PRIMES = _small_primes()


def is_probable_prime(n: int, rounds: int = MR_ROUNDS) -> bool:
    """Пробне ділення на малі прості + тест Міллера–Рабіна з випадковими основами."""
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int, e: int = DEFAULT_E) -> int:
    """Випадкове просте довжиною рівно bits біт; два старші біти = 1, щоб p·q мав 2·bits біт."""
    if bits < 16:
        raise RSAError("Замалий розмір простого числа")
    while True:
        candidate = secrets.randbits(bits) | (0b11 << (bits - 2)) | 1
        if math.gcd(candidate - 1, e) != 1:
            continue
        if is_probable_prime(candidate):
            return candidate


@dataclass(frozen=True)
class RSAPublicKey:
    n: int
    e: int

    @property
    def bits(self) -> int:
        return self.n.bit_length()

    @property
    def size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8


@dataclass(frozen=True, repr=False)
class RSAPrivateKey:
    n: int
    e: int
    d: int
    p: int
    q: int
    dp: int
    dq: int
    qinv: int

    def __repr__(self) -> str:  # секрети не потрапляють у журнали
        return f"RSAPrivateKey(bits={self.n.bit_length()}, e={self.e})"

    @property
    def public(self) -> RSAPublicKey:
        return RSAPublicKey(self.n, self.e)

    @property
    def bits(self) -> int:
        return self.n.bit_length()

    @property
    def size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8


def private_from_primes(p: int, q: int, e: int = DEFAULT_E) -> RSAPrivateKey:
    if p == q:
        raise RSAError("p і q мають бути різними")
    if p < q:
        p, q = q, p
    lam = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)
    if math.gcd(e, lam) != 1:
        raise RSAError("e не взаємно просте з λ(n)")
    d = pow(e, -1, lam)
    return RSAPrivateKey(p * q, e, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p))


def generate_keypair(bits: int = DEFAULT_BITS, e: int = DEFAULT_E) -> RSAPrivateKey:
    """Генерує ключ із модулем рівно bits біт (FIPS 186-5: |p−q| > 2^(bits/2−100), d > 2^(bits/2))."""
    if bits % 2 or bits < 512:
        raise RSAError("Розмір модуля має бути парним і не меншим за 512 біт")
    if e < 3 or e % 2 == 0:
        raise RSAError("Публічна експонента має бути непарною і ≥ 3")
    half = bits // 2
    while True:
        p = generate_prime(half, e)
        q = generate_prime(half, e)
        if abs(p - q) <= 1 << (half - 100):
            continue
        key = private_from_primes(p, q, e)
        if key.n.bit_length() == bits and key.d > 1 << half:
            return key


def check_private_consistency(key: RSAPrivateKey, prime_rounds: int = 8) -> None:
    """Перевіряє, що всі компоненти закритого ключа узгоджені між собою."""
    p, q = key.p, key.q
    if p * q != key.n:
        raise RSAError("Закритий ключ пошкоджено: p·q ≠ n")
    lam = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)
    if (key.d * key.e) % lam != 1:
        raise RSAError("Закритий ключ пошкоджено: d·e ≢ 1 (mod λ(n))")
    if key.dp != key.d % (p - 1) or key.dq != key.d % (q - 1) or (key.qinv * q) % p != 1:
        raise RSAError("Закритий ключ пошкоджено: невірні параметри CRT")
    if not (is_probable_prime(p, prime_rounds) and is_probable_prime(q, prime_rounds)):
        raise RSAError("Закритий ключ пошкоджено: p або q не прості")


def i2osp(x: int, length: int) -> bytes:
    """Ціле → рядок октетів фіксованої довжини (зберігає початкові нульові байти)."""
    if x < 0 or x >= 1 << (8 * length):
        raise RSAError("Ціле завелике для заданої довжини")
    return x.to_bytes(length, "big")


def os2ip(data: bytes) -> int:
    return int.from_bytes(data, "big")


def rsaep(key: RSAPublicKey, m: int) -> int:
    if not 0 <= m < key.n:
        raise RSAError("Представник повідомлення поза діапазоном [0, n)")
    return pow(m, key.e, key.n)


def rsadp(key: RSAPrivateKey, c: int) -> int:
    """Дешифрування через CRT з маскуванням (blinding) і перевіркою результату."""
    if not 0 <= c < key.n:
        raise RSAError("Представник шифротексту поза діапазоном [0, n)")
    n = key.n
    while True:
        r = 2 + secrets.randbelow(n - 3)
        if math.gcd(r, n) == 1:
            break
    blinded = (c * pow(r, key.e, n)) % n
    m1 = pow(blinded, key.dp, key.p)
    m2 = pow(blinded, key.dq, key.q)
    h = (key.qinv * (m1 - m2)) % key.p
    m = ((m2 + h * key.q) * pow(r, -1, n)) % n
    if pow(m, key.e, n) != c:  # захист від збоїв обчислення CRT
        raise RSAError("Внутрішня помилка RSA: результат CRT не пройшов перевірку")
    return m


def _hash(data: bytes) -> bytes:
    return hashlib.new(HASH_NAME, data).digest()


def mgf1(seed: bytes, length: int) -> bytes:
    if length > (1 << 32) * HLEN:
        raise RSAError("Маска MGF1 задовга")
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += _hash(seed + counter.to_bytes(4, "big"))
        counter += 1
    return bytes(out[:length])


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def max_message_length(key: RSAPublicKey | RSAPrivateKey) -> int:
    return key.size_bytes - 2 * HLEN - 2


def oaep_encrypt(key: RSAPublicKey, message: bytes, label: bytes = b"", seed: bytes | None = None) -> bytes:
    """RSAES-OAEP-ENCRYPT. seed передається лише в тестах для відтворюваності."""
    k = key.size_bytes
    if len(message) > max_message_length(key):
        raise RSAError(f"Повідомлення задовге для OAEP: {len(message)} > {max_message_length(key)} байтів")
    l_hash = _hash(label)
    ps = bytes(k - len(message) - 2 * HLEN - 2)
    db = l_hash + ps + b"\x01" + message
    if seed is None:
        seed = secrets.token_bytes(HLEN)
    if len(seed) != HLEN:
        raise RSAError("Seed OAEP має бути hLen байтів")
    masked_db = _xor(db, mgf1(seed, k - HLEN - 1))
    masked_seed = _xor(seed, mgf1(masked_db, HLEN))
    em = b"\x00" + masked_seed + masked_db
    return i2osp(rsaep(key, os2ip(em)), k)


def oaep_decrypt(key: RSAPrivateKey, ciphertext: bytes, label: bytes = b"") -> bytes:
    """RSAES-OAEP-DECRYPT. Усі помилки декодування зводяться до однієї DecryptionError."""
    k = key.size_bytes
    if len(ciphertext) != k or k < 2 * HLEN + 2:
        raise DecryptionError()
    c = os2ip(ciphertext)
    if c >= key.n:
        raise DecryptionError()
    em = i2osp(rsadp(key, c), k)
    y, masked_seed, masked_db = em[0], em[1:HLEN + 1], em[HLEN + 1:]
    seed = _xor(masked_seed, mgf1(masked_db, HLEN))
    db = _xor(masked_db, mgf1(seed, k - HLEN - 1))
    l_hash_ok = hmac.compare_digest(db[:HLEN], _hash(label))
    # Пошук роздільника 0x01 без раннього виходу: прохід по всьому PS.
    index = 0
    looking = 1
    bad_ps = 0
    for i in range(HLEN, len(db)):
        b = db[i]
        is_one = int(b == 1)
        is_zero = int(b == 0)
        found = looking & is_one
        index = index | (i * found)
        bad_ps |= looking & (1 - is_one) & (1 - is_zero)
        looking &= 1 - is_one
    if y != 0 or not l_hash_ok or looking or bad_ps:
        raise DecryptionError()
    return db[index + 1:]
