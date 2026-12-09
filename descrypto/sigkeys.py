"""Ключі цифрового підпису (Лаб3).

Профіль 1 — Ed25519 (RFC 8032), підпис 64 байти. Обов'язковий.
Профіль 2 — RSA-PSS: RSA-3072, SHA-256, MGF1-SHA-256, salt 32 байти; підпис 384 байти.

Математичне ядро підпису, SHA-256 і формати ключів узято з PyCryptodome
(дозволено умовою). Ключі підпису окремі від ключів захисту FEK з Лаб2.
* відкритий ключ — SubjectPublicKeyInfo (DER або PEM «PUBLIC KEY»);
* закритий — PKCS#8 PEM, зашифрований паролем (PBKDF2-HMAC-SHA512 + AES-256-CBC);
* sender_key_id = SHA-256(DER SubjectPublicKeyInfo).
"""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC
from Crypto.PublicKey import RSA as _RSA
from Crypto.Signature import eddsa, pss

PROFILE_ED25519 = 1
PROFILE_RSA_PSS = 2
PROFILES = {
    PROFILE_ED25519: {"name": "Ed25519", "sig_len": 64},
    PROFILE_RSA_PSS: {"name": "RSA-PSS-3072/SHA-256/MGF1-SHA-256/salt32", "sig_len": 384},
}
PROFILE_NAMES = {"ed25519": PROFILE_ED25519, "rsa-pss": PROFILE_RSA_PSS}
RSA_BITS = 3072
PSS_SALT = 32
PKCS8_PROTECTION = "PBKDF2WithHMAC-SHA512AndAES256-CBC"
PKCS8_ITERATIONS = 600_000
MAX_KEY_FILE = 64 * 1024


class SigKeyError(ValueError):
    pass


def _profile_of(key) -> int:
    if isinstance(key, ECC.EccKey):
        if key.curve.lower() not in ("ed25519",):
            raise SigKeyError(f"Крива {key.curve} не підтримується (потрібна Ed25519)")
        return PROFILE_ED25519
    if isinstance(key, _RSA.RsaKey):
        if key.size_in_bits() != RSA_BITS:
            raise SigKeyError(f"RSA-PSS вимагає модуль {RSA_BITS} біт, а не {key.size_in_bits()}")
        if key.e != 65537:
            raise SigKeyError("RSA-PSS вимагає e = 65537")
        return PROFILE_RSA_PSS
    raise SigKeyError("Непідтримуваний тип ключа підпису")


@dataclass(frozen=True)
class VerifyKey:
    """Відкритий ключ підпису разом із профілем і ідентифікатором."""
    profile: int
    spki_der: bytes
    _key: object

    @property
    def key_id(self) -> bytes:
        return hashlib.sha256(self.spki_der).digest()

    @property
    def fingerprint(self) -> str:
        return format_fingerprint(self.key_id)

    def pem(self) -> bytes:
        return self._key.export_key(format="PEM").encode() if isinstance(self._key, ECC.EccKey) \
            else self._key.export_key(format="PEM")

    def verify(self, message: bytes, signature: bytes) -> bool:
        if len(signature) != PROFILES[self.profile]["sig_len"]:
            return False
        try:
            if self.profile == PROFILE_ED25519:
                eddsa.new(self._key, "rfc8032").verify(message, signature)
            else:
                pss.new(self._key, salt_bytes=PSS_SALT).verify(SHA256.new(message), signature)
            return True
        except ValueError:
            return False


@dataclass(frozen=True, repr=False)
class SigningKey:
    profile: int
    _key: object

    def __repr__(self) -> str:
        return f"SigningKey(profile={PROFILES[self.profile]['name']})"

    @property
    def public(self) -> VerifyKey:
        pub = self._key.public_key()
        return VerifyKey(self.profile, pub.export_key(format="DER"), pub)

    def sign(self, message: bytes) -> bytes:
        if self.profile == PROFILE_ED25519:
            return eddsa.new(self._key, "rfc8032").sign(message)
        return pss.new(self._key, salt_bytes=PSS_SALT).sign(SHA256.new(message))

    def export_private(self, password: str, iterations: int = PKCS8_ITERATIONS) -> bytes:
        if not password:
            raise SigKeyError("Закритий ключ підпису зберігається лише під паролем")
        params = {"iteration_count": iterations}
        if self.profile == PROFILE_ED25519:
            return self._key.export_key(format="PEM", passphrase=password, protection=PKCS8_PROTECTION,
                                        prot_params=params).encode()
        return self._key.export_key(format="PEM", pkcs=8, passphrase=password,
                                    protection=PKCS8_PROTECTION, prot_params=params)


def format_fingerprint(digest: bytes) -> str:
    h = digest.hex().upper()
    return " ".join(h[i:i + 4] for i in range(0, len(h), 4))


def parse_fingerprint(text: str) -> bytes:
    cleaned = "".join(text.split()).replace(":", "")
    try:
        value = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise SigKeyError("Відбиток має бути 64 hex-символи (SHA-256)") from exc
    if len(value) != 32:
        raise SigKeyError("Відбиток має бути 32 байти (64 hex-символи)")
    return value


def generate(profile: int = PROFILE_ED25519) -> SigningKey:
    if profile == PROFILE_ED25519:
        return SigningKey(profile, ECC.generate(curve="ed25519"))
    if profile == PROFILE_RSA_PSS:
        return SigningKey(profile, _RSA.generate(RSA_BITS))
    raise SigKeyError(f"Невідомий профіль підпису {profile}")


def from_ed25519_seed(seed: bytes) -> SigningKey:
    """Для тестових векторів RFC 8032: закритий ключ = 32-байтовий seed."""
    return SigningKey(PROFILE_ED25519, eddsa.import_private_key(seed))


def import_public(data: bytes) -> VerifyKey:
    text = data.lstrip()
    if b"PRIVATE KEY" in text[:64]:
        raise SigKeyError("Очікувався відкритий ключ підпису, а отримано закритий")
    key = None
    for loader in (ECC.import_key, _RSA.import_key):
        try:
            key = loader(data)
            break
        except (ValueError, IndexError, TypeError):
            continue
    if key is None:
        raise SigKeyError("Не вдалося прочитати відкритий ключ підпису (SPKI DER/PEM)")
    if key.has_private():
        raise SigKeyError("Очікувався відкритий ключ підпису, а отримано закритий")
    profile = _profile_of(key)
    return VerifyKey(profile, key.export_key(format="DER"), key)


def import_private(data: bytes, password: str) -> SigningKey:
    if b"ENCRYPTED PRIVATE KEY" not in data:
        raise SigKeyError("Закритий ключ підпису має бути зашифрованим PKCS#8 (ENCRYPTED PRIVATE KEY)")
    if not password:
        raise SigKeyError("Вкажіть пароль до закритого ключа підпису")
    errors = []
    for loader in (ECC.import_key, _RSA.import_key):
        try:
            key = loader(data, passphrase=password)
            break
        except (ValueError, IndexError, TypeError) as exc:
            errors.append(exc)
    else:
        raise SigKeyError("Неправильний пароль або пошкоджений закритий ключ підпису")
    if not key.has_private():
        raise SigKeyError("Файл не містить закритого ключа")
    return SigningKey(_profile_of(key), key)


def _read(path: str) -> bytes:
    if os.path.getsize(path) > MAX_KEY_FILE:
        raise SigKeyError(f"Файл ключа завеликий: {path}")
    with open(path, "rb") as fh:
        return fh.read()


def load_public(path: str) -> VerifyKey:
    return import_public(_read(path))


def load_private(path: str, password: str) -> SigningKey:
    return import_private(_read(path), password)


def save_public(key: VerifyKey, path: str) -> None:
    data = key.spki_der if path.lower().endswith(".der") else key.pem()
    with open(path, "wb") as fh:
        fh.write(data)


def save_private(key: SigningKey, path: str, password: str, iterations: int = PKCS8_ITERATIONS) -> None:
    data = key.export_private(password, iterations)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
