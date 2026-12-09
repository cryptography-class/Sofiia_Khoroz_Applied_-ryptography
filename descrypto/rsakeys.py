"""Експорт/імпорт ключів RSA у стандартних форматах.

* Відкритий ключ — SubjectPublicKeyInfo (RFC 5280) у DER або PEM «PUBLIC KEY».
* Закритий ключ — PKCS#8 PrivateKeyInfo (RFC 5208) у PEM «PRIVATE KEY» або
  EncryptedPrivateKeyInfo «ENCRYPTED PRIVATE KEY» (PBES2, RFC 8018):
  PBKDF2-HMAC-SHA256 + AES-256-CBC (власний AES і CBC з Лаб1).
* Ідентифікатор/відбиток ключа — SHA-256 від DER SubjectPublicKeyInfo.
"""
from __future__ import annotations

import base64
import hashlib
import os
import re

from . import aes, asn1
from .modes import decrypt as cbc_decrypt
from .modes import encrypt as cbc_encrypt
from .padding import PaddingError
from .rsa import DEFAULT_BITS, DEFAULT_E, RSAError, RSAPrivateKey, RSAPublicKey, check_private_consistency

OID_RSA = "1.2.840.113549.1.1.1"
OID_PBES2 = "1.2.840.113549.1.5.13"
OID_PBKDF2 = "1.2.840.113549.1.5.12"
OID_HMAC = {
    "1.2.840.113549.2.7": "sha1",
    "1.2.840.113549.2.9": "sha256",
    "1.2.840.113549.2.10": "sha384",
    "1.2.840.113549.2.11": "sha512",
}
OID_AES_CBC = {
    "2.16.840.1.101.3.4.1.2": 16,
    "2.16.840.1.101.3.4.1.22": 24,
    "2.16.840.1.101.3.4.1.42": 32,
}
DEFAULT_ITERATIONS = 600_000
MIN_ITERATIONS = 1_000
MAX_ITERATIONS = 10_000_000
MAX_KEY_FILE = 64 * 1024


class KeyFormatError(ValueError):
    pass


# ---------- профіль ----------

def check_public_profile(key: RSAPublicKey, bits: int = DEFAULT_BITS) -> RSAPublicKey:
    """Ключ має відповідати профілю RSA-OAEP-3072: модуль рівно bits біт, e = 65537."""
    if key.n.bit_length() != bits:
        raise KeyFormatError(f"Модуль ключа має {key.n.bit_length()} біт, а профіль вимагає рівно {bits}")
    if key.n % 2 == 0:
        raise KeyFormatError("Некоректний модуль RSA (парний)")
    if key.e != DEFAULT_E:
        raise KeyFormatError(f"Публічна експонента {key.e} не відповідає профілю (потрібно 65537)")
    return key


# ---------- DER ----------

def _algorithm_id() -> bytes:
    return asn1.sequence(asn1.oid(OID_RSA), asn1.null())


def _check_algorithm_id(content: bytes) -> None:
    items = asn1.parse_sequence(content)
    if not items or asn1.decode_oid(asn1.expect(items[0], asn1.OID, "algorithm")) != OID_RSA:
        raise KeyFormatError("Ключ не є ключем RSA (rsaEncryption)")
    if len(items) != 2 or items[1] != (asn1.NULL, b""):
        raise KeyFormatError("Параметри алгоритму rsaEncryption мають бути NULL")


def public_to_der(key: RSAPublicKey) -> bytes:
    rsa_pub = asn1.sequence(asn1.integer(key.n), asn1.integer(key.e))
    return asn1.sequence(_algorithm_id(), asn1.bit_string(rsa_pub))


def public_from_der(der: bytes) -> RSAPublicKey:
    try:
        items = asn1.parse_sequence(asn1.parse_single(der, asn1.SEQUENCE))
        if len(items) != 2:
            raise KeyFormatError("SubjectPublicKeyInfo має містити 2 поля")
        _check_algorithm_id(asn1.expect(items[0], asn1.SEQUENCE, "algorithm"))
        rsa_pub = asn1.decode_bit_string(asn1.expect(items[1], asn1.BIT_STRING, "subjectPublicKey"))
        fields = asn1.parse_sequence(asn1.parse_single(rsa_pub, asn1.SEQUENCE))
        if len(fields) != 2:
            raise KeyFormatError("RSAPublicKey має містити n і e")
        n, e = (asn1.decode_integer(asn1.expect(f, asn1.INTEGER, "n/e")) for f in fields)
    except asn1.DERError as exc:
        raise KeyFormatError(f"Некоректний відкритий ключ DER: {exc}") from exc
    return RSAPublicKey(n, e)


def _rsa_private_der(key: RSAPrivateKey) -> bytes:
    return asn1.sequence(*(asn1.integer(v) for v in (
        0, key.n, key.e, key.d, key.p, key.q, key.dp, key.dq, key.qinv)))


def private_to_der(key: RSAPrivateKey) -> bytes:
    """PKCS#8 PrivateKeyInfo (незашифрований)."""
    return asn1.sequence(asn1.integer(0), _algorithm_id(), asn1.octet_string(_rsa_private_der(key)))


def private_from_der(der: bytes) -> RSAPrivateKey:
    try:
        items = asn1.parse_sequence(asn1.parse_single(der, asn1.SEQUENCE))
        if len(items) < 3 or asn1.decode_integer(asn1.expect(items[0], asn1.INTEGER, "version")) != 0:
            raise KeyFormatError("Непідтримувана версія PKCS#8")
        _check_algorithm_id(asn1.expect(items[1], asn1.SEQUENCE, "algorithm"))
        inner = asn1.expect(items[2], asn1.OCTET_STRING, "privateKey")
        fields = asn1.parse_sequence(asn1.parse_single(inner, asn1.SEQUENCE))
        if len(fields) != 9:
            raise KeyFormatError("RSAPrivateKey має містити 9 полів (дво-простий ключ)")
        values = [asn1.decode_integer(asn1.expect(f, asn1.INTEGER, "RSAPrivateKey")) for f in fields]
    except asn1.DERError as exc:
        raise KeyFormatError(f"Некоректний закритий ключ DER: {exc}") from exc
    if values[0] != 0:
        raise KeyFormatError("Непідтримувана версія RSAPrivateKey")
    key = RSAPrivateKey(*values[1:])
    try:
        check_private_consistency(key)
    except RSAError as exc:
        raise KeyFormatError(str(exc)) from exc
    return key


# ---------- PBES2 ----------

def _pbes2_encrypt(plain: bytes, password: str, iterations: int) -> bytes:
    salt = os.urandom(16)
    iv = os.urandom(16)
    kek = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, 32)
    cipher = aes.AES(kek)
    try:
        _, body = cbc_encrypt(cipher, plain, "cbc", 16, "pkcs7", iv)
    finally:
        cipher.wipe()
    kdf = asn1.sequence(
        asn1.oid(OID_PBKDF2),
        asn1.sequence(
            asn1.octet_string(salt),
            asn1.integer(iterations),
            asn1.integer(32),
            asn1.sequence(asn1.oid("1.2.840.113549.2.9"), asn1.null()),
        ),
    )
    enc_scheme = asn1.sequence(asn1.oid("2.16.840.1.101.3.4.1.42"), asn1.octet_string(iv))
    algorithm = asn1.sequence(asn1.oid(OID_PBES2), asn1.sequence(kdf, enc_scheme))
    return asn1.sequence(algorithm, asn1.octet_string(body))


def _pbes2_decrypt(der: bytes, password: str) -> bytes:
    try:
        top = asn1.parse_sequence(asn1.parse_single(der, asn1.SEQUENCE))
        if len(top) != 2:
            raise KeyFormatError("EncryptedPrivateKeyInfo має містити 2 поля")
        alg = asn1.parse_sequence(asn1.expect(top[0], asn1.SEQUENCE, "encryptionAlgorithm"))
        if len(alg) != 2 or asn1.decode_oid(asn1.expect(alg[0], asn1.OID, "alg")) != OID_PBES2:
            raise KeyFormatError("Підтримується лише схема PBES2")
        kdf, enc = asn1.parse_sequence(asn1.expect(alg[1], asn1.SEQUENCE, "PBES2-params"))
        kdf_items = asn1.parse_sequence(asn1.expect(kdf, asn1.SEQUENCE, "kdf"))
        if asn1.decode_oid(asn1.expect(kdf_items[0], asn1.OID, "kdf")) != OID_PBKDF2:
            raise KeyFormatError("Підтримується лише KDF PBKDF2")
        params = asn1.parse_sequence(asn1.expect(kdf_items[1], asn1.SEQUENCE, "PBKDF2-params"))
        salt = asn1.expect(params[0], asn1.OCTET_STRING, "salt")
        iterations = asn1.decode_integer(asn1.expect(params[1], asn1.INTEGER, "iterations"))
        rest = params[2:]
        key_len = None
        if rest and rest[0][0] == asn1.INTEGER:
            key_len = asn1.decode_integer(rest[0][1])
            rest = rest[1:]
        prf = "sha1"
        if rest:
            prf_items = asn1.parse_sequence(asn1.expect(rest[0], asn1.SEQUENCE, "prf"))
            prf_oid = asn1.decode_oid(asn1.expect(prf_items[0], asn1.OID, "prf"))
            if prf_oid not in OID_HMAC:
                raise KeyFormatError(f"Непідтримувана PRF PBKDF2: {prf_oid}")
            prf = OID_HMAC[prf_oid]
        enc_items = asn1.parse_sequence(asn1.expect(enc, asn1.SEQUENCE, "encryptionScheme"))
        enc_oid = asn1.decode_oid(asn1.expect(enc_items[0], asn1.OID, "cipher"))
        if enc_oid not in OID_AES_CBC:
            raise KeyFormatError(f"Непідтримуваний шифр PBES2: {enc_oid} (потрібен AES-CBC)")
        iv = asn1.expect(enc_items[1], asn1.OCTET_STRING, "iv")
        body = asn1.expect(top[1], asn1.OCTET_STRING, "encryptedData")
    except (asn1.DERError, ValueError, IndexError) as exc:
        if isinstance(exc, KeyFormatError):
            raise
        raise KeyFormatError(f"Некоректний зашифрований ключ: {exc}") from exc
    size = OID_AES_CBC[enc_oid]
    if key_len not in (None, size):
        raise KeyFormatError("Довжина ключа PBKDF2 не відповідає шифру")
    if not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
        raise KeyFormatError(f"Неприпустима кількість ітерацій PBKDF2: {iterations}")
    if len(iv) != 16 or not body or len(body) % 16:
        raise KeyFormatError("Некоректний IV або довжина зашифрованого ключа")
    kek = hashlib.pbkdf2_hmac(prf, password.encode("utf-8"), salt, iterations, size)
    cipher = aes.AES(kek)
    try:
        return cbc_decrypt(cipher, body, "cbc", 16, "pkcs7", iv)
    except PaddingError as exc:
        raise KeyFormatError("Неправильний пароль або пошкоджений закритий ключ") from exc
    finally:
        cipher.wipe()


# ---------- PEM ----------

_PEM_RE = re.compile(rb"-----BEGIN ([A-Z ]+)-----\s*(.*?)\s*-----END \1-----", re.S)


def pem_encode(der: bytes, label: str) -> bytes:
    b64 = base64.b64encode(der)
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return (f"-----BEGIN {label}-----\n".encode() + b"\n".join(lines)
            + f"\n-----END {label}-----\n".encode())


def pem_decode(data: bytes) -> tuple[str, bytes]:
    match = _PEM_RE.search(data)
    if not match:
        raise KeyFormatError("Файл не містить PEM-блока")
    try:
        der = base64.b64decode(b"".join(match.group(2).split()), validate=True)
    except ValueError as exc:
        raise KeyFormatError("Некоректний base64 у PEM") from exc
    return match.group(1).decode(), der


# ---------- публічний API ----------

def key_id(key: RSAPublicKey) -> bytes:
    """Ідентифікатор адресата: SHA-256 від DER SubjectPublicKeyInfo (32 байти)."""
    return hashlib.sha256(public_to_der(key)).digest()


def format_fingerprint(digest: bytes) -> str:
    h = digest.hex().upper()
    return " ".join(h[i:i + 4] for i in range(0, len(h), 4))


def export_public(key: RSAPublicKey, fmt: str = "pem") -> bytes:
    der = public_to_der(key)
    if fmt == "der":
        return der
    if fmt == "pem":
        return pem_encode(der, "PUBLIC KEY")
    raise KeyFormatError(f"Невідомий формат {fmt!r} (pem|der)")


def import_public(data: bytes, bits: int | None = DEFAULT_BITS) -> RSAPublicKey:
    if data.lstrip().startswith(b"-----BEGIN"):
        label, der = pem_decode(data)
        if label == "PRIVATE KEY" or label.endswith("PRIVATE KEY"):
            raise KeyFormatError("Очікувався відкритий ключ, а отримано закритий")
        if label != "PUBLIC KEY":
            raise KeyFormatError(f"Непідтримуваний тип PEM: {label!r} (потрібно PUBLIC KEY)")
    else:
        der = data
    key = public_from_der(der)
    return check_public_profile(key, bits) if bits else key


def export_private(key: RSAPrivateKey, password: str | None = None,
                   iterations: int = DEFAULT_ITERATIONS) -> bytes:
    der = private_to_der(key)
    if password is None:
        return pem_encode(der, "PRIVATE KEY")
    if not password:
        raise KeyFormatError("Порожній пароль не допускається")
    return pem_encode(_pbes2_encrypt(der, password, iterations), "ENCRYPTED PRIVATE KEY")


def is_encrypted_private(data: bytes) -> bool:
    return b"-----BEGIN ENCRYPTED PRIVATE KEY-----" in data


def import_private(data: bytes, password: str | None = None, bits: int | None = DEFAULT_BITS) -> RSAPrivateKey:
    if data.lstrip().startswith(b"-----BEGIN"):
        label, der = pem_decode(data)
    else:
        label, der = "PRIVATE KEY", data
    if label == "ENCRYPTED PRIVATE KEY":
        if not password:
            raise KeyFormatError("Закритий ключ захищено паролем: вкажіть пароль")
        der = _pbes2_decrypt(der, password)
    elif label != "PRIVATE KEY":
        raise KeyFormatError(f"Непідтримуваний тип PEM: {label!r} (потрібно PRIVATE KEY)")
    key = private_from_der(der)
    if bits:
        check_public_profile(key.public, bits)
    return key


def _read_limited(path: str) -> bytes:
    if os.path.getsize(path) > MAX_KEY_FILE:
        raise KeyFormatError(f"Файл ключа завеликий: {path}")
    with open(path, "rb") as fh:
        return fh.read()


def save_public(key: RSAPublicKey, path: str, fmt: str | None = None) -> None:
    fmt = fmt or ("der" if path.lower().endswith(".der") else "pem")
    with open(path, "wb") as fh:
        fh.write(export_public(key, fmt))


def load_public(path: str, bits: int | None = DEFAULT_BITS) -> RSAPublicKey:
    return import_public(_read_limited(path), bits)


def save_private(key: RSAPrivateKey, path: str, password: str | None,
                 iterations: int = DEFAULT_ITERATIONS) -> None:
    data = export_private(key, password, iterations)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def load_private(path: str, password: str | None = None, bits: int | None = DEFAULT_BITS) -> RSAPrivateKey:
    return import_private(_read_limited(path), password, bits)
