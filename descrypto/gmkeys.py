"""Експорт/імпорт ключів Goldwasser–Micali.

Для GM немає стандартного OID і формату, тому формат власний, на DER:

    GMPublicKey  ::= SEQUENCE { modulus INTEGER, pseudosquare INTEGER }        PEM «GM PUBLIC KEY»
    GMPrivateKey ::= SEQUENCE { version INTEGER (0), modulus INTEGER,
                                pseudosquare INTEGER, prime1 INTEGER, prime2 INTEGER }  PEM «GM PRIVATE KEY»

Закритий ключ під паролем — EncryptedPrivateKeyInfo (PBES2: PBKDF2-HMAC-SHA256 +
AES-256-CBC), усередині якого DER GMPrivateKey; PEM «ENCRYPTED GM PRIVATE KEY».
Ідентифікатор/відбиток — SHA-256 від DER GMPublicKey.
"""
from __future__ import annotations

import hashlib
import os

from . import asn1
from .gm import DEFAULT_BITS, GMError, GMPrivateKey, GMPublicKey, check_private_consistency, check_public
from .rsakeys import (DEFAULT_ITERATIONS, KeyFormatError, _pbes2_decrypt, _pbes2_encrypt, _read_limited,
                      pem_decode, pem_encode)

PUBLIC_LABEL = "GM PUBLIC KEY"
PRIVATE_LABEL = "GM PRIVATE KEY"
ENCRYPTED_LABEL = "ENCRYPTED GM PRIVATE KEY"


def check_public_profile(key: GMPublicKey, bits: int = DEFAULT_BITS) -> GMPublicKey:
    if key.n.bit_length() != bits:
        raise KeyFormatError(f"Модуль ключа GM має {key.n.bit_length()} біт, а профіль вимагає рівно {bits}")
    try:
        check_public(key)
    except GMError as exc:
        raise KeyFormatError(f"Некоректний відкритий ключ GM: {exc}") from exc
    if key.n % 4 != 1:
        raise KeyFormatError("Модуль GM профілю має бути добутком простих Блюма (n ≡ 1 mod 4)")
    return key


def public_to_der(key: GMPublicKey) -> bytes:
    return asn1.sequence(asn1.integer(key.n), asn1.integer(key.y))


def public_from_der(der: bytes) -> GMPublicKey:
    try:
        fields = asn1.parse_sequence(asn1.parse_single(der, asn1.SEQUENCE))
        if len(fields) != 2:
            raise KeyFormatError("GMPublicKey має містити n і y")
        n, y = (asn1.decode_integer(asn1.expect(f, asn1.INTEGER, "n/y")) for f in fields)
    except asn1.DERError as exc:
        raise KeyFormatError(f"Некоректний відкритий ключ GM DER: {exc}") from exc
    return GMPublicKey(n, y)


def private_to_der(key: GMPrivateKey) -> bytes:
    return asn1.sequence(*(asn1.integer(v) for v in (0, key.n, key.y, key.p, key.q)))


def private_from_der(der: bytes) -> GMPrivateKey:
    try:
        fields = asn1.parse_sequence(asn1.parse_single(der, asn1.SEQUENCE))
        if len(fields) != 5:
            raise KeyFormatError("GMPrivateKey має містити 5 полів")
        values = [asn1.decode_integer(asn1.expect(f, asn1.INTEGER, "GMPrivateKey")) for f in fields]
    except asn1.DERError as exc:
        raise KeyFormatError(f"Некоректний закритий ключ GM DER: {exc}") from exc
    if values[0] != 0:
        raise KeyFormatError("Непідтримувана версія GMPrivateKey")
    key = GMPrivateKey(*values[1:])
    try:
        check_public(key.public)
        check_private_consistency(key)
    except GMError as exc:
        raise KeyFormatError(str(exc)) from exc
    return key


def key_id(key: GMPublicKey) -> bytes:
    return hashlib.sha256(public_to_der(key)).digest()


def export_public(key: GMPublicKey, fmt: str = "pem") -> bytes:
    der = public_to_der(key)
    if fmt == "der":
        return der
    if fmt == "pem":
        return pem_encode(der, PUBLIC_LABEL)
    raise KeyFormatError(f"Невідомий формат {fmt!r} (pem|der)")


def import_public(data: bytes, bits: int | None = DEFAULT_BITS) -> GMPublicKey:
    if data.lstrip().startswith(b"-----BEGIN"):
        label, der = pem_decode(data)
        if label.endswith("PRIVATE KEY"):
            raise KeyFormatError("Очікувався відкритий ключ, а отримано закритий")
        if label != PUBLIC_LABEL:
            raise KeyFormatError(f"Непідтримуваний тип PEM: {label!r} (потрібно {PUBLIC_LABEL})")
    else:
        der = data
    key = public_from_der(der)
    if bits:
        return check_public_profile(key, bits)
    try:
        check_public(key)
    except GMError as exc:
        raise KeyFormatError(f"Некоректний відкритий ключ GM: {exc}") from exc
    return key


def export_private(key: GMPrivateKey, password: str | None = None,
                   iterations: int = DEFAULT_ITERATIONS) -> bytes:
    der = private_to_der(key)
    if password is None:
        return pem_encode(der, PRIVATE_LABEL)
    if not password:
        raise KeyFormatError("Порожній пароль не допускається")
    return pem_encode(_pbes2_encrypt(der, password, iterations), ENCRYPTED_LABEL)


def is_encrypted_private(data: bytes) -> bool:
    return f"-----BEGIN {ENCRYPTED_LABEL}-----".encode() in data


def import_private(data: bytes, password: str | None = None, bits: int | None = DEFAULT_BITS) -> GMPrivateKey:
    if data.lstrip().startswith(b"-----BEGIN"):
        label, der = pem_decode(data)
    else:
        label, der = PRIVATE_LABEL, data
    if label == ENCRYPTED_LABEL:
        if not password:
            raise KeyFormatError("Закритий ключ захищено паролем: вкажіть пароль")
        der = _pbes2_decrypt(der, password)
    elif label != PRIVATE_LABEL:
        raise KeyFormatError(f"Непідтримуваний тип PEM: {label!r} (потрібно {PRIVATE_LABEL})")
    key = private_from_der(der)
    if bits:
        check_public_profile(key.public, bits)
    return key


def is_gm_key(data: bytes) -> bool:
    return any(f"-----BEGIN {label}-----".encode() in data
               for label in (PUBLIC_LABEL, PRIVATE_LABEL, ENCRYPTED_LABEL))


def save_public(key: GMPublicKey, path: str, fmt: str | None = None) -> None:
    fmt = fmt or ("der" if path.lower().endswith(".der") else "pem")
    with open(path, "wb") as fh:
        fh.write(export_public(key, fmt))


def load_public(path: str, bits: int | None = DEFAULT_BITS) -> GMPublicKey:
    return import_public(_read_limited(path), bits)


def save_private(key: GMPrivateKey, path: str, password: str | None,
                 iterations: int = DEFAULT_ITERATIONS) -> None:
    data = export_private(key, password, iterations)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def load_private(path: str, password: str | None = None, bits: int | None = DEFAULT_BITS) -> GMPrivateKey:
    return import_private(_read_limited(path), password, bits)
