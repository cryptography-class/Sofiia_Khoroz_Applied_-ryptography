"""Мінімальне строге кодування/декодування ASN.1 DER для ключів RSA.

Підтримано лише потрібні типи: INTEGER, BIT STRING, OCTET STRING, NULL,
OBJECT IDENTIFIER, SEQUENCE. Декодер відхиляє невизначені та
не мінімальні довжини, від'ємні й надлишково закодовані цілі та зайві байти.
"""
from __future__ import annotations

INTEGER = 0x02
BIT_STRING = 0x03
OCTET_STRING = 0x04
NULL = 0x05
OID = 0x06
SEQUENCE = 0x30

MAX_LENGTH = 1 << 20


class DERError(ValueError):
    pass


def _length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _length(len(content)) + content


def integer(value: int) -> bytes:
    if value < 0:
        raise DERError("Від'ємні INTEGER не підтримуються")
    body = value.to_bytes(value.bit_length() // 8 + 1, "big")
    return tlv(INTEGER, body)


def sequence(*items: bytes) -> bytes:
    return tlv(SEQUENCE, b"".join(items))


def null() -> bytes:
    return tlv(NULL, b"")


def octet_string(data: bytes) -> bytes:
    return tlv(OCTET_STRING, data)


def bit_string(data: bytes) -> bytes:
    return tlv(BIT_STRING, b"\x00" + data)


def oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    if len(parts) < 2 or parts[0] > 2 or (parts[0] < 2 and parts[1] >= 40):
        raise DERError(f"Некоректний OID {dotted!r}")
    values = [parts[0] * 40 + parts[1]] + parts[2:]
    out = bytearray()
    for v in values:
        chunk = [v & 0x7F]
        v >>= 7
        while v:
            chunk.append(0x80 | (v & 0x7F))
            v >>= 7
        out += bytes(reversed(chunk))
    return tlv(OID, bytes(out))


def read_tlv(data: bytes, pos: int = 0) -> tuple[int, bytes, int]:
    """Повертає (tag, content, наступна_позиція)."""
    if pos + 2 > len(data):
        raise DERError("Обрізаний DER: немає тегу або довжини")
    tag = data[pos]
    if tag & 0x1F == 0x1F:
        raise DERError("Багатобайтові теги не підтримуються")
    first = data[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0:
            raise DERError("Невизначена довжина заборонена в DER")
        if count > 4 or pos + count > len(data):
            raise DERError("Некоректне поле довжини DER")
        raw = data[pos:pos + count]
        if raw[0] == 0:
            raise DERError("Не мінімальне кодування довжини DER")
        length = int.from_bytes(raw, "big")
        if length < 0x80:
            raise DERError("Не мінімальне кодування довжини DER")
        pos += count
    if length > MAX_LENGTH or pos + length > len(data):
        raise DERError("Довжина поля DER виходить за межі даних")
    return tag, data[pos:pos + length], pos + length


def parse_single(data: bytes, expected_tag: int) -> bytes:
    tag, content, end = read_tlv(data)
    if tag != expected_tag:
        raise DERError(f"Очікувався тег 0x{expected_tag:02x}, отримано 0x{tag:02x}")
    if end != len(data):
        raise DERError("Зайві байти після структури DER")
    return content


def parse_sequence(data: bytes) -> list[tuple[int, bytes]]:
    """Розбирає вміст SEQUENCE на список (tag, content)."""
    items = []
    pos = 0
    while pos < len(data):
        tag, content, pos = read_tlv(data, pos)
        items.append((tag, content))
    return items


def expect(item: tuple[int, bytes], tag: int, what: str) -> bytes:
    if item[0] != tag:
        raise DERError(f"Поле {what}: очікувався тег 0x{tag:02x}, отримано 0x{item[0]:02x}")
    return item[1]


def decode_integer(content: bytes) -> int:
    if not content:
        raise DERError("Порожній INTEGER")
    if content[0] & 0x80:
        raise DERError("Від'ємний INTEGER")
    if len(content) > 1 and content[0] == 0 and not content[1] & 0x80:
        raise DERError("Не мінімальне кодування INTEGER")
    return int.from_bytes(content, "big")


def decode_bit_string(content: bytes) -> bytes:
    if not content or content[0] != 0:
        raise DERError("BIT STRING ключа має бути без невикористаних бітів")
    return content[1:]


def decode_oid(content: bytes) -> str:
    if not content or content[-1] & 0x80:
        raise DERError("Некоректний OID")
    values, cur = [], 0
    for i, b in enumerate(content):
        if cur == 0 and b == 0x80:
            raise DERError("Не мінімальне кодування OID")
        cur = (cur << 7) | (b & 0x7F)
        if not b & 0x80:
            values.append(cur)
            cur = 0
    first = values[0]
    head = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    return ".".join(str(v) for v in head + values[1:])
