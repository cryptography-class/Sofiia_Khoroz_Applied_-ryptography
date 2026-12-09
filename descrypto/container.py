from __future__ import annotations

import json
import os
import struct

from . import ciphers
from .des_tables import DESTables
from .gcm import NONCE_SIZE, TAG_SIZE, GCMDecryptor, GCMEncryptor
from .modes import StreamDecryptor, StreamEncryptor

MAGIC = b"IMGENC"
VERSION = 2
DEFAULT_BUFFER = 1 << 20
PREFIX_SIZE = len(MAGIC) + 1 + 2


class ContainerError(ValueError):
    pass


def _encode_header(header: dict) -> bytes:
    payload = json.dumps(header, ensure_ascii=False, sort_keys=True).encode("utf-8")
    if len(payload) > 0xFFFF:
        raise ContainerError("Заголовок контейнера завеликий")
    return MAGIC + bytes([VERSION]) + struct.pack(">H", len(payload)) + payload


def _read_header(fh) -> tuple[dict, bytes]:
    magic = fh.read(len(MAGIC))
    if magic != MAGIC:
        raise ContainerError("Невірна сигнатура: це не контейнер .enc")
    version = fh.read(1)
    if len(version) != 1 or version[0] != VERSION:
        raise ContainerError(f"Непідтримувана версія контейнера: {version!r}")
    raw_len = fh.read(2)
    if len(raw_len) != 2:
        raise ContainerError("Обрізаний заголовок контейнера")
    (hlen,) = struct.unpack(">H", raw_len)
    payload = fh.read(hlen)
    if len(payload) != hlen:
        raise ContainerError("Обрізаний заголовок контейнера")
    try:
        header = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ContainerError(f"Некоректний JSON у заголовку: {exc}") from exc
    if not isinstance(header, dict):
        raise ContainerError("Заголовок контейнера має бути JSON-об'єктом")
    for field in ("algorithm", "mode", "padding", "orig_length"):
        if field not in header:
            raise ContainerError(f"У заголовку відсутнє поле {field!r}")
    return header, magic + version + raw_len + payload


def _check_header(header: dict, key: bytes) -> str:
    algorithm = header["algorithm"]
    if algorithm not in ciphers.ALGORITHMS:
        raise ContainerError(f"Непідтримуваний алгоритм у контейнері: {algorithm!r}")
    try:
        ciphers.check_params(algorithm, header["mode"], header["padding"])
    except ValueError as exc:
        raise ContainerError(f"Некоректні параметри у заголовку: {exc}") from exc
    key_bits = header.get("key_bits")
    if algorithm == "AES" and len(key) * 8 != key_bits:
        raise ContainerError(
            f"Контейнер зашифровано AES-{key_bits}, а ключ має {len(key)} байтів ({len(key) * 8} біт)"
        )
    ciphers.check_key(algorithm, key)
    return algorithm


def _hex_field(header: dict, name: str, size: int) -> bytes:
    try:
        value = bytes.fromhex(header.get(name) or "")
    except (TypeError, ValueError) as exc:
        raise ContainerError(f"Поле {name!r} у заголовку не є hex") from exc
    if len(value) != size:
        raise ContainerError(f"Поле {name!r} має бути {size} байтів, у контейнері {len(value)}")
    return value


def _atomic(out_path: str, work) -> None:
    tmp = out_path + ".part"
    try:
        with open(tmp, "wb") as dst:
            work(dst)
        os.replace(tmp, out_path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def _chunks(src, buffer_size: int, limit: int | None = None):
    remaining = limit
    while remaining is None or remaining > 0:
        size = buffer_size if remaining is None else min(buffer_size, remaining)
        chunk = src.read(size)
        if not chunk:
            break
        if remaining is not None:
            remaining -= len(chunk)
        yield chunk


def encrypt_file(
    in_path: str,
    out_path: str,
    key: bytes,
    mode: str,
    padding_scheme: str = "pkcs7",
    tables: DESTables | None = None,
    buffer_size: int = DEFAULT_BUFFER,
    orig_type: str | None = None,
    algorithm: str = "DES",
) -> dict:
    algorithm, mode, padding_scheme = ciphers.check_params(algorithm, mode, padding_scheme)
    ciphers.check_key(algorithm, key)
    cipher = ciphers.make_cipher(algorithm, key, tables)
    orig_length = os.path.getsize(in_path)
    if orig_type is None:
        orig_type = os.path.splitext(in_path)[1].lower()

    header = {
        "algorithm": algorithm,
        "key_bits": len(key) * 8,
        "mode": mode,
        "padding": padding_scheme,
        "orig_type": orig_type,
        "orig_length": orig_length,
        "iv": None,
        "nonce": None,
        "tag_length": TAG_SIZE if mode == "gcm" else 0,
    }
    if mode == "gcm":
        nonce = os.urandom(NONCE_SIZE)
        header["nonce"] = nonce.hex()
        raw = _encode_header(header)
        enc = GCMEncryptor(cipher, nonce, aad=raw)
    else:
        enc = StreamEncryptor(cipher, mode, ciphers.BLOCK_SIZES[algorithm], padding_scheme)
        header["iv"] = enc.iv.hex() if enc.iv else None
        raw = _encode_header(header)

    def work(dst):
        dst.write(raw)
        with open(in_path, "rb") as src:
            for chunk in _chunks(src, buffer_size):
                dst.write(enc.update(chunk))
        dst.write(enc.finalize())

    try:
        _atomic(out_path, work)
    finally:
        cipher.wipe()
    header["tag"] = enc.tag.hex() if mode == "gcm" else None
    return header


def _decrypt_gcm(src, dst, cipher, header: dict, raw: bytes, buffer_size: int) -> int:
    start = src.tell()
    src.seek(0, os.SEEK_END)
    body = src.tell() - start - TAG_SIZE
    if body < 0:
        raise ContainerError("Обрізаний контейнер: немає authentication tag")
    src.seek(start + body)
    tag = src.read(TAG_SIZE)
    dec = GCMDecryptor(cipher, _hex_field(header, "nonce", NONCE_SIZE), tag, aad=raw)
    src.seek(start)
    for chunk in _chunks(src, buffer_size, body):
        dec.authenticate(chunk)
    dec.verify()
    src.seek(start)
    written = 0
    for chunk in _chunks(src, buffer_size, body):
        out = dec.decrypt(chunk)
        dst.write(out)
        written += len(out)
    return written


def _decrypt_blocks(src, dst, cipher, header: dict, buffer_size: int) -> int:
    algorithm = header["algorithm"]
    block = ciphers.BLOCK_SIZES[algorithm]
    iv = _hex_field(header, "iv", block) if header["mode"] == "cbc" else None
    dec = StreamDecryptor(cipher, header["mode"], block, header["padding"], iv)
    written = 0
    for chunk in _chunks(src, buffer_size):
        out = dec.update(chunk)
        dst.write(out)
        written += len(out)
    out = dec.finalize()
    dst.write(out)
    return written + len(out)


def decrypt_file(
    in_path: str,
    out_path: str,
    key: bytes,
    tables: DESTables | None = None,
    buffer_size: int = DEFAULT_BUFFER,
    verify_length: bool = True,
) -> dict:
    with open(in_path, "rb") as src:
        header, raw = _read_header(src)
        algorithm = _check_header(header, key)
        cipher = ciphers.make_cipher(algorithm, key, tables)

        def work(dst):
            if header["mode"] == "gcm":
                written = _decrypt_gcm(src, dst, cipher, header, raw, buffer_size)
            else:
                written = _decrypt_blocks(src, dst, cipher, header, buffer_size)
            if verify_length and written != header["orig_length"]:
                raise ContainerError(
                    f"Довжина відновлених даних {written} != заявленої {header['orig_length']}"
                )

        try:
            _atomic(out_path, work)
        finally:
            cipher.wipe()
    return read_header(in_path)


def read_header(path: str) -> dict:
    with open(path, "rb") as fh:
        header, _ = _read_header(fh)
        header["tag"] = None
        if header.get("mode") == "gcm":
            start = fh.tell()
            fh.seek(0, os.SEEK_END)
            if fh.tell() - start >= TAG_SIZE:
                fh.seek(-TAG_SIZE, os.SEEK_END)
                header["tag"] = fh.read(TAG_SIZE).hex()
    return header
