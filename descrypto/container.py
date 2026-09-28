from __future__ import annotations

import json
import os
import struct

from .des import BLOCK_SIZE, DES
from .des_tables import DESTables, load_tables
from .modes import StreamDecryptor, StreamEncryptor

MAGIC = b"DESENC"
VERSION = 1
DEFAULT_BUFFER = 1 << 20


class ContainerError(ValueError):
    pass


def _write_header(fh, header: dict) -> None:
    payload = json.dumps(header, ensure_ascii=False, sort_keys=True).encode("utf-8")
    if len(payload) > 0xFFFF:
        raise ContainerError("Заголовок контейнера завеликий")
    fh.write(MAGIC)
    fh.write(bytes([VERSION]))
    fh.write(struct.pack(">H", len(payload)))
    fh.write(payload)


def _read_header(fh) -> dict:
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
    for field in ("algorithm", "mode", "padding", "orig_length"):
        if field not in header:
            raise ContainerError(f"У заголовку відсутнє поле {field!r}")
    return header


def encrypt_file(
    in_path: str,
    out_path: str,
    key: bytes,
    mode: str,
    padding_scheme: str = "pkcs7",
    tables: DESTables | None = None,
    buffer_size: int = DEFAULT_BUFFER,
    orig_type: str | None = None,
) -> dict:
    tables = tables or load_tables()
    cipher = DES(key, tables)
    orig_length = os.path.getsize(in_path)
    if orig_type is None:
        orig_type = os.path.splitext(in_path)[1].lower()

    enc = StreamEncryptor(cipher, mode, BLOCK_SIZE, padding_scheme)
    header = {
        "algorithm": "DES",
        "mode": mode.lower(),
        "padding": padding_scheme.lower(),
        "orig_type": orig_type,
        "orig_length": orig_length,
        "iv": enc.iv.hex() if enc.iv else None,
        "tag": None,
    }

    tmp = out_path + ".part"
    try:
        with open(in_path, "rb") as src, open(tmp, "wb") as dst:
            _write_header(dst, header)
            while True:
                chunk = src.read(buffer_size)
                if not chunk:
                    break
                dst.write(enc.update(chunk))
            dst.write(enc.finalize())
        os.replace(tmp, out_path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    return header


def decrypt_file(
    in_path: str,
    out_path: str,
    key: bytes,
    tables: DESTables | None = None,
    buffer_size: int = DEFAULT_BUFFER,
    verify_length: bool = True,
) -> dict:
    tables = tables or load_tables()
    cipher = DES(key, tables)

    tmp = out_path + ".part"
    written = 0
    try:
        with open(in_path, "rb") as src, open(tmp, "wb") as dst:
            header = _read_header(src)
            if header["algorithm"] != "DES":
                raise ContainerError(f"Очікувався алгоритм DES, у контейнері {header['algorithm']}")
            iv = bytes.fromhex(header["iv"]) if header.get("iv") else None
            dec = StreamDecryptor(cipher, header["mode"], BLOCK_SIZE, header["padding"], iv)
            while True:
                chunk = src.read(buffer_size)
                if not chunk:
                    break
                out = dec.update(chunk)
                dst.write(out)
                written += len(out)
            out = dec.finalize()
            dst.write(out)
            written += len(out)
        if verify_length and written != header["orig_length"]:
            raise ContainerError(
                f"Довжина відновлених даних {written} != заявленої {header['orig_length']}"
            )
        os.replace(tmp, out_path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    return header


def read_header(path: str) -> dict:
    with open(path, "rb") as fh:
        return _read_header(fh)
