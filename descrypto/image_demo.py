from __future__ import annotations

import json
import os

from PIL import Image

from .des import BLOCK_SIZE, DES
from .des_tables import load_tables
from .modes import (
    cbc_decrypt_parallel,
    ecb_decrypt_parallel,
    ecb_encrypt_parallel,
)


def _cbc_encrypt_raw(cipher: DES, data: bytes, iv: bytes) -> bytes:
    out = bytearray()
    prev = iv
    for i in range(0, len(data), BLOCK_SIZE):
        block = data[i : i + BLOCK_SIZE]
        ct = cipher.encrypt_block(bytes(x ^ y for x, y in zip(block, prev)))
        out += ct
        prev = ct
    return bytes(out)


def encrypt_pixels(
    in_path: str,
    out_path: str,
    key: bytes,
    mode: str = "ecb",
    iv: bytes | None = None,
) -> dict:
    tables = load_tables()
    cipher = DES(key, tables)
    mode = mode.lower()

    with Image.open(in_path) as im:
        im = im.convert("RGB")
        size = im.size
        raw = im.tobytes()

    full = (len(raw) // BLOCK_SIZE) * BLOCK_SIZE
    body, tail = raw[:full], raw[full:]

    if mode == "ecb":
        enc = ecb_encrypt_parallel(cipher, body, BLOCK_SIZE)
        iv_used = b""
    elif mode == "cbc":
        iv_used = iv if iv is not None else os.urandom(BLOCK_SIZE)
        enc = _cbc_encrypt_raw(cipher, body, iv_used)
    else:
        raise ValueError("Демо підтримує лише ecb та cbc")

    out_im = Image.frombytes("RGB", size, enc + tail)
    fmt = "PNG" if out_path.lower().endswith(".png") else "BMP"
    out_im.save(out_path, format=fmt)

    meta = {
        "algorithm": "DES",
        "mode": mode,
        "image_mode": "RGB",
        "size": list(size),
        "iv": iv_used.hex() if iv_used else None,
        "tail_len": len(tail),
        "source": os.path.basename(in_path),
    }
    with open(out_path + ".meta.json", "w", encoding="utf-8") as fh:
        json.dump(meta, fh, ensure_ascii=False, indent=2)
    return meta


def decrypt_pixels(enc_path: str, out_path: str, key: bytes, meta_path: str | None = None) -> dict:
    tables = load_tables()
    cipher = DES(key, tables)
    meta_path = meta_path or (enc_path + ".meta.json")
    with open(meta_path, "r", encoding="utf-8") as fh:
        meta = json.load(fh)

    with Image.open(enc_path) as im:
        im = im.convert(meta["image_mode"])
        raw = im.tobytes()

    full = (len(raw) // BLOCK_SIZE) * BLOCK_SIZE
    body, tail = raw[:full], raw[full:]

    if meta["mode"] == "ecb":
        dec = ecb_decrypt_parallel(cipher, body, BLOCK_SIZE)
    else:
        iv = bytes.fromhex(meta["iv"])
        dec = cbc_decrypt_parallel(cipher, body, iv, BLOCK_SIZE)

    out_im = Image.frombytes(meta["image_mode"], tuple(meta["size"]), dec + tail)
    fmt = "PNG" if out_path.lower().endswith(".png") else "BMP"
    out_im.save(out_path, format=fmt)
    return meta
