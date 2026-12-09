from __future__ import annotations

import json
import os

from PIL import Image

from . import ciphers
from .modes import (
    cbc_decrypt_parallel,
    ecb_decrypt_parallel,
    ecb_encrypt_parallel,
)


DEMO_MODES = ("ecb", "cbc")


def _cbc_encrypt_raw(cipher, data: bytes, iv: bytes, block_size: int) -> bytes:
    out = bytearray()
    prev = iv
    for i in range(0, len(data), block_size):
        block = data[i : i + block_size]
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
    algorithm: str = "DES",
) -> dict:
    mode = mode.lower()
    if mode not in DEMO_MODES:
        raise ValueError("Демо шифрування пікселів підтримує лише ecb та cbc")
    algorithm = ciphers.parse_algorithm(algorithm)[0]
    ciphers.check_key(algorithm, key)
    cipher = ciphers.make_cipher(algorithm, key)
    block_size = ciphers.BLOCK_SIZES[algorithm]

    with Image.open(in_path) as im:
        im = im.convert("RGB")
        size = im.size
        raw = im.tobytes()

    full = (len(raw) // block_size) * block_size
    body, tail = raw[:full], raw[full:]

    if mode == "ecb":
        enc = ecb_encrypt_parallel(cipher, body, block_size)
        iv_used = b""
    else:
        iv_used = iv if iv is not None else os.urandom(block_size)
        enc = _cbc_encrypt_raw(cipher, body, iv_used, block_size)
    cipher.wipe()

    out_im = Image.frombytes("RGB", size, enc + tail)
    fmt = "PNG" if out_path.lower().endswith(".png") else "BMP"
    out_im.save(out_path, format=fmt)

    meta = {
        "algorithm": algorithm,
        "key_bits": len(key) * 8,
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
    meta_path = meta_path or (enc_path + ".meta.json")
    with open(meta_path, "r", encoding="utf-8") as fh:
        meta = json.load(fh)
    algorithm = ciphers.parse_algorithm(meta.get("algorithm", "DES"))[0]
    ciphers.check_key(algorithm, key, (meta.get("key_bits") or 0) // 8 or None)
    cipher = ciphers.make_cipher(algorithm, key)
    block_size = ciphers.BLOCK_SIZES[algorithm]

    with Image.open(enc_path) as im:
        im = im.convert(meta["image_mode"])
        raw = im.tobytes()

    full = (len(raw) // block_size) * block_size
    body, tail = raw[:full], raw[full:]

    if meta["mode"] == "ecb":
        dec = ecb_decrypt_parallel(cipher, body, block_size)
    else:
        iv = bytes.fromhex(meta["iv"])
        dec = cbc_decrypt_parallel(cipher, body, iv, block_size)
    cipher.wipe()

    out_im = Image.frombytes(meta["image_mode"], tuple(meta["size"]), dec + tail)
    fmt = "PNG" if out_path.lower().endswith(".png") else "BMP"
    out_im.save(out_path, format=fmt)
    return meta
