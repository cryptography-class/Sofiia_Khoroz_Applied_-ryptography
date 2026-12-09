from __future__ import annotations

import gc
import os

from .benchmark import HAVE_PYCRYPTODOME, _rss_mb, measure_call
from .container import DEFAULT_BUFFER, TAG_SIZE, ContainerError, _atomic, _chunks, _read_header

if HAVE_PYCRYPTODOME:
    from Crypto.Cipher import AES as _PyAES

LIBRARY_NAME = "PyCryptodome"
BLOCK = 16


def measure(fn, size_bytes: int):
    gc.collect()
    base = _rss_mb()
    result, seconds, peak = measure_call(fn)
    return result, {
        "seconds": seconds,
        "mbps": size_bytes / (1 << 20) / seconds if seconds > 0 else None,
        "peak_mb": peak,
        "growth_mb": max(0.0, peak - base),
    }


def _library_cipher(header: dict, key: bytes):
    if header["mode"] == "ecb":
        return _PyAES.new(key, _PyAES.MODE_ECB)
    if header["mode"] == "cbc":
        return _PyAES.new(key, _PyAES.MODE_CBC, iv=bytes.fromhex(header["iv"]))
    return _PyAES.new(key, _PyAES.MODE_GCM, nonce=bytes.fromhex(header["nonce"]), mac_len=TAG_SIZE)


def _pad(tail: bytes, scheme: str) -> bytes:
    pad_len = BLOCK - len(tail) % BLOCK
    if scheme == "x923":
        return tail + bytes(pad_len - 1) + bytes([pad_len])
    return tail + bytes([pad_len]) * pad_len


def _unpad(data: bytes, scheme: str) -> bytes:
    pad_len = data[-1] if data else 0
    if not 1 <= pad_len <= BLOCK or len(data) % BLOCK:
        raise ContainerError("Бібліотека: некоректний padding")
    if scheme == "pkcs7" and data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ContainerError("Бібліотека: некоректний padding")
    return data[:-pad_len]


def library_encrypt_file(in_path, out_path, key, own_container, buffer_size=DEFAULT_BUFFER) -> None:
    with open(own_container, "rb") as fh:
        header, raw = _read_header(fh)
    cipher = _library_cipher(header, key)
    gcm = header["mode"] == "gcm"
    if gcm:
        cipher.update(raw)

    def work(dst):
        dst.write(raw)
        tail = b""
        with open(in_path, "rb") as src:
            for chunk in _chunks(src, buffer_size):
                if gcm:
                    dst.write(cipher.encrypt(chunk))
                    continue
                data = tail + chunk
                cut = len(data) - len(data) % BLOCK
                dst.write(cipher.encrypt(data[:cut]))
                tail = data[cut:]
        if gcm:
            dst.write(cipher.digest())
        else:
            dst.write(cipher.encrypt(_pad(tail, header["padding"])))

    _atomic(out_path, work)


def library_decrypt_file(in_path, out_path, key, buffer_size=DEFAULT_BUFFER) -> None:
    with open(in_path, "rb") as src:
        header, raw = _read_header(src)
        start = src.tell()
        src.seek(0, os.SEEK_END)
        body = src.tell() - start - (TAG_SIZE if header["mode"] == "gcm" else 0)
        src.seek(start)

        def work(dst):
            if header["mode"] == "gcm":
                check = _library_cipher(header, key)
                check.update(raw)
                for chunk in _chunks(src, buffer_size, body):
                    check.decrypt(chunk)
                try:
                    check.verify(src.read(TAG_SIZE))
                except ValueError as exc:
                    raise ContainerError("Бібліотека: tag GCM не збігся") from exc
                cipher = _library_cipher(header, key)
                cipher.update(raw)
                src.seek(start)
                for chunk in _chunks(src, buffer_size, body):
                    dst.write(cipher.decrypt(chunk))
                return
            cipher = _library_cipher(header, key)
            held = b""
            for chunk in _chunks(src, buffer_size):
                data = held + chunk
                cut = max(0, len(data) - BLOCK) // BLOCK * BLOCK
                dst.write(cipher.decrypt(data[:cut]))
                held = data[cut:]
            dst.write(_unpad(cipher.decrypt(held), header["padding"]))

        _atomic(out_path, work)


def _same_files(a: str, b: str, limit: int | None = None) -> bool:
    if os.path.getsize(a) != os.path.getsize(b):
        return False
    remaining = os.path.getsize(a) if limit is None else limit
    with open(a, "rb") as fa, open(b, "rb") as fb:
        while remaining > 0:
            size = min(1 << 20, remaining)
            if fa.read(size) != fb.read(size):
                return False
            remaining -= size
    return True


def unavailable(reason: str) -> dict:
    return {"available": False, "library": LIBRARY_NAME, "reason": reason}


def _check(header: dict) -> dict | None:
    if not HAVE_PYCRYPTODOME:
        return unavailable("PyCryptodome не встановлено (pip install pycryptodome)")
    return None


def _summary(own: dict, lib: dict, same: bool, note: str) -> dict:
    return {
        "available": True,
        "library": LIBRARY_NAME,
        "own": own,
        "lib": lib,
        "ratio": own["seconds"] / lib["seconds"] if lib["seconds"] > 0 else None,
        "same": same,
        "same_note": note if same else "результати РІЗНІ",
    }


def compare_encrypt(in_path, own_container, lib_out, key, own_stats, buffer_size=DEFAULT_BUFFER) -> dict | None:
    with open(own_container, "rb") as fh:
        header, _ = _read_header(fh)
    if header["algorithm"] != "AES":
        return None
    skipped = _check(header)
    if skipped:
        return skipped
    _, lib_stats = measure(
        lambda: library_encrypt_file(in_path, lib_out, key, own_container, buffer_size),
        os.path.getsize(in_path),
    )
    if header["padding"] == "x923":
        same = _same_files(own_container, lib_out, os.path.getsize(own_container) - BLOCK)
        note = ("контейнери збігаються байт у байт, крім останнього блока: у X9.23 ми доповнюємо "
                "випадковими байтами, а бібліотека — нулями")
    else:
        same = _same_files(own_container, lib_out)
        note = "контейнери збігаються байт у байт (той самий ключ, IV/nonce і заголовок)"
    return _summary(own_stats, lib_stats, same, note)


def compare_decrypt(in_path, own_out, lib_out, key, own_stats, buffer_size=DEFAULT_BUFFER) -> dict | None:
    with open(in_path, "rb") as fh:
        header, _ = _read_header(fh)
    if header["algorithm"] != "AES":
        return None
    skipped = _check(header)
    if skipped:
        return skipped
    _, lib_stats = measure(
        lambda: library_decrypt_file(in_path, lib_out, key, buffer_size),
        header["orig_length"],
    )
    same = _same_files(own_out, lib_out)
    return _summary(own_stats, lib_stats, same, "розшифровані файли збігаються байт у байт")


def ratio_text(ratio: float) -> str:
    if ratio >= 1:
        shown = f"{ratio:.0f}" if ratio >= 10 else f"{ratio:.1f}"
        return f"власна реалізація повільніша у {shown} раза"
    return (f"бібліотека повільніша у {1 / ratio:.1f} раза: файл замалий, і час іде на відкриття файлів "
            f"та ініціалізацію, а не на шифрування")


def format_text(cmp: dict) -> list[str]:
    if not cmp["available"]:
        return [f"  порівняння з бібліотекою пропущено: {cmp['reason']}"]
    rows = [f"  {'':<18} {'час':>10} {'швидкість':>14} {'пік RSS':>10} {'приріст':>9}"]
    for name, s in (("власна реалізація", cmp["own"]), (cmp["library"], cmp["lib"])):
        speed = f"{s['mbps']:.2f} МБ/с" if s["mbps"] else "—"
        rows.append(f"  {name:<18} {s['seconds']:>8.3f} с {speed:>14} "
                    f"{s['peak_mb']:>7.1f} МБ {s['growth_mb']:>6.1f} МБ")
    if cmp["ratio"]:
        rows.append("  " + ratio_text(cmp["ratio"]))
    rows.append(f"  результат: {cmp['same_note']}")
    return rows
