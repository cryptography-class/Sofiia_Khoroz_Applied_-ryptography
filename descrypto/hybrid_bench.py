"""Дослідження швидкодії гібридної схеми (Лаб2, розділ 6.3).

Окремо вимірюються: генерація ключів RSA-3072 або Goldwasser–Micali-3072, захист і відновлення FEK,
шифрування/дешифрування даних, операції введення-виведення та повний час.
"""
from __future__ import annotations

import os
import shutil
import statistics
import tempfile
import time

from . import ciphers, gm, gmkeys, hybrid, rsa, rsakeys
from .benchmark import _environment, measure_call


def _stats(samples: list[float], size_mb: float | None = None) -> str:
    med, lo, hi = statistics.median(samples), min(samples), max(samples)
    row = f"медіана {med:9.4f} с  [{lo:.4f} … {hi:.4f}]"
    if size_mb:
        row += f"  {size_mb / med:8.2f} МБ/с"
    return row


def _make_file(path: str, size: int) -> None:
    with open(path, "wb") as fh:
        left = size
        while left:
            n = min(left, 1 << 20)
            fh.write(os.urandom(n))
            left -= n


def _io_copy(src: str, dst: str, buffer_size: int) -> None:
    with open(src, "rb") as a, open(dst, "wb") as b:
        shutil.copyfileobj(a, b, buffer_size)


def run_hybrid_study(sizes_mb=(1, 10, 105), runs: int = 5, algorithm: str = "AES-128",
                     mode: str = "gcm", padding: str = "pkcs7",
                     buffer_size: int = hybrid.DEFAULT_BUFFER, keygen_runs: int = 5,
                     profile: str = "rsa") -> str:
    is_gm = profile == "gm"
    scheme = "Goldwasser–Micali-3072" if is_gm else "RSA-OAEP-3072"
    lines = [f"Дослідження гібридної схеми {scheme} + {algorithm} {mode.upper()}"]
    env = _environment(buffer_size, 1)
    lines += [f"  {k}: {v}" for k, v in env.items()]
    lines.append("")

    keygen = []
    key = None
    for _ in range(max(1, keygen_runs)):
        t = time.perf_counter()
        key = gm.generate_keypair() if is_gm else rsa.generate_keypair()
        keygen.append(time.perf_counter() - t)
    lines.append(f"Генерація ключів {scheme} ({len(keygen)} запусків): {_stats(keygen)}")

    fek = os.urandom(ciphers.parse_algorithm(algorithm)[1] or 16)
    code = hybrid.PROFILE_GM_3072 if is_gm else hybrid.PROFILE_RSA_OAEP_3072
    kmod = gmkeys if is_gm else rsakeys
    pub_der = kmod.export_public(key.public, "der")
    priv_der = kmod.private_to_der(key)
    lines.append(f"Розміри: відкритий DER={len(pub_der)} Б, закритий DER={len(priv_der)} Б, "
                 f"PEM відкритого={len(kmod.export_public(key.public))} Б, "
                 f"wrapped_fek={hybrid.wrapped_length(code, len(fek) * 8)} Б (FEK {len(fek)} Б)")

    header = {"profile": code, "_meta": b"label", "key_bits": len(fek) * 8, "profile_name": scheme}
    wraps, unwraps = [], []
    for _ in range(max(runs, 5 if is_gm else 20)):
        t = time.perf_counter()
        header["wrapped_fek"] = hybrid.wrap_fek(code, key.public, fek, hybrid.oaep_label(b"label"))
        wraps.append(time.perf_counter() - t)
        t = time.perf_counter()
        hybrid.unwrap_fek(header, key)
        unwraps.append(time.perf_counter() - t)
    lines.append(f"Захист FEK ({len(wraps)}): {_stats(wraps)}")
    lines.append(f"Відновлення FEK ({len(unwraps)}): {_stats(unwraps)}")
    lines.append("")

    with tempfile.TemporaryDirectory(prefix="hyb_bench_") as tmp:
        for size_mb in sizes_mb:
            size = int(size_mb * (1 << 20))
            src, enc, out, cpy = (os.path.join(tmp, n) for n in ("in.bin", "c.hyb", "out.bin", "copy.bin"))
            _make_file(src, size)
            r = {k: [] for k in ("io", "enc_data", "dec_data", "enc_full", "dec_full")}
            peaks = {"enc": 0.0, "dec": 0.0}
            for _ in range(runs):
                t = time.perf_counter()
                _io_copy(src, cpy, buffer_size)
                r["io"].append(time.perf_counter() - t)
                info, sec, peak = measure_call(lambda: hybrid.encrypt_file(
                    src, enc, key.public, algorithm, mode, padding, buffer_size=buffer_size))
                r["enc_full"].append(sec)
                r["enc_data"].append(info["timings"]["data"])
                peaks["enc"] = max(peaks["enc"], peak)
                info, sec, peak = measure_call(lambda: hybrid.decrypt_file(
                    enc, out, key, buffer_size=buffer_size))
                r["dec_full"].append(sec)
                r["dec_data"].append(info["timings"]["data"])
                peaks["dec"] = max(peaks["dec"], peak)
            c_size = os.path.getsize(enc)
            mb = size / (1 << 20)
            lines.append(f"Файл {mb:.2f} МБ ({runs} запусків), контейнер {c_size} Б, "
                         f"накладні витрати {c_size - size} Б")
            lines.append(f"  введення-виведення (копія) {_stats(r['io'], mb)}")
            lines.append(f"  шифрування даних           {_stats(r['enc_data'], mb)}")
            lines.append(f"  повне шифрування           {_stats(r['enc_full'], mb)}  пік RSS {peaks['enc']:.1f} МБ")
            lines.append(f"  дешифрування даних         {_stats(r['dec_data'], mb)}")
            lines.append(f"  повне дешифрування         {_stats(r['dec_full'], mb)}  пік RSS {peaks['dec']:.1f} МБ")
            lines.append("")
            for p in (src, enc, out, cpy):
                if os.path.exists(p):
                    os.remove(p)
    return "\n".join(lines)
