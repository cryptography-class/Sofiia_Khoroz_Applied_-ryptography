"""Дослідження швидкодії підписаної оболонки (Лаб3, розділ 8)."""
from __future__ import annotations

import os
import statistics
import tempfile
import time

from . import envelope, hybrid, rsa, sigkeys, trust
from .benchmark import _environment, measure_call
from .hybrid_bench import _make_file, _stats


def _versions() -> str:
    import platform
    try:
        from importlib.metadata import version
        lib = f"pycryptodome {version('pycryptodome')}"
    except Exception:
        lib = "pycryptodome ?"
    return f"Python {platform.python_version()}, {lib}"


def run_envelope_study(sizes_mb=(1, 10, 105), runs: int = 5, algorithm: str = "AES-128",
                       mode: str = "gcm", buffer_size: int = envelope.DEFAULT_BUFFER) -> str:
    lines = [f"Дослідження підписаної оболонки .senc: Ed25519 + RSA-OAEP-3072 + {algorithm} {mode.upper()}"]
    lines += [f"  {k}: {v}" for k, v in _environment(buffer_size, 1).items()]
    lines.append(f"  бібліотеки: {_versions()}")
    lines.append("")
    rsa_key = rsa.generate_keypair()
    signer = sigkeys.generate()

    manifest = envelope.build_manifest(1, signer.public.key_id, bytes(32), os.urandom(16), 0, 0, bytes(32))
    t_sign, t_verify = [], []
    for _ in range(max(runs, 50)):
        t = time.perf_counter()
        sig = signer.sign(envelope.signed_bytes(manifest))
        t_sign.append(time.perf_counter() - t)
        t = time.perf_counter()
        assert signer.public.verify(envelope.signed_bytes(manifest), sig)
        t_verify.append(time.perf_counter() - t)
    lines.append(f"Підпис маніфесту ({len(manifest)} Б, {len(t_sign)} разів):    {_stats(t_sign)}")
    lines.append(f"Перевірка маніфесту ({len(t_verify)} разів):          {_stats(t_verify)}")
    lines.append("")

    with tempfile.TemporaryDirectory(prefix="senc_bench_") as tmp:
        store = trust.TrustStore(os.path.join(tmp, "trust.json"))
        store.add("Alice", signer.public, signer.public.fingerprint)
        for size_mb in sizes_mb:
            size = int(size_mb * (1 << 20))
            src, c2, senc, out = (os.path.join(tmp, n) for n in ("in.bin", "c2.hyb", "m.senc", "out.bin"))
            _make_file(src, size)
            hybrid.encrypt_file(src, c2, rsa_key.public, algorithm, mode, buffer_size=buffer_size)
            r = {k: [] for k in ("hash", "sign_full", "verify_hash", "enc_full", "dec_full")}
            peaks = {"enc": 0.0, "dec": 0.0}
            for _ in range(runs):
                t = time.perf_counter()
                envelope.hash_file(c2, buffer_size)
                r["hash"].append(time.perf_counter() - t)
                info, sec, _ = measure_call(lambda: envelope.sign_container(c2, senc, signer, buffer_size))
                r["sign_full"].append(sec)
                with envelope.verify_envelope(senc, store, buffer_size, temp_dir=tmp) as v:
                    r["verify_hash"].append(v.timings["hash"])
                _, sec, peak = measure_call(lambda: envelope.encrypt_and_sign(
                    src, senc, rsa_key.public, signer, algorithm, mode, buffer_size=buffer_size))
                r["enc_full"].append(sec)
                peaks["enc"] = max(peaks["enc"], peak)
                _, sec, peak = measure_call(lambda: envelope.open_envelope(
                    senc, out, store, rsa_key, buffer_size=buffer_size))
                r["dec_full"].append(sec)
                peaks["dec"] = max(peaks["dec"], peak)
            mb = size / (1 << 20)
            c2_size, senc_size = os.path.getsize(c2), os.path.getsize(senc)
            lines.append(f"Файл {mb:.2f} МБ: C2 = {c2_size} Б, .senc = {senc_size} Б "
                         f"(+{senc_size - c2_size} Б оболонки), {runs} запусків")
            c2_mb = c2_size / (1 << 20)
            lines.append(f"  SHA-256 усього C2               {_stats(r['hash'], c2_mb)}")
            lines.append(f"  підписування C2 (хеш+копія+підпис) {_stats(r['sign_full'], c2_mb)}")
            lines.append(f"  хеш C2 у перевірці (з копією)   {_stats(r['verify_hash'], c2_mb)}")
            lines.append(f"  повне: Лаб2 шифр. + підпис       {_stats(r['enc_full'], mb)}  пік RSS {peaks['enc']:.1f} МБ")
            lines.append(f"  повне: перевірка + Лаб2 дешифр.  {_stats(r['dec_full'], mb)}  пік RSS {peaks['dec']:.1f} МБ")
            lines.append("")
            for p in (src, c2, senc, out):
                if os.path.exists(p):
                    os.remove(p)
    return "\n".join(lines)
