from __future__ import annotations

import os
import platform
import statistics
import threading
import time
import tracemalloc
from dataclasses import asdict, dataclass, field

from .des import BLOCK_SIZE, DES
from .des_tables import load_tables
from .modes import (
    cbc_decrypt_parallel,
    decrypt,
    ecb_decrypt_parallel,
    ecb_encrypt_parallel,
    encrypt,
)

try:
    from Crypto.Cipher import DES as _PyDES

    HAVE_PYCRYPTODOME = True
except Exception:
    HAVE_PYCRYPTODOME = False

try:
    import psutil
except Exception:
    psutil = None


def _rss_mb() -> float:
    if psutil is not None:
        return psutil.Process().memory_info().rss / (1 << 20)
    import resource

    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak / (1 << 20) if platform.system() == "Darwin" else peak / 1024


def measure_call(fn, interval: float = 0.02):
    peak = [_rss_mb()]
    stop = threading.Event()

    def sample():
        while not stop.wait(interval):
            peak[0] = max(peak[0], _rss_mb())

    watcher = threading.Thread(target=sample, daemon=True)
    watcher.start()
    start = time.perf_counter()
    try:
        result = fn()
    finally:
        elapsed = time.perf_counter() - start
        stop.set()
        watcher.join()
    return result, elapsed, max(peak[0], _rss_mb())


@dataclass
class RunStats:
    label: str
    runs: int
    data_mb: float
    median_s: float
    min_s: float
    max_s: float
    throughput_mbps: float
    peak_ram_mb: float
    threads: int
    buffer_bytes: int

    def as_row(self) -> str:
        return (
            f"{self.label:<34} n={self.runs}  "
            f"median={self.median_s*1e3:8.2f} ms  "
            f"min={self.min_s*1e3:8.2f}  max={self.max_s*1e3:8.2f}  "
            f"{self.throughput_mbps:7.2f} MB/s  peak={self.peak_ram_mb:6.2f} MB"
        )


@dataclass
class BenchmarkReport:
    environment: dict = field(default_factory=dict)
    results: list = field(default_factory=list)

    def to_text(self) -> str:
        lines = ["=== Середовище ==="]
        for key, value in self.environment.items():
            lines.append(f"  {key}: {value}")
        lines.append("\n=== Результати ===")
        for stats in self.results:
            lines.append(stats.as_row())
        return "\n".join(lines)


def _environment(buffer_bytes: int, threads: int) -> dict:
    return {
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "processor": platform.processor() or platform.machine(),
        "cpu_count": os.cpu_count(),
        "pycryptodome": HAVE_PYCRYPTODOME,
        "buffer_bytes": buffer_bytes,
        "threads": threads,
    }


def _time_runs(fn, runs: int) -> list[float]:
    samples = []
    for _ in range(runs):
        start = time.perf_counter()
        fn()
        samples.append(time.perf_counter() - start)
    return samples


def _peak_ram_mb(fn) -> float:
    tracemalloc.start()
    fn()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return peak / (1 << 20)


def _stats(label, samples, data_mb, threads, buffer_bytes, peak_ram_mb) -> RunStats:
    median = statistics.median(samples)
    return RunStats(
        label=label,
        runs=len(samples),
        data_mb=data_mb,
        median_s=median,
        min_s=min(samples),
        max_s=max(samples),
        throughput_mbps=(data_mb / median) if median else float("inf"),
        peak_ram_mb=peak_ram_mb,
        threads=threads,
        buffer_bytes=buffer_bytes,
    )


def benchmark_crypto(
    size_bytes: int = 1 << 20,
    runs: int = 5,
    mode: str = "cbc",
    buffer_bytes: int = 1 << 20,
    workers: int = 4,
) -> BenchmarkReport:
    tables = load_tables()
    key = os.urandom(BLOCK_SIZE)
    data = os.urandom(size_bytes)
    data_mb = size_bytes / (1 << 20)
    report = BenchmarkReport(environment=_environment(buffer_bytes, 1))

    own = DES(key, tables)
    iv = os.urandom(BLOCK_SIZE)

    enc_samples = _time_runs(lambda: encrypt(own, data, mode, BLOCK_SIZE, "pkcs7", iv), runs)
    enc_peak = _peak_ram_mb(lambda: encrypt(own, data, mode, BLOCK_SIZE, "pkcs7", iv))
    report.results.append(
        _stats(f"own DES {mode} encrypt (sequential)", enc_samples, data_mb, 1, buffer_bytes, enc_peak)
    )

    ct = encrypt(own, data, mode, BLOCK_SIZE, "pkcs7", iv)[1]
    dec_samples = _time_runs(lambda: decrypt(own, ct, mode, BLOCK_SIZE, "pkcs7", iv), runs)
    dec_peak = _peak_ram_mb(lambda: decrypt(own, ct, mode, BLOCK_SIZE, "pkcs7", iv))
    report.results.append(
        _stats(f"own DES {mode} decrypt (sequential)", dec_samples, data_mb, 1, buffer_bytes, dec_peak)
    )

    aligned = data[: (len(data) // BLOCK_SIZE) * BLOCK_SIZE]
    if mode == "ecb":
        par_enc_samples = _time_runs(
            lambda: ecb_encrypt_parallel(own, aligned, BLOCK_SIZE, workers), runs
        )
        report.results.append(
            _stats(f"own DES ecb encrypt (parallel x{workers})", par_enc_samples,
                   len(aligned) / (1 << 20), workers, buffer_bytes, 0.0)
        )
        ct_aligned = ecb_encrypt_parallel(own, aligned, BLOCK_SIZE, workers)
        par_dec_samples = _time_runs(
            lambda: ecb_decrypt_parallel(own, ct_aligned, BLOCK_SIZE, workers), runs
        )
        report.results.append(
            _stats(f"own DES ecb decrypt (parallel x{workers})", par_dec_samples,
                   len(aligned) / (1 << 20), workers, buffer_bytes, 0.0)
        )
    elif mode == "cbc":
        ct_aligned = encrypt(own, aligned, "cbc", BLOCK_SIZE, "pkcs7", iv)[1][:-BLOCK_SIZE]
        par_dec_samples = _time_runs(
            lambda: cbc_decrypt_parallel(own, ct_aligned, iv, BLOCK_SIZE, workers), runs
        )
        report.results.append(
            _stats(f"own DES cbc decrypt (parallel x{workers})", par_dec_samples,
                   len(ct_aligned) / (1 << 20), workers, buffer_bytes, 0.0)
        )

    if HAVE_PYCRYPTODOME:
        def _lib_enc():
            c = _PyDES.new(key, _PyDES.MODE_CBC if mode == "cbc" else _PyDES.MODE_ECB, iv=iv) \
                if mode == "cbc" else _PyDES.new(key, _PyDES.MODE_ECB)
            pad_len = 8 - (len(data) % 8) or 8
            c.encrypt(data + bytes([pad_len]) * pad_len)

        lib_samples = _time_runs(_lib_enc, runs)
        report.results.append(
            _stats(f"pycryptodome DES {mode} encrypt", lib_samples, data_mb, 1, buffer_bytes, 0.0)
        )

    return report


def benchmark_file(
    size_bytes: int,
    runs: int = 5,
    mode: str = "cbc",
    buffer_bytes: int = 1 << 20,
    tmp_dir: str | None = None,
) -> BenchmarkReport:
    import tempfile

    from .container import decrypt_file, encrypt_file
    from .des_tables import load_tables

    tables = load_tables()
    key = os.urandom(BLOCK_SIZE)
    data_mb = size_bytes / (1 << 20)
    report = BenchmarkReport(environment=_environment(buffer_bytes, 1))

    workdir = tempfile.mkdtemp(prefix="des_study_", dir=tmp_dir)
    src = os.path.join(workdir, "src.bin")
    enc = os.path.join(workdir, "src.enc")
    dec = os.path.join(workdir, "src.out")
    with open(src, "wb") as fh:
        chunk = os.urandom(min(size_bytes, 1 << 20)) or b"\0"
        written = 0
        while written < size_bytes:
            piece = chunk[: size_bytes - written]
            fh.write(piece)
            written += len(piece)

    try:
        full_enc = _time_runs(
            lambda: encrypt_file(src, enc, key, mode, "pkcs7", tables, buffer_size=buffer_bytes),
            runs,
        )
        full_enc_peak = _peak_ram_mb(
            lambda: encrypt_file(src, enc, key, mode, "pkcs7", tables, buffer_size=buffer_bytes)
        )
        report.results.append(
            _stats(f"own file encrypt ({mode}) full", full_enc, data_mb, 1, buffer_bytes, full_enc_peak)
        )
        full_dec = _time_runs(
            lambda: decrypt_file(enc, dec, key, tables, buffer_size=buffer_bytes),
            runs,
        )
        full_dec_peak = _peak_ram_mb(
            lambda: decrypt_file(enc, dec, key, tables, buffer_size=buffer_bytes)
        )
        report.results.append(
            _stats(f"own file decrypt ({mode}) full", full_dec, data_mb, 1, buffer_bytes, full_dec_peak)
        )
    finally:
        for p in (src, enc, dec):
            if os.path.exists(p):
                os.remove(p)
        os.rmdir(workdir)
    return report


def run_study(
    sizes_mb=(1, 10, 105),
    runs: int = 5,
    mode: str = "cbc",
    buffer_bytes: int = 1 << 20,
    workers: int = 4,
) -> str:
    out = []
    for size_mb in sizes_mb:
        out.append(f"\n########## {size_mb} МБ ##########")
        out.append(benchmark_crypto(int(size_mb * (1 << 20)), runs, mode, buffer_bytes, workers).to_text())
        out.append(benchmark_file(int(size_mb * (1 << 20)), runs, mode, buffer_bytes).to_text())
    return "\n".join(out)


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="Бенчмарк власного DES vs PyCryptodome")
    ap.add_argument("--size-mb", type=float, default=1.0)
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--mode", choices=("ecb", "cbc"), default="cbc")
    args = ap.parse_args()
    rep = benchmark_crypto(int(args.size_mb * (1 << 20)), args.runs, args.mode)
    print(rep.to_text())
