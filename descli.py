#!/usr/bin/env python3
from __future__ import annotations

import argparse
import filecmp
import os
import sys
import tempfile

from descrypto import container, image_demo, keys
from descrypto.benchmark import benchmark_crypto, measure_call, run_study
from descrypto.des_tables import DESTableError, load_tables
from descrypto.modes import MODES
from descrypto.padding import SCHEMES


def _fail(message: str, code: int = 2) -> "int":
    print(f"Помилка: {message}", file=sys.stderr)
    return code


def _load_key(args) -> bytes:
    if getattr(args, "password", None):
        return keys.load_key_encrypted(args.key, args.password, require_parity=False)
    return keys.load_key(args.key, require_parity=False)


def cmd_checktables(args) -> int:
    try:
        tables = load_tables(args.config)
    except DESTableError as exc:
        return _fail(str(exc))
    print(f"OK: таблиці DES з {args.config or 'config/des_tables.json'} коректні.")
    print(f"  IP/FP: 64  E: 48  P: 32  PC1: 56  PC2: 48  S-блоків: {len(tables.SBOXES)}")
    print(f"  Зсуви: {list(tables.SHIFTS)}  (сума {sum(tables.SHIFTS)})")
    return 0


def cmd_genkey(args) -> int:
    if os.path.exists(args.out) and not args.force:
        return _fail(f"Файл {args.out} вже існує (використайте --force)")
    key = keys.generate_key(with_parity=not args.no_parity)
    try:
        if args.password:
            keys.save_key_encrypted(key, args.out, args.password)
            print(f"Згенеровано ключ DES і збережено у зашифроване паролем сховище: {args.out}")
        else:
            keys.save_key(key, args.out)
            print(f"Згенеровано ключ DES (8 байтів) і збережено: {args.out}")
    except (keys.KeyError_, OSError) as exc:
        return _fail(str(exc))
    if args.show:
        print(f"  key (hex): {key.hex()}   [демонстраційний вивід]")
    return 0


def cmd_encrypt(args) -> int:
    if args.mode not in MODES:
        return _fail(f"Режим має бути одним із {MODES}")
    if args.padding not in SCHEMES:
        return _fail(f"Padding має бути одним із {SCHEMES}")
    if not os.path.isfile(args.infile):
        return _fail(f"Вхідний файл не знайдено: {args.infile}")
    try:
        key = _load_key(args)
        tables = load_tables(args.config)
        header, seconds, peak_mb = measure_call(lambda: container.encrypt_file(
            args.infile, args.outfile, key, args.mode, args.padding, tables,
            buffer_size=args.buffer,
        ))
    except (keys.KeyError_, DESTableError, container.ContainerError, ValueError, OSError) as exc:
        return _fail(str(exc))
    print(f"Зашифровано -> {args.outfile}")
    print(f"  режим={header['mode']} padding={header['padding']} "
          f"iv={header['iv']} orig_len={header['orig_length']}")
    print(f"  час={seconds:.2f} с  пік пам'яті={peak_mb:.1f} МБ")
    return 0


def cmd_decrypt(args) -> int:
    if not os.path.isfile(args.infile):
        return _fail(f"Вхідний файл не знайдено: {args.infile}")
    try:
        key = _load_key(args)
        tables = load_tables(args.config)
        header, seconds, peak_mb = measure_call(lambda: container.decrypt_file(
            args.infile, args.outfile, key, tables, buffer_size=args.buffer,
        ))
    except (keys.KeyError_, DESTableError, container.ContainerError, ValueError, OSError) as exc:
        return _fail(str(exc))
    print(f"Розшифровано -> {args.outfile}  (відновлено {header['orig_length']} байтів)")
    print(f"  час={seconds:.2f} с  пік пам'яті={peak_mb:.1f} МБ")
    return 0


def cmd_verify(args) -> int:
    if not os.path.isfile(args.infile):
        return _fail(f"Вхідний файл не знайдено: {args.infile}")
    try:
        key = _load_key(args)
        tables = load_tables(args.config)
    except (keys.KeyError_, DESTableError) as exc:
        return _fail(str(exc))
    tmpdir = tempfile.mkdtemp(prefix="des_verify_")
    enc_path = os.path.join(tmpdir, "c.enc")
    dec_path = os.path.join(tmpdir, "c.out")
    try:
        container.encrypt_file(args.infile, enc_path, key, args.mode, args.padding, tables,
                               buffer_size=args.buffer)
        container.decrypt_file(enc_path, dec_path, key, tables, buffer_size=args.buffer)
        ok = filecmp.cmp(args.infile, dec_path, shallow=False)
    except (container.ContainerError, ValueError) as exc:
        return _fail(str(exc))
    finally:
        for p in (enc_path, dec_path):
            if os.path.exists(p):
                os.remove(p)
        os.rmdir(tmpdir)
    if ok:
        print(f"OK: дешифрування коректне, файл відновлено байт у байт "
              f"(mode={args.mode}, padding={args.padding}).")
        return 0
    return _fail("НЕ ЗБІГАЄТЬСЯ: відновлений файл відрізняється від оригіналу", 1)


def cmd_demo_encrypt(args) -> int:
    if not os.path.isfile(args.infile):
        return _fail(f"Вхідний файл не знайдено: {args.infile}")
    try:
        key = _load_key(args)
        meta = image_demo.encrypt_pixels(args.infile, args.outfile, key, args.mode)
    except (keys.KeyError_, ValueError, OSError) as exc:
        return _fail(str(exc))
    print(f"Демо-шифрування пікселів -> {args.outfile}  (mode={meta['mode']}, iv={meta['iv']})")
    print(f"  метадані: {args.outfile}.meta.json")
    return 0


def cmd_demo_decrypt(args) -> int:
    if not os.path.isfile(args.infile):
        return _fail(f"Вхідний файл не знайдено: {args.infile}")
    try:
        key = _load_key(args)
        image_demo.decrypt_pixels(args.infile, args.outfile, key, args.meta)
    except (keys.KeyError_, ValueError, OSError, KeyError) as exc:
        return _fail(str(exc))
    print(f"Демо-дешифрування пікселів -> {args.outfile}")
    return 0


def cmd_benchmark(args) -> int:
    report = benchmark_crypto(
        size_bytes=int(args.size_mb * (1 << 20)),
        runs=args.runs,
        mode=args.mode,
        buffer_bytes=args.buffer,
        workers=args.workers,
    )
    print(report.to_text())
    return 0


def cmd_study(args) -> int:
    sizes = tuple(float(s) for s in args.sizes_mb.split(","))
    print(run_study(sizes_mb=sizes, runs=args.runs, mode=args.mode, buffer_bytes=args.buffer,
                     workers=args.workers))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Консольний інтерфейс до навчальної реалізації DES")
    p.add_argument("--config", help="шлях до JSON з таблицями DES")
    sub = p.add_subparsers(dest="command", required=True)

    def key_args(sp):
        sp.add_argument("--key", required=True, help="файл ключа (.bin або зашифроване сховище)")
        sp.add_argument("--password", help="пароль до зашифрованого сховища ключа")

    def io_args(sp):
        sp.add_argument("--in", dest="infile", required=True)
        sp.add_argument("--out", dest="outfile", required=True)
        sp.add_argument("--buffer", type=int, default=container.DEFAULT_BUFFER,
                        help="розмір буфера потокової обробки, байтів")

    sp = sub.add_parser("checktables", help="перевірити конфігурацію таблиць DES")
    sp.set_defaults(func=cmd_checktables)

    sp = sub.add_parser("genkey", help="згенерувати та зберегти ключ DES")
    sp.add_argument("--out", required=True)
    sp.add_argument("--password", help="зберегти у зашифроване паролем сховище")
    sp.add_argument("--no-parity", action="store_true", help="не встановлювати біти парності")
    sp.add_argument("--force", action="store_true")
    sp.add_argument("--show", action="store_true", help="демонстраційно вивести ключ (hex)")
    sp.set_defaults(func=cmd_genkey)

    sp = sub.add_parser("encrypt", help="зашифрувати файл у контейнер .enc")
    key_args(sp); io_args(sp)
    sp.add_argument("--mode", default="cbc", choices=MODES)
    sp.add_argument("--padding", default="pkcs7", choices=SCHEMES)
    sp.set_defaults(func=cmd_encrypt)

    sp = sub.add_parser("decrypt", help="розшифрувати контейнер .enc")
    key_args(sp); io_args(sp)
    sp.set_defaults(func=cmd_decrypt)

    sp = sub.add_parser("verify", help="перевірити коректність дешифрування (roundtrip)")
    key_args(sp)
    sp.add_argument("--in", dest="infile", required=True)
    sp.add_argument("--mode", default="cbc", choices=MODES)
    sp.add_argument("--padding", default="pkcs7", choices=SCHEMES)
    sp.add_argument("--buffer", type=int, default=container.DEFAULT_BUFFER)
    sp.set_defaults(func=cmd_verify)

    sp = sub.add_parser("demo-encrypt", help="демо-шифрування пікселів (ECB vs CBC)")
    key_args(sp); io_args(sp)
    sp.add_argument("--mode", default="ecb", choices=("ecb", "cbc"))
    sp.set_defaults(func=cmd_demo_encrypt)

    sp = sub.add_parser("demo-decrypt", help="демо-дешифрування пікселів")
    key_args(sp); io_args(sp)
    sp.add_argument("--meta", help="шлях до .meta.json (типово поруч із вхідним файлом)")
    sp.set_defaults(func=cmd_demo_decrypt)

    sp = sub.add_parser("benchmark", help="порівняти швидкодію власного DES і PyCryptodome")
    sp.add_argument("--size-mb", type=float, default=0.5,
                    help="обсяг даних; власний DES ~0.15 МБ/с, тож великі значення довгі")
    sp.add_argument("--runs", type=int, default=5)
    sp.add_argument("--mode", default="cbc", choices=("ecb", "cbc"))
    sp.add_argument("--buffer", type=int, default=container.DEFAULT_BUFFER)
    sp.add_argument("--workers", type=int, default=4,
                    help="кількість потоків для паралельного порівняння (ecb encrypt/decrypt, cbc decrypt)")
    sp.set_defaults(func=cmd_benchmark)

    sp = sub.add_parser("study", help="повне дослідження продуктивності (розділ 9)")
    sp.add_argument("--sizes-mb", default="1,10,105", help="перелік розмірів через кому")
    sp.add_argument("--runs", type=int, default=5)
    sp.add_argument("--mode", default="cbc", choices=("ecb", "cbc"))
    sp.add_argument("--buffer", type=int, default=container.DEFAULT_BUFFER)
    sp.add_argument("--workers", type=int, default=4,
                    help="кількість потоків для паралельного порівняння")
    sp.set_defaults(func=cmd_study)

    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
