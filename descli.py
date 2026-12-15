#!/usr/bin/env python3
from __future__ import annotations

import argparse
import filecmp
import os
import sys
import tempfile

try:
    from descrypto import ciphers, compare, container, image_demo, keys
except ModuleNotFoundError:
    sys.exit("Не знайдено бібліотеку Pillow. Запустіть програму через віртуальне середовище: .venv/bin/python descli.py")
from descrypto import gm, gmkeys, hybrid, rsa, rsakeys
from descrypto.benchmark import benchmark_crypto, measure_call, run_study
from descrypto.des_tables import DESTableError, load_tables
from descrypto.gcm import AuthenticationError
from descrypto.padding import PaddingError, SCHEMES

ALL_MODES = ("ecb", "cbc", "gcm")
ERRORS = (keys.KeyError_, DESTableError, container.ContainerError, ValueError, OSError)
HYBRID_VARIANTS = ("DES", "AES-128", "AES-192", "AES-256")


def _fail(message: str, code: int = 2) -> "int":
    print(f"Помилка: {message}", file=sys.stderr)
    return code


def _load_key(args, algorithm: str | None = None) -> bytes:
    if getattr(args, "password", None):
        return keys.load_key_encrypted(args.key, args.password, algorithm=algorithm)
    return keys.load_key(args.key, algorithm=algorithm)


def _tables(args, algorithm: str):
    return load_tables(args.config) if algorithm == "DES" else None


def _describe(exc: Exception) -> str:
    if isinstance(exc, AuthenticationError):
        return f"{exc}. Вихідний файл не створено."
    if isinstance(exc, PaddingError):
        return f"{exc} (неправильний ключ або пошкоджений ciphertext). Вихідний файл не створено."
    return str(exc)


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
    key = keys.generate_key(with_parity=not args.no_parity, algorithm=args.algorithm)
    try:
        if args.password:
            keys.save_key_encrypted(key, args.out, args.password)
            print(f"Згенеровано ключ {args.algorithm} і збережено у зашифроване паролем сховище: {args.out}")
        else:
            keys.save_key(key, args.out, args.algorithm)
            print(f"Згенеровано ключ {args.algorithm} ({len(key)} байтів) і збережено: {args.out}")
    except (keys.KeyError_, OSError) as exc:
        return _fail(str(exc))
    if args.show:
        print(f"  key (hex): {key.hex()}   [демонстраційний вивід]")
    return 0


def _check_buffer(args) -> None:
    if args.buffer < 1:
        raise ValueError("Розмір буфера має бути додатним числом байтів")


def _versus(args, run) -> list[str]:
    if args.no_compare:
        return []
    with tempfile.TemporaryDirectory(prefix="crypto_cmp_") as tmp:
        cmp = run(os.path.join(tmp, "library.out"))
    if cmp is None:
        return []
    return [f"Порівняння з бібліотекою {compare.LIBRARY_NAME}:"] + compare.format_text(cmp)


def cmd_encrypt(args) -> int:
    if not os.path.isfile(args.infile):
        return _fail(f"Вхідний файл не знайдено: {args.infile}")
    try:
        _check_buffer(args)
        algorithm, mode, padding = ciphers.check_params(args.algorithm, args.mode, args.padding)
        key = _load_key(args, algorithm)
        tables = _tables(args, algorithm)
        header, own = compare.measure(lambda: container.encrypt_file(
            args.infile, args.outfile, key, mode, padding, tables,
            buffer_size=args.buffer, algorithm=algorithm,
        ), os.path.getsize(args.infile))
        versus = _versus(args, lambda lib_out: compare.compare_encrypt(
            args.infile, args.outfile, lib_out, key, own, args.buffer))
    except ERRORS as exc:
        return _fail(_describe(exc))
    print(f"Зашифровано -> {args.outfile}")
    print(f"  алгоритм={ciphers.label(algorithm, len(key))} режим={header['mode']} "
          f"padding={header['padding']} orig_len={header['orig_length']}")
    if header["mode"] == "gcm":
        print(f"  nonce={header['nonce']} tag={header['tag']}")
    elif header["iv"]:
        print(f"  iv={header['iv']}")
    print(f"  час={own['seconds']:.2f} с  пік пам'яті={own['peak_mb']:.1f} МБ")
    if versus:
        print("\n".join(versus))
    return 0


def cmd_decrypt(args) -> int:
    if not os.path.isfile(args.infile):
        return _fail(f"Вхідний файл не знайдено: {args.infile}")
    try:
        _check_buffer(args)
        key = _load_key(args)
        tables = _tables(args, ciphers.algorithm_for_key(key))
        header, own = compare.measure(lambda: container.decrypt_file(
            args.infile, args.outfile, key, tables, buffer_size=args.buffer,
        ), container.read_header(args.infile)["orig_length"])
        versus = _versus(args, lambda lib_out: compare.compare_decrypt(
            args.infile, args.outfile, lib_out, key, own, args.buffer))
    except ERRORS as exc:
        return _fail(_describe(exc))
    print(f"Розшифровано -> {args.outfile}  (відновлено {header['orig_length']} байтів)")
    print(f"  час={own['seconds']:.2f} с  пік пам'яті={own['peak_mb']:.1f} МБ")
    if versus:
        print("\n".join(versus))
    return 0


def cmd_verify(args) -> int:
    if not os.path.isfile(args.infile):
        return _fail(f"Вхідний файл не знайдено: {args.infile}")
    try:
        _check_buffer(args)
        algorithm, mode, padding = ciphers.check_params(args.algorithm, args.mode, args.padding)
        key = _load_key(args, algorithm)
        tables = _tables(args, algorithm)
    except ERRORS as exc:
        return _fail(_describe(exc))
    tmpdir = tempfile.mkdtemp(prefix="crypto_verify_")
    enc_path = os.path.join(tmpdir, "c.enc")
    dec_path = os.path.join(tmpdir, "c.out")
    try:
        container.encrypt_file(args.infile, enc_path, key, mode, padding, tables,
                               buffer_size=args.buffer, algorithm=algorithm)
        container.decrypt_file(enc_path, dec_path, key, tables, buffer_size=args.buffer)
        ok = filecmp.cmp(args.infile, dec_path, shallow=False)
    except ERRORS as exc:
        return _fail(_describe(exc))
    finally:
        for p in (enc_path, dec_path):
            if os.path.exists(p):
                os.remove(p)
        os.rmdir(tmpdir)
    if ok:
        print(f"OK: дешифрування коректне, файл відновлено байт у байт "
              f"({ciphers.label(algorithm, len(key))}, mode={mode}, padding={padding}).")
        return 0
    return _fail("НЕ ЗБІГАЄТЬСЯ: відновлений файл відрізняється від оригіналу", 1)


def cmd_demo_encrypt(args) -> int:
    if not os.path.isfile(args.infile):
        return _fail(f"Вхідний файл не знайдено: {args.infile}")
    try:
        algorithm = ciphers.parse_algorithm(args.algorithm)[0]
        key = _load_key(args, algorithm)
        meta = image_demo.encrypt_pixels(args.infile, args.outfile, key, args.mode,
                                         algorithm=algorithm)
    except ERRORS as exc:
        return _fail(str(exc))
    print(f"Демо-шифрування пікселів -> {args.outfile}  "
          f"({ciphers.label(algorithm, len(key))}, mode={meta['mode']}, iv={meta['iv']})")
    print(f"  метадані: {args.outfile}.meta.json")
    return 0


def cmd_demo_decrypt(args) -> int:
    if not os.path.isfile(args.infile):
        return _fail(f"Вхідний файл не знайдено: {args.infile}")
    try:
        key = _load_key(args, None)
        image_demo.decrypt_pixels(args.infile, args.outfile, key, args.meta)
    except ERRORS + (KeyError,) as exc:
        return _fail(str(exc))
    print(f"Демо-дешифрування пікселів -> {args.outfile}")
    return 0


def _check_bench(args) -> None:
    ciphers.check_params(args.algorithm, args.mode, "pkcs7")
    if args.runs < 1:
        raise ValueError("Кількість запусків має бути щонайменше 1")
    if args.workers < 1:
        raise ValueError("Кількість потоків має бути щонайменше 1")


def cmd_benchmark(args) -> int:
    try:
        _check_bench(args)
        if args.size_mb <= 0:
            raise ValueError("Обсяг даних має бути додатним")
    except ValueError as exc:
        return _fail(str(exc))
    report = benchmark_crypto(
        size_bytes=int(args.size_mb * (1 << 20)),
        runs=args.runs,
        mode=args.mode,
        buffer_bytes=args.buffer,
        workers=args.workers,
        algorithm=args.algorithm,
    )
    print(report.to_text())
    return 0


def cmd_study(args) -> int:
    try:
        _check_bench(args)
        sizes = tuple(float(s) for s in args.sizes_mb.split(","))
        if any(s <= 0 for s in sizes):
            raise ValueError("Розміри мають бути додатними")
    except ValueError as exc:
        return _fail(str(exc))
    print(run_study(sizes_mb=sizes, runs=args.runs, mode=args.mode, buffer_bytes=args.buffer,
                     workers=args.workers, algorithm=args.algorithm))
    return 0


# ---------- Лаб2: гібридне шифрування (RSA-OAEP-3072 + DES/AES) ----------

def _private_password(args, path: str) -> str | None:
    if getattr(args, "password", None):
        return args.password
    with open(path, "rb") as fh:
        data = fh.read(rsakeys.MAX_KEY_FILE)
    encrypted = rsakeys.is_encrypted_private(data) or gmkeys.is_encrypted_private(data)
    if not encrypted:
        return None
    if not sys.stdin.isatty():
        raise ValueError("Закритий ключ захищено паролем: передайте --password")
    import getpass
    return getpass.getpass("Пароль до закритого ключа: ")


def cmd_rsa_genkey(args) -> int:
    for path in (args.out_public, args.out_private):
        if os.path.exists(path) and not args.force:
            return _fail(f"Файл {path} вже існує (використайте --force)")
    if not args.password and not args.no_password:
        return _fail("Вкажіть --password для захисту закритого ключа або явно --no-password")
    try:
        key, seconds, _ = measure_call(lambda: rsa.generate_keypair(args.bits))
        rsakeys.save_public(key.public, args.out_public)
        rsakeys.save_private(key, args.out_private, None if args.no_password else args.password)
    except ERRORS as exc:
        return _fail(str(exc))
    print(f"Згенеровано пару RSA-{args.bits} (e=65537) за {seconds:.2f} с")
    print(f"  відкритий ключ (SPKI): {args.out_public}")
    print(f"  закритий ключ (PKCS#8{', під паролем' if args.password else ''}, 0600): {args.out_private}")
    print(f"  відбиток SHA-256: {rsakeys.format_fingerprint(rsakeys.key_id(key.public))}")
    return 0


def _is_gm_file(path: str) -> bool:
    with open(path, "rb") as fh:
        return gmkeys.is_gm_key(fh.read(rsakeys.MAX_KEY_FILE))


def _load_recipient(path: str):
    return gmkeys.load_public(path) if _is_gm_file(path) else rsakeys.load_public(path)


def _load_private(args):
    password = _private_password(args, args.private)
    if _is_gm_file(args.private):
        return gmkeys.load_private(args.private, password)
    return rsakeys.load_private(args.private, password)


def cmd_gm_genkey(args) -> int:
    for path in (args.out_public, args.out_private):
        if os.path.exists(path) and not args.force:
            return _fail(f"Файл {path} вже існує (використайте --force)")
    if not args.password and not args.no_password:
        return _fail("Вкажіть --password для захисту закритого ключа або явно --no-password")
    try:
        key, seconds, _ = measure_call(lambda: gm.generate_keypair(args.bits))
        gmkeys.save_public(key.public, args.out_public)
        gmkeys.save_private(key, args.out_private, None if args.no_password else args.password)
    except ERRORS as exc:
        return _fail(str(exc))
    print(f"Згенеровано пару Goldwasser–Micali-{args.bits} (p ≡ q ≡ 3 mod 4, y = n − 1) за {seconds:.2f} с")
    print(f"  відкритий ключ (GMPublicKey): {args.out_public}")
    print(f"  закритий ключ (GMPrivateKey{', під паролем' if args.password else ''}, 0600): {args.out_private}")
    print(f"  відбиток SHA-256: {rsakeys.format_fingerprint(gmkeys.key_id(key.public))}")
    return 0


def cmd_fingerprint(args) -> int:
    try:
        if _is_gm_file(args.key):
            pub = gmkeys.load_public(args.key, bits=None)
            print(f"Goldwasser–Micali-{pub.bits}")
            print(f"SHA-256(GMPublicKey DER): {rsakeys.format_fingerprint(gmkeys.key_id(pub))}")
            return 0
        pub = rsakeys.load_public(args.key, bits=None)
    except ERRORS as exc:
        return _fail(str(exc))
    print(f"RSA-{pub.bits}, e={pub.e}")
    print(f"SHA-256(SPKI DER): {rsakeys.format_fingerprint(rsakeys.key_id(pub))}")
    return 0


def cmd_hybrid_encrypt(args) -> int:
    if not os.path.isfile(args.infile):
        return _fail(f"Вхідний файл не знайдено: {args.infile}")
    try:
        _check_buffer(args)
        recipient = _load_recipient(args.recipient)
        alg = ciphers.parse_algorithm(args.algorithm)[0]
        info, seconds, peak = measure_call(lambda: hybrid.encrypt_file(
            args.infile, args.outfile, recipient, args.algorithm, args.mode, args.padding,
            _tables(args, alg), args.buffer))
    except ERRORS as exc:
        return _fail(_describe(exc))
    t = info["timings"]
    print(f"Зашифровано для адресата {rsakeys.format_fingerprint(info['recipient_id'])[:39]}… -> {args.outfile}")
    print(f"  {hybrid.PROFILES[info['profile']]['name']}; файл: {ciphers.label(info['algorithm'], info['key_bits'] // 8)}"
          f" {info['mode'].upper()} padding={info['padding']}")
    print(f"  заголовок={info['header_size']} Б, wrapped_fek={len(info['wrapped_fek'])} Б")
    print(f"  захист FEK={t['fek_wrap'] * 1000:.1f} мс  дані={t['data']:.2f} с  усього={seconds:.2f} с  "
          f"пік пам'яті={peak:.1f} МБ")
    return 0


def cmd_hybrid_decrypt(args) -> int:
    if not os.path.isfile(args.infile):
        return _fail(f"Вхідний файл не знайдено: {args.infile}")
    try:
        _check_buffer(args)
        private = _load_private(args)
        alg = hybrid.read_header(args.infile)["algorithm"]
        info, seconds, peak = measure_call(lambda: hybrid.decrypt_file(
            args.infile, args.outfile, private, _tables(args, alg), args.buffer))
    except ERRORS as exc:
        return _fail(_describe(exc))
    t = info["timings"]
    print(f"Розшифровано -> {args.outfile}  (відновлено {info['orig_length']} байтів, тип {info['orig_type'] or '—'})")
    print(f"  відновлення FEK={t['fek_unwrap'] * 1000:.1f} мс  дані={t['data']:.2f} с  усього={seconds:.2f} с  "
          f"пік пам'яті={peak:.1f} МБ")
    return 0


def cmd_hybrid_inspect(args) -> int:
    try:
        h = hybrid.describe(hybrid.read_header(args.infile))
    except ERRORS as exc:
        return _fail(str(exc))
    for k in ("version", "profile_name", "algorithm", "key_bits", "mode", "padding", "orig_type",
              "orig_length", "iv", "nonce", "tag_length", "recipient_id", "header_size",
              "ciphertext_length", "file_size"):
        print(f"  {k:18} {h[k]}")
    print(f"  {'wrapped_fek':18} {h['wrapped_fek'][:32]}… ({len(h['wrapped_fek']) // 2} Б)")
    return 0


def cmd_hybrid_study(args) -> int:
    from descrypto.hybrid_bench import run_hybrid_study
    try:
        sizes = tuple(float(s) for s in args.sizes_mb.split(","))
        if any(s <= 0 for s in sizes) or args.runs < 1:
            raise ValueError("Розміри й кількість запусків мають бути додатними")
        ciphers.check_params(ciphers.parse_algorithm(args.algorithm)[0], args.mode, args.padding)
    except ValueError as exc:
        return _fail(str(exc))
    print(run_hybrid_study(sizes, args.runs, args.algorithm, args.mode, args.padding,
                           args.buffer, args.keygen_runs, args.profile))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Консольний інтерфейс до навчальних реалізацій DES і AES")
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
        sp.add_argument("--no-compare", action="store_true",
                        help="не запускати ту саму операцію в PyCryptodome (лише AES)")

    sp = sub.add_parser("checktables", help="перевірити конфігурацію таблиць DES")
    sp.set_defaults(func=cmd_checktables)

    def alg_arg(sp, variants=ciphers.VARIANTS, default="DES"):
        sp.add_argument("--algorithm", default=default, type=str.upper, choices=variants,
                        help="алгоритм (для AES довжину ключа визначає файл ключа)")

    sp = sub.add_parser("genkey", help="згенерувати та зберегти ключ DES або AES")
    sp.add_argument("--out", required=True)
    alg_arg(sp)
    sp.add_argument("--password", help="зберегти у зашифроване паролем сховище")
    sp.add_argument("--no-parity", action="store_true", help="не встановлювати біти парності")
    sp.add_argument("--force", action="store_true")
    sp.add_argument("--show", action="store_true", help="демонстраційно вивести ключ (hex)")
    sp.set_defaults(func=cmd_genkey)

    sp = sub.add_parser("encrypt", help="зашифрувати файл у контейнер .enc")
    key_args(sp); io_args(sp); alg_arg(sp, ciphers.ALGORITHMS)
    sp.add_argument("--mode", default="cbc", choices=ALL_MODES, help="gcm — лише для AES")
    sp.add_argument("--padding", default="pkcs7", choices=SCHEMES, help="для gcm не застосовується")
    sp.set_defaults(func=cmd_encrypt)

    sp = sub.add_parser("decrypt", help="розшифрувати контейнер .enc")
    key_args(sp); io_args(sp)
    sp.set_defaults(func=cmd_decrypt)

    sp = sub.add_parser("verify", help="перевірити коректність дешифрування (roundtrip)")
    key_args(sp); alg_arg(sp, ciphers.ALGORITHMS)
    sp.add_argument("--in", dest="infile", required=True)
    sp.add_argument("--mode", default="cbc", choices=ALL_MODES)
    sp.add_argument("--padding", default="pkcs7", choices=SCHEMES)
    sp.add_argument("--buffer", type=int, default=container.DEFAULT_BUFFER)
    sp.set_defaults(func=cmd_verify)

    sp = sub.add_parser("demo-encrypt", help="демо-шифрування пікселів (ECB vs CBC)")
    key_args(sp); io_args(sp); alg_arg(sp, ciphers.ALGORITHMS)
    sp.add_argument("--mode", default="ecb", choices=image_demo.DEMO_MODES)
    sp.set_defaults(func=cmd_demo_encrypt)

    sp = sub.add_parser("demo-decrypt", help="демо-дешифрування пікселів")
    key_args(sp); io_args(sp)
    sp.add_argument("--meta", help="шлях до .meta.json (типово поруч із вхідним файлом)")
    sp.set_defaults(func=cmd_demo_decrypt)

    sp = sub.add_parser("benchmark", help="порівняти швидкодію власних DES/AES і PyCryptodome")
    alg_arg(sp)
    sp.add_argument("--size-mb", type=float, default=0.5,
                    help="обсяг даних; власний DES ~0.15 МБ/с, AES ~0.9 МБ/с, тож великі значення довгі")
    sp.add_argument("--runs", type=int, default=5)
    sp.add_argument("--mode", default="cbc", choices=ALL_MODES)
    sp.add_argument("--buffer", type=int, default=container.DEFAULT_BUFFER)
    sp.add_argument("--workers", type=int, default=4,
                    help="кількість потоків для паралельного порівняння (ecb encrypt/decrypt, cbc decrypt)")
    sp.set_defaults(func=cmd_benchmark)

    sp = sub.add_parser("study", help="повне дослідження продуктивності (розділ 9)")
    alg_arg(sp)
    sp.add_argument("--sizes-mb", default="1,10,105", help="перелік розмірів через кому")
    sp.add_argument("--runs", type=int, default=5)
    sp.add_argument("--mode", default="cbc", choices=ALL_MODES)
    sp.add_argument("--buffer", type=int, default=container.DEFAULT_BUFFER)
    sp.add_argument("--workers", type=int, default=4,
                    help="кількість потоків для паралельного порівняння")
    sp.set_defaults(func=cmd_study)

    sp = sub.add_parser("rsa-genkey", help="Лаб2: згенерувати пару RSA-3072 для захисту FEK")
    sp.add_argument("--out-public", required=True, help="відкритий ключ (SPKI, .pem або .der)")
    sp.add_argument("--out-private", required=True, help="закритий ключ (PKCS#8 PEM)")
    sp.add_argument("--password", help="захистити закритий ключ паролем (PBES2)")
    sp.add_argument("--no-password", action="store_true", help="зберегти закритий ключ без пароля")
    sp.add_argument("--bits", type=int, default=rsa.DEFAULT_BITS, choices=(rsa.DEFAULT_BITS,))
    sp.add_argument("--force", action="store_true")
    sp.set_defaults(func=cmd_rsa_genkey)

    sp = sub.add_parser("gm-genkey", help="Лаб2: згенерувати пару Goldwasser–Micali-3072 для захисту FEK")
    sp.add_argument("--out-public", required=True, help="відкритий ключ (GM PUBLIC KEY, .pem або .der)")
    sp.add_argument("--out-private", required=True, help="закритий ключ (GM PRIVATE KEY PEM)")
    sp.add_argument("--password", help="захистити закритий ключ паролем (PBES2)")
    sp.add_argument("--no-password", action="store_true", help="зберегти закритий ключ без пароля")
    sp.add_argument("--bits", type=int, default=gm.DEFAULT_BITS, choices=(gm.DEFAULT_BITS,))
    sp.add_argument("--force", action="store_true")
    sp.set_defaults(func=cmd_gm_genkey)

    sp = sub.add_parser("fingerprint", help="Лаб2: відбиток SHA-256 відкритого ключа RSA або GM")
    sp.add_argument("--key", required=True)
    sp.set_defaults(func=cmd_fingerprint)

    sp = sub.add_parser("hybrid-encrypt", help="Лаб2: зашифрувати файл для адресата (контейнер v2)")
    sp.add_argument("--in", dest="infile", required=True)
    sp.add_argument("--out", dest="outfile", required=True)
    sp.add_argument("--recipient", required=True, help="відкритий ключ адресата: RSA-3072 або GM-3072")
    sp.add_argument("--algorithm", default="AES-256", type=str.upper, choices=HYBRID_VARIANTS)
    sp.add_argument("--mode", default="gcm", choices=ALL_MODES)
    sp.add_argument("--padding", default="pkcs7", choices=SCHEMES, help="для gcm не застосовується")
    sp.add_argument("--buffer", type=int, default=hybrid.DEFAULT_BUFFER)
    sp.set_defaults(func=cmd_hybrid_encrypt)

    sp = sub.add_parser("hybrid-decrypt", help="Лаб2: розшифрувати контейнер v2 своїм закритим ключем")
    sp.add_argument("--in", dest="infile", required=True)
    sp.add_argument("--out", dest="outfile", required=True)
    sp.add_argument("--private", required=True, help="закритий ключ RSA (PKCS#8 PEM) або GM (GM PRIVATE KEY PEM)")
    sp.add_argument("--password", help="пароль до закритого ключа (інакше буде запит)")
    sp.add_argument("--buffer", type=int, default=hybrid.DEFAULT_BUFFER)
    sp.set_defaults(func=cmd_hybrid_decrypt)

    sp = sub.add_parser("hybrid-inspect", help="Лаб2: показати заголовок контейнера v2")
    sp.add_argument("--in", dest="infile", required=True)
    sp.set_defaults(func=cmd_hybrid_inspect)

    sp = sub.add_parser("hybrid-study", help="Лаб2: дослідження швидкодії гібридної схеми")
    sp.add_argument("--sizes-mb", default="1,10,105")
    sp.add_argument("--runs", type=int, default=5)
    sp.add_argument("--keygen-runs", type=int, default=5)
    sp.add_argument("--profile", default="rsa", choices=("rsa", "gm"))
    sp.add_argument("--algorithm", default="AES-128", type=str.upper, choices=HYBRID_VARIANTS)
    sp.add_argument("--mode", default="gcm", choices=ALL_MODES)
    sp.add_argument("--padding", default="pkcs7", choices=SCHEMES)
    sp.add_argument("--buffer", type=int, default=hybrid.DEFAULT_BUFFER)
    sp.set_defaults(func=cmd_hybrid_study)

    return p


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
