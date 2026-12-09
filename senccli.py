#!/usr/bin/env python3
"""Лаб3: автентифікація відправника та цифровий підпис гібридного контейнера (.senc)."""
from __future__ import annotations

import argparse
import datetime
import os
import sys

from descrypto import envelope, rsakeys, sigkeys, trust

ERRORS = (ValueError, OSError)


def _fail(message: str, code: int = 2) -> int:
    print(f"Помилка: {message}", file=sys.stderr)
    return code


def _password(given: str | None, prompt: str, needed: bool = True) -> str | None:
    if given or not needed:
        return given
    if not sys.stdin.isatty():
        raise ValueError(f"{prompt}: передайте --password")
    import getpass
    return getpass.getpass(f"{prompt}: ")


def _rsa_private(path: str, password: str | None):
    with open(path, "rb") as fh:
        encrypted = rsakeys.is_encrypted_private(fh.read(rsakeys.MAX_KEY_FILE))
    return rsakeys.load_private(path, _password(password, "Пароль до ключа дешифрування", encrypted))


def cmd_genkey(args) -> int:
    for path in (args.out_public, args.out_private):
        if os.path.exists(path) and not args.force:
            return _fail(f"Файл {path} вже існує (використайте --force)")
    try:
        key = sigkeys.generate(sigkeys.PROFILE_NAMES[args.profile])
        sigkeys.save_private(key, args.out_private, _password(args.password, "Новий пароль до ключа підпису"))
        sigkeys.save_public(key.public, args.out_public)
    except ERRORS as exc:
        return _fail(str(exc))
    print(f"Згенеровано ключ підпису {sigkeys.PROFILES[key.profile]['name']}")
    print(f"  відкритий (SPKI): {args.out_public}")
    print(f"  закритий (PKCS#8 під паролем, 0600): {args.out_private}")
    print(f"  відбиток / sender_key_id: {key.public.fingerprint}")
    print("  Звірте відбиток із колегою окремим каналом (усно, телефоном) перед додаванням до довірених.")
    return 0


def cmd_fingerprint(args) -> int:
    try:
        key = sigkeys.load_public(args.key)
    except ERRORS as exc:
        return _fail(str(exc))
    print(f"{sigkeys.PROFILES[key.profile]['name']}: {key.fingerprint}")
    return 0


def cmd_trust_add(args) -> int:
    try:
        store = trust.TrustStore(args.store)
        key = sigkeys.load_public(args.key)
        entry = store.add(args.name, key, args.fingerprint)
    except ERRORS as exc:
        return _fail(str(exc))
    print(f"Додано довіреного учасника {entry['name']!r}: {key.fingerprint}")
    return 0


def cmd_trust_list(args) -> int:
    try:
        store = trust.TrustStore(args.store)
    except ERRORS as exc:
        return _fail(str(exc))
    if not store.entries:
        print("Список довірених ключів порожній")
    for e in store.entries:
        added = datetime.datetime.fromtimestamp(e["added_at"], datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        print(f"  {e['name']:16} {sigkeys.PROFILES[e['profile']]['name']:8} "
              f"{sigkeys.format_fingerprint(bytes.fromhex(e['key_id']))}  (додано {added})")
    return 0


def cmd_trust_remove(args) -> int:
    try:
        trust.TrustStore(args.store).remove(args.name)
    except ERRORS as exc:
        return _fail(str(exc))
    print(f"Учасника {args.name!r} видалено зі списку довірених")
    return 0


def _print_signed(info: dict, out: str) -> None:
    t = info["timings"]
    print(f"Підписано -> {out}")
    print(f"  sender_key_id={info['sender_key_id'].hex()[:16]}…  recipient_id={info['recipient_id'].hex()[:16]}…")
    print(f"  message_id={info['message_id'].hex()}  created_at={info['created_at']}")
    print(f"  C2: {info['container_length']} Б, SHA-256={info['container_hash'].hex()[:16]}…")
    print(f"  хеш C2={t['hash'] * 1000:.1f} мс  підпис={t['sign'] * 1000:.2f} мс"
          + (f"  шифрування Лаб2={t['lab2_encrypt']:.2f} с" if "lab2_encrypt" in t else ""))


def cmd_sign(args) -> int:
    try:
        signer = sigkeys.load_private(args.sig_key, _password(args.password, "Пароль до ключа підпису"))
        rid = bytes.fromhex(args.recipient_id) if args.recipient_id else None
        info = envelope.sign_container(args.infile, args.outfile, signer, args.buffer, recipient_id=rid)
    except ERRORS as exc:
        return _fail(str(exc))
    _print_signed(info, args.outfile)
    return 0


def cmd_encrypt_sign(args) -> int:
    if not os.path.isfile(args.infile):
        return _fail(f"Вхідний файл не знайдено: {args.infile}")
    try:
        recipient = rsakeys.load_public(args.recipient)
        signer = sigkeys.load_private(args.sig_key, _password(args.password, "Пароль до ключа підпису"))
        info = envelope.encrypt_and_sign(args.infile, args.outfile, recipient, signer,
                                         args.algorithm, args.mode, args.padding, args.buffer)
    except ERRORS as exc:
        return _fail(str(exc))
    _print_signed(info, args.outfile)
    return 0


def cmd_verify(args) -> int:
    try:
        store = trust.TrustStore(args.store)
        with envelope.verify_envelope(args.infile, store, args.buffer) as v:
            m = v.manifest
            print(f"OK: підпис дійсний, відправник — довірений учасник {v.signer['name']!r}")
            print(f"  хеш усіх {m['container_length']} байтів C2 збігається з підписаним")
            print(f"  адресат у маніфесті = адресат у C2: {m['recipient_id'].hex()[:16]}…")
            print(f"  message_id={m['message_id'].hex()}  created_at={m['created_at']}")
            print(f"  перевірка підпису={v.timings['verify'] * 1000:.2f} мс  хеш C2={v.timings['hash'] * 1000:.1f} мс")
            print("  (дешифрування не виконувалось — для нього команда decrypt)")
    except ERRORS as exc:
        return _fail(f"{exc}. Файл ВІДХИЛЕНО.")
    return 0


def cmd_decrypt(args) -> int:
    try:
        store = trust.TrustStore(args.store)
        private = _rsa_private(args.private, args.password)
        replay = trust.ReplayLog(args.replay_log) if args.replay_log else None
        res = envelope.open_envelope(args.infile, args.outfile, store, private, replay, args.buffer)
    except ERRORS as exc:
        return _fail(f"{exc}. Вихідний файл не створено.")
    t = res["timings"]
    print(f"OK: відправник {res['signer']!r}, підпис і хеш перевірено; GCM-tag перевірено")
    print(f"Розшифровано -> {args.outfile}  ({res['c2']['orig_length']} байтів)")
    if res["retry_after_failure"]:
        print("  (повторна спроба після попереднього збою — дозволено)")
    print(f"  підпис={t['verify'] * 1000:.2f} мс  хеш C2={t['hash']:.3f} с  дешифрування Лаб2={t['lab2_decrypt']:.2f} с")
    return 0


def cmd_inspect(args) -> int:
    try:
        info = envelope.inspect(args.infile)
    except ERRORS as exc:
        return _fail(str(exc))
    print("УВАГА: структура без перевірки підпису й довіри")
    for k in ("version", "profile", "sender_key_id", "recipient_id", "message_id", "created_at",
              "container_length", "container_hash", "signature_length", "file_size"):
        v = info[k]
        print(f"  {k:18} {v.hex() if isinstance(v, bytes) else v}")
    return 0


def cmd_study(args) -> int:
    from descrypto.envelope_bench import run_envelope_study
    try:
        sizes = tuple(float(s) for s in args.sizes_mb.split(","))
        if any(s <= 0 for s in sizes) or args.runs < 1:
            raise ValueError("Розміри й кількість запусків мають бути додатними")
    except ValueError as exc:
        return _fail(str(exc))
    print(run_envelope_study(sizes, args.runs, args.algorithm, args.mode, args.buffer))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Лаб3: цифровий підпис гібридного контейнера (.senc)")
    sub = p.add_subparsers(dest="command", required=True)

    def buf(sp):
        sp.add_argument("--buffer", type=int, default=envelope.DEFAULT_BUFFER, help="буфер потокової обробки")

    sp = sub.add_parser("genkey", help="створити пару ключів підпису")
    sp.add_argument("--out-public", required=True)
    sp.add_argument("--out-private", required=True)
    sp.add_argument("--password", help="пароль до закритого ключа (інакше буде запит)")
    sp.add_argument("--profile", default="ed25519", choices=sorted(sigkeys.PROFILE_NAMES))
    sp.add_argument("--force", action="store_true")
    sp.set_defaults(func=cmd_genkey)

    sp = sub.add_parser("fingerprint", help="відбиток (sender_key_id) відкритого ключа підпису")
    sp.add_argument("--key", required=True)
    sp.set_defaults(func=cmd_fingerprint)

    sp = sub.add_parser("trust-add", help="додати учасника після звіряння відбитка")
    sp.add_argument("--store", required=True)
    sp.add_argument("--name", required=True)
    sp.add_argument("--key", required=True, help="відкритий ключ підпису учасника")
    sp.add_argument("--fingerprint", required=True, help="відбиток, звірений окремим каналом")
    sp.set_defaults(func=cmd_trust_add)

    sp = sub.add_parser("trust-list", help="показати довірені ключі")
    sp.add_argument("--store", required=True)
    sp.set_defaults(func=cmd_trust_list)

    sp = sub.add_parser("trust-remove", help="видалити учасника зі списку")
    sp.add_argument("--store", required=True)
    sp.add_argument("--name", required=True)
    sp.set_defaults(func=cmd_trust_remove)

    sp = sub.add_parser("sign", help="підписати готовий контейнер Лаб2")
    sp.add_argument("--in", dest="infile", required=True)
    sp.add_argument("--out", dest="outfile", required=True)
    sp.add_argument("--sig-key", required=True)
    sp.add_argument("--password")
    sp.add_argument("--recipient-id", help="hex; лише для C2 іншої реалізації (інакше береться з C2)")
    buf(sp)
    sp.set_defaults(func=cmd_sign)

    sp = sub.add_parser("encrypt-sign", help="зашифрувати для адресата (Лаб2) і підписати")
    sp.add_argument("--in", dest="infile", required=True)
    sp.add_argument("--out", dest="outfile", required=True)
    sp.add_argument("--recipient", required=True, help="відкритий ключ RSA-3072 адресата")
    sp.add_argument("--sig-key", required=True, help="власний закритий ключ підпису")
    sp.add_argument("--password", help="пароль до ключа підпису")
    sp.add_argument("--algorithm", default="AES-256", type=str.upper, choices=("DES", "AES-128", "AES-192", "AES-256"))
    sp.add_argument("--mode", default="gcm", choices=("ecb", "cbc", "gcm"))
    sp.add_argument("--padding", default="pkcs7", choices=("pkcs7", "pkcs5", "x923"))
    buf(sp)
    sp.set_defaults(func=cmd_encrypt_sign)

    sp = sub.add_parser("verify", help="перевірити оболонку без дешифрування")
    sp.add_argument("--in", dest="infile", required=True)
    sp.add_argument("--store", required=True)
    buf(sp)
    sp.set_defaults(func=cmd_verify)

    sp = sub.add_parser("decrypt", help="перевірити оболонку і розшифрувати")
    sp.add_argument("--in", dest="infile", required=True)
    sp.add_argument("--out", dest="outfile", required=True)
    sp.add_argument("--store", required=True)
    sp.add_argument("--private", required=True, help="власний закритий ключ RSA (Лаб2)")
    sp.add_argument("--password", help="пароль до ключа RSA")
    sp.add_argument("--replay-log", help="журнал прийнятих повідомлень (захист від повторів)")
    buf(sp)
    sp.set_defaults(func=cmd_decrypt)

    sp = sub.add_parser("inspect", help="показати структуру .senc без перевірки")
    sp.add_argument("--in", dest="infile", required=True)
    sp.set_defaults(func=cmd_inspect)

    sp = sub.add_parser("study", help="дослідження швидкодії")
    sp.add_argument("--sizes-mb", default="1,10,105")
    sp.add_argument("--runs", type=int, default=5)
    sp.add_argument("--algorithm", default="AES-128", type=str.upper)
    sp.add_argument("--mode", default="gcm")
    buf(sp)
    sp.set_defaults(func=cmd_study)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if getattr(args, "buffer", 1) < 1:
        return _fail("Розмір буфера має бути додатним")
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
