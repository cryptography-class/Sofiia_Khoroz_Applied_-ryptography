#!/usr/bin/env python3
"""Обмін у парі (Лаб2 + Лаб3) кількома простими командами.

Кожен учасник запускає цей скрипт на своєму комп'ютері. Усі дані лежать у теці
pair_data/ поруч зі скриптом:
    pair_data/my/                 мої ВІДКРИТІ ключі — їх надсилаю партнеру
    pair_data/private/            мої ЗАКРИТІ ключі — нікому не надсилати
    pair_data/contacts/<ім'я>/    перевірені відкриті ключі партнера
    pair_data/trust.json          список довірених ключів підпису
    pair_data/replay.log          журнал прийнятих повідомлень (захист від повторів)

Порядок:
    1. python pair.py setup --name Ім'я
    2. надіслати партнеру файли з pair_data/my/, отримати його файли
    3. python pair.py trust --name Партнер --enc-key ...enc.pub.pem --sig-key ...sig.pub.pem
       (відбитки звірити голосом/в окремому месенджері)
    4. python pair.py send --to Партнер --in фото.png
    5. python pair.py receive --in файл.senc
    6. python pair.py tamper --in файл.senc     (демонстрація відмови після підміни)
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from descrypto import envelope, rsa, rsakeys, sigkeys, trust  # noqa: E402

DATA = os.path.join(HERE, "pair_data")
MY = os.path.join(DATA, "my")
PRIVATE = os.path.join(DATA, "private")
CONTACTS = os.path.join(DATA, "contacts")
PROFILE = os.path.join(DATA, "profile.json")
TRUST = os.path.join(DATA, "trust.json")
REPLAY = os.path.join(DATA, "replay.log")
ENC_PRIV = os.path.join(PRIVATE, "enc.key.pem")
SIG_PRIV = os.path.join(PRIVATE, "sig.key.pem")


def fail(message: str) -> int:
    print(f"\n✗ ПОМИЛКА: {message}", file=sys.stderr)
    return 2


def ask_password(given: str | None, prompt: str, confirm: bool = False) -> str:
    if given:
        return given
    while True:
        pw = getpass.getpass(f"{prompt}: ")
        if not pw:
            print("Пароль не може бути порожнім.")
            continue
        if confirm and getpass.getpass("Повторіть пароль: ") != pw:
            print("Паролі не збігаються, спробуйте ще раз.")
            continue
        return pw


def load_profile() -> dict:
    if not os.path.exists(PROFILE):
        raise ValueError("Спочатку виконайте: python pair.py setup --name ВашеІм'я")
    with open(PROFILE, encoding="utf-8") as fh:
        return json.load(fh)


def safe_name(name: str) -> str:
    cleaned = "".join(c for c in name.strip() if c.isalnum() or c in "-_")
    if not cleaned:
        raise ValueError("Ім'я має містити літери або цифри")
    return cleaned


def contact_dir(name: str) -> str:
    return os.path.join(CONTACTS, safe_name(name))


def show_fingerprints(enc_fp: str, sig_fp: str) -> None:
    print(f"  ключ шифрування (RSA-3072, Лаб2): {enc_fp}")
    print(f"  ключ підпису    (Ed25519, Лаб3):  {sig_fp}")


# ---------- команди ----------

def cmd_setup(args) -> int:
    name = safe_name(args.name)
    if os.path.exists(PROFILE) and not args.force:
        p = load_profile()
        return fail(f"Ключі вже створено для {p['name']!r}. Щоб створити нові: --force")
    os.makedirs(MY, exist_ok=True)
    os.makedirs(PRIVATE, exist_ok=True)
    os.makedirs(CONTACTS, exist_ok=True)
    print(f"Створюю ключі для {name}. Пароль захищає ваші закриті ключі — запам'ятайте його.")
    password = ask_password(args.password, "Новий пароль", confirm=True)

    print("Генерую RSA-3072 для захисту FEK (кілька секунд)…")
    enc = rsa.generate_keypair()
    rsakeys.save_private(enc, ENC_PRIV, password)
    enc_pub = os.path.join(MY, f"{name}.enc.pub.pem")
    rsakeys.save_public(enc.public, enc_pub)

    print("Генерую Ed25519 для підпису…")
    sig = sigkeys.generate()
    sigkeys.save_private(sig, SIG_PRIV, password)
    sig_pub = os.path.join(MY, f"{name}.sig.pub.pem")
    sigkeys.save_public(sig.public, sig_pub)

    enc_fp = rsakeys.format_fingerprint(rsakeys.key_id(enc.public))
    with open(PROFILE, "w", encoding="utf-8") as fh:
        json.dump({"name": name, "enc_fingerprint": enc_fp, "sig_fingerprint": sig.public.fingerprint}, fh,
                  ensure_ascii=False, indent=2)
    with open(os.path.join(MY, f"{name}.fingerprints.txt"), "w", encoding="utf-8") as fh:
        fh.write(f"{name}\nключ шифрування: {enc_fp}\nключ підпису:    {sig.public.fingerprint}\n")

    print(f"\n✓ Готово. Надішліть партнеру файли з теки {os.path.relpath(MY)}:")
    print(f"    {os.path.basename(enc_pub)}\n    {os.path.basename(sig_pub)}")
    print("  Ваші відбитки (продиктуйте їх партнеру голосом або в іншому месенджері):")
    show_fingerprints(enc_fp, sig.public.fingerprint)
    print(f"  Теку {os.path.relpath(PRIVATE)} НІКОМУ не надсилайте.")
    return 0


def cmd_whoami(args) -> int:
    p = load_profile()
    print(f"Я: {p['name']}")
    show_fingerprints(p["enc_fingerprint"], p["sig_fingerprint"])
    store = trust.TrustStore(TRUST)
    names = sorted(os.listdir(CONTACTS)) if os.path.isdir(CONTACTS) else []
    print("Партнери: " + (", ".join(names) if names else "ще немає (команда trust)"))
    for e in store.entries:
        print(f"  довірений підпис {e['name']}: {sigkeys.format_fingerprint(bytes.fromhex(e['key_id']))}")
    return 0


def _confirm(label: str, actual: str, given: str | None) -> None:
    print(f"\nВідбиток {label}, обчислений із файла:\n    {actual}")
    if given is None:
        given = input("Введіть відбиток, який партнер продиктував вам окремим каналом\n> ")
    try:
        ok = sigkeys.parse_fingerprint(given) == sigkeys.parse_fingerprint(actual)
    except ValueError:
        ok = False
    if not ok:
        raise ValueError(f"Відбиток {label} НЕ збігається. Ключ не додано — можлива підміна!")
    print("  ✓ збігається")


def cmd_trust(args) -> int:
    load_profile()
    name = safe_name(args.name)
    enc_pub = rsakeys.load_public(args.enc_key)
    sig_pub = sigkeys.load_public(args.sig_key)
    enc_fp = rsakeys.format_fingerprint(rsakeys.key_id(enc_pub))
    _confirm("ключа шифрування", enc_fp, args.enc_fingerprint)
    _confirm("ключа підпису", sig_pub.fingerprint, args.sig_fingerprint)
    store = trust.TrustStore(TRUST)
    store.add(name, sig_pub, sig_pub.fingerprint)
    folder = contact_dir(name)
    os.makedirs(folder, exist_ok=True)
    rsakeys.save_public(enc_pub, os.path.join(folder, "enc.pub.pem"))
    sigkeys.save_public(sig_pub, os.path.join(folder, "sig.pub.pem"))
    print(f"\n✓ Ключі {name} додано до довірених. Тепер можна: python pair.py send --to {name} --in файл")
    return 0


def cmd_send(args) -> int:
    me = load_profile()
    folder = contact_dir(args.to)
    if not os.path.isdir(folder):
        return fail(f"Невідомий партнер {args.to!r}. Спочатку команда trust.")
    if not os.path.isfile(args.infile):
        return fail(f"Файл не знайдено: {args.infile}")
    recipient = rsakeys.load_public(os.path.join(folder, "enc.pub.pem"))
    signer = sigkeys.load_private(SIG_PRIV, ask_password(args.password, "Пароль до ваших ключів"))
    out = args.outfile or f"{os.path.splitext(args.infile)[0]}_from_{me['name']}_to_{safe_name(args.to)}.senc"
    print(f"Шифрую ({args.algorithm} {args.mode.upper()}) для {args.to} і підписую…")
    info = envelope.encrypt_and_sign(args.infile, out, recipient, signer, args.algorithm, args.mode, args.padding)
    print(f"\n✓ Готово: {out}  ({os.path.getsize(out)} байтів)")
    print(f"  message_id={info['message_id'].hex()}")
    print(f"  Надішліть цей файл партнеру. Розшифрувати його зможе лише {args.to}.")
    return 0


def cmd_receive(args) -> int:
    load_profile()
    if not os.path.isfile(args.infile):
        return fail(f"Файл не знайдено: {args.infile}")
    store = trust.TrustStore(TRUST)
    private = rsakeys.load_private(ENC_PRIV, ask_password(args.password, "Пароль до ваших ключів"))
    if args.outfile:
        out = args.outfile
    else:
        c2_type = ""
        try:
            with envelope.verify_envelope(args.infile, store) as v:
                c2_type = v.c2_header["orig_type"]
        except ValueError:
            pass  # точну причину покаже open_envelope нижче
        out = os.path.splitext(args.infile)[0] + "_received" + c2_type
    replay = None if args.allow_replay else trust.ReplayLog(REPLAY)
    print("Перевіряю формат, довіру до відправника, підпис, хеш C2, адресата; дешифрую…")
    try:
        res = envelope.open_envelope(args.infile, out, store, private, replay)
    except ValueError as exc:
        return fail(f"{exc}\n  Файл ВІДХИЛЕНО, розшифрований файл не створено.")
    print(f"\n✓ Відправник: {res['signer']} (підпис дійсний, ключ довірений)")
    print("✓ C2 не змінено після підписання; адресат — ви; GCM-tag правильний")
    print(f"✓ Розшифровано: {out}  ({res['c2']['orig_length']} байтів)")
    return 0


def cmd_tamper(args) -> int:
    with open(args.infile, "rb") as fh:
        data = bytearray(fh.read())
    info = envelope.inspect(args.infile)
    regions = {
        "c2": info["container_offset"] + info["container_length"] // 2,
        "signature": len(data) - 10,
        "manifest": envelope.PREFIX.size + 50,  # усередині recipient_id
    }
    pos = regions[args.where]
    data[pos] ^= 0x01
    out = args.outfile or os.path.splitext(args.infile)[0] + f"_tampered_{args.where}.senc"
    with open(out, "wb") as fh:
        fh.write(data)
    print(f"Змінено один біт ({args.where}, байт {pos}) → {out}")
    print(f"Перевірте: python pair.py receive --in {out}   (має бути відмова)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Обмін зашифрованими й підписаними файлами в парі (Лаб2 + Лаб3)")
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("setup", help="1) створити свої ключі")
    sp.add_argument("--name", required=True, help="ваше ім'я латиницею, напр. Sofiia")
    sp.add_argument("--password")
    sp.add_argument("--force", action="store_true")
    sp.set_defaults(func=cmd_setup)

    sp = sub.add_parser("whoami", help="показати свої відбитки й партнерів")
    sp.set_defaults(func=cmd_whoami)

    sp = sub.add_parser("trust", help="2) додати партнера після звіряння відбитків")
    sp.add_argument("--name", required=True)
    sp.add_argument("--enc-key", required=True, help="файл партнера *.enc.pub.pem")
    sp.add_argument("--sig-key", required=True, help="файл партнера *.sig.pub.pem")
    sp.add_argument("--enc-fingerprint", help="інакше програма запитає")
    sp.add_argument("--sig-fingerprint", help="інакше програма запитає")
    sp.set_defaults(func=cmd_trust)

    sp = sub.add_parser("send", help="3) зашифрувати файл для партнера й підписати")
    sp.add_argument("--to", required=True)
    sp.add_argument("--in", dest="infile", required=True)
    sp.add_argument("--out", dest="outfile")
    sp.add_argument("--password")
    sp.add_argument("--algorithm", default="AES-256", type=str.upper, choices=("DES", "AES-128", "AES-192", "AES-256"))
    sp.add_argument("--mode", default="gcm", choices=("ecb", "cbc", "gcm"))
    sp.add_argument("--padding", default="pkcs7", choices=("pkcs7", "pkcs5", "x923"))
    sp.set_defaults(func=cmd_send)

    sp = sub.add_parser("receive", help="4) перевірити й розшифрувати файл від партнера")
    sp.add_argument("--in", dest="infile", required=True)
    sp.add_argument("--out", dest="outfile")
    sp.add_argument("--password")
    sp.add_argument("--allow-replay", action="store_true", help="не перевіряти повторне надсилання")
    sp.set_defaults(func=cmd_receive)

    sp = sub.add_parser("tamper", help="5) зіпсувати копію .senc для демонстрації відмови")
    sp.add_argument("--in", dest="infile", required=True)
    sp.add_argument("--out", dest="outfile")
    sp.add_argument("--where", default="c2", choices=("c2", "signature", "manifest"))
    sp.set_defaults(func=cmd_tamper)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, OSError) as exc:
        return fail(str(exc))
    except KeyboardInterrupt:
        return fail("перервано")


if __name__ == "__main__":
    sys.exit(main())
