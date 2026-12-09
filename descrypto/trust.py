"""Локальний список довірених ключів підпису та журнал прийнятих повідомлень.

TrustStore — JSON-файл із записами «учасник → перевірений відкритий ключ».
Ключ додається лише після звіряння відбитка, отриманого окремим каналом
(параметр expected_fingerprint обов'язковий). Ключ, що надійшов разом із
повідомленням, ніколи не додається автоматично. Пошук — за sender_key_id.

ReplayLog (додаткове завдання) — журнал пар sender_key_id/message_id, який
переживає перезапуск. Перед дешифруванням пишеться запис «pending», після
успіху — «accepted». Повтор «accepted»-пари відхиляється; пара лише з
«pending» означає повторну спробу після збою і дозволяється.
"""
from __future__ import annotations

import hmac
import json
import os
import tempfile
import time

from . import sigkeys

STORE_VERSION = 1


class TrustError(ValueError):
    pass


class UntrustedSigner(TrustError):
    pass


class ReplayError(ValueError):
    pass


def _atomic_write(path: str, data: bytes) -> None:
    folder = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".trust-", dir=folder)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


class TrustStore:
    def __init__(self, path: str):
        self.path = path
        self.entries: list[dict] = []
        if os.path.exists(path):
            self._load()

    def _load(self) -> None:
        try:
            with open(self.path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            raise TrustError(f"Не вдалося прочитати список довірених ключів: {exc}") from exc
        if not isinstance(data, dict) or data.get("version") != STORE_VERSION:
            raise TrustError("Невідома версія списку довірених ключів")
        self.entries = []
        for e in data.get("entries", []):
            key = sigkeys.import_public(e["public_key_pem"].encode())
            if key.key_id.hex() != e["key_id"]:
                raise TrustError(f"Запис {e.get('name')!r} пошкоджено: key_id не відповідає ключу")
            self.entries.append(e)

    def save(self) -> None:
        payload = {"version": STORE_VERSION, "entries": self.entries}
        _atomic_write(self.path, json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"))

    def add(self, name: str, key: sigkeys.VerifyKey, expected_fingerprint: str) -> dict:
        """Додає ключ лише якщо його відбиток збігається з відбитком, звіреним окремим каналом."""
        name = name.strip()
        if not name:
            raise TrustError("Ім'я учасника не може бути порожнім")
        expected = sigkeys.parse_fingerprint(expected_fingerprint)
        if not hmac.compare_digest(expected, key.key_id):
            raise TrustError(
                "Відбиток ключа не збігається зі звіреним: ключ НЕ додано. "
                f"Фактичний відбиток: {key.fingerprint}"
            )
        for e in self.entries:
            if e["name"] == name and e["key_id"] != key.key_id.hex():
                raise TrustError(
                    f"Учасник {name!r} уже має інший довірений ключ. Спочатку видаліть старий запис "
                    "(trust remove), якщо заміну підтверджено окремим каналом."
                )
            if e["key_id"] == key.key_id.hex():
                raise TrustError(f"Цей ключ уже довірений для учасника {e['name']!r}")
        entry = {
            "name": name,
            "key_id": key.key_id.hex(),
            "profile": key.profile,
            "public_key_pem": key.pem().decode(),
            "added_at": int(time.time()),
        }
        self.entries.append(entry)
        self.save()
        return entry

    def remove(self, name: str) -> None:
        before = len(self.entries)
        self.entries = [e for e in self.entries if e["name"] != name]
        if len(self.entries) == before:
            raise TrustError(f"Учасника {name!r} немає у списку")
        self.save()

    def lookup(self, key_id: bytes) -> tuple[dict, sigkeys.VerifyKey]:
        for e in self.entries:
            if hmac.compare_digest(bytes.fromhex(e["key_id"]), key_id):
                return e, sigkeys.import_public(e["public_key_pem"].encode())
        raise UntrustedSigner(
            f"Невідомий підписувач (sender_key_id {key_id.hex()[:16]}…): ключа немає у списку довірених"
        )


class ReplayLog:
    def __init__(self, path: str):
        self.path = path

    def _state(self) -> dict[str, str]:
        state: dict[str, str] = {}
        if not os.path.exists(self.path):
            return state
        with open(self.path, encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) == 3 and parts[0] in ("pending", "accepted"):
                    pair = parts[1] + ":" + parts[2]
                    if state.get(pair) != "accepted":
                        state[pair] = parts[0]
        return state

    def _append(self, status: str, sender: bytes, message_id: bytes) -> None:
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(f"{status} {sender.hex()} {message_id.hex()}\n")
            fh.flush()
            os.fsync(fh.fileno())

    def status(self, sender: bytes, message_id: bytes) -> str | None:
        return self._state().get(sender.hex() + ":" + message_id.hex())

    def begin(self, sender: bytes, message_id: bytes) -> bool:
        """Відхиляє повтор. Повертає True, якщо це повторна спроба після збою."""
        st = self.status(sender, message_id)
        if st == "accepted":
            raise ReplayError("Повторне надсилання: повідомлення з цим message_id від цього відправника вже прийнято")
        if st is None:
            self._append("pending", sender, message_id)
        return st == "pending"

    def commit(self, sender: bytes, message_id: bytes) -> None:
        self._append("accepted", sender, message_id)
