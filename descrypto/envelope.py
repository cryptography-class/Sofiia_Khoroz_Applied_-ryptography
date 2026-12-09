"""Підписана оболонка .senc (Лаб3, розділ 7).

Оболонка (big-endian):
    magic "L3SIGN01" (8) | manifest_length u32 | manifest M | container C2 |
    signature_length u16 (64 для Ed25519, 384 для RSA-PSS) | signature

Маніфест M (103–230 байтів, точно сума полів):
    version u16 = 1 | signature_profile u16 (1 = Ed25519, 2 = RSA-PSS)
    sender_key_id (32) = SHA-256(DER SPKI ключа підпису)
    recipient_id_length u16 | recipient_id (1–128) — точний ідентифікатор адресата з C2
    message_id (16, випадковий) | created_at u64 (Unix, секунди UTC)
    container_length u64 | container_hash (32) = SHA-256 усіх байтів C2

Підписується T = D ‖ M, де D = b"LAB3-SIGNED-CONTAINER\\x00" (звичайний Ed25519, не Ed25519ph).
"""
from __future__ import annotations

import hashlib
import hmac
import os
import struct
import tempfile
import time
from dataclasses import dataclass, field

from . import hybrid, rsa, rsakeys, sigkeys
from .trust import ReplayLog, TrustStore

MAGIC = b"L3SIGN01"
DOMAIN = b"LAB3-SIGNED-CONTAINER\x00"
MANIFEST_VERSION = 1
MANIFEST_MIN, MANIFEST_MAX = 103, 230
MANIFEST_FIXED = 102
PREFIX = struct.Struct(">8sI")
DEFAULT_BUFFER = 1 << 20


class EnvelopeError(ValueError):
    pass


# ---------- маніфест ----------

def build_manifest(profile: int, sender_key_id: bytes, recipient_id: bytes, message_id: bytes,
                   created_at: int, container_length: int, container_hash: bytes) -> bytes:
    if len(sender_key_id) != 32 or len(message_id) != 16 or len(container_hash) != 32:
        raise EnvelopeError("Некоректні довжини полів маніфесту")
    if not 1 <= len(recipient_id) <= 128:
        raise EnvelopeError("recipient_id має бути 1–128 байтів")
    return (struct.pack(">HH", MANIFEST_VERSION, profile) + sender_key_id
            + struct.pack(">H", len(recipient_id)) + recipient_id
            + message_id + struct.pack(">QQ", created_at, container_length) + container_hash)


def parse_manifest(m: bytes) -> dict:
    if not MANIFEST_MIN <= len(m) <= MANIFEST_MAX:
        raise EnvelopeError(f"Довжина маніфесту {len(m)} поза межами {MANIFEST_MIN}–{MANIFEST_MAX}")
    version, profile = struct.unpack(">HH", m[:4])
    if version != MANIFEST_VERSION:
        raise EnvelopeError(f"Невідома версія маніфесту: {version}")
    if profile not in sigkeys.PROFILES:
        raise EnvelopeError(f"Невідомий профіль підпису: {profile}")
    sender = m[4:36]
    (rid_len,) = struct.unpack(">H", m[36:38])
    if not 1 <= rid_len <= 128:
        raise EnvelopeError("Довжина recipient_id має бути 1–128 байтів")
    if len(m) != MANIFEST_FIXED + rid_len:
        raise EnvelopeError("Довжина маніфесту не відповідає сумі полів (зайві або відсутні байти)")
    pos = 38 + rid_len
    rid = m[38:pos]
    message_id = m[pos:pos + 16]
    created_at, clen = struct.unpack(">QQ", m[pos + 16:pos + 32])
    chash = m[pos + 32:pos + 64]
    return {"version": version, "profile": profile, "sender_key_id": sender, "recipient_id": rid,
            "message_id": message_id, "created_at": created_at, "container_length": clen,
            "container_hash": chash}


def signed_bytes(manifest: bytes) -> bytes:
    return DOMAIN + manifest


# ---------- відправник ----------

def _hash_copy(src, dst, length: int, buffer_size: int) -> bytes:
    """Копіює рівно length байтів частинами, паралельно рахуючи SHA-256."""
    h = hashlib.sha256()
    left = length
    while left:
        chunk = src.read(min(buffer_size, left))
        if not chunk:
            raise EnvelopeError("Обрізаний файл: контейнер C2 коротший за заявлений")
        h.update(chunk)
        if dst is not None:
            dst.write(chunk)
        left -= len(chunk)
    return h.digest()


def hash_file(path: str, buffer_size: int = DEFAULT_BUFFER) -> bytes:
    with open(path, "rb") as fh:
        return _hash_copy(fh, None, os.fstat(fh.fileno()).st_size, buffer_size)


def _private_temp(folder: str | None, prefix: str):
    fd, path = tempfile.mkstemp(prefix=prefix, suffix=".part", dir=folder)
    return os.fdopen(fd, "w+b"), path


def sign_container(c2_path: str, out_path: str, signer: sigkeys.SigningKey,
                   buffer_size: int = DEFAULT_BUFFER, recipient_id: bytes | None = None,
                   message_id: bytes | None = None, created_at: int | None = None) -> dict:
    """Підписує готовий контейнер Лаб2 і пише .senc одним проходом по C2.

    recipient_id за замовчуванням береться з заголовка C2; явне значення потрібне
    лише для контейнерів іншої реалізації.
    """
    if buffer_size < 1:
        raise EnvelopeError("Розмір буфера має бути додатним")
    timings = {}
    folder = os.path.dirname(os.path.abspath(out_path))
    with open(c2_path, "rb") as src:
        clen = os.fstat(src.fileno()).st_size
        if recipient_id is None:
            recipient_id = hybrid.read_header_from(src)[0]["recipient_id"]
            src.seek(0)
        message_id = message_id if message_id is not None else os.urandom(16)
        created_at = created_at if created_at is not None else int(time.time())
        sender_id = signer.public.key_id
        mlen = MANIFEST_FIXED + len(recipient_id)
        dst, tmp = _private_temp(folder, ".senc-")
        try:
            with dst:
                dst.write(PREFIX.pack(MAGIC, mlen) + bytes(mlen))
                t = time.perf_counter()
                chash = _hash_copy(src, dst, clen, buffer_size)
                timings["hash"] = time.perf_counter() - t
                if src.read(1):
                    raise EnvelopeError("Контейнер C2 змінився під час підписування")
                manifest = build_manifest(signer.profile, sender_id, recipient_id, message_id,
                                          created_at, clen, chash)
                t = time.perf_counter()
                signature = signer.sign(signed_bytes(manifest))
                timings["sign"] = time.perf_counter() - t
                dst.write(struct.pack(">H", len(signature)) + signature)
                dst.seek(PREFIX.size)
                dst.write(manifest)
                dst.flush()
                os.fsync(dst.fileno())
            os.replace(tmp, out_path)
        except BaseException:
            if os.path.exists(tmp):
                os.remove(tmp)
            raise
    info = parse_manifest(manifest)
    info["timings"] = timings
    info["signature_length"] = len(signature)
    return info


def encrypt_and_sign(in_path: str, out_path: str, recipient: rsa.RSAPublicKey, signer: sigkeys.SigningKey,
                     algorithm: str = "AES-256", mode: str = "gcm", padding: str = "pkcs7",
                     buffer_size: int = DEFAULT_BUFFER) -> dict:
    folder = os.path.dirname(os.path.abspath(out_path))
    fh, c2 = _private_temp(folder, ".c2-")
    fh.close()
    try:
        t = time.perf_counter()
        c2_info = hybrid.encrypt_file(in_path, c2, recipient, algorithm, mode, padding, buffer_size=buffer_size)
        lab2_time = time.perf_counter() - t
        info = sign_container(c2, out_path, signer, buffer_size)
    finally:
        if os.path.exists(c2):
            os.remove(c2)
    info["timings"]["lab2_encrypt"] = lab2_time
    info["c2"] = c2_info
    return info


# ---------- отримувач ----------

@dataclass
class Verified:
    manifest: dict
    signer: dict
    c2_path: str
    c2_header: dict
    timings: dict = field(default_factory=dict)

    def cleanup(self) -> None:
        if self.c2_path and os.path.exists(self.c2_path):
            os.remove(self.c2_path)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.cleanup()


def read_structure(fh, total: int) -> tuple[bytes, dict, int, bytes]:
    """Перевіряє формат і всі довжини до виділення пам'яті під C2.

    Повертає (M, розібраний маніфест, зсув C2, підпис).
    """
    if total < PREFIX.size:
        raise EnvelopeError("Обрізаний файл: немає заголовка оболонки")
    magic, mlen = PREFIX.unpack(fh.read(PREFIX.size))
    if magic != MAGIC:
        raise EnvelopeError("Невірна сигнатура: це не підписана оболонка .senc (L3SIGN01)")
    if not MANIFEST_MIN <= mlen <= MANIFEST_MAX:
        raise EnvelopeError(f"manifest_length {mlen} поза межами {MANIFEST_MIN}–{MANIFEST_MAX}")
    if PREFIX.size + mlen > total:
        raise EnvelopeError("Обрізаний файл: маніфест неповний")
    m = fh.read(mlen)
    manifest = parse_manifest(m)
    sig_len = sigkeys.PROFILES[manifest["profile"]]["sig_len"]
    c2_off = PREFIX.size + mlen
    expected = c2_off + manifest["container_length"] + 2 + sig_len
    if total < expected:
        raise EnvelopeError(f"Обрізаний файл або завелике container_length: {total} байтів замість {expected}")
    if total > expected:
        raise EnvelopeError(f"Зайві байти після підпису: {total - expected}")
    fh.seek(c2_off + manifest["container_length"])
    (declared,) = struct.unpack(">H", fh.read(2))
    if declared != sig_len:
        raise EnvelopeError(f"signature_length {declared} не відповідає профілю (очікується {sig_len})")
    signature = fh.read(sig_len)
    return m, manifest, c2_off, signature


def verify_envelope(path: str, trust: TrustStore, buffer_size: int = DEFAULT_BUFFER,
                    temp_dir: str | None = None) -> Verified:
    """Перевіряє формат, довіру, підпис і хеш; повертає приватну перевірену копію C2.

    Викликач має видалити копію (Verified — контекстний менеджер).
    """
    if buffer_size < 1:
        raise EnvelopeError("Розмір буфера має бути додатним")
    timings = {}
    with open(path, "rb") as fh:
        total = os.fstat(fh.fileno()).st_size
        m, manifest, c2_off, signature = read_structure(fh, total)
        entry, vkey = trust.lookup(manifest["sender_key_id"])
        if vkey.profile != manifest["profile"]:
            raise EnvelopeError("Профіль підпису в маніфесті не відповідає довіреному ключу відправника")
        t = time.perf_counter()
        ok = vkey.verify(signed_bytes(m), signature)
        timings["verify"] = time.perf_counter() - t
        if not ok:
            raise EnvelopeError(f"Підпис недійсний: маніфест змінено або підписано не ключем {entry['name']!r}")
        fh.seek(c2_off)
        dst, tmp = _private_temp(temp_dir, ".c2v-")
        try:
            with dst:
                t = time.perf_counter()
                digest = _hash_copy(fh, dst, manifest["container_length"], buffer_size)
                timings["hash"] = time.perf_counter() - t
            if not hmac.compare_digest(digest, manifest["container_hash"]):
                raise EnvelopeError("Хеш контейнера C2 не збігається з підписаним: C2 змінено після підписання")
            try:
                c2_header = hybrid.read_header(tmp)
            except hybrid.HybridError as exc:
                raise EnvelopeError(f"Підписаний C2 некоректний: {exc}") from exc
            if not hmac.compare_digest(c2_header["recipient_id"], manifest["recipient_id"]):
                raise EnvelopeError("Адресат у маніфесті не збігається з адресатом у контейнері C2")
        except BaseException:
            if os.path.exists(tmp):
                os.remove(tmp)
            raise
    return Verified(manifest, entry, tmp, c2_header, timings)


def open_envelope(path: str, out_path: str, trust: TrustStore, private: rsa.RSAPrivateKey,
                  replay: ReplayLog | None = None, buffer_size: int = DEFAULT_BUFFER) -> dict:
    """Повна обробка: перевірки оболонки → адресат → (журнал повторів) → дешифрування перевіреної копії."""
    folder = os.path.dirname(os.path.abspath(out_path))
    with verify_envelope(path, trust, buffer_size, temp_dir=folder) as v:
        my_id = rsakeys.key_id(private.public)
        if not hmac.compare_digest(v.manifest["recipient_id"], my_id):
            raise EnvelopeError("Файл адресовано не вам: recipient_id не відповідає вашому ключу дешифрування")
        retry = False
        if replay is not None:
            retry = replay.begin(v.manifest["sender_key_id"], v.manifest["message_id"])
        t = time.perf_counter()
        with open(v.c2_path, "rb") as src:
            c2 = hybrid.decrypt_stream(src, out_path, private, buffer_size=buffer_size)
        v.timings["lab2_decrypt"] = time.perf_counter() - t
        if replay is not None:
            replay.commit(v.manifest["sender_key_id"], v.manifest["message_id"])
        result = dict(v.manifest)
        result.update(signer=v.signer["name"], timings=v.timings, c2=c2, retry_after_failure=retry)
        return result


def inspect(path: str) -> dict:
    """Розбір структури без перевірки довіри/підпису (для діагностики)."""
    with open(path, "rb") as fh:
        total = os.fstat(fh.fileno()).st_size
        _, manifest, c2_off, signature = read_structure(fh, total)
    manifest.update(manifest_offset=PREFIX.size, container_offset=c2_off,
                    signature_length=len(signature), file_size=total)
    return manifest
