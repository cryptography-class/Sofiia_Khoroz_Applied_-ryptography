"""Гібридний контейнер версії 2: файл шифрується DES/AES з Лаб1 новим FEK,
FEK захищається відкритим ключем адресата за одним із профілів:
1 — RSA-OAEP-3072 (SHA-256, MGF1-SHA-256); 2 — Goldwasser–Micali-3072.

Двійковий формат (усі цілі — big-endian):

    magic "HYBENC" (6) | version u8 = 2 | header_len u32
    header (header_len байтів):
        profile u16           1 = RSA-OAEP-3072 / SHA-256 / MGF1-SHA-256
                              2 = Goldwasser–Micali-3072 + перевірка HMAC-SHA-256
        algorithm u8          1 = DES, 2 = AES
        key_bits u16          64 | 128 | 192 | 256
        mode u8               1 = ECB, 2 = CBC, 3 = GCM
        padding u8            0 = none, 1 = pkcs7, 2 = pkcs5, 3 = x923
        orig_length u64
        orig_type_len u8, orig_type      0–32 ASCII-байтів (напр. ".png")
        iv_len u8, iv                    0 | 8 | 16
        nonce_len u8, nonce              0 | 12
        tag_len u8                       0 | 16
        recipient_id_len u16, recipient_id   32 = SHA-256(SPKI DER / GMPublicKey DER адресата)
        профіль 1: wrapped_fek_len u16, wrapped_fek    384 = довжина модуля
        профіль 2: wrapped_fek_len u32, wrapped_fek    (len(FEK) + 16) · 8 · 384
    ciphertext | tag (лише GCM)

Профіль 2: M = FEK ‖ check, check = HMAC-SHA-256(FEK, "GM-FEK-CHECK" ‖ мітка)[:16];
кожен біт M шифрується GM окремо в число з 384 байтів (big-endian), біти —
від старшого біта першого байта. check прив'язує FEK до метаданих і виявляє
підміну бітів (GM гомоморфний: c·y mod n інвертує біт).

Мітка = magic‖version‖header до поля wrapped_fek_len (усі метадані,
відомі до захисту FEK): для профілю 1 — OAEP-мітка, для 2 — вхід HMAC check. AAD для GCM = увесь завершений заголовок разом із
wrapped_fek. Розмір файла повністю визначається заголовком і перевіряється до
будь-якої криптографічної операції.
"""
from __future__ import annotations

import hmac
import os
import struct
import tempfile
import time

from . import ciphers, gm, gmkeys, keys, rsa, rsakeys
from .des_tables import DESTables
from .gcm import NONCE_SIZE, TAG_SIZE, AuthenticationError, GCMDecryptor, GCMEncryptor
from .modes import StreamDecryptor, StreamEncryptor
from .padding import PaddingError

MAGIC = b"HYBENC"
VERSION = 2
PREFIX = struct.Struct(">6sBI")
PROFILE_RSA_OAEP_3072 = 1
PROFILE_GM_3072 = 2
PROFILES = {
    PROFILE_RSA_OAEP_3072: {"name": "RSA-OAEP-3072/SHA-256/MGF1-SHA-256", "bits": 3072, "len_field": ">H"},
    PROFILE_GM_3072: {"name": "Goldwasser-Micali-3072/HMAC-SHA-256-check", "bits": 3072, "len_field": ">I"},
}
GM_CHECK_SIZE = 16
GM_CHECK_CONTEXT = b"GM-FEK-CHECK"
ALG_CODES = {"DES": 1, "AES": 2}
MODE_CODES = {"ecb": 1, "cbc": 2, "gcm": 3}
PAD_CODES = {"none": 0, "pkcs7": 1, "pkcs5": 2, "x923": 3}
MAX_META = 512
MAX_FEK = 32
MAX_TYPE = 32
RECIPIENT_ID_SIZE = 32
DEFAULT_BUFFER = 1 << 20


class HybridError(ValueError):
    pass


def _rev(table: dict, code: int, what: str):
    for name, value in table.items():
        if value == code:
            return name
    raise HybridError(f"Невідомий код {what}: {code}")


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise HybridError("Обрізаний заголовок контейнера")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]


def ciphertext_length(header: dict) -> int:
    if header["mode"] == "gcm":
        return header["orig_length"]
    bs = ciphers.BLOCK_SIZES[header["algorithm"]]
    return (header["orig_length"] // bs + 1) * bs


def wrapped_length(profile: int, key_bits: int) -> int:
    k = PROFILES[profile]["bits"] // 8
    if profile == PROFILE_GM_3072:
        return (key_bits // 8 + GM_CHECK_SIZE) * 8 * k
    return k


def max_header(profile: int) -> int:
    return MAX_META + struct.calcsize(PROFILES[profile]["len_field"]) + wrapped_length(profile, MAX_FEK * 8)


def _encode_meta(h: dict) -> bytes:
    """Частина заголовка до wrapped_fek (вона ж — основа OAEP-мітки)."""
    otype = h["orig_type"].encode("ascii")
    return (
        struct.pack(">HBHBBQ", h["profile"], ALG_CODES[h["algorithm"]], h["key_bits"],
                    MODE_CODES[h["mode"]], PAD_CODES[h["padding"]], h["orig_length"])
        + bytes([len(otype)]) + otype
        + bytes([len(h["iv"])]) + h["iv"]
        + bytes([len(h["nonce"])]) + h["nonce"]
        + bytes([h["tag_length"]])
        + struct.pack(">H", len(h["recipient_id"])) + h["recipient_id"]
    )


def oaep_label(meta: bytes) -> bytes:
    return MAGIC + bytes([VERSION]) + meta


def _encode_header(meta: bytes, wrapped: bytes, profile: int) -> bytes:
    body = meta + struct.pack(PROFILES[profile]["len_field"], len(wrapped)) + wrapped
    return PREFIX.pack(MAGIC, VERSION, len(body)) + body


def parse_header(raw_body: bytes) -> dict:
    """Строгий розбір тіла заголовка з перевіркою всіх ідентифікаторів і довжин."""
    r = _Reader(raw_body)
    profile = r.u16()
    if profile not in PROFILES:
        raise HybridError(f"Невідомий профіль захисту FEK: {profile} (підтримуються 1 і 2)")
    algorithm = _rev(ALG_CODES, r.u8(), "алгоритму")
    key_bits = r.u16()
    mode = _rev(MODE_CODES, r.u8(), "режиму")
    padding = _rev(PAD_CODES, r.u8(), "padding")
    orig_length = r.u64()
    otype_len = r.u8()
    if otype_len > MAX_TYPE:
        raise HybridError("Задовге поле orig_type")
    otype = r.take(otype_len)
    if any(b < 0x21 or b > 0x7E for b in otype):
        raise HybridError("orig_type має містити лише друковані ASCII-символи")
    iv = r.take(r.u8())
    nonce = r.take(r.u8())
    tag_length = r.u8()
    rid_len = r.u16()
    if not 1 <= rid_len <= 128:
        raise HybridError("Довжина recipient_id має бути 1–128 байтів")
    recipient_id = r.take(rid_len)
    meta_end = r.pos
    len_field = PROFILES[profile]["len_field"]
    wrapped_len = struct.unpack(len_field, r.take(struct.calcsize(len_field)))[0]
    wrapped = r.take(wrapped_len)
    if r.pos != len(raw_body):
        raise HybridError("Зайві байти в заголовку контейнера")

    try:
        _, mode, padding_chk = ciphers.check_params(algorithm, mode, padding)
    except ValueError as exc:
        raise HybridError(f"Несумісні параметри в заголовку: {exc}") from exc
    if padding_chk != padding:
        raise HybridError("Для GCM padding має бути none")
    if key_bits // 8 not in ciphers.KEY_SIZES[algorithm] or key_bits % 8:
        raise HybridError(f"Неприпустима довжина ключа {key_bits} біт для {algorithm}")
    bs = ciphers.BLOCK_SIZES[algorithm]
    if len(iv) != (bs if mode == "cbc" else 0):
        raise HybridError("Некоректна довжина IV для цього режиму")
    if len(nonce) != (NONCE_SIZE if mode == "gcm" else 0):
        raise HybridError("Некоректна довжина nonce для цього режиму")
    if tag_length != (TAG_SIZE if mode == "gcm" else 0):
        raise HybridError("Некоректна довжина tag для цього режиму")
    if rid_len != RECIPIENT_ID_SIZE:
        raise HybridError(f"Профіль {profile} вимагає recipient_id довжиною 32 байти")
    if wrapped_len != wrapped_length(profile, key_bits):
        raise HybridError(f"wrapped_fek має бути {wrapped_length(profile, key_bits)} байтів, а не {wrapped_len}")
    return {
        "version": VERSION, "profile": profile, "profile_name": PROFILES[profile]["name"],
        "algorithm": algorithm, "key_bits": key_bits, "mode": mode, "padding": padding,
        "orig_length": orig_length, "orig_type": otype.decode("ascii"),
        "iv": iv, "nonce": nonce, "tag_length": tag_length,
        "recipient_id": recipient_id, "wrapped_fek": wrapped,
        "_meta": raw_body[:meta_end],
    }


def read_header_from(fh) -> tuple[dict, bytes]:
    """Читає префікс і заголовок з відкритого файла. Повертає (header, сирі байти заголовка)."""
    prefix = fh.read(PREFIX.size)
    if len(prefix) != PREFIX.size:
        raise HybridError("Обрізаний контейнер: немає префікса")
    magic, version, hlen = PREFIX.unpack(prefix)
    if magic != MAGIC:
        raise HybridError("Невірна сигнатура: це не гібридний контейнер HYBENC")
    if version != VERSION:
        raise HybridError(f"Непідтримувана версія контейнера: {version} (очікується 2)")
    head = fh.read(2)
    if len(head) != 2 or hlen < 2:
        raise HybridError("Обрізаний заголовок контейнера")
    profile = struct.unpack(">H", head)[0]
    if profile not in PROFILES:
        raise HybridError(f"Невідомий профіль захисту FEK: {profile} (підтримуються 1 і 2)")
    if hlen > max_header(profile):
        raise HybridError(f"Довжина заголовка {hlen} перевищує межу {max_header(profile)} для профілю {profile}")
    body = head + fh.read(hlen - 2)
    if len(body) != hlen:
        raise HybridError("Обрізаний заголовок контейнера")
    header = parse_header(body)
    header["header_size"] = PREFIX.size + hlen
    header["ciphertext_length"] = ciphertext_length(header)
    return header, prefix + body


def read_header(path: str) -> dict:
    with open(path, "rb") as fh:
        header, _ = read_header_from(fh)
        fh.seek(0, os.SEEK_END)
        header["file_size"] = fh.tell()
    return header


def describe(header: dict) -> dict:
    """Безпечне для виводу подання заголовка (без внутрішніх полів)."""
    out = {k: v for k, v in header.items() if not k.startswith("_")}
    for k in ("iv", "nonce", "recipient_id", "wrapped_fek"):
        out[k] = header[k].hex()
    return out


# ---------- запис ----------

def _chunks(src, buffer_size: int, limit: int):
    remaining = limit
    while remaining > 0:
        chunk = src.read(min(buffer_size, remaining))
        if not chunk:
            raise HybridError("Обрізаний контейнер: ciphertext коротший за заявлений")
        remaining -= len(chunk)
        yield chunk


def _publish(out_path: str, work) -> None:
    """Пише у приватний тимчасовий файл (0600) у тій самій теці й атомарно перейменовує."""
    folder = os.path.dirname(os.path.abspath(out_path))
    fd, tmp = tempfile.mkstemp(prefix=".hyb-", suffix=".part", dir=folder)
    try:
        with os.fdopen(fd, "wb") as dst:
            work(dst)
            dst.flush()
            os.fsync(dst.fileno())
        os.replace(tmp, out_path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def _wipe(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0


def _gm_check(fek: bytes, label: bytes) -> bytes:
    return hmac.new(fek, GM_CHECK_CONTEXT + label, "sha256").digest()[:GM_CHECK_SIZE]


def recipient_key_id(key: rsa.RSAPublicKey | gm.GMPublicKey) -> bytes:
    if isinstance(key, gm.GMPublicKey):
        return gmkeys.key_id(key)
    return rsakeys.key_id(key)


def profile_for_key(key) -> int:
    if isinstance(key, (gm.GMPublicKey, gm.GMPrivateKey)):
        return PROFILE_GM_3072
    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey)):
        return PROFILE_RSA_OAEP_3072
    raise HybridError(f"Непідтримуваний тип ключа: {type(key).__name__}")


def wrap_fek(profile: int, recipient, fek: bytes, label: bytes) -> bytes:
    if profile == PROFILE_GM_3072:
        return gm.encrypt(recipient, fek + _gm_check(fek, label))
    return rsa.oaep_encrypt(recipient, fek, label)


def encrypt_file(
    in_path: str,
    out_path: str,
    recipient: rsa.RSAPublicKey | gm.GMPublicKey,
    algorithm: str = "AES-256",
    mode: str = "gcm",
    padding_scheme: str = "pkcs7",
    tables: DESTables | None = None,
    buffer_size: int = DEFAULT_BUFFER,
    orig_type: str | None = None,
) -> dict:
    if buffer_size < 1:
        raise HybridError("Розмір буфера має бути додатним")
    profile = profile_for_key(recipient)
    if profile == PROFILE_GM_3072:
        gmkeys.check_public_profile(recipient, PROFILES[profile]["bits"])
    else:
        rsakeys.check_public_profile(recipient, PROFILES[profile]["bits"])
    alg, key_size = ciphers.parse_algorithm(algorithm)
    alg, mode, padding_scheme = ciphers.check_params(alg, mode, padding_scheme)
    key_size = key_size or 16
    if orig_type is None:
        orig_type = os.path.splitext(in_path)[1].lower()
    orig_type = orig_type[:MAX_TYPE]
    if any(not 0x21 <= ord(c) <= 0x7E for c in orig_type):
        orig_type = ""

    timings = {}
    fek = bytearray(keys.generate_key(algorithm=ciphers.label(alg, key_size)))
    bs = ciphers.BLOCK_SIZES[alg]
    header = {
        "profile": profile, "algorithm": alg, "key_bits": len(fek) * 8,
        "mode": mode, "padding": padding_scheme, "orig_length": os.path.getsize(in_path),
        "orig_type": orig_type,
        "iv": os.urandom(bs) if mode == "cbc" else b"",
        "nonce": os.urandom(NONCE_SIZE) if mode == "gcm" else b"",
        "tag_length": TAG_SIZE if mode == "gcm" else 0,
        "recipient_id": recipient_key_id(recipient),
    }
    cipher = None
    try:
        meta = _encode_meta(header)
        t0 = time.perf_counter()
        wrapped = wrap_fek(profile, recipient, bytes(fek), oaep_label(meta))
        timings["fek_wrap"] = time.perf_counter() - t0
        raw = _encode_header(meta, wrapped, profile)
        cipher = ciphers.make_cipher(alg, bytes(fek), tables)
        if mode == "gcm":
            enc = GCMEncryptor(cipher, header["nonce"], aad=raw)
        else:
            enc = StreamEncryptor(cipher, mode, bs, padding_scheme, header["iv"] or None)

        def work(dst):
            dst.write(raw)
            t = time.perf_counter()
            with open(in_path, "rb") as src:
                while True:
                    chunk = src.read(buffer_size)
                    if not chunk:
                        break
                    dst.write(enc.update(chunk))
            dst.write(enc.finalize())
            timings["data"] = time.perf_counter() - t

        _publish(out_path, work)
    finally:
        _wipe(fek)
        if cipher is not None:
            cipher.wipe()
    header["wrapped_fek"] = wrapped
    header["header_size"] = len(raw)
    header["timings"] = timings
    return header


# ---------- читання ----------

def _unwrap_gm(header: dict, private: gm.GMPrivateKey) -> bytearray:
    m = bytearray(gm.decrypt(private, header["wrapped_fek"]))
    fek, check = m[:-GM_CHECK_SIZE], bytes(m[-GM_CHECK_SIZE:])
    _wipe(m)
    if not hmac.compare_digest(check, _gm_check(bytes(fek), oaep_label(header["_meta"]))):
        _wipe(fek)
        raise gm.DecryptionError()
    return fek


def unwrap_fek(header: dict, private: rsa.RSAPrivateKey | gm.GMPrivateKey) -> bytearray:
    if profile_for_key(private) != header["profile"]:
        raise HybridError(f"Контейнер використовує профіль {header['profile_name']}, а наданий ключ іншого типу")
    try:
        if header["profile"] == PROFILE_GM_3072:
            fek = _unwrap_gm(header, private)
        else:
            fek = bytearray(rsa.oaep_decrypt(private, header["wrapped_fek"], oaep_label(header["_meta"])))
    except (rsa.DecryptionError, gm.DecryptionError) as exc:
        raise HybridError(
            "Не вдалося відновити FEK: неправильний закритий ключ, змінено метадані заголовка або wrapped_fek"
        ) from exc
    if len(fek) * 8 != header["key_bits"]:
        _wipe(fek)
        raise HybridError(f"Відновлений FEK має {len(fek)} байтів, а заголовок вимагає {header['key_bits'] // 8}")
    return fek


def decrypt_stream(
    src,
    out_path: str,
    private: rsa.RSAPrivateKey | gm.GMPrivateKey,
    tables: DESTables | None = None,
    buffer_size: int = DEFAULT_BUFFER,
    total_size: int | None = None,
) -> dict:
    """Розшифровує контейнер з відкритого seekable-файла, що стоїть на його початку.

    total_size — точна довжина контейнера (за замовчуванням — до кінця файла).
    """
    if buffer_size < 1:
        raise HybridError("Розмір буфера має бути додатним")
    start = src.tell()
    header, raw = read_header_from(src)
    if total_size is None:
        src.seek(0, os.SEEK_END)
        total_size = src.tell() - start
    expected = header["header_size"] + header["ciphertext_length"] + header["tag_length"]
    if total_size != expected:
        what = "обрізаний" if total_size < expected else "містить зайві байти"
        raise HybridError(f"Контейнер {what}: {total_size} байтів замість {expected}")
    if profile_for_key(private) != header["profile"]:
        raise HybridError(f"Контейнер використовує профіль {header['profile_name']}, а наданий ключ іншого типу")
    my_id = recipient_key_id(private.public)
    if not hmac.compare_digest(header["recipient_id"], my_id):
        raise HybridError("Контейнер адресовано іншому отримувачу (recipient_id не збігається з вашим ключем)")

    timings = {}
    body_start = start + header["header_size"]
    ct_len = header["ciphertext_length"]
    t0 = time.perf_counter()
    fek = unwrap_fek(header, private)
    timings["fek_unwrap"] = time.perf_counter() - t0
    cipher = ciphers.make_cipher(header["algorithm"], bytes(fek), tables)
    _wipe(fek)

    def work(dst):
        t = time.perf_counter()
        if header["mode"] == "gcm":
            src.seek(body_start + ct_len)
            tag = src.read(TAG_SIZE)
            dec = GCMDecryptor(cipher, header["nonce"], tag, aad=raw)
            src.seek(body_start)
            for chunk in _chunks(src, buffer_size, ct_len):
                dec.authenticate(chunk)
            dec.verify()
            src.seek(body_start)
            written = 0
            for chunk in _chunks(src, buffer_size, ct_len):
                out = dec.decrypt(chunk)
                dst.write(out)
                written += len(out)
        else:
            bs = ciphers.BLOCK_SIZES[header["algorithm"]]
            dec = StreamDecryptor(cipher, header["mode"], bs, header["padding"], header["iv"] or None)
            src.seek(body_start)
            written = 0
            for chunk in _chunks(src, buffer_size, ct_len):
                out = dec.update(chunk)
                dst.write(out)
                written += len(out)
            out = dec.finalize()
            dst.write(out)
            written += len(out)
        if written != header["orig_length"]:
            raise HybridError(f"Довжина відновлених даних {written} ≠ заявленої {header['orig_length']}")
        timings["data"] = time.perf_counter() - t

    try:
        _publish(out_path, work)
    except AuthenticationError as exc:
        raise HybridError(f"{exc}. Вихідний файл не створено.") from exc
    except PaddingError as exc:
        raise HybridError(f"{exc} (пошкоджений ciphertext). Вихідний файл не створено.") from exc
    finally:
        cipher.wipe()
    header["timings"] = timings
    return header


def decrypt_file(
    in_path: str,
    out_path: str,
    private: rsa.RSAPrivateKey | gm.GMPrivateKey,
    tables: DESTables | None = None,
    buffer_size: int = DEFAULT_BUFFER,
) -> dict:
    with open(in_path, "rb") as src:
        return decrypt_stream(src, out_path, private, tables, buffer_size)
