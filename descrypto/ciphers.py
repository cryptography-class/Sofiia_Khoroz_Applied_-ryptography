from __future__ import annotations

from . import aes, des
from .des_tables import DESTables, load_tables
from .padding import SCHEMES

ALGORITHMS = ("DES", "AES")
ALGORITHM_MODES = {"DES": ("ecb", "cbc"), "AES": ("ecb", "cbc", "gcm")}
KEY_SIZES = {"DES": (des.KEY_SIZE,), "AES": aes.KEY_SIZES}
BLOCK_SIZES = {"DES": des.BLOCK_SIZE, "AES": aes.BLOCK_SIZE}
VARIANTS = ("DES", "AES-128", "AES-192", "AES-256")
NO_PADDING = "none"


def parse_algorithm(name: str) -> tuple[str, int | None]:
    text = str(name or "").strip().upper().replace("_", "-")
    if text == "DES":
        return "DES", des.KEY_SIZE
    if text == "AES":
        return "AES", None
    if text.startswith("AES-") and text[4:].isdigit():
        bits = int(text[4:])
        if bits // 8 in aes.KEY_SIZES and bits % 8 == 0:
            return "AES", bits // 8
    raise ValueError(f"Невідомий алгоритм: {name!r} (доступні: {', '.join(VARIANTS)})")


def label(algorithm: str, key_size: int) -> str:
    return "DES" if algorithm == "DES" else f"AES-{key_size * 8}"


def algorithm_for_key(key: bytes) -> str:
    for algorithm, sizes in KEY_SIZES.items():
        if len(key) in sizes:
            return algorithm
    raise ValueError(f"Ключ довжиною {len(key)} байтів не підходить ні до DES (8), ні до AES (16/24/32)")


def check_key(algorithm: str, key: bytes, key_size: int | None = None) -> None:
    sizes = (key_size,) if key_size else KEY_SIZES[algorithm]
    if len(key) not in sizes:
        name = label(algorithm, key_size) if key_size else algorithm
        need = " або ".join(str(s) for s in sizes)
        raise ValueError(f"Ключ має {len(key)} байтів, а для {name} потрібно {need}")


def check_params(algorithm: str, mode: str, padding: str | None) -> tuple[str, str, str]:
    algorithm = parse_algorithm(algorithm)[0]
    mode = str(mode or "").lower()
    if mode not in ALGORITHM_MODES[algorithm]:
        raise ValueError(
            f"Режим {mode!r} недоступний для {algorithm}; доступні: {', '.join(ALGORITHM_MODES[algorithm])}"
        )
    if mode == "gcm":
        return algorithm, mode, NO_PADDING
    padding = str(padding or "").lower()
    if padding not in SCHEMES:
        raise ValueError(f"Невідома схема padding: {padding!r}; доступні: {', '.join(SCHEMES)}")
    if padding == "pkcs5" and BLOCK_SIZES[algorithm] != 8:
        raise ValueError("PKCS#5 визначено лише для 8-байтового блока (DES); для AES використайте PKCS#7")
    return algorithm, mode, padding


def make_cipher(algorithm: str, key: bytes, tables: DESTables | None = None):
    algorithm = parse_algorithm(algorithm)[0]
    if algorithm == "DES":
        return des.DES(key, tables or load_tables())
    return aes.AES(key)
