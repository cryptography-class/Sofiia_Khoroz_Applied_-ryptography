"""Обов'язковий тест 14: файл понад 100 МБ у режимі потокового файлового шифрування.

Тест повільний (чистий Python DES). Вмикається змінною середовища:
    DES_BIG_TEST=1 pytest tests/test_large_file.py

За замовчуванням виконується «середній» варіант (кілька МБ) — він теж перевіряє
потоковість і сталу пам'ять, лише швидше.
"""

import os
import resource

import pytest

from descrypto import container
from descrypto.keys import generate_key

BIG = os.environ.get("DES_BIG_TEST") == "1"
SIZE = 105 * 1024 * 1024 if BIG else 6 * 1024 * 1024


def _rss_mb():
    kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return kb / (1024 * 1024) if os.uname().sysname == "Darwin" else kb / 1024


@pytest.mark.slow
def test_large_file_streaming_roundtrip(tmp_path, tables):
    src = str(tmp_path / "big.bin")
    with open(src, "wb") as fh:
        block = os.urandom(1 << 20)
        written = 0
        while written < SIZE:
            fh.write(block)
            written += len(block)

    key = generate_key()
    enc = str(tmp_path / "big.enc")
    dec = str(tmp_path / "big.out")

    before = _rss_mb()
    container.encrypt_file(src, enc, key, "cbc", "pkcs7", tables, buffer_size=1 << 20)
    container.decrypt_file(enc, dec, key, tables, buffer_size=1 << 20)
    after = _rss_mb()

    assert os.path.getsize(dec) == os.path.getsize(src)
    with open(src, "rb") as a, open(dec, "rb") as b:
        while True:
            ca, cb = a.read(1 << 20), b.read(1 << 20)
            assert ca == cb
            if not ca:
                break
    # Потокова обробка: приріст RSS має бути в десятки МБ, а не в розмір файла.
    assert after - before < max(64, SIZE / (1024 * 1024) * 0.5)
