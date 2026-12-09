import os
import resource

import pytest

from descrypto import container
from descrypto.keys import generate_key

BIG = os.environ.get("BIG_TEST", os.environ.get("DES_BIG_TEST")) == "1"
SIZE = 105 * 1024 * 1024 if BIG else 6 * 1024 * 1024


def _rss_mb():
    kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return kb / (1024 * 1024) if os.uname().sysname == "Darwin" else kb / 1024


@pytest.mark.slow
@pytest.mark.parametrize("algorithm,mode", [("DES", "cbc"), ("AES-128", "cbc"), ("AES-128", "gcm")])
def test_large_file_streaming_roundtrip(tmp_path, tables, algorithm, mode):
    src = str(tmp_path / "big.bin")
    with open(src, "wb") as fh:
        block = os.urandom(1 << 20)
        written = 0
        while written < SIZE:
            fh.write(block)
            written += len(block)

    key = generate_key(algorithm=algorithm)
    name = algorithm.split("-")[0]
    enc = str(tmp_path / "big.enc")
    dec = str(tmp_path / "big.out")

    before = _rss_mb()
    container.encrypt_file(src, enc, key, mode, "pkcs7", tables, buffer_size=1 << 20, algorithm=name)
    container.decrypt_file(enc, dec, key, tables, buffer_size=1 << 20)
    after = _rss_mb()

    assert os.path.getsize(dec) == os.path.getsize(src)
    with open(src, "rb") as a, open(dec, "rb") as b:
        while True:
            ca, cb = a.read(1 << 20), b.read(1 << 20)
            assert ca == cb
            if not ca:
                break
    assert after - before < max(64, SIZE / (1024 * 1024) * 0.5)
