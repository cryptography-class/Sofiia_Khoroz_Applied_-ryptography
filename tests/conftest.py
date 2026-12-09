import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture(scope="session")
def tables():
    from descrypto.des_tables import load_tables

    return load_tables()


@pytest.fixture
def des_key():
    return bytes.fromhex("133457799BBCDFF1")


def _make_image(path, size=(64, 48), fmt=None):
    from PIL import Image

    im = Image.new("RGB", size)
    px = im.load()
    for y in range(size[1]):
        for x in range(size[0]):
            px[x, y] = ((x * 5) % 256, (y * 7) % 256, (x * y) % 256)
    im.save(path, format=fmt)
    return path


@pytest.fixture
def sample_images(tmp_path):
    paths = {}
    for ext, fmt in ((".bmp", "BMP"), (".png", "PNG"), (".jpg", "JPEG")):
        paths[ext] = _make_image(str(tmp_path / f"img{ext}"), fmt=fmt)
    return paths


@pytest.fixture(scope="session")
def rsa_alice():
    from descrypto import rsa

    return rsa.generate_keypair()


@pytest.fixture(scope="session")
def rsa_bob():
    from descrypto import rsa

    return rsa.generate_keypair()


@pytest.fixture(scope="session")
def rsa_small():
    """Менший ключ для швидких тестів, що не стосуються профілю 3072."""
    from descrypto import rsa

    return rsa.generate_keypair(1024)


@pytest.fixture(scope="session")
def gm_alice():
    from descrypto import gm

    return gm.generate_keypair()


@pytest.fixture(scope="session")
def gm_bob():
    from descrypto import gm

    return gm.generate_keypair()


@pytest.fixture(scope="session")
def gm_small():
    from descrypto import gm

    return gm.generate_keypair(1024)
