"""Демонстраційне шифрування пікселів: розміри незмінні, результат — коректне зображення,
оборотність, ECB зберігає візуальні структури."""

import pytest

from descrypto import image_demo
from descrypto.keys import generate_key

PIL = pytest.importorskip("PIL.Image")


@pytest.mark.parametrize("mode", ["ecb", "cbc"])
@pytest.mark.parametrize("ext", [".bmp", ".png"])
def test_pixel_demo_roundtrip(tmp_path, sample_images, mode, ext):
    key = generate_key()
    src = sample_images[ext]
    enc = str(tmp_path / f"enc{ext}")
    dec = str(tmp_path / f"dec{ext}")
    image_demo.encrypt_pixels(src, enc, key, mode)
    image_demo.decrypt_pixels(enc, dec, key)

    with PIL.open(src) as a, PIL.open(enc) as b, PIL.open(dec) as c:
        assert a.size == b.size == c.size  # розміри незмінні
        assert a.convert("RGB").tobytes() == c.convert("RGB").tobytes()  # оборотність
        assert b.convert("RGB").tobytes() != a.convert("RGB").tobytes()  # реально зашифровано


def test_ecb_pixel_demo_preserves_structure(tmp_path):
    # Велика однотонна ділянка -> в ECB дає повторювані блоки шифротексту.
    im = PIL.new("RGB", (64, 64), (200, 120, 40))
    src = str(tmp_path / "flat.bmp")
    im.save(src)
    key = generate_key()
    enc = str(tmp_path / "flat_ecb.bmp")
    image_demo.encrypt_pixels(src, enc, key, "ecb")
    with PIL.open(enc) as b:
        raw = b.convert("RGB").tobytes()
    blocks = {raw[i:i + 24] for i in range(0, 24 * 40, 24)}
    assert len(blocks) < 5  # структура (однорідність) збережена
