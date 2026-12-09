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
        assert a.size == b.size == c.size
        assert a.convert("RGB").tobytes() == c.convert("RGB").tobytes()
        assert b.convert("RGB").tobytes() != a.convert("RGB").tobytes()


def test_ecb_pixel_demo_preserves_structure(tmp_path):
    im = PIL.new("RGB", (64, 64), (200, 120, 40))
    src = str(tmp_path / "flat.bmp")
    im.save(src)
    key = generate_key()
    enc = str(tmp_path / "flat_ecb.bmp")
    image_demo.encrypt_pixels(src, enc, key, "ecb")
    with PIL.open(enc) as b:
        raw = b.convert("RGB").tobytes()
    blocks = {raw[i:i + 24] for i in range(0, 24 * 40, 24)}
    assert len(blocks) < 5


@pytest.mark.parametrize("variant", ["AES-128", "AES-256"])
@pytest.mark.parametrize("mode", ["ecb", "cbc"])
def test_aes_pixel_demo_roundtrip(tmp_path, sample_images, variant, mode):
    key = generate_key(algorithm=variant)
    src = sample_images[".png"]
    enc = str(tmp_path / "enc.png")
    dec = str(tmp_path / "dec.bmp")
    meta = image_demo.encrypt_pixels(src, enc, key, mode, algorithm="AES")
    assert meta["algorithm"] == "AES" and meta["key_bits"] == len(key) * 8
    if mode == "cbc":
        assert len(bytes.fromhex(meta["iv"])) == 16
    image_demo.decrypt_pixels(enc, dec, key)
    with PIL.open(src) as a, PIL.open(enc) as b, PIL.open(dec) as c:
        assert a.size == b.size == c.size
        assert a.convert("RGB").tobytes() == c.convert("RGB").tobytes()


def test_aes_ecb_pixel_demo_preserves_structure(tmp_path):
    im = PIL.new("RGB", (64, 64), (10, 160, 90))
    src = str(tmp_path / "flat.png")
    im.save(src)
    enc = str(tmp_path / "flat_ecb.png")
    image_demo.encrypt_pixels(src, enc, generate_key(algorithm="AES-128"), "ecb", algorithm="AES")
    with PIL.open(enc) as b:
        raw = b.convert("RGB").tobytes()
    assert len({raw[i:i + 48] for i in range(0, 48 * 40, 48)}) < 5


def test_pixel_demo_rejects_gcm_and_wrong_key(tmp_path, sample_images):
    with pytest.raises(ValueError, match="ecb та cbc"):
        image_demo.encrypt_pixels(sample_images[".png"], str(tmp_path / "x.png"),
                                  generate_key(algorithm="AES-128"), "gcm", algorithm="AES")
    enc = str(tmp_path / "e.png")
    image_demo.encrypt_pixels(sample_images[".png"], enc, generate_key(algorithm="AES-256"), "cbc",
                              algorithm="AES")
    with pytest.raises(ValueError):
        image_demo.decrypt_pixels(enc, str(tmp_path / "d.png"), generate_key(algorithm="AES-128"))
