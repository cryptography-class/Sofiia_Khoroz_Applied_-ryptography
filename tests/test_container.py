"""Обов'язкові тести 12, 13, 16: контейнер .enc, відновлення BMP/PNG/JPEG байт у байт,
відсутність часткового файла за помилки, невірний ключ під час дешифрування."""

import os

import pytest

from descrypto import container
from descrypto.keys import generate_key
from descrypto.padding import PaddingError


@pytest.mark.parametrize("mode", ["ecb", "cbc"])
@pytest.mark.parametrize("padding", ["pkcs7", "pkcs5", "x923"])
def test_file_roundtrip_byte_for_byte(tmp_path, sample_images, tables, mode, padding):
    key = generate_key()
    for ext, src in sample_images.items():
        enc = str(tmp_path / f"c{ext}.enc")
        dec = str(tmp_path / f"c{ext}.out")
        header = container.encrypt_file(src, enc, key, mode, padding, tables)
        assert header["orig_type"] == ext
        container.decrypt_file(enc, dec, key, tables)
        assert open(src, "rb").read() == open(dec, "rb").read()


def test_header_contains_required_fields(tmp_path, sample_images, tables):
    key = generate_key()
    enc = str(tmp_path / "h.enc")
    container.encrypt_file(sample_images[".png"], enc, key, "cbc", "pkcs7", tables)
    h = container.read_header(enc)
    for field in ("algorithm", "mode", "padding", "iv", "orig_type", "orig_length", "tag"):
        assert field in h
    assert h["algorithm"] == "DES"
    assert h["tag"] is None  # DES не має GCM-тега
    assert len(bytes.fromhex(h["iv"])) == 8


def test_ecb_header_has_no_iv(tmp_path, sample_images, tables):
    key = generate_key()
    enc = str(tmp_path / "e.enc")
    container.encrypt_file(sample_images[".bmp"], enc, key, "ecb", "pkcs7", tables)
    assert container.read_header(enc)["iv"] is None


def test_wrong_key_no_partial_file(tmp_path, sample_images, tables):
    enc = str(tmp_path / "w.enc")
    dec = str(tmp_path / "w.out")
    container.encrypt_file(sample_images[".png"], enc, generate_key(), "cbc", "pkcs7", tables)
    with pytest.raises((PaddingError, container.ContainerError)):
        container.decrypt_file(enc, dec, generate_key(), tables)
    assert not os.path.exists(dec)
    assert not os.path.exists(dec + ".part")


def test_corrupted_ciphertext_no_partial_file(tmp_path, sample_images, tables):
    key = generate_key()
    enc = str(tmp_path / "c.enc")
    dec = str(tmp_path / "c.out")
    container.encrypt_file(sample_images[".png"], enc, key, "cbc", "pkcs7", tables)
    blob = bytearray(open(enc, "rb").read())
    blob[-1] ^= 0xFF
    open(enc, "wb").write(blob)
    with pytest.raises((PaddingError, container.ContainerError)):
        container.decrypt_file(enc, dec, key, tables)
    assert not os.path.exists(dec)


def test_bad_signature_rejected(tmp_path, tables):
    bad = str(tmp_path / "bad.enc")
    open(bad, "wb").write(b"NOTACONTAINER" + b"\x00" * 32)
    with pytest.raises(container.ContainerError, match="сигнатур"):
        container.decrypt_file(bad, str(tmp_path / "x"), generate_key(), tables)
