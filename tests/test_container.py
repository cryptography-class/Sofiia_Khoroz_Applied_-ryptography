import os

import pytest

from descrypto import container
from descrypto.gcm import AuthenticationError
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
    assert h["tag"] is None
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


AES_CASES = [(size, mode, padding) for size in ("AES-128", "AES-192", "AES-256")
             for mode, padding in (("ecb", "pkcs7"), ("cbc", "x923"), ("gcm", "none"))]


@pytest.mark.parametrize("variant,mode,padding", AES_CASES)
def test_aes_file_roundtrip_byte_for_byte(tmp_path, sample_images, variant, mode, padding):
    key = generate_key(algorithm=variant)
    for ext, src in sample_images.items():
        enc = str(tmp_path / f"a{ext}.enc")
        dec = str(tmp_path / f"a{ext}.out")
        header = container.encrypt_file(src, enc, key, mode, padding, algorithm="AES")
        assert header["algorithm"] == "AES" and header["key_bits"] == len(key) * 8
        container.decrypt_file(enc, dec, key)
        assert open(src, "rb").read() == open(dec, "rb").read()


def test_gcm_header_fields(tmp_path, sample_images):
    key = generate_key(algorithm="AES-128")
    enc = str(tmp_path / "g.enc")
    made = container.encrypt_file(sample_images[".png"], enc, key, "gcm", "pkcs7", algorithm="AES")
    h = container.read_header(enc)
    assert h["padding"] == "none" and h["iv"] is None and h["tag_length"] == 16
    assert len(bytes.fromhex(h["nonce"])) == 12
    assert h["tag"] == made["tag"] and len(bytes.fromhex(h["tag"])) == 16
    blob = open(enc, "rb").read()
    header_len = int.from_bytes(blob[7:9], "big")
    assert len(blob) == container.PREFIX_SIZE + header_len + h["orig_length"] + 16
    assert key not in blob


def test_gcm_nonce_unique_per_encryption(tmp_path, sample_images):
    key = generate_key(algorithm="AES-128")
    nonces = set()
    for i in range(5):
        enc = str(tmp_path / f"n{i}.enc")
        nonces.add(container.encrypt_file(sample_images[".bmp"], enc, key, "gcm", algorithm="AES")["nonce"])
    assert len(nonces) == 5


def _gcm_container(tmp_path, sample_images):
    key = generate_key(algorithm="AES-256")
    enc = str(tmp_path / "t.enc")
    container.encrypt_file(sample_images[".png"], enc, key, "gcm", algorithm="AES")
    blob = bytearray(open(enc, "rb").read())
    start = 9 + int.from_bytes(blob[7:9], "big")
    return key, enc, blob, start


def _tamper_and_check(tmp_path, key, enc, blob):
    open(enc, "wb").write(blob)
    dec = str(tmp_path / "t.out")
    with pytest.raises((AuthenticationError, container.ContainerError)):
        container.decrypt_file(enc, dec, key)
    assert not os.path.exists(dec)
    assert not os.path.exists(dec + ".part")


def test_gcm_rejects_modified_ciphertext(tmp_path, sample_images):
    key, enc, blob, start = _gcm_container(tmp_path, sample_images)
    blob[start + 10] ^= 0x01
    _tamper_and_check(tmp_path, key, enc, blob)


def test_gcm_rejects_modified_tag(tmp_path, sample_images):
    key, enc, blob, _ = _gcm_container(tmp_path, sample_images)
    blob[-1] ^= 0x80
    _tamper_and_check(tmp_path, key, enc, blob)


def test_gcm_rejects_modified_nonce(tmp_path, sample_images):
    key, enc, blob, _ = _gcm_container(tmp_path, sample_images)
    header = container.read_header(enc)
    old = header["nonce"].encode()
    new = (("0" if old[:1] != b"0" else "1").encode() + old[1:])
    blob[:] = bytes(blob).replace(old, new, 1)
    _tamper_and_check(tmp_path, key, enc, blob)


def test_gcm_rejects_modified_header_aad(tmp_path, sample_images):
    key, enc, blob, _ = _gcm_container(tmp_path, sample_images)
    blob[:] = bytes(blob).replace(b'".png"', b'".jpg"', 1)
    _tamper_and_check(tmp_path, key, enc, blob)


def test_gcm_rejects_truncated_container(tmp_path, sample_images):
    key, enc, blob, _ = _gcm_container(tmp_path, sample_images)
    _tamper_and_check(tmp_path, key, enc, blob[:-20])


def test_gcm_wrong_key_no_partial_file(tmp_path, sample_images):
    _, enc, blob, _ = _gcm_container(tmp_path, sample_images)
    _tamper_and_check(tmp_path, generate_key(algorithm="AES-256"), enc, blob)


@pytest.mark.parametrize("mode", ["ecb", "cbc"])
def test_aes_wrong_key_no_partial_file(tmp_path, sample_images, mode):
    enc = str(tmp_path / "w.enc")
    dec = str(tmp_path / "w.out")
    container.encrypt_file(sample_images[".jpg"], enc, generate_key(algorithm="AES-128"), mode,
                           algorithm="AES")
    with pytest.raises((PaddingError, container.ContainerError)):
        container.decrypt_file(enc, dec, generate_key(algorithm="AES-128"))
    assert not os.path.exists(dec) and not os.path.exists(dec + ".part")


def test_key_size_mismatch_rejected(tmp_path, sample_images):
    enc = str(tmp_path / "m.enc")
    container.encrypt_file(sample_images[".bmp"], enc, generate_key(algorithm="AES-256"), "cbc",
                           algorithm="AES")
    with pytest.raises(container.ContainerError, match="AES-256"):
        container.decrypt_file(enc, str(tmp_path / "m.out"), generate_key(algorithm="AES-128"))
    with pytest.raises(ValueError):
        container.decrypt_file(enc, str(tmp_path / "m.out"), generate_key())


def test_encrypt_rejects_bad_parameters(tmp_path, sample_images):
    out = str(tmp_path / "x.enc")
    with pytest.raises(ValueError, match="недоступний для DES"):
        container.encrypt_file(sample_images[".png"], out, generate_key(), "gcm")
    with pytest.raises(ValueError, match="PKCS#5"):
        container.encrypt_file(sample_images[".png"], out, generate_key(algorithm="AES-128"), "cbc",
                               "pkcs5", algorithm="AES")
    with pytest.raises(ValueError, match="потрібно 16 або 24 або 32"):
        container.encrypt_file(sample_images[".png"], out, generate_key(), "cbc", algorithm="AES")
    assert not os.path.exists(out) and not os.path.exists(out + ".part")
