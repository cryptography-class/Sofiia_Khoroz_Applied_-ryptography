import os

import pytest

import descli


def _run(capsys, *argv):
    code = descli.main([str(a) for a in argv])
    out = capsys.readouterr()
    return code, out.out, out.err


@pytest.mark.parametrize("variant,mode,padding", [
    ("des", "cbc", "pkcs5"), ("aes-128", "gcm", "pkcs7"), ("aes-192", "cbc", "x923"), ("aes-256", "ecb", "pkcs7"),
])
def test_encrypt_decrypt_roundtrip(capsys, tmp_path, sample_images, variant, mode, padding):
    key = tmp_path / "k.bin"
    assert _run(capsys, "genkey", "--algorithm", variant, "--out", key)[0] == 0
    family = variant.split("-")[0]
    enc, dec = tmp_path / "a.enc", tmp_path / "a.png"
    code, out, _ = _run(capsys, "encrypt", "--algorithm", family, "--mode", mode, "--padding", padding,
                        "--in", sample_images[".png"], "--out", enc, "--key", key)
    assert code == 0 and "час=" in out and "пік пам'яті=" in out
    assert key.read_bytes().hex() not in out
    assert _run(capsys, "decrypt", "--in", enc, "--out", dec, "--key", key)[0] == 0
    assert dec.read_bytes() == open(sample_images[".png"], "rb").read()


def test_verify_aes(capsys, tmp_path, sample_images):
    key = tmp_path / "k.bin"
    _run(capsys, "genkey", "--algorithm", "aes-256", "--out", key)
    code, out, _ = _run(capsys, "verify", "--algorithm", "aes", "--mode", "gcm",
                        "--in", sample_images[".jpg"], "--key", key)
    assert code == 0 and "байт у байт" in out and "AES-256" in out


def test_gcm_tampered_container_rejected(capsys, tmp_path, sample_images):
    key = tmp_path / "k.bin"
    _run(capsys, "genkey", "--algorithm", "aes-128", "--out", key)
    enc, dec = tmp_path / "a.enc", tmp_path / "a.out"
    _run(capsys, "encrypt", "--algorithm", "aes", "--mode", "gcm", "--in", sample_images[".bmp"],
         "--out", enc, "--key", key)
    blob = bytearray(enc.read_bytes())
    blob[-30] ^= 0x01
    enc.write_bytes(blob)
    code, _, err = _run(capsys, "decrypt", "--in", enc, "--out", dec, "--key", key)
    assert code == 2 and "Автентифікація GCM не пройшла" in err and "не створено" in err
    assert not os.path.exists(dec) and not os.path.exists(str(dec) + ".part")


@pytest.mark.parametrize("args,message", [
    (("--algorithm", "des", "--mode", "gcm"), "недоступний для DES"),
    (("--algorithm", "aes", "--mode", "cbc", "--padding", "pkcs5"), "PKCS#5"),
    (("--algorithm", "des", "--mode", "cbc"), "для DES потрібно 8"),
    (("--algorithm", "aes", "--mode", "cbc", "--buffer", "0"), "буфера"),
])
def test_invalid_parameters_reported(capsys, tmp_path, sample_images, args, message):
    key = tmp_path / "k.bin"
    _run(capsys, "genkey", "--algorithm", "aes-128", "--out", key)
    code, _, err = _run(capsys, "encrypt", *args, "--in", sample_images[".png"],
                        "--out", tmp_path / "x.enc", "--key", key)
    assert code == 2 and message in err
    assert not os.path.exists(tmp_path / "x.enc")


def test_missing_input_and_key(capsys, tmp_path):
    code, _, err = _run(capsys, "encrypt", "--in", tmp_path / "nope.png", "--out", tmp_path / "x.enc",
                        "--key", tmp_path / "k.bin")
    assert code == 2 and "не знайдено" in err


def test_key_not_printed_without_show(capsys, tmp_path):
    key = tmp_path / "k.bin"
    _, out, _ = _run(capsys, "genkey", "--algorithm", "aes-256", "--out", key)
    assert key.read_bytes().hex() not in out
    _, out, _ = _run(capsys, "genkey", "--algorithm", "aes-256", "--out", key, "--force", "--show")
    assert key.read_bytes().hex() in out


def test_demo_pixels_aes(capsys, tmp_path, sample_images):
    key = tmp_path / "k.bin"
    _run(capsys, "genkey", "--algorithm", "aes-128", "--out", key)
    enc, back = tmp_path / "e.png", tmp_path / "r.png"
    assert _run(capsys, "demo-encrypt", "--algorithm", "aes", "--mode", "cbc", "--in", sample_images[".png"],
                "--out", enc, "--key", key)[0] == 0
    assert _run(capsys, "demo-decrypt", "--in", enc, "--out", back, "--key", key)[0] == 0
    assert os.path.exists(back)
