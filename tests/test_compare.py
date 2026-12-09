import os

import pytest

import descli
from descrypto import compare, container
from descrypto.keys import generate_key

pytest.importorskip("Crypto")


def _measure(path):
    return compare.measure(lambda: None, os.path.getsize(path))[1]


@pytest.fixture
def data_file(tmp_path):
    path = tmp_path / "in.bin"
    path.write_bytes(os.urandom(5000))
    return str(path)


@pytest.mark.parametrize("variant", ["AES-128", "AES-192", "AES-256"])
@pytest.mark.parametrize("mode,padding", [("ecb", "pkcs7"), ("cbc", "pkcs7"), ("cbc", "x923"), ("gcm", "none")])
def test_library_produces_same_container(tmp_path, data_file, variant, mode, padding):
    key = generate_key(algorithm=variant)
    own = str(tmp_path / "own.enc")
    container.encrypt_file(data_file, own, key, mode, padding, algorithm="AES")
    result = compare.compare_encrypt(data_file, own, str(tmp_path / "lib.enc"), key, _measure(data_file))
    assert result["available"] and result["same"]
    assert result["own"]["seconds"] >= 0 and result["lib"]["mbps"] > 0
    if padding != "x923":
        assert open(own, "rb").read() == open(tmp_path / "lib.enc", "rb").read()


@pytest.mark.parametrize("mode,padding", [("ecb", "pkcs7"), ("cbc", "x923"), ("gcm", "none")])
def test_library_decrypts_own_container(tmp_path, data_file, mode, padding):
    key = generate_key(algorithm="AES-128")
    enc, out = str(tmp_path / "a.enc"), str(tmp_path / "a.out")
    container.encrypt_file(data_file, enc, key, mode, padding, algorithm="AES")
    container.decrypt_file(enc, out, key)
    result = compare.compare_decrypt(enc, out, str(tmp_path / "lib.out"), key, _measure(out))
    assert result["same"]
    assert open(tmp_path / "lib.out", "rb").read() == open(data_file, "rb").read()


def test_library_rejects_tampered_gcm(tmp_path, data_file):
    key = generate_key(algorithm="AES-128")
    enc = tmp_path / "a.enc"
    container.encrypt_file(data_file, str(enc), key, "gcm", "none", algorithm="AES")
    raw = bytearray(enc.read_bytes())
    raw[-100] ^= 1
    enc.write_bytes(bytes(raw))
    with pytest.raises(container.ContainerError):
        compare.library_decrypt_file(str(enc), str(tmp_path / "x"), key)
    assert not os.path.exists(tmp_path / "x") and not os.path.exists(tmp_path / "x.part")


def test_des_is_not_compared(tmp_path, data_file):
    key = generate_key(algorithm="DES")
    enc = str(tmp_path / "d.enc")
    container.encrypt_file(data_file, enc, key, "cbc", "pkcs7", algorithm="DES")
    assert compare.compare_encrypt(data_file, enc, str(tmp_path / "l"), key, _measure(data_file)) is None


def test_cli_prints_comparison(capsys, tmp_path, data_file):
    key, enc, out = tmp_path / "k.bin", tmp_path / "a.enc", tmp_path / "a.out"
    descli.main(["genkey", "--algorithm", "aes-256", "--out", str(key)])
    descli.main(["encrypt", "--algorithm", "aes", "--mode", "gcm", "--in", data_file, "--out", str(enc), "--key", str(key)])
    descli.main(["decrypt", "--in", str(enc), "--out", str(out), "--key", str(key)])
    text = capsys.readouterr().out
    assert text.count("PyCryptodome") >= 4 and "збігаються байт у байт" in text
    descli.main(["encrypt", "--algorithm", "aes", "--in", data_file, "--out", str(enc), "--key", str(key), "--no-compare"])
    assert "PyCryptodome" not in capsys.readouterr().out
