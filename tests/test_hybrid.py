"""Гібридний контейнер версії 2: обмін А→Б і Б→А, усі алгоритми й режими, підміни, межі."""
import filecmp
import os
import struct

import pytest

from descrypto import hybrid, rsakeys

COMBOS = [
    ("DES", "ecb", "pkcs7"), ("DES", "cbc", "pkcs5"), ("DES", "cbc", "x923"),
    ("AES-128", "ecb", "pkcs7"), ("AES-192", "cbc", "x923"), ("AES-256", "cbc", "pkcs7"),
    ("AES-128", "gcm", "none"), ("AES-256", "gcm", "none"),
]


def _write(path, data):
    with open(path, "wb") as fh:
        fh.write(data)
    return str(path)


@pytest.fixture
def gcm_container(tmp_path, rsa_bob):
    src = _write(tmp_path / "msg.bin", os.urandom(100))
    enc = str(tmp_path / "msg.hyb")
    hybrid.encrypt_file(src, enc, rsa_bob.public, "AES-128", "gcm")
    return src, enc


def _assert_fails(enc_bytes, tmp_path, key, match=None):
    enc = _write(tmp_path / "bad.hyb", enc_bytes)
    out = tmp_path / "out.bin"
    with pytest.raises(hybrid.HybridError, match=match):
        hybrid.decrypt_file(enc, str(out), key)
    assert not out.exists()
    assert not [p for p in os.listdir(tmp_path) if p.endswith(".part")]


@pytest.mark.parametrize("algorithm,mode,padding", COMBOS)
@pytest.mark.parametrize("length", [0, 1, 15, 16, 17, 1000])
def test_roundtrip_all_params(tmp_path, rsa_bob, algorithm, mode, padding, length):
    src = _write(tmp_path / "in.bin", os.urandom(length))
    enc, out = str(tmp_path / "c.hyb"), str(tmp_path / "out.bin")
    info = hybrid.encrypt_file(src, enc, rsa_bob.public, algorithm, mode, padding)
    hdr = hybrid.read_header(enc)
    assert hdr["file_size"] == info["header_size"] + hdr["ciphertext_length"] + hdr["tag_length"]
    hybrid.decrypt_file(enc, out, rsa_bob)
    assert filecmp.cmp(src, out, shallow=False)


def test_exchange_both_directions_images(tmp_path, rsa_alice, rsa_bob, sample_images):
    for ext, path in sample_images.items():
        for sender_to, recipient in ((rsa_bob.public, rsa_bob), (rsa_alice.public, rsa_alice)):
            enc = str(tmp_path / f"x{ext}.hyb")
            out = str(tmp_path / f"x.out{ext}")
            hybrid.encrypt_file(path, enc, sender_to, "AES-256", "gcm")
            hdr = hybrid.decrypt_file(enc, out, recipient)
            assert hdr["orig_type"] == ext
            assert filecmp.cmp(path, out, shallow=False)


def test_header_contents(gcm_container, rsa_bob):
    _, enc = gcm_container
    h = hybrid.read_header(enc)
    assert h["version"] == 2 and h["profile"] == 1
    assert h["recipient_id"] == rsakeys.key_id(rsa_bob.public)
    assert len(h["wrapped_fek"]) == 384 and len(h["nonce"]) == 12 and h["tag_length"] == 16


def test_new_fek_and_nonce_each_time(tmp_path, rsa_bob):
    src = _write(tmp_path / "a.bin", b"same data")
    a, b = str(tmp_path / "a.hyb"), str(tmp_path / "b.hyb")
    hybrid.encrypt_file(src, a, rsa_bob.public)
    hybrid.encrypt_file(src, b, rsa_bob.public)
    ha, hb = hybrid.read_header(a), hybrid.read_header(b)
    assert ha["wrapped_fek"] != hb["wrapped_fek"] and ha["nonce"] != hb["nonce"]


def test_wrong_recipient_key(gcm_container, tmp_path, rsa_alice):
    _, enc = gcm_container
    _assert_fails(open(enc, "rb").read(), tmp_path, rsa_alice, "іншому отримувачу")


def test_recipient_id_swapped_to_attacker(gcm_container, tmp_path, rsa_alice, rsa_bob):
    """recipient_id переписано на ключ Аліси — Аліса все одно не відновить FEK."""
    _, enc = gcm_container
    data = bytearray(open(enc, "rb").read())
    old, new = rsakeys.key_id(rsa_bob.public), rsakeys.key_id(rsa_alice.public)
    i = data.index(old)
    data[i:i + 32] = new
    _assert_fails(bytes(data), tmp_path, rsa_alice, "FEK")
    _assert_fails(bytes(data), tmp_path, rsa_bob, "іншому отримувачу")


def test_every_header_byte_flip_detected(gcm_container, tmp_path, rsa_bob):
    _, enc = gcm_container
    data = open(enc, "rb").read()
    size = hybrid.read_header(enc)["header_size"]
    for i in range(size):
        bad = bytearray(data)
        bad[i] ^= 0x01
        _assert_fails(bytes(bad), tmp_path, rsa_bob)


@pytest.mark.parametrize("where", ["ciphertext_first", "ciphertext_last", "tag"])
def test_gcm_body_tamper(gcm_container, tmp_path, rsa_bob, where):
    _, enc = gcm_container
    data = bytearray(open(enc, "rb").read())
    h = hybrid.read_header(enc)
    pos = {"ciphertext_first": h["header_size"], "ciphertext_last": len(data) - 17, "tag": len(data) - 1}[where]
    data[pos] ^= 0x80
    _assert_fails(bytes(data), tmp_path, rsa_bob, "GCM")


def test_existing_destination_untouched(gcm_container, tmp_path, rsa_bob):
    _, enc = gcm_container
    data = bytearray(open(enc, "rb").read())
    data[-1] ^= 1
    bad = _write(tmp_path / "bad.hyb", bytes(data))
    dst = _write(tmp_path / "keep.bin", b"precious")
    with pytest.raises(hybrid.HybridError):
        hybrid.decrypt_file(bad, dst, rsa_bob)
    assert open(dst, "rb").read() == b"precious"


@pytest.mark.parametrize("cut", [1, 16, 17, 400])
def test_truncated(gcm_container, tmp_path, rsa_bob, cut):
    _, enc = gcm_container
    _assert_fails(open(enc, "rb").read()[:-cut], tmp_path, rsa_bob)


def test_trailing_bytes(gcm_container, tmp_path, rsa_bob):
    _, enc = gcm_container
    _assert_fails(open(enc, "rb").read() + b"\0", tmp_path, rsa_bob, "зайві")


def test_unknown_version_profile_and_huge_header(gcm_container, tmp_path, rsa_bob):
    _, enc = gcm_container
    data = open(enc, "rb").read()
    _assert_fails(data[:6] + b"\x03" + data[7:], tmp_path, rsa_bob, "версія")
    _assert_fails(data[:11] + b"\x00\x07" + data[13:], tmp_path, rsa_bob, "профіль")
    _assert_fails(data[:7] + struct.pack(">I", 0xFFFFFFF0) + data[11:], tmp_path, rsa_bob, "межу")
    _assert_fails(b"IMGENC" + data[6:], tmp_path, rsa_bob, "сигнатура")
    _assert_fails(b"", tmp_path, rsa_bob, "префікса")


def test_huge_orig_length_rejected_before_crypto(gcm_container, tmp_path, rsa_bob):
    _, enc = gcm_container
    data = bytearray(open(enc, "rb").read())
    off = 11 + 2 + 1 + 2 + 1 + 1  # префікс + profile, alg, key_bits, mode, padding
    data[off:off + 8] = struct.pack(">Q", 2**63)
    _assert_fails(bytes(data), tmp_path, rsa_bob, "обрізаний")


def test_cbc_wrong_key_no_output(tmp_path, rsa_alice, rsa_bob):
    src = _write(tmp_path / "in.bin", os.urandom(50))
    enc = str(tmp_path / "c.hyb")
    hybrid.encrypt_file(src, enc, rsa_bob.public, "AES-128", "cbc", "pkcs7")
    _assert_fails(open(enc, "rb").read(), tmp_path, rsa_alice)


def test_encrypt_rejects_bad_params_and_keys(tmp_path, rsa_bob, rsa_small):
    src = _write(tmp_path / "in.bin", b"x")
    with pytest.raises(ValueError):
        hybrid.encrypt_file(src, str(tmp_path / "o"), rsa_bob.public, "DES", "gcm")
    with pytest.raises(ValueError):
        hybrid.encrypt_file(src, str(tmp_path / "o"), rsa_bob.public, "AES-128", "cbc", "pkcs5")
    with pytest.raises(rsakeys.KeyFormatError):
        hybrid.encrypt_file(src, str(tmp_path / "o"), rsa_small.public)
    assert not (tmp_path / "o").exists()


def test_describe_has_no_internal_fields(gcm_container):
    _, enc = gcm_container
    d = hybrid.describe(hybrid.read_header(enc))
    assert "_meta" not in d and isinstance(d["wrapped_fek"], str)


@pytest.mark.skipif(not os.environ.get("BIG_TEST"), reason="BIG_TEST=1 для файла понад 100 МБ")
def test_large_file_over_100mb(tmp_path, rsa_bob):
    src = str(tmp_path / "big.bin")
    with open(src, "wb") as fh:
        for _ in range(105):
            fh.write(os.urandom(1 << 20))
    enc, out = str(tmp_path / "big.hyb"), str(tmp_path / "big.out")
    hybrid.encrypt_file(src, enc, rsa_bob.public, "AES-128", "gcm")
    hybrid.decrypt_file(enc, out, rsa_bob)
    assert filecmp.cmp(src, out, shallow=False)
