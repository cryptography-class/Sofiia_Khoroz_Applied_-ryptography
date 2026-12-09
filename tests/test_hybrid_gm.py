"""Контейнер v2 з профілем 2 (Goldwasser–Micali-3072): обмін, підміни, гомоморфна атака, межі."""
import filecmp
import os
import struct

import pytest

from descrypto import gm, gmkeys, hybrid

COMBOS = [
    ("DES", "ecb", "pkcs7"), ("DES", "cbc", "pkcs5"), ("AES-128", "ecb", "x923"),
    ("AES-192", "cbc", "pkcs7"), ("AES-128", "gcm", "none"), ("AES-256", "gcm", "none"),
]


def _write(path, data):
    with open(path, "wb") as fh:
        fh.write(data)
    return str(path)


def _assert_fails(enc_bytes, tmp_path, key, match=None):
    enc = _write(tmp_path / "bad.hyb", enc_bytes)
    out = tmp_path / "out.bin"
    with pytest.raises(hybrid.HybridError, match=match):
        hybrid.decrypt_file(enc, str(out), key)
    assert not out.exists()
    assert not [p for p in os.listdir(tmp_path) if p.endswith(".part")]


@pytest.fixture
def cbc_container(tmp_path, gm_bob):
    src = _write(tmp_path / "msg.bin", os.urandom(100))
    enc = str(tmp_path / "msg.hyb")
    hybrid.encrypt_file(src, enc, gm_bob.public, "DES", "cbc", "pkcs7")
    return src, enc


@pytest.mark.parametrize("algorithm,mode,padding", COMBOS)
@pytest.mark.parametrize("length", [0, 1, 16, 17])
def test_roundtrip_all_params(tmp_path, gm_bob, algorithm, mode, padding, length):
    src = _write(tmp_path / "in.bin", os.urandom(length))
    enc, out = str(tmp_path / "c.hyb"), str(tmp_path / "out.bin")
    info = hybrid.encrypt_file(src, enc, gm_bob.public, algorithm, mode, padding)
    hdr = hybrid.read_header(enc)
    assert hdr["profile"] == hybrid.PROFILE_GM_3072
    assert len(hdr["wrapped_fek"]) == (hdr["key_bits"] // 8 + 16) * 8 * 384
    assert hdr["file_size"] == info["header_size"] + hdr["ciphertext_length"] + hdr["tag_length"]
    hybrid.decrypt_file(enc, out, gm_bob)
    assert filecmp.cmp(src, out, shallow=False)


def test_exchange_both_directions_images(tmp_path, gm_alice, gm_bob, sample_images):
    for ext, path in sample_images.items():
        for recipient in (gm_bob, gm_alice):
            enc, out = str(tmp_path / f"x{ext}.hyb"), str(tmp_path / f"x.out{ext}")
            hybrid.encrypt_file(path, enc, recipient.public, "AES-256", "gcm")
            assert hybrid.decrypt_file(enc, out, recipient)["orig_type"] == ext
            assert filecmp.cmp(path, out, shallow=False)


def test_header_recipient_and_fresh_randomness(tmp_path, gm_bob):
    src = _write(tmp_path / "a.bin", b"same data")
    a, b = str(tmp_path / "a.hyb"), str(tmp_path / "b.hyb")
    hybrid.encrypt_file(src, a, gm_bob.public, "AES-128", "gcm")
    hybrid.encrypt_file(src, b, gm_bob.public, "AES-128", "gcm")
    ha, hb = hybrid.read_header(a), hybrid.read_header(b)
    assert ha["recipient_id"] == gmkeys.key_id(gm_bob.public)
    assert ha["wrapped_fek"] != hb["wrapped_fek"] and ha["nonce"] != hb["nonce"]
    assert ha["profile_name"].startswith("Goldwasser-Micali")


def test_unwrap_recovers_fek_with_leading_zeros(gm_bob):
    for fek in (bytes(16), b"\x00" * 15 + b"\x01", b"\x00\x00" + os.urandom(30)):
        meta = b"meta"
        wrapped = hybrid.wrap_fek(hybrid.PROFILE_GM_3072, gm_bob.public, fek, hybrid.oaep_label(meta))
        header = {"profile": 2, "profile_name": "GM", "_meta": meta, "wrapped_fek": wrapped, "key_bits": len(fek) * 8}
        assert bytes(hybrid.unwrap_fek(header, gm_bob)) == fek


def test_wrong_recipient_and_wrong_key_type(cbc_container, tmp_path, gm_alice, rsa_bob):
    _, enc = cbc_container
    data = open(enc, "rb").read()
    _assert_fails(data, tmp_path, gm_alice, "іншому отримувачу")
    _assert_fails(data, tmp_path, rsa_bob, "профіль")


def test_recipient_id_swapped(cbc_container, tmp_path, gm_alice, gm_bob):
    _, enc = cbc_container
    data = bytearray(open(enc, "rb").read())
    i = data.index(gmkeys.key_id(gm_bob.public))
    data[i:i + 32] = gmkeys.key_id(gm_alice.public)
    _assert_fails(bytes(data), tmp_path, gm_alice, "FEK")


def test_metadata_tamper_detected_even_in_cbc(cbc_container, tmp_path, gm_bob):
    _, enc = cbc_container
    data = open(enc, "rb").read()
    h = hybrid.read_header(enc)
    meta_end = hybrid.PREFIX.size + len(h["_meta"])
    for i in range(meta_end + 4):
        bad = bytearray(data)
        bad[i] ^= 0x01
        _assert_fails(bytes(bad), tmp_path, gm_bob)


def _element(data, header, index):
    k = 384
    start = header["header_size"] - len(header["wrapped_fek"]) + index * k
    return start, int.from_bytes(data[start:start + k], "big")


@pytest.mark.parametrize("mode", ["cbc", "gcm"])
def test_homomorphic_bit_flip_rejected(tmp_path, gm_bob, mode):
    src = _write(tmp_path / "in.bin", os.urandom(64))
    enc = str(tmp_path / "c.hyb")
    hybrid.encrypt_file(src, enc, gm_bob.public, "AES-128", mode, "pkcs7" if mode == "cbc" else "none")
    data = bytearray(open(enc, "rb").read())
    h = hybrid.read_header(enc)
    for index in (0, 77, 127, 128, 255):
        bad = bytearray(data)
        start, c = _element(bad, h, index)
        bad[start:start + 384] = (c * gm_bob.y % gm_bob.n).to_bytes(384, "big")
        _assert_fails(bytes(bad), tmp_path, gm_bob, "FEK")


def test_invalid_gm_element_rejected(cbc_container, tmp_path, gm_bob):
    _, enc = cbc_container
    data = bytearray(open(enc, "rb").read())
    h = hybrid.read_header(enc)
    start, _ = _element(data, h, 3)
    for value in (0, gm_bob.n, gm_bob.p, (1 << 3072) - 1):
        bad = bytearray(data)
        bad[start:start + 384] = value.to_bytes(384, "big")
        _assert_fails(bytes(bad), tmp_path, gm_bob, "FEK")


def _flipped_wrapped(enc):
    data = open(enc, "rb").read()
    h = hybrid.read_header(enc)
    start = h["header_size"] - len(h["wrapped_fek"])
    for off in (0, 383, 384, 5000, len(h["wrapped_fek"]) - 1):
        for mask in (0x01, 0x80):
            bad = bytearray(data)
            bad[start + off] ^= mask
            yield bytes(bad)


def test_wrapped_fek_byte_flips_gcm(tmp_path, gm_bob):
    src = _write(tmp_path / "in.bin", os.urandom(100))
    enc = str(tmp_path / "c.hyb")
    hybrid.encrypt_file(src, enc, gm_bob.public, "AES-128", "gcm")
    for bad in _flipped_wrapped(enc):
        _assert_fails(bad, tmp_path, gm_bob)


def test_wrapped_fek_byte_flips_cbc_never_wrong_output(cbc_container, tmp_path, gm_bob):
    src, enc = cbc_container
    for bad in _flipped_wrapped(enc):
        path = _write(tmp_path / "bad.hyb", bad)
        out = str(tmp_path / "out.bin")
        try:
            hybrid.decrypt_file(path, out, gm_bob)
        except hybrid.HybridError:
            assert not os.path.exists(out)
        else:
            assert filecmp.cmp(src, out, shallow=False)
            os.remove(out)


@pytest.mark.parametrize("cut", [1, 16, 384, 70000])
def test_truncated(cbc_container, tmp_path, gm_bob, cut):
    _, enc = cbc_container
    _assert_fails(open(enc, "rb").read()[:-cut], tmp_path, gm_bob)


def test_trailing_bytes_and_bad_lengths(cbc_container, tmp_path, gm_bob):
    _, enc = cbc_container
    data = open(enc, "rb").read()
    h = hybrid.read_header(enc)
    _assert_fails(data + b"\0", tmp_path, gm_bob, "зайві")
    limit = hybrid.max_header(hybrid.PROFILE_GM_3072)
    _assert_fails(data[:7] + struct.pack(">I", limit + 1) + data[11:], tmp_path, gm_bob, "межу")
    pos = hybrid.PREFIX.size + len(h["_meta"])
    wrong = data[:pos] + struct.pack(">I", len(h["wrapped_fek"]) - 384) + data[pos + 4:]
    _assert_fails(wrong, tmp_path, gm_bob)
    other_bits = bytearray(data)
    other_bits[hybrid.PREFIX.size + 3:hybrid.PREFIX.size + 5] = struct.pack(">H", 128)
    _assert_fails(bytes(other_bits), tmp_path, gm_bob)


def test_encrypt_rejects_small_or_bad_key(tmp_path, gm_small, gm_bob):
    src = _write(tmp_path / "in.bin", b"x")
    with pytest.raises(ValueError, match="3072"):
        hybrid.encrypt_file(src, str(tmp_path / "o"), gm_small.public)
    with pytest.raises(ValueError):
        bad_y = next(a for a in range(2, 100) if gm.jacobi(a, gm_bob.n) == -1)
        hybrid.encrypt_file(src, str(tmp_path / "o"), gm.GMPublicKey(gm_bob.n, bad_y))
    with pytest.raises(ValueError):
        hybrid.encrypt_file(src, str(tmp_path / "o"), gm_bob.public, "DES", "gcm")
    assert not (tmp_path / "o").exists()


@pytest.mark.skipif(not os.environ.get("BIG_TEST"), reason="BIG_TEST=1 для файла понад 100 МБ")
def test_large_file_over_100mb(tmp_path, gm_bob):
    src = str(tmp_path / "big.bin")
    with open(src, "wb") as fh:
        for _ in range(105):
            fh.write(os.urandom(1 << 20))
    enc, out = str(tmp_path / "big.hyb"), str(tmp_path / "big.out")
    hybrid.encrypt_file(src, enc, gm_bob.public, "AES-128", "gcm")
    hybrid.decrypt_file(enc, out, gm_bob)
    assert filecmp.cmp(src, out, shallow=False)
