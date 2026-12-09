"""Підписана оболонка .senc: обмін, підміни кожної групи полів, довіра, адресат, межі, повтори."""
import filecmp
import os
import struct

import pytest

from descrypto import envelope, hybrid, rsakeys, sigkeys, trust
from descrypto.envelope import EnvelopeError, MAGIC, PREFIX


class Party:
    def __init__(self, name, rsa_key, tmp):
        self.name = name
        self.rsa = rsa_key
        self.sig = sigkeys.generate()
        self.trust = trust.TrustStore(str(tmp / f"{name}.trust.json"))


@pytest.fixture
def parties(tmp_path, rsa_alice, rsa_bob):
    a, b = Party("alice", rsa_alice, tmp_path), Party("bob", rsa_bob, tmp_path)
    # обмін відкритими ключами підпису та звіряння відбитків окремим каналом
    a.trust.add("Bob", b.sig.public, b.sig.public.fingerprint)
    b.trust.add("Alice", a.sig.public, a.sig.public.fingerprint)
    return a, b


def _write(path, data):
    with open(path, "wb") as fh:
        fh.write(data)
    return str(path)


@pytest.fixture
def signed(tmp_path, parties):
    a, b = parties
    src = _write(tmp_path / "msg.bin", os.urandom(200))
    senc = str(tmp_path / "msg.senc")
    envelope.encrypt_and_sign(src, senc, b.rsa.public, a.sig, "AES-128", "gcm")
    return src, senc


def _fails(tmp_path, data, receiver, match=None, exc=ValueError):
    bad = _write(tmp_path / "bad.senc", data)
    out = tmp_path / "out.bin"
    keep = _write(tmp_path / "keep.bin", b"untouched")
    with pytest.raises(exc, match=match):
        envelope.open_envelope(bad, str(out), receiver.trust, receiver.rsa)
    with pytest.raises(exc, match=match):
        envelope.open_envelope(bad, keep, receiver.trust, receiver.rsa)
    assert not out.exists()
    assert open(keep, "rb").read() == b"untouched"
    assert not [p for p in os.listdir(tmp_path) if p.endswith(".part")]


def _offsets(senc):
    info = envelope.inspect(senc)
    mo = PREFIX.size
    rid = len(info["recipient_id"])
    return {
        "version": mo, "profile": mo + 2, "sender_key_id": mo + 4, "recipient_id_length": mo + 36,
        "recipient_id": mo + 38, "message_id": mo + 38 + rid, "created_at": mo + 54 + rid,
        "container_length": mo + 62 + rid, "container_hash": mo + 70 + rid,
        "c2": info["container_offset"], "c2_len": info["container_length"],
    }


# ---------- позитивні сценарії ----------

def test_exchange_a_to_b_and_b_to_a_images(tmp_path, parties, sample_images):
    a, b = parties
    for ext, path in sample_images.items():
        for sender, receiver, peer in ((a, b, "Alice"), (b, a, "Bob")):
            senc, out = str(tmp_path / f"f{ext}.senc"), str(tmp_path / f"f.out{ext}")
            envelope.encrypt_and_sign(path, senc, receiver.rsa.public, sender.sig)
            res = envelope.open_envelope(senc, out, receiver.trust, receiver.rsa)
            assert res["signer"] == peer
            assert filecmp.cmp(path, out, shallow=False)


def test_empty_file(tmp_path, parties):
    a, b = parties
    src = _write(tmp_path / "empty", b"")
    senc, out = str(tmp_path / "e.senc"), str(tmp_path / "e.out")
    envelope.encrypt_and_sign(src, senc, b.rsa.public, a.sig, "AES-256", "gcm")
    envelope.open_envelope(senc, out, b.trust, b.rsa)
    assert open(out, "rb").read() == b""


def test_format_exact(signed, parties):
    _, senc = signed
    a, b = parties
    data = open(senc, "rb").read()
    assert data[:8] == MAGIC
    (mlen,) = struct.unpack(">I", data[8:12])
    m = envelope.parse_manifest(data[12:12 + mlen])
    assert mlen == 102 + 32 == 134
    assert m["version"] == 1 and m["profile"] == 1
    assert m["sender_key_id"] == a.sig.public.key_id
    assert m["recipient_id"] == rsakeys.key_id(b.rsa.public)
    c2 = data[12 + mlen:12 + mlen + m["container_length"]]
    assert c2[:6] == hybrid.MAGIC and c2[6] == 2
    import hashlib
    assert hashlib.sha256(c2).digest() == m["container_hash"]
    tail = data[12 + mlen + m["container_length"]:]
    assert struct.unpack(">H", tail[:2])[0] == 64 and len(tail) == 66
    assert a.sig.public.verify(b"LAB3-SIGNED-CONTAINER\x00" + data[12:12 + mlen], tail[2:])


def test_verify_only_returns_private_copy(signed, parties):
    _, senc = signed
    _, b = parties
    with envelope.verify_envelope(senc, b.trust) as v:
        assert os.path.exists(v.c2_path)
        assert oct(os.stat(v.c2_path).st_mode & 0o777) == "0o600"
        path = v.c2_path
    assert not os.path.exists(path)


# ---------- підміни ----------

@pytest.mark.parametrize("where", ["c2_first", "c2_wrapped_fek", "c2_middle", "c2_tag"])
def test_c2_byte_change(tmp_path, signed, parties, where):
    _, senc = signed
    _, b = parties
    off = _offsets(senc)
    data = bytearray(open(senc, "rb").read())
    pos = {"c2_first": off["c2"], "c2_wrapped_fek": off["c2"] + 100,
           "c2_middle": off["c2"] + off["c2_len"] // 2 + 200, "c2_tag": off["c2"] + off["c2_len"] - 1}[where]
    data[pos] ^= 0x01
    _fails(tmp_path, bytes(data), b, "Хеш контейнера")


def test_signature_change(tmp_path, signed, parties):
    _, senc = signed
    _, b = parties
    data = bytearray(open(senc, "rb").read())
    data[-10] ^= 0x01
    _fails(tmp_path, bytes(data), b, "Підпис недійсний")


@pytest.mark.parametrize("field,expect", [
    ("version", "версія"), ("profile", "профіль"), ("sender_key_id", "Невідомий підписувач"),
    ("recipient_id_length", "recipient_id|сумі полів"), ("recipient_id", "Підпис недійсний"),
    ("message_id", "Підпис недійсний"), ("created_at", "Підпис недійсний"),
    ("container_length", "container_length|Зайві"), ("container_hash", "Підпис недійсний"),
])
def test_manifest_field_change(tmp_path, signed, parties, field, expect):
    _, senc = signed
    _, b = parties
    data = bytearray(open(senc, "rb").read())
    pos = _offsets(senc)[field]
    data[pos + 1] ^= 0x01
    _fails(tmp_path, bytes(data), b, expect)


def test_bad_gcm_tag_signed_by_sender(tmp_path, parties):
    """Відправник підписав C2 із зіпсованим tag: підпис і хеш валідні, GCM відмовляє."""
    a, b = parties
    src = _write(tmp_path / "m.bin", os.urandom(300))
    c2 = str(tmp_path / "c2.hyb")
    hybrid.encrypt_file(src, c2, b.rsa.public, "AES-128", "gcm")
    raw = bytearray(open(c2, "rb").read())
    raw[-1] ^= 0xFF
    _write(c2, bytes(raw))
    senc = str(tmp_path / "t.senc")
    envelope.sign_container(c2, senc, a.sig)
    with envelope.verify_envelope(senc, b.trust) as v:  # підпис і хеш проходять
        assert v.signer["name"] == "Alice"
    _fails(tmp_path, open(senc, "rb").read(), b, "GCM")


# ---------- довіра ----------

def test_unknown_signer(tmp_path, parties, rsa_bob):
    _, b = parties
    mallory = sigkeys.generate()
    src = _write(tmp_path / "m.bin", b"evil")
    senc = str(tmp_path / "m.senc")
    envelope.encrypt_and_sign(src, senc, rsa_bob.public, mallory)
    _fails(tmp_path, open(senc, "rb").read(), b, "Невідомий підписувач", trust.UntrustedSigner)
    # ключ із повідомлення не додано автоматично
    with pytest.raises(trust.UntrustedSigner):
        b.trust.lookup(mallory.public.key_id)


def test_attacker_claims_alice_key_id(tmp_path, parties):
    """Зловмисник ставить sender_key_id Аліси, але підписує своїм ключем."""
    a, b = parties
    mallory = sigkeys.generate()
    src = _write(tmp_path / "m.bin", b"evil")
    senc = str(tmp_path / "m.senc")
    envelope.encrypt_and_sign(src, senc, b.rsa.public, mallory)
    data = bytearray(open(senc, "rb").read())
    off = _offsets(senc)["sender_key_id"]
    data[off:off + 32] = a.sig.public.key_id
    _fails(tmp_path, bytes(data), b, "Підпис недійсний")


def test_wrong_trusted_key_for_name(tmp_path, parties):
    """У списку Боба під ім'ям Alice опинився інший ключ — підпис справжньої Аліси не приймається."""
    a, b = parties
    b.trust.remove("Alice")
    other = sigkeys.generate().public
    b.trust.add("Alice", other, other.fingerprint)
    src = _write(tmp_path / "m.bin", b"hi")
    senc = str(tmp_path / "m.senc")
    envelope.encrypt_and_sign(src, senc, b.rsa.public, a.sig)
    _fails(tmp_path, open(senc, "rb").read(), b, "Невідомий підписувач", trust.UntrustedSigner)


# ---------- адресат ----------

def test_recipient_id_substituted_and_resigned(tmp_path, parties):
    """Коректний підпис, але адресат у маніфесті не збігається з C2."""
    a, b = parties
    src = _write(tmp_path / "m.bin", b"data")
    c2 = str(tmp_path / "c2.hyb")
    hybrid.encrypt_file(src, c2, b.rsa.public)
    senc = str(tmp_path / "x.senc")
    envelope.sign_container(c2, senc, a.sig, recipient_id=rsakeys.key_id(a.rsa.public))
    _fails(tmp_path, open(senc, "rb").read(), b, "не збігається з адресатом у контейнері")


def test_recipient_id_substituted_without_resign(tmp_path, signed, parties):
    _, senc = signed
    a, b = parties
    data = bytearray(open(senc, "rb").read())
    off = _offsets(senc)["recipient_id"]
    data[off:off + 32] = rsakeys.key_id(a.rsa.public)
    _fails(tmp_path, bytes(data), b, "Підпис недійсний")


def test_wrong_decryption_key(tmp_path, signed, parties):
    """Аліса довіряє Алісі (сама собі), але файл для Боба — розшифрувати не може."""
    _, senc = signed
    a, _ = parties
    a.trust.add("Me", a.sig.public, a.sig.public.fingerprint)
    _fails(tmp_path, open(senc, "rb").read(), a, "не вам")


# ---------- формат і межі ----------

@pytest.mark.parametrize("cut", [1, 65, 66, 500, 1000])
def test_truncated(tmp_path, signed, parties, cut):
    _, senc = signed
    _fails(tmp_path, open(senc, "rb").read()[:-cut], parties[1], "Обрізаний|signature_length|manifest")


def test_trailing_bytes(tmp_path, signed, parties):
    _, senc = signed
    _fails(tmp_path, open(senc, "rb").read() + b"\0", parties[1], "Зайві байти")


@pytest.mark.parametrize("mlen", [0, 102, 231, 0xFFFFFFFF])
def test_manifest_length_bounds_checked_before_read(tmp_path, signed, parties, mlen):
    _, senc = signed
    data = open(senc, "rb").read()
    _fails(tmp_path, data[:8] + struct.pack(">I", mlen) + data[12:], parties[1], "manifest_length")


def test_huge_container_length_no_allocation(tmp_path, signed, parties):
    _, senc = signed
    data = bytearray(open(senc, "rb").read())
    off = _offsets(senc)["container_length"]
    data[off:off + 8] = struct.pack(">Q", 2**62)
    _fails(tmp_path, bytes(data), parties[1], "container_length")


def test_signature_length_field(tmp_path, signed, parties):
    _, senc = signed
    data = bytearray(open(senc, "rb").read())
    data[-66:-64] = struct.pack(">H", 63)
    _fails(tmp_path, bytes(data), parties[1], "signature_length")


def test_bad_magic(tmp_path, signed, parties):
    _, senc = signed
    _fails(tmp_path, b"L3SIGN02" + open(senc, "rb").read()[8:], parties[1], "сигнатура")
    _fails(tmp_path, b"", parties[1], "Обрізаний")


def test_manifest_parser_rejects_extra_fields():
    m = envelope.build_manifest(1, bytes(32), bytes(32), bytes(16), 0, 0, bytes(32))
    with pytest.raises(EnvelopeError):
        envelope.parse_manifest(m + b"\0")
    with pytest.raises(EnvelopeError):
        envelope.parse_manifest(m[:-1])


# ---------- додатково: повтори та RSA-PSS ----------

def test_replay_detected_after_restart(tmp_path, signed, parties):
    _, senc = signed
    _, b = parties
    log = str(tmp_path / "replay.log")
    envelope.open_envelope(senc, str(tmp_path / "o1"), b.trust, b.rsa, trust.ReplayLog(log))
    with pytest.raises(trust.ReplayError):
        envelope.open_envelope(senc, str(tmp_path / "o2"), b.trust, b.rsa, trust.ReplayLog(log))
    assert not (tmp_path / "o2").exists()


def test_retry_after_failure_allowed(tmp_path, parties):
    a, b = parties
    src = _write(tmp_path / "m.bin", b"retry")
    senc = str(tmp_path / "r.senc")
    envelope.encrypt_and_sign(src, senc, b.rsa.public, a.sig)
    log = trust.ReplayLog(str(tmp_path / "replay.log"))
    m = envelope.inspect(senc)
    # імітація збою: pending записано, accepted — ні
    log.begin(m["sender_key_id"], m["message_id"])
    res = envelope.open_envelope(senc, str(tmp_path / "o"), b.trust, b.rsa, log)
    assert res["retry_after_failure"] is True
    assert log.status(m["sender_key_id"], m["message_id"]) == "accepted"


def test_failed_processing_does_not_mark_accepted(tmp_path, signed, parties):
    _, senc = signed
    _, b = parties
    log = trust.ReplayLog(str(tmp_path / "replay.log"))
    data = bytearray(open(senc, "rb").read())
    data[-1] ^= 1
    bad = _write(tmp_path / "bad.senc", bytes(data))
    with pytest.raises(EnvelopeError):
        envelope.open_envelope(bad, str(tmp_path / "o"), b.trust, b.rsa, log)
    m = envelope.inspect(senc)
    assert log.status(m["sender_key_id"], m["message_id"]) is None
    envelope.open_envelope(senc, str(tmp_path / "o"), b.trust, b.rsa, log)


def test_rsa_pss_profile_envelope(tmp_path, parties):
    a, b = parties
    pss_key = sigkeys.generate(sigkeys.PROFILE_RSA_PSS)
    b.trust.add("Alice-PSS", pss_key.public, pss_key.public.fingerprint)
    src = _write(tmp_path / "m.bin", os.urandom(100))
    senc, out = str(tmp_path / "p.senc"), str(tmp_path / "p.out")
    envelope.encrypt_and_sign(src, senc, b.rsa.public, pss_key)
    info = envelope.inspect(senc)
    assert info["profile"] == 2 and info["signature_length"] == 384
    envelope.open_envelope(senc, out, b.trust, b.rsa)
    assert filecmp.cmp(src, out, shallow=False)
    data = bytearray(open(senc, "rb").read())
    data[-5] ^= 1
    _fails(tmp_path, bytes(data), b, "Підпис недійсний")


@pytest.mark.skipif(not os.environ.get("BIG_TEST"), reason="BIG_TEST=1 для файла понад 100 МБ")
def test_large_file_over_100mb(tmp_path, parties):
    a, b = parties
    src = str(tmp_path / "big.bin")
    with open(src, "wb") as fh:
        for _ in range(105):
            fh.write(os.urandom(1 << 20))
    senc, out = str(tmp_path / "big.senc"), str(tmp_path / "big.out")
    envelope.encrypt_and_sign(src, senc, b.rsa.public, a.sig, "AES-128", "gcm")
    envelope.open_envelope(senc, out, b.trust, b.rsa)
    assert filecmp.cmp(src, out, shallow=False)
