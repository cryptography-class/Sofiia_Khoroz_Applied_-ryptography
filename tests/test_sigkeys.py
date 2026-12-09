"""Ключі підпису Лаб3: Ed25519 (RFC 8032), експорт/імпорт, пароль, список довіри."""
import os
import stat
import subprocess
import sys

import pytest

from descrypto import rsakeys, sigkeys, trust

FAST = 2000

# RFC 8032, розділ 7.1, TEST 1–3: (secret, public, message, signature)
RFC8032 = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]


@pytest.mark.parametrize("secret,public,message,signature", RFC8032)
def test_rfc8032_vectors(secret, public, message, signature):
    key = sigkeys.from_ed25519_seed(bytes.fromhex(secret))
    assert key.public.spki_der[-32:].hex() == public
    assert key.sign(bytes.fromhex(message)).hex() == signature
    assert key.public.verify(bytes.fromhex(message), bytes.fromhex(signature))
    bad = bytearray(bytes.fromhex(signature))
    bad[0] ^= 1
    assert not key.public.verify(bytes.fromhex(message), bytes(bad))


def test_export_reimport_and_password(tmp_path):
    key = sigkeys.generate()
    priv, pub = str(tmp_path / "a.sig.key.pem"), str(tmp_path / "a.sig.pub.pem")
    sigkeys.save_private(key, priv, "pw", iterations=FAST)
    sigkeys.save_public(key.public, pub)
    assert b"ENCRYPTED PRIVATE KEY" in open(priv, "rb").read()
    assert stat.S_IMODE(os.stat(priv).st_mode) == 0o600
    loaded = sigkeys.load_private(priv, "pw")
    assert loaded.public.key_id == key.public.key_id == sigkeys.load_public(pub).key_id
    with pytest.raises(sigkeys.SigKeyError):
        sigkeys.load_private(priv, "wrong")
    with pytest.raises(sigkeys.SigKeyError):
        sigkeys.load_private(priv, "")


def test_sign_and_verify_after_restart(tmp_path):
    """Підпис в одному процесі, перевірка в іншому — лише за файлами ключів."""
    key = sigkeys.generate()
    priv, pub = str(tmp_path / "k.pem"), str(tmp_path / "p.der")
    sigkeys.save_private(key, priv, "pw", iterations=FAST)
    sigkeys.save_public(key.public, pub)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    code = (
        "import sys; from descrypto import sigkeys;"
        f"k = sigkeys.load_private({priv!r}, 'pw');"
        "sys.stdout.write(k.sign(b'message').hex())"
    )
    sig = subprocess.run([sys.executable, "-c", code], cwd=root, capture_output=True, text=True, check=True).stdout
    assert sigkeys.load_public(pub).verify(b"message", bytes.fromhex(sig))


def test_key_id_is_sha256_of_spki_der():
    import hashlib
    key = sigkeys.generate()
    assert key.public.key_id == hashlib.sha256(key.public.spki_der).digest()
    assert len(key.public.spki_der) == 44  # SPKI Ed25519


def test_unencrypted_private_and_wrong_types_rejected(rsa_small):
    from Crypto.PublicKey import ECC

    key = sigkeys.generate()
    plain = key._key.export_key(format="PEM").encode()
    with pytest.raises(sigkeys.SigKeyError):
        sigkeys.import_private(plain, "pw")
    with pytest.raises(sigkeys.SigKeyError):
        sigkeys.import_public(plain)
    p256 = ECC.generate(curve="P-256").public_key().export_key(format="PEM").encode()
    with pytest.raises(sigkeys.SigKeyError, match="Ed25519"):
        sigkeys.import_public(p256)
    with pytest.raises(sigkeys.SigKeyError, match="3072"):
        sigkeys.import_public(rsakeys.export_public(rsa_small.public))


def test_rsa_pss_profile():
    key = sigkeys.generate(sigkeys.PROFILE_RSA_PSS)
    sig = key.sign(b"T")
    assert len(sig) == 384
    assert key.public.verify(b"T", sig) and not key.public.verify(b"U", sig)
    assert sigkeys.import_public(key.public.pem()).profile == sigkeys.PROFILE_RSA_PSS


# ---------- список довіри ----------

def test_trust_requires_matching_fingerprint(tmp_path):
    store = trust.TrustStore(str(tmp_path / "trust.json"))
    alice = sigkeys.generate().public
    mallory = sigkeys.generate().public
    with pytest.raises(trust.TrustError, match="не збігається"):
        store.add("Alice", mallory, alice.fingerprint)
    store.add("Alice", alice, alice.fingerprint)
    entry, key = trust.TrustStore(str(tmp_path / "trust.json")).lookup(alice.key_id)
    assert entry["name"] == "Alice" and key.key_id == alice.key_id


def test_trust_refuses_replacing_alice_with_attacker_key(tmp_path):
    store = trust.TrustStore(str(tmp_path / "trust.json"))
    alice = sigkeys.generate().public
    mallory = sigkeys.generate().public
    store.add("Alice", alice, alice.fingerprint)
    with pytest.raises(trust.TrustError, match="уже має інший"):
        store.add("Alice", mallory, mallory.fingerprint)
    with pytest.raises(trust.UntrustedSigner):
        store.lookup(mallory.key_id)


def test_trust_detects_tampered_store(tmp_path):
    path = str(tmp_path / "trust.json")
    store = trust.TrustStore(path)
    alice = sigkeys.generate().public
    store.add("Alice", alice, alice.fingerprint)
    text = open(path).read().replace(alice.key_id.hex(), "00" * 32)
    open(path, "w").write(text)
    with pytest.raises(trust.TrustError):
        trust.TrustStore(path)


def test_trust_remove(tmp_path):
    store = trust.TrustStore(str(tmp_path / "t.json"))
    k = sigkeys.generate().public
    store.add("B", k, k.fingerprint)
    store.remove("B")
    with pytest.raises(trust.UntrustedSigner):
        store.lookup(k.key_id)
    with pytest.raises(trust.TrustError):
        store.remove("B")
