"""Goldwasser–Micali: символ Якобі, ручний приклад, ключі, шифрування бітів і байтів, гомоморфність, відмови."""
import hashlib
import os
import stat

import pytest

from descrypto import gm, gmkeys, rsakeys

FAST = 2000
SMALL = gm.GMPrivateKey(77, 76, 11, 7)


def _primes(limit):
    return [p for p in range(3, limit) if all(p % d for d in range(2, int(p ** 0.5) + 1))]


def test_jacobi_matches_definition_for_primes():
    for p in _primes(200):
        squares = {x * x % p for x in range(1, p)}
        for a in range(-5, 2 * p):
            expected = 0 if a % p == 0 else (1 if a % p in squares else -1)
            assert gm.jacobi(a, p) == expected == gm.legendre(a % p, p)


def test_jacobi_multiplicative_in_modulus():
    primes = _primes(60)
    for p in primes:
        for q in primes:
            for a in range(0, 3 * p * q, 7):
                assert gm.jacobi(a, p * q) == gm.jacobi(a, p) * gm.jacobi(a, q)


def test_jacobi_rejects_even_modulus():
    with pytest.raises(gm.GMError):
        gm.jacobi(3, 10)


def test_textbook_example_n77():
    key = gm.private_from_primes(7, 11)
    assert (key.n, key.y, key.p, key.q) == (77, 76, 11, 7)
    assert gm.encrypt_bit(key.public, 0, x=10) == 23
    assert gm.encrypt_bit(key.public, 1, x=10) == 54
    assert gm.decrypt_bit(key, 23) == 0 and gm.decrypt_bit(key, 54) == 1
    assert gm.jacobi(54, 77) == 1 and gm.legendre(54, 7) == -1


def test_small_key_all_units_both_bits():
    for x in range(1, SMALL.n):
        if x % 7 and x % 11:
            for bit in (0, 1):
                assert gm.decrypt_bit(SMALL, gm.encrypt_bit(SMALL.public, bit, x)) == bit


def test_generated_key_structure(gm_alice):
    k = gm_alice
    assert k.n.bit_length() == 3072 and k.p * k.q == k.n
    assert k.p % 4 == 3 and k.q % 4 == 3 and k.y == k.n - 1
    assert gm.legendre(k.y, k.p) == -1 and gm.legendre(k.y, k.q) == -1 and gm.jacobi(k.y, k.n) == 1
    assert abs(k.p - k.q) > 1 << (1536 - 100)
    gm.check_private_consistency(k)
    assert "p=" not in repr(k) and str(k.p) not in repr(k)


def test_general_pseudosquare_for_non_blum_primes():
    key = gm.private_from_primes(13, 17)
    assert gm.legendre(key.y, 13) == -1 and gm.legendre(key.y, 17) == -1
    for bit in (0, 1):
        assert gm.decrypt_bit(key, gm.encrypt_bit(key.public, bit)) == bit


def test_private_from_primes_rejects_bad_input():
    with pytest.raises(gm.GMError):
        gm.private_from_primes(7, 7)
    with pytest.raises(gm.GMError):
        gm.private_from_primes(7, 11, y=4)
    with pytest.raises(gm.GMError):
        gm.generate_keypair(511)


@pytest.mark.parametrize("message", [b"", b"\x00", b"\x00" * 16, b"\x00\x00\x01" + bytes(29), b"\xff" * 8, bytes(range(32))])
def test_bytes_roundtrip_keeps_leading_zeros(gm_bob, message):
    c = gm.encrypt(gm_bob.public, message)
    assert len(c) == gm.ciphertext_length(gm_bob, len(message))
    if message:
        assert gm.decrypt(gm_bob, c) == message


def test_encryption_is_randomized(gm_bob):
    fek = os.urandom(16)
    a, b = gm.encrypt(gm_bob.public, fek), gm.encrypt(gm_bob.public, fek)
    assert a != b
    k = gm_bob.size_bytes
    blocks_a = {a[i:i + k] for i in range(0, len(a), k)}
    assert len(blocks_a) == len(a) // k
    assert gm.decrypt(gm_bob, a) == gm.decrypt(gm_bob, b) == fek


def test_xor_homomorphism_and_bit_flip(gm_bob):
    pub = gm_bob.public
    for b1 in (0, 1):
        for b2 in (0, 1):
            c = gm.encrypt_bit(pub, b1) * gm.encrypt_bit(pub, b2) % pub.n
            assert gm.decrypt_bit(gm_bob, c) == b1 ^ b2
        assert gm.decrypt_bit(gm_bob, gm.encrypt_bit(pub, b1) * pub.y % pub.n) == 1 - b1


def test_decrypt_bit_rejects_invalid_ciphertexts(gm_bob):
    p, q, n = gm_bob.p, gm_bob.q, gm_bob.n
    jacobi_minus = next(c for c in range(2, 10_000) if gm.jacobi(c, p) == 1 and gm.jacobi(c, q) == -1)
    for c in (0, n, n + 5, p, q * 3, jacobi_minus):
        with pytest.raises(gm.DecryptionError):
            gm.decrypt_bit(gm_bob, c)


def test_decrypt_rejects_bad_lengths(gm_bob):
    k = gm_bob.size_bytes
    for data in (b"", bytes(k), bytes(8 * k + 1)):
        with pytest.raises(gm.DecryptionError):
            gm.decrypt(gm_bob, data)


def test_wrong_private_key(gm_alice, gm_bob):
    fek = os.urandom(32)
    c = gm.encrypt(gm_bob.public, fek)
    try:
        assert gm.decrypt(gm_alice, c) != fek
    except gm.DecryptionError:
        pass


def test_encrypt_bit_rejects_bad_input(gm_bob):
    with pytest.raises(gm.GMError):
        gm.encrypt_bit(gm_bob.public, 2)
    with pytest.raises(gm.GMError):
        gm.encrypt_bit(gm_bob.public, 1, x=gm_bob.p)


# ---------- формат ключів ----------

def test_public_pem_der_roundtrip(gm_alice):
    pub = gm_alice.public
    pem, der = gmkeys.export_public(pub, "pem"), gmkeys.export_public(pub, "der")
    assert pem.startswith(b"-----BEGIN GM PUBLIC KEY-----")
    assert gmkeys.import_public(pem) == pub == gmkeys.import_public(der)
    assert gmkeys.key_id(pub) == hashlib.sha256(der).digest()


def test_private_roundtrip_plain_and_password(gm_alice, tmp_path):
    assert gmkeys.import_private(gmkeys.export_private(gm_alice)) == gm_alice
    path = str(tmp_path / "a.key.pem")
    gmkeys.save_private(gm_alice, path, "secret", iterations=FAST)
    data = open(path, "rb").read()
    assert data.startswith(b"-----BEGIN ENCRYPTED GM PRIVATE KEY-----") and gmkeys.is_encrypted_private(data)
    assert str(gm_alice.p).encode() not in data
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert gmkeys.load_private(path, "secret") == gm_alice
    for pw in (None, "wrong"):
        with pytest.raises(rsakeys.KeyFormatError):
            gmkeys.load_private(path, pw)


def test_profile_and_type_checks(gm_alice, gm_small, rsa_small):
    with pytest.raises(rsakeys.KeyFormatError, match="3072"):
        gmkeys.import_public(gmkeys.export_public(gm_small.public))
    assert gmkeys.import_public(gmkeys.export_public(gm_small.public), bits=None) == gm_small.public
    with pytest.raises(rsakeys.KeyFormatError):
        gmkeys.import_public(rsakeys.export_public(rsa_small.public), bits=None)
    with pytest.raises(rsakeys.KeyFormatError):
        rsakeys.import_public(gmkeys.export_public(gm_alice.public), bits=None)
    with pytest.raises(rsakeys.KeyFormatError, match="закритий"):
        gmkeys.import_public(gmkeys.export_private(gm_alice))
    bad_y = gm.GMPublicKey(gm_alice.n, next(a for a in range(2, 100) if gm.jacobi(a, gm_alice.n) == -1))
    with pytest.raises(rsakeys.KeyFormatError, match="Якобі"):
        gmkeys.import_public(gmkeys.export_public(bad_y))
    assert gmkeys.is_gm_key(gmkeys.export_public(gm_alice.public))
    assert not gmkeys.is_gm_key(rsakeys.export_public(rsa_small.public))


def test_corrupted_private_key_rejected(gm_alice):
    for bad in (gm.GMPrivateKey(gm_alice.n, gm_alice.y, gm_alice.p + 2, gm_alice.q),
                gm.GMPrivateKey(gm_alice.n, 4, gm_alice.p, gm_alice.q)):
        with pytest.raises(rsakeys.KeyFormatError):
            gmkeys.private_from_der(gmkeys.private_to_der(bad))
    der = bytearray(gmkeys.private_to_der(gm_alice))
    der[1] ^= 0x01
    with pytest.raises(rsakeys.KeyFormatError):
        gmkeys.private_from_der(bytes(der))
