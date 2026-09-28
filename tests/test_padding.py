"""Обов'язкові тести 3, 8: кожна схема padding та пошкоджений padding."""

import os

import pytest

from descrypto.padding import PaddingError, pad, unpad

SCHEMES_8 = ["pkcs7", "pkcs5", "x923"]


@pytest.mark.parametrize("scheme", SCHEMES_8)
@pytest.mark.parametrize("length", [0, 1, 5, 7, 8, 9, 16, 100])
def test_pad_unpad_roundtrip(scheme, length):
    data = os.urandom(length)
    padded = pad(data, 8, scheme)
    assert len(padded) % 8 == 0
    assert len(padded) > length  # завжди додається щонайменше 1 байт
    assert unpad(padded, 8, scheme) == data


@pytest.mark.parametrize("scheme", SCHEMES_8)
def test_full_block_added_when_already_aligned(scheme):
    data = b"A" * 16
    padded = pad(data, 8, scheme)
    assert len(padded) == 24  # додано повний блок


def test_pkcs5_requires_8_byte_block():
    with pytest.raises(ValueError):
        pad(b"x", 16, "pkcs5")


def test_pkcs7_supports_16_byte_block():
    data = b"y" * 3
    assert unpad(pad(data, 16, "pkcs7"), 16, "pkcs7") == data


@pytest.mark.parametrize("scheme", ["pkcs7", "pkcs5"])
def test_corrupted_pkcs_padding_bytes(scheme):
    padded = bytearray(pad(b"hello", 8, scheme))
    padded[-2] ^= 0x01  # зіпсувати один із padding-байтів
    with pytest.raises(PaddingError):
        unpad(bytes(padded), 8, scheme)


def test_padding_length_out_of_range():
    block = bytearray(os.urandom(8))
    block[-1] = 0  # довжина 0 — недопустимо
    with pytest.raises(PaddingError):
        unpad(bytes(block), 8, "pkcs7")
    block[-1] = 9  # більше за розмір блока
    with pytest.raises(PaddingError):
        unpad(bytes(block), 8, "pkcs7")


def test_not_block_aligned_input_rejected():
    with pytest.raises(PaddingError):
        unpad(b"1234567", 8, "pkcs7")


def test_x923_intermediate_bytes_are_random_but_recoverable():
    data = b"abc"
    p1 = pad(data, 8, "x923")
    p2 = pad(data, 8, "x923")
    # проміжні байти випадкові -> два виклики дають різний padding
    assert p1 != p2
    assert unpad(p1, 8, "x923") == data
    assert p1[-1] == 5 and p2[-1] == 5
