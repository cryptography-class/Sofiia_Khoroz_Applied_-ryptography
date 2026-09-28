"""Перевірка завантаження та валідації таблиць DES із зовнішнього файла."""

import json

import pytest

from descrypto.des_tables import DESTableError, load_tables


def _load_raw():
    from descrypto.des_tables import DEFAULT_TABLES_PATH

    with open(DEFAULT_TABLES_PATH, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _write(tmp_path, raw):
    path = str(tmp_path / "t.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(raw, fh)
    return path


def test_default_tables_valid():
    t = load_tables()
    assert len(t.IP) == 64 and len(t.FP) == 64
    assert len(t.E) == 48 and len(t.P) == 32
    assert len(t.PC1) == 56 and len(t.PC2) == 48
    assert len(t.SBOXES) == 8


def test_missing_table(tmp_path):
    raw = _load_raw()
    del raw["P"]
    with pytest.raises(DESTableError, match="P"):
        load_tables(_write(tmp_path, raw))


def test_ip_wrong_length(tmp_path):
    raw = _load_raw()
    raw["IP"] = raw["IP"][:-1]
    with pytest.raises(DESTableError, match="IP"):
        load_tables(_write(tmp_path, raw))


def test_ip_duplicate_value(tmp_path):
    raw = _load_raw()
    raw["IP"][0] = raw["IP"][1]
    with pytest.raises(DESTableError, match="повторення"):
        load_tables(_write(tmp_path, raw))


def test_p_value_out_of_range(tmp_path):
    raw = _load_raw()
    raw["P"][0] = 99
    with pytest.raises(DESTableError, match="діапазон"):
        load_tables(_write(tmp_path, raw))


def test_expansion_bad_multiplicity(tmp_path):
    raw = _load_raw()
    raw["E"][0] = raw["E"][1]  # ламає кратність
    with pytest.raises(DESTableError):
        load_tables(_write(tmp_path, raw))


def test_sbox_row_not_permutation(tmp_path):
    raw = _load_raw()
    raw["SBOXES"][0][0][0] = raw["SBOXES"][0][0][1]
    with pytest.raises(DESTableError, match="перестанов"):
        load_tables(_write(tmp_path, raw))


def test_shifts_bad_sum(tmp_path):
    raw = _load_raw()
    raw["SHIFTS"][0] = 2  # сума стане 29
    with pytest.raises(DESTableError, match="28"):
        load_tables(_write(tmp_path, raw))


def test_fp_not_inverse_of_ip(tmp_path):
    raw = _load_raw()
    raw["FP"][0], raw["FP"][1] = raw["FP"][1], raw["FP"][0]
    with pytest.raises(DESTableError, match="обернен"):
        load_tables(_write(tmp_path, raw))
