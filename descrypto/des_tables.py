from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Sequence

DEFAULT_TABLES_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "config",
    "des_tables.json",
)


class DESTableError(ValueError):
    pass


@dataclass(frozen=True)
class DESTables:
    IP: tuple[int, ...]
    FP: tuple[int, ...]
    E: tuple[int, ...]
    P: tuple[int, ...]
    PC1: tuple[int, ...]
    PC2: tuple[int, ...]
    SHIFTS: tuple[int, ...]
    SBOXES: tuple[tuple[tuple[int, ...], ...], ...]


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise DESTableError(message)


def _check_permutation(name: str, table: Sequence[int], length: int, lo: int, hi: int) -> None:
    _require(
        len(table) == length,
        f"{name}: очікувалось {length} елементів, отримано {len(table)}",
    )
    for value in table:
        _require(
            isinstance(value, int) and lo <= value <= hi,
            f"{name}: значення {value!r} поза діапазоном [{lo}, {hi}]",
        )
    duplicates = sorted({v for v in table if table.count(v) > 1})
    _require(not duplicates, f"{name}: недопустимі повторення значень {duplicates}")
    missing = sorted(set(range(lo, hi + 1)) - set(table))
    _require(not missing, f"{name}: у таблиці відсутні позиції {missing}")


def _check_selection(name: str, table: Sequence[int], length: int, lo: int, hi: int) -> None:
    _require(
        len(table) == length,
        f"{name}: очікувалось {length} елементів, отримано {len(table)}",
    )
    for value in table:
        _require(
            isinstance(value, int) and lo <= value <= hi,
            f"{name}: значення {value!r} поза діапазоном [{lo}, {hi}]",
        )
    duplicates = sorted({v for v in table if table.count(v) > 1})
    _require(not duplicates, f"{name}: недопустимі повторення значень {duplicates}")


def _check_expansion(name: str, table: Sequence[int]) -> None:
    _require(len(table) == 48, f"{name}: очікувалось 48 елементів, отримано {len(table)}")
    for value in table:
        _require(
            isinstance(value, int) and 1 <= value <= 32,
            f"{name}: значення {value!r} поза діапазоном [1, 32]",
        )
    counts = {i: table.count(i) for i in range(1, 33)}
    bad = {i: c for i, c in counts.items() if c not in (1, 2)}
    _require(not bad, f"{name}: неприпустима кратність вхідних бітів {bad}")
    doubled = sum(1 for c in counts.values() if c == 2)
    _require(doubled == 16, f"{name}: очікувалось 16 продубльованих бітів, знайдено {doubled}")


def _check_sboxes(sboxes: Sequence) -> tuple[tuple[tuple[int, ...], ...], ...]:
    _require(len(sboxes) == 8, f"SBOXES: очікувалось 8 S-блоків, отримано {len(sboxes)}")
    result = []
    for idx, box in enumerate(sboxes, start=1):
        _require(len(box) == 4, f"S{idx}: очікувалось 4 рядки, отримано {len(box)}")
        rows = []
        for row_idx, row in enumerate(box):
            _require(
                len(row) == 16,
                f"S{idx}, рядок {row_idx}: очікувалось 16 значень, отримано {len(row)}",
            )
            for value in row:
                _require(
                    isinstance(value, int) and 0 <= value <= 15,
                    f"S{idx}, рядок {row_idx}: значення {value!r} поза діапазоном [0, 15]",
                )
            _require(
                sorted(row) == list(range(16)),
                f"S{idx}, рядок {row_idx}: рядок не є перестановкою 0..15 "
                f"(повтори або пропуски: {sorted(row)})",
            )
            rows.append(tuple(row))
        result.append(tuple(rows))
    return tuple(result)


def _check_shifts(name: str, table: Sequence[int]) -> None:
    _require(len(table) == 16, f"{name}: очікувалось 16 значень, отримано {len(table)}")
    for value in table:
        _require(value in (1, 2), f"{name}: зсув {value!r} має бути 1 або 2")
    total = sum(table)
    _require(
        total == 28,
        f"{name}: сумарний зсув {total} != 28 — 28-бітові регістри C/D не повернуться "
        f"у вихідний стан після 16 раундів",
    )


def load_tables(path: str | None = None) -> DESTables:
    path = path or DEFAULT_TABLES_PATH
    if not os.path.isfile(path):
        raise DESTableError(f"Файл таблиць DES не знайдено: {path}")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except json.JSONDecodeError as exc:  # pragma: no cover
        raise DESTableError(f"Некоректний JSON у {path}: {exc}") from exc

    required = ["IP", "FP", "E", "P", "PC1", "PC2", "SHIFTS", "SBOXES"]
    missing = [key for key in required if key not in raw]
    _require(not missing, f"У конфігурації відсутні таблиці: {missing}")

    _check_permutation("IP", raw["IP"], 64, 1, 64)
    _check_permutation("FP", raw["FP"], 64, 1, 64)
    _check_expansion("E", raw["E"])
    _check_permutation("P", raw["P"], 32, 1, 32)
    _check_selection("PC1", raw["PC1"], 56, 1, 64)
    _check_selection("PC2", raw["PC2"], 48, 1, 56)
    _check_shifts("SHIFTS", raw["SHIFTS"])
    sboxes = _check_sboxes(raw["SBOXES"])

    ip, fp = raw["IP"], raw["FP"]
    inverse = [0] * 64
    for out_pos, in_pos in enumerate(ip, start=1):
        inverse[in_pos - 1] = out_pos
    _require(
        list(fp) == inverse,
        "FP не є оберненою до IP перестановкою",
    )

    return DESTables(
        IP=tuple(raw["IP"]),
        FP=tuple(raw["FP"]),
        E=tuple(raw["E"]),
        P=tuple(raw["P"]),
        PC1=tuple(raw["PC1"]),
        PC2=tuple(raw["PC2"]),
        SHIFTS=tuple(raw["SHIFTS"]),
        SBOXES=sboxes,
    )
