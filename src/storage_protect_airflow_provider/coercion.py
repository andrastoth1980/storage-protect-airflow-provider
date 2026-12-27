# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Normalize REST numbers and CLI text without guessing missing values."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from typing import Any

_INTEGER = re.compile(r"[+-]?[0-9]+")
_NUMBER = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
_SERVER_INTS = frozenset({"version", "release", "level", "sublevel", "actlogretention"})


def to_optional_int(value: object) -> int | None:
    """Accept whole numbers and signed decimal integer text."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and _INTEGER.fullmatch(value.strip()):
        try:
            return int(value)
        except ValueError:
            return None
    return None


def to_optional_float(value: object) -> float | None:
    """Return a finite number, or None for a missing or invalid measurement."""
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return None
    if isinstance(value, str) and not _NUMBER.fullmatch(value.strip()):
        return None
    try:
        number = float(value)
    except (ValueError, OverflowError):
        return None
    return number if math.isfinite(number) else None


def to_yes_no(value: object) -> bool | None:
    """Decode only explicit YES and NO flags, ignoring case and padding."""
    if not isinstance(value, str):
        return None
    return {"YES": True, "NO": False}.get(value.strip().upper())


def normalize_server_row(row: Mapping[str, Any]) -> dict[str, Any]:
    """Use the same lowercase keys and integer fields for both transports."""
    return {
        key.lower(): to_optional_int(value) if key.lower() in _SERVER_INTS else value
        for key, value in row.items()
    }
