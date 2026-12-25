# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Transport-independent command result."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from storage_protect_airflow_provider.exceptions import (
    StorageProtectConfigError,
    StorageProtectProtocolError,
)

if TYPE_CHECKING:
    from storage_protect_airflow_provider.parsers.anr import AnrMessage


def strip_cell(value: Any) -> Any:
    """Remove CHAR padding (trailing spaces only) from a single cell."""
    return value.rstrip(" ") if isinstance(value, str) else value


def find_duplicate_column(columns: Sequence[str]) -> str | None:
    """Return the first column name that repeats case-insensitively, if any."""
    seen: set[str] = set()
    for name in columns:
        key = name.upper()
        if key in seen:
            return name
        seen.add(key)
    return None


@dataclass(frozen=True)
class CommandResult:
    """Rows and diagnostics of one successfully interpreted command.

    ``columns`` is empty for the CLI, because ``-dataonly=yes`` prints no header.
    ``diagnostics`` never contains codes that were found inside data rows.
    """

    columns: tuple[str, ...]
    rows: list[list[Any]]
    diagnostics: tuple[AnrMessage, ...] = ()
    return_code: int = 0
    process_id: int | None = None

    @property
    def is_empty(self) -> bool:
        """Return True if the command matched no rows."""
        return len(self.rows) == 0

    def as_dicts(self, column_names: Sequence[str] | None = None) -> list[dict[str, Any]]:
        """Return rows as dictionaries; ``column_names`` overrides ``columns``."""
        if isinstance(column_names, str):
            raise StorageProtectConfigError("column_names must be a sequence of names.")
        names = tuple(column_names) if column_names else self.columns
        if not names:
            raise StorageProtectConfigError(
                "column_names is required because the result has no header."
            )
        duplicate = find_duplicate_column(names)
        if duplicate is not None:
            raise StorageProtectProtocolError(f"Duplicate column name: {duplicate!r}.")
        for index, row in enumerate(self.rows):
            if len(row) != len(names):
                raise StorageProtectProtocolError(
                    f"Row {index} has {len(row)} cells, expected {len(names)}."
                )
        return [dict(zip(names, row, strict=True)) for row in self.rows]
