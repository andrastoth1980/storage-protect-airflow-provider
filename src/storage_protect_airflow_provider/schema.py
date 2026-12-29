# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Execution-local COLUMNS probes for optional server features."""

from __future__ import annotations

from collections.abc import Callable, Iterable

from storage_protect_airflow_provider.exceptions import (
    StorageProtectConfigError,
    StorageProtectProtocolError,
)
from storage_protect_airflow_provider.result import CommandResult
from storage_protect_airflow_provider.sql import build_select
from storage_protect_airflow_provider.validation import validate_command, validate_identifier

ColumnCache = dict[tuple[str, tuple[str, ...]], set[str]]
_COLUMNS = ("TABNAME", "COLNAME")


class ColumnProbe:
    """Separate the query from its response for synchronous and deferrable checks."""

    def __init__(self, table_name: str, column_names: Iterable[str]) -> None:
        self.table = validate_identifier(table_name, "table").upper()
        if isinstance(column_names, str):
            raise StorageProtectConfigError("column_names must be a collection of column names.")
        columns = {validate_identifier(c, "column").upper() for c in column_names}
        self.columns = tuple(sorted(columns))

    def query(self) -> tuple[str, int]:
        names = ",".join(f"'{col}'" for col in self.columns)
        condition = f"colname={names}" if len(self.columns) == 1 else f"colname in ({names})"
        sql = build_select(_COLUMNS, "columns", (f"tabname='{self.table}'", condition))
        validate_command(sql, transport="dsmadmc")
        return sql, len(_COLUMNS)

    def present(self, result: CommandResult) -> set[str]:
        names = tuple(c.upper() for c in result.columns) or _COLUMNS
        if set(names) != set(_COLUMNS):
            raise StorageProtectProtocolError("Unexpected COLUMNS response headers.")
        return {
            str(row["COLNAME"]).strip().upper()
            for row in result.as_dicts(names)
            if str(row["TABNAME"]).strip().upper() == self.table
        }.intersection(self.columns)


def execute_confirm_empty(
    execute: Callable[..., CommandResult], sql: str, expected_columns: int
) -> CommandResult:
    """Execute a read and re-issue it once if empty (guards against lock-conflict ANR2034E)."""
    result = execute(sql, expected_columns=expected_columns)
    if not result.rows:
        result = execute(sql, expected_columns=expected_columns)
    return result


def has_columns(
    execute: Callable[..., CommandResult],
    table_name: str,
    column_names: Iterable[str],
    *,
    cache: ColumnCache | None = None,
) -> set[str]:
    """Return supported names. Share a cache only within one server execution."""
    probe = ColumnProbe(table_name, column_names)
    if not probe.columns:
        return set()
    key = (probe.table, probe.columns)
    if cache is not None and key in cache:
        return cache[key].copy()
    sql, width = probe.query()
    found = probe.present(execute_confirm_empty(execute, sql, width))
    if cache is not None:
        cache[key] = found.copy()
    return found
