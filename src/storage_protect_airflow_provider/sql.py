# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""SQL text of the sensors.

The statements must pass the ``dsmadmc`` command filter, so they never use ``>``.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timedelta

from storage_protect_airflow_provider.time_window import format_server_time
from storage_protect_airflow_provider.validation import validate_command, validate_identifier

# Local times are ambiguous when daylight saving time ends. The SQL selects a slightly
# larger range, and the evaluators compare the exact instants. Clocks change by at most two
# hours, so three hours are enough in every zone.
_MARGIN = timedelta(hours=3)


def build_select(columns: Sequence[str], table: str, conditions: Sequence[str] = ()) -> str:
    """Build a ``SELECT``; the caller has validated everything that is embedded."""
    where = f" where {' and '.join(conditions)}" if conditions else ""
    return f"select {','.join(columns).lower()} from {table}{where}"  # noqa: S608


def build_filtered_select(columns: Sequence[str], table: str, key: str, value: str | None) -> str:
    """Build an optional equality filter and enforce the CLI limit even on REST."""
    conditions = []
    if value is not None:
        name = validate_identifier(value, key).upper()
        conditions.append(f"{validate_identifier(key, 'column')}='{name}'")
    sql = build_select(columns, table, conditions)
    validate_command(sql, transport="dsmadmc")
    return sql


def build_in_batches(
    columns: Sequence[str],
    table: str,
    key_column: str,
    values: Sequence[str],
    *,
    extra_conditions: Sequence[str] = (),
    max_command_length: int = 1500,
    max_batches: int = 20,
) -> list[str]:
    """Build deterministic ``WHERE <key> IN (...)`` SELECT batches within ``max_command_length``."""
    from storage_protect_airflow_provider.exceptions import StorageProtectConfigError

    safe_table = validate_identifier(table, "table")
    safe_key = validate_identifier(key_column, "key_column")
    safe_columns = [validate_identifier(col, "column") for col in columns]
    if not safe_columns:
        raise StorageProtectConfigError("At least one column is required to build IN batches.")
    ordered = sorted(dict.fromkeys(validate_identifier(val, "IN value") for val in values))
    if not ordered:
        raise StorageProtectConfigError("At least one value is required to build IN batches.")
    base_prefix = f"select {','.join(safe_columns).lower()} from {safe_table} where "  # noqa: S608
    extra_suffix = f" and {' and '.join(extra_conditions)}" if extra_conditions else ""
    in_prefix = f"{safe_key.lower()} in ("
    overhead = len(base_prefix) + len(in_prefix) + 1 + len(extra_suffix)

    batches: list[str] = []
    current: list[str] = []
    current_len = overhead
    for val in ordered:
        token = f"'{val}'"
        if overhead + len(token) > max_command_length:
            raise StorageProtectConfigError(
                f"Single identifier {val!r} exceeds max_command_length={max_command_length}."
            )
        added = len(token) + (1 if current else 0)
        if current and current_len + added > max_command_length:
            sql = f"{base_prefix}{in_prefix}{','.join(current)}){extra_suffix}"
            batches.append(sql)
            current = [token]
            current_len = overhead + len(token)
        else:
            current.append(token)
            current_len += added
    if current:
        batches.append(f"{base_prefix}{in_prefix}{','.join(current)}){extra_suffix}")
    if len(batches) > max_batches:
        raise StorageProtectConfigError(
            f"Query requires {len(batches)} batches, exceeding max_batches={max_batches}. "
            "Increase max_batches or split the audit into smaller node groups."
        )
    return batches


def time_lower_bound(column: str, value_utc: datetime, server_timezone: str | None) -> str:
    """Return a condition that is true for every row from ``value_utc`` on."""
    return f"'{format_server_time(value_utc - _MARGIN, server_timezone)}'<={column}"


def time_upper_bound(column: str, value_utc: datetime, server_timezone: str | None) -> str:
    """Return a condition that is true for every row before ``value_utc``."""
    return f"{column}<='{format_server_time(value_utc + _MARGIN, server_timezone)}'"
