# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""SQL text of the sensors.

The statements must pass the ``dsmadmc`` command filter, so they never use ``>``.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timedelta

from storage_protect_airflow_provider.time_window import format_server_time

# Local times are ambiguous when daylight saving time ends. The SQL selects a slightly
# larger range, and the evaluators compare the exact instants. Clocks change by at most two
# hours, so three hours are enough in every zone.
_MARGIN = timedelta(hours=3)


def build_select(columns: Sequence[str], table: str, conditions: Sequence[str] = ()) -> str:
    """Build a ``SELECT``; the caller has validated everything that is embedded."""
    where = f" where {' and '.join(conditions)}" if conditions else ""
    return f"select {','.join(columns).lower()} from {table}{where}"  # noqa: S608


def time_lower_bound(column: str, value_utc: datetime, server_timezone: str | None) -> str:
    """Return a condition that is true for every row from ``value_utc`` on."""
    return f"'{format_server_time(value_utc - _MARGIN, server_timezone)}'<={column}"


def time_upper_bound(column: str, value_utc: datetime, server_timezone: str | None) -> str:
    """Return a condition that is true for every row before ``value_utc``."""
    return f"{column}<='{format_server_time(value_utc + _MARGIN, server_timezone)}'"
