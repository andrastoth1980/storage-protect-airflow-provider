# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Common time model: everything is compared in UTC."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from storage_protect_airflow_provider.exceptions import (
    StorageProtectConfigError,
    StorageProtectProtocolError,
)

_DB2_TIMESTAMP_FORMAT = "%Y-%m-%d-%H.%M.%S.%f"


def _is_aware(value: datetime) -> bool:
    return value.utcoffset() is not None


@dataclass(frozen=True)
class TimeWindow:
    """Half-open UTC interval ``[start_utc, end_utc)``."""

    start_utc: datetime
    end_utc: datetime

    def __post_init__(self) -> None:
        if not (_is_aware(self.start_utc) and _is_aware(self.end_utc)):
            raise StorageProtectConfigError("Time window bounds must be timezone-aware.")
        if self.end_utc.astimezone(UTC) <= self.start_utc.astimezone(UTC):
            raise StorageProtectConfigError(
                f"Time window end ({self.end_utc.isoformat()}) must be later than its "
                f"start ({self.start_utc.isoformat()}); set window_start and window_end."
            )
        object.__setattr__(self, "start_utc", self.start_utc.astimezone(UTC))
        object.__setattr__(self, "end_utc", self.end_utc.astimezone(UTC))

    def contains(self, value_utc: datetime) -> bool:
        """Return True if ``start <= value < end``."""
        return self.start_utc <= value_utc < self.end_utc


def get_server_zone(server_timezone: str) -> ZoneInfo:
    """Return the zone named by the connection's ``server_timezone`` option."""
    try:
        return ZoneInfo(server_timezone)
    except (KeyError, ValueError, OSError) as exc:
        raise StorageProtectConfigError(f"Unknown server_timezone: {server_timezone!r}.") from exc


def to_utc(value: datetime, server_timezone: str | None, *, fold: int = 0) -> datetime:
    """Convert to UTC; a naive value is taken as server local time.

    In the repeated hour at the end of daylight saving time ``fold=0`` selects the earlier
    instant, so a backup can look up to one hour older than it is, but never fresher. A
    local time skipped at the start of daylight saving time is an error.
    """
    if not _is_aware(value):
        if not server_timezone:
            raise StorageProtectConfigError(
                "server_timezone is required to interpret times without a UTC offset."
            )
        zone = get_server_zone(server_timezone)
        converted = value.replace(tzinfo=zone, fold=fold).astimezone(UTC)
        if converted.astimezone(zone).replace(tzinfo=None, fold=0) != value.replace(fold=0):
            raise StorageProtectConfigError(
                f"{value.isoformat()} does not exist in {server_timezone}; "
                "check the server_timezone option."
            )
        return converted
    return value.astimezone(UTC)


def parse_server_timestamp(
    value: Any, server_timezone: str | None, *, fold: int = 0
) -> datetime | None:
    """Decode a timestamp cell from either transport; return None if it is empty.

    Accepts ISO and Db2 style text (CLI) and ``{"secs": <Unix time>, "tzo": ...}`` (REST).
    """
    if isinstance(value, str):
        value = value.strip()
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return to_utc(value, server_timezone, fold=fold)
    try:
        if isinstance(value, dict):
            return datetime.fromtimestamp(float(value["secs"]), tz=UTC)
        if isinstance(value, str):
            try:
                parsed = datetime.fromisoformat(value)
            except ValueError:
                parsed = datetime.strptime(value, _DB2_TIMESTAMP_FORMAT)
            return to_utc(parsed, server_timezone, fold=fold)
    except (KeyError, TypeError, ValueError, OverflowError, OSError) as exc:
        raise StorageProtectProtocolError(f"Unrecognized server timestamp: {value!r}.") from exc
    raise StorageProtectProtocolError(f"Unrecognized server timestamp: {value!r}.")


def is_unset(value: Any) -> bool:
    """Return True for None and for a missing template value (rendered as "" or "None")."""
    return value is None or (isinstance(value, str) and value.strip() in ("", "None"))


def parse_time_option(value: Any, label: str, server_timezone: str | None) -> datetime:
    """Convert a user-supplied ISO text or ``datetime`` to UTC."""
    if is_unset(value):
        raise StorageProtectConfigError(f"{label} is not set.")
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.strip())
        except ValueError as exc:
            raise StorageProtectConfigError(f"{label} is not an ISO time: {value!r}.") from exc
    if not isinstance(value, datetime):
        raise StorageProtectConfigError(f"{label} is not a time: {value!r}.")
    earlier = to_utc(value, server_timezone)
    if earlier != to_utc(value, server_timezone, fold=1):
        raise StorageProtectConfigError(
            f"{label} is ambiguous because of daylight saving time; add a UTC offset."
        )
    return earlier


def resolve_window(
    window_start: datetime | str | None,
    window_end: datetime | str | None,
    *,
    data_interval_start: datetime | None = None,
    data_interval_end: datetime | None = None,
    server_timezone: str | None = None,
) -> TimeWindow:
    """Build the UTC window from explicit bounds, falling back to the data interval."""
    start = data_interval_start if is_unset(window_start) else window_start
    end = data_interval_end if is_unset(window_end) else window_end
    if start is None or end is None:
        raise StorageProtectConfigError(
            "The DAG run has no data interval; set window_start and window_end."
        )
    return TimeWindow(
        start_utc=parse_time_option(start, "window_start", server_timezone),
        end_utc=parse_time_option(end, "window_end", server_timezone),
    )


def format_server_time(value_utc: datetime, server_timezone: str | None) -> str:
    """Return the SQL text of an instant in server local time."""
    if not server_timezone:
        raise StorageProtectConfigError(
            "Set server_timezone in the connection extra; the server filters by local time."
        )
    local = value_utc.astimezone(get_server_zone(server_timezone))
    return local.strftime("%Y-%m-%d %H:%M:%S")


def validate_max_age(max_age: timedelta) -> None:
    """Reject a zero or negative age limit."""
    if max_age <= timedelta(0):
        raise StorageProtectConfigError("max_age must be positive.")


def is_within_max_age(ts_utc: datetime, now_utc: datetime, max_age: timedelta) -> bool:
    """Return True if ``0 <= age <= max_age``; a future timestamp is never fresh."""
    if not (_is_aware(ts_utc) and _is_aware(now_utc)):
        raise StorageProtectConfigError("Age can only be computed from timezone-aware times.")
    validate_max_age(max_age)
    # Python ignores UTC offsets when both operands share the same tzinfo object.
    return timedelta(0) <= now_utc.astimezone(UTC) - ts_utc.astimezone(UTC) <= max_age
