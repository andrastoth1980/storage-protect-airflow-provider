# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

import pytest

from storage_protect_airflow_provider.exceptions import (
    StorageProtectConfigError,
    StorageProtectProtocolError,
)
from storage_protect_airflow_provider.sql import time_lower_bound
from storage_protect_airflow_provider.time_window import (
    is_within_max_age,
    parse_server_timestamp,
    resolve_window,
)

ZONE = "Europe/Budapest"
T0 = datetime(2026, 12, 24, 0, 0, tzinfo=UTC)
T1 = datetime(2026, 12, 25, 0, 0, tzinfo=UTC)


def test_window_falls_back_to_data_interval_and_is_half_open() -> None:
    window = resolve_window(None, "None", data_interval_start=T0, data_interval_end=T1)
    assert (window.start_utc, window.end_utc) == (T0, T1)
    assert window.contains(T0)
    assert not window.contains(T1)


def test_naive_bounds_are_server_local_time() -> None:
    window = resolve_window("2026-07-01 02:00:00", "2026-12-24 01:00:00", server_timezone=ZONE)
    assert window.start_utc == datetime(2026, 7, 1, 0, 0, tzinfo=UTC)
    assert window.end_utc == T0


@pytest.mark.parametrize(
    ("start", "end", "zone"),
    [
        (None, None, None),
        (T0, None, None),
        ("", T1, None),
        (T0, T0, None),
        (T1, T0, None),
        ("yesterday", T1, None),
        ("2026-12-24 01:00:00", T1, None),
        ("2026-12-24 01:00:00", T1, "Not/AZone"),
    ],
)
def test_invalid_window(start: Any, end: Any, zone: str | None) -> None:
    with pytest.raises(StorageProtectConfigError):
        resolve_window(start, end, server_timezone=zone)


@pytest.mark.parametrize(
    "value",
    [
        "2026-12-24 01:00:00.000000",
        "2026-12-24-01.00.00.000000",
        "2026-12-24T00:00:00Z",
        {"secs": int(T0.timestamp()), "tzo": -3600},
        T0.astimezone(timezone(timedelta(hours=5))),
    ],
)
def test_server_timestamp_formats(value: Any) -> None:
    assert parse_server_timestamp(value, ZONE) == T0


def test_repeated_hour_uses_the_earlier_instant() -> None:
    parsed = parse_server_timestamp("2026-10-25 02:30:00", ZONE)
    assert parsed == datetime(2026, 10, 25, 0, 30, tzinfo=UTC)


def test_empty_and_invalid_timestamps() -> None:
    assert parse_server_timestamp(None, ZONE) is None
    assert parse_server_timestamp("  ", ZONE) is None
    for value in ("12/24/2026 10:00", {"tzo": 0}, 5, ["x"]):
        with pytest.raises(StorageProtectProtocolError):
            parse_server_timestamp(value, ZONE)
    with pytest.raises(StorageProtectConfigError):
        parse_server_timestamp("2026-12-24 01:00:00", None)


def test_max_age_bounds() -> None:
    day = timedelta(hours=24)
    assert is_within_max_age(T0, T0, day)
    assert is_within_max_age(T0, T1, day)
    assert not is_within_max_age(T0, T1 + timedelta(seconds=1), day)
    assert not is_within_max_age(T1, T0, day)
    with pytest.raises(StorageProtectConfigError):
        is_within_max_age(T0.replace(tzinfo=None), T1, day)
    with pytest.raises(StorageProtectConfigError):
        is_within_max_age(T0, T1, timedelta(0))


def test_daylight_saving_edges() -> None:
    with pytest.raises(StorageProtectConfigError):
        parse_server_timestamp("2026-03-29 02:30:00", ZONE)
    with pytest.raises(StorageProtectConfigError):
        resolve_window("2026-10-25 02:30:00", T0, server_timezone=ZONE)
    later = parse_server_timestamp("2026-10-25 02:30:00", ZONE, fold=1)
    assert later == datetime(2026, 10, 25, 1, 30, tzinfo=UTC)


def test_age_and_window_use_real_elapsed_time() -> None:
    zone = ZoneInfo(ZONE)
    first = datetime(2026, 10, 25, 2, 45, tzinfo=zone, fold=0)
    second = datetime(2026, 10, 25, 2, 15, tzinfo=zone, fold=1)
    assert is_within_max_age(first, second, timedelta(minutes=30))
    assert not is_within_max_age(first, second, timedelta(minutes=29))
    window = resolve_window(first, second)
    assert window.start_utc.tzinfo is UTC


@pytest.mark.parametrize("zone", [ZONE, "Antarctica/Troll", "Australia/Lord_Howe"])
def test_sql_lower_bound_never_excludes_a_later_row(zone: str) -> None:
    first = datetime(2026, 1, 1, tzinfo=UTC)
    for hour in range(0, 365 * 24):
        start = first + timedelta(hours=hour)
        literal = time_lower_bound("t", start, zone).split("'")[1]
        for minutes in (0, 70, 130):
            row = (start + timedelta(minutes=minutes)).astimezone(ZoneInfo(zone))
            assert literal <= row.strftime("%Y-%m-%d %H:%M:%S")
