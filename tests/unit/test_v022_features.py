# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for v0.2.2 shared modules and 5 read-only monitoring components."""

from __future__ import annotations

import stat
import sys
from collections.abc import Iterator, Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import storage_protect_airflow_provider as provider
from storage_protect_airflow_provider import checks
from storage_protect_airflow_provider.coercion import (
    normalize_server_row,
    to_optional_float,
    to_optional_int,
    to_yes_no,
)
from storage_protect_airflow_provider.evaluators import (
    ACTLOG_ALERT_COLUMNS,
    ADMIN_PRIVILEGE_COLUMNS,
    DB_SPACE_COLUMNS,
    DEVCLASS_COLUMNS,
    FILE_SCRATCH_COLUMNS,
    RECOVERY_LOG_COLUMNS,
    EvalStatus,
    evaluate_activity_log_alerts,
    evaluate_admin_privileges,
    evaluate_db_space,
    evaluate_file_scratch_headroom,
    evaluate_recovery_log_usage,
)
from storage_protect_airflow_provider.exceptions import (
    StorageProtectConfigError,
    StorageProtectProtocolError,
)
from storage_protect_airflow_provider.result import CommandResult
from storage_protect_airflow_provider.schema import ColumnCache, ColumnProbe, has_columns
from storage_protect_airflow_provider.validation import validate_command

# ---------------------------------------------------------------------------
# coercion.py & schema.py
# ---------------------------------------------------------------------------


def test_coercion_strict_helpers() -> None:
    assert to_optional_int(8) == 8
    assert to_optional_int("8") == 8
    assert to_optional_int(" -3 ") == -3
    assert to_optional_int(4.0) == 4
    assert to_optional_int(4.5) is None
    assert to_optional_int(True) is None
    assert to_optional_int("") is None
    assert to_optional_int(None) is None

    assert to_optional_float("12.5") == 12.5
    assert to_optional_float(float("nan")) is None
    assert to_optional_float(float("inf")) is None
    assert to_optional_float(True) is None
    assert to_optional_float("abc") is None

    assert to_yes_no("Yes") is True
    assert to_yes_no(" no ") is False
    assert to_yes_no("Default") is None
    assert to_yes_no(1) is None

    rest = normalize_server_row(
        {
            "SERVER_NAME": "SP01",
            "VERSION": 8,
            "RELEASE": 2,
            "LEVEL": 3,
            "SUBLEVEL": 0,
            "ACTLOGRETENTION": 30,
        }
    )
    cli = normalize_server_row(
        {
            "SERVER_NAME": "SP01",
            "VERSION": "8",
            "RELEASE": "2",
            "LEVEL": "3",
            "SUBLEVEL": "0",
            "ACTLOGRETENTION": "30",
        }
    )
    assert rest == cli
    assert rest["version"] == 8


def test_schema_has_columns_and_cache() -> None:
    calls: list[str] = []

    def fake_exec(sql: str, *, expected_columns: int | None = None) -> CommandResult:
        calls.append(sql)
        validate_command(sql, transport="dsmadmc")
        assert expected_columns == 2
        return CommandResult(
            columns=("TABNAME", "COLNAME"),
            rows=[["STATUS", "ACTLOGRETENTION"]],
        )

    cache: ColumnCache = {}
    first = has_columns(
        fake_exec, "STATUS", ("ACTLOGRETENTION", "CERTIFICATE_EXPIRE_DATE"), cache=cache
    )
    second = has_columns(
        fake_exec, "status", ("certificate_expire_date", "actlogretention"), cache=cache
    )
    assert first == second == {"ACTLOGRETENTION"}
    assert len(calls) == 1

    # Returned sets must not mutate the cache.
    first.add("MUTATED")
    assert has_columns(
        fake_exec, "STATUS", ("ACTLOGRETENTION", "CERTIFICATE_EXPIRE_DATE"), cache=cache
    ) == {"ACTLOGRETENTION"}

    probe = ColumnProbe("STATUS", ("CERTIFICATE_EXPIRE_DATE",))
    with pytest.raises(StorageProtectProtocolError):
        probe.present(CommandResult(columns=("WRONG", "HDR"), rows=[]))


# ---------------------------------------------------------------------------
# RecoveryLogUsage, DbSpace, FileScratchHeadroom, ActivityLogAlert evaluators
# ---------------------------------------------------------------------------


def test_evaluate_recovery_log_usage() -> None:
    ok = evaluate_recovery_log_usage(
        CommandResult(columns=RECOVERY_LOG_COLUMNS, rows=[["/tsm/actlog", 8192, 340, 7852]]),
        max_pct_utilized=80.0,
        min_free_mb=1000.0,
    )
    assert ok.status is EvalStatus.SUCCESS
    assert ok.details["pct_utilized"] == pytest.approx(340 / 8192 * 100)

    wait = evaluate_recovery_log_usage(
        CommandResult(columns=RECOVERY_LOG_COLUMNS, rows=[["/tsm/actlog", 8192, 7000, 1192]]),
        max_pct_utilized=80.0,
    )
    assert wait.status is EvalStatus.WAIT

    bad = evaluate_recovery_log_usage(
        CommandResult(columns=RECOVERY_LOG_COLUMNS, rows=[["/tsm/actlog", 0, 0, 0]])
    )
    assert bad.status is EvalStatus.UNKNOWN


def test_evaluate_db_space_checks_every_filesystem() -> None:
    # One full mount MUST NOT be masked by ample space on the other mount.
    mixed = evaluate_db_space(
        CommandResult(
            columns=DB_SPACE_COLUMNS,
            rows=[
                ["/tsm/db1", 1, 10000, 500, 9500],
                ["/tsm/db2", 2, 10000, 9500, 500],
            ],
        ),
        max_pct_utilized=85.0,
        min_free_mb=1000.0,
    )
    assert mixed.status is EvalStatus.WAIT
    assert mixed.details["location_count"] == 2
    assert mixed.details["breached_count"] == 1
    assert mixed.details["worst_pct_utilized"] == pytest.approx(95.0)
    assert mixed.details["min_free_mb_observed"] == 500.0

    empty = evaluate_db_space(CommandResult(columns=DB_SPACE_COLUMNS, rows=[]))
    assert empty.status is EvalStatus.UNKNOWN


def test_evaluate_file_scratch_headroom() -> None:
    devclasses = CommandResult(
        columns=DEVCLASS_COLUMNS,
        rows=[["FILEDEV", "FILE"], ["DISKDEV", "DISK"]],
    )
    ok = evaluate_file_scratch_headroom(
        CommandResult(
            columns=FILE_SCRATCH_COLUMNS,
            rows=[["FILEPOOL01", "FILEDEV", 10, 2, "READWRITE"]],
        ),
        devclasses,
        stgpool_name="FILEPOOL01",
        min_free_scratch=5,
        min_free_scratch_pct=50.0,
    )
    assert ok.status is EvalStatus.SUCCESS
    assert ok.details["scope"] == "scratch_quota_only"
    assert ok.details["free_scratch"] == 8

    low = evaluate_file_scratch_headroom(
        CommandResult(
            columns=FILE_SCRATCH_COLUMNS,
            rows=[["FILEPOOL01", "FILEDEV", 10, 9, "READWRITE"]],
        ),
        devclasses,
        stgpool_name="FILEPOOL01",
        min_free_scratch=2,
    )
    assert low.status is EvalStatus.WAIT

    disk = evaluate_file_scratch_headroom(
        CommandResult(
            columns=FILE_SCRATCH_COLUMNS,
            rows=[["BACKUPPOOL", "DISKDEV", None, None, "READWRITE"]],
        ),
        devclasses,
        stgpool_name="BACKUPPOOL",
    )
    assert disk.status is EvalStatus.UNKNOWN

    missing = evaluate_file_scratch_headroom(
        CommandResult(columns=FILE_SCRATCH_COLUMNS, rows=[]),
        devclasses,
        stgpool_name="MISSING",
    )
    assert missing.status is EvalStatus.FAILURE


def test_evaluate_activity_log_alerts() -> None:
    empty = evaluate_activity_log_alerts(
        CommandResult(columns=ACTLOG_ALERT_COLUMNS, rows=[]),
        msg_numbers=[2578, 2579],
    )
    assert empty.status is EvalStatus.SUCCESS
    assert empty.details["total_matches"] == 0

    below = evaluate_activity_log_alerts(
        CommandResult(columns=ACTLOG_ALERT_COLUMNS, rows=[[2578, 1]]),
        msg_numbers=[2578, 2579],
        min_occurrences=2,
    )
    assert below.status is EvalStatus.SUCCESS

    alert = evaluate_activity_log_alerts(
        CommandResult(columns=ACTLOG_ALERT_COLUMNS, rows=[[2578, 3], [2579, 1]]),
        msg_numbers=[2578, 2579],
        exclude_msg_numbers=[2579],
        min_occurrences=2,
    )
    assert alert.status is EvalStatus.FAILURE
    assert alert.details["alert_counts"] == {"2578": 3}

    with pytest.raises(StorageProtectConfigError):
        evaluate_activity_log_alerts(
            CommandResult(columns=ACTLOG_ALERT_COLUMNS, rows=[]),
            msg_numbers=[],
        )

    # Excluding every monitored message must raise ConfigError instead of silent SUCCESS.
    with pytest.raises(StorageProtectConfigError, match="excluded"):
        evaluate_activity_log_alerts(
            CommandResult(columns=ACTLOG_ALERT_COLUMNS, rows=[]),
            msg_numbers=[2578],
            exclude_msg_numbers=[2578],
        )


def test_activity_log_alert_dst_ambiguous_window_returns_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from datetime import UTC, datetime

    class _FrozenDatetime(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> Any:
            return datetime(2026, 10, 25, 1, 5, tzinfo=UTC)

    monkeypatch.setattr(checks, "datetime", _FrozenDatetime)
    chk = checks.ActivityLogAlertCheck(
        msg_numbers=[2578],
        server_timezone="Europe/Budapest",
        lookback_minutes=30.0,
    )
    out = checks.run_check(
        chk,
        lambda sql, *, expected_columns=None: (_ for _ in ()).throw(
            AssertionError("Must not run SQL for DST-ambiguous window")
        ),
    )
    assert out.status is EvalStatus.UNKNOWN

    # Ascending but ambiguous bounds inside the repeated hour (02:20 -> 02:35 CEST/CET).
    class _AscendingAmbiguous(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> Any:
            return datetime(2026, 10, 25, 1, 35, tzinfo=UTC)

    monkeypatch.setattr(checks, "datetime", _AscendingAmbiguous)
    chk_asc = checks.ActivityLogAlertCheck(
        msg_numbers=[2578],
        server_timezone="Europe/Budapest",
        lookback_minutes=15.0,
    )
    out_asc = checks.run_check(
        chk_asc,
        lambda sql, *, expected_columns=None: (_ for _ in ()).throw(
            AssertionError("Must not run SQL for ascending DST-ambiguous window")
        ),
    )
    assert out_asc.status is EvalStatus.UNKNOWN


def test_evaluate_admin_privileges_handles_included_with_system() -> None:
    rows = [
        [
            "ADMIN",
            "Yes",
            "** Included with system privilege **",
            "** Included with system privilege **",
            "** Included with system privilege **",
            "** Included with system privilege **",
            "No",
            "NO",
            0,
            "No",
            "Default",
        ],
        [
            "AIRFLOWRO",
            "No",
            "No",
            "No",
            "No",
            "No",
            "No",
            "NO",
            0,
            "No",
            "Default",
        ],
        [
            "ROGUE",
            "Yes",
            "No",
            "No",
            "No",
            "No",
            "No",
            "YES",
            3,
            "Yes",
            "Yes",
        ],
    ]
    summary, out_rows = evaluate_admin_privileges(
        CommandResult(columns=ADMIN_PRIVILEGE_COLUMNS, rows=rows),
        allowed_system_admins=["ADMIN"],
        fail_on_unexpected_system_admin=True,
        fail_on_locked=True,
        require_mfa_for_system=True,
    )
    assert summary["total_admins"] == 3
    assert summary["system_admins"] == 2
    assert summary["unexpected_system_admins"] == 1
    assert summary["unexpected_system_admin_names"] == ["ROGUE"]
    assert summary["locked_admins"] == 1
    assert summary["mfa_missing_system_admins"] == 1
    assert summary["passed"] is False

    by_name = {r["admin_name"]: r for r in out_rows}
    assert by_name["ADMIN"]["policy_priv"] is True
    assert by_name["ADMIN"]["ssl_required"] == "Default"
    assert by_name["ROGUE"]["locked"] is True

    # Zero ADMINS rows MUST fail even with relaxed flags (server always has >= 1 admin).
    empty_adm, _ = evaluate_admin_privileges(
        CommandResult(columns=ADMIN_PRIVILEGE_COLUMNS, rows=[])
    )
    assert empty_adm["empty_admins"] is True
    assert empty_adm["passed"] is False


# ---------------------------------------------------------------------------
# Checks JSON roundtrip & SQL safety
# ---------------------------------------------------------------------------


def test_v022_checks_roundtrip_and_sql() -> None:
    instances = [
        checks.RecoveryLogUsageCheck(max_pct_utilized=75.0, min_free_mb=1024.0),
        checks.DbSpaceCheck(max_pct_utilized=80.0, min_free_mb=2048.0),
        checks.FileScratchHeadroomCheck(
            stgpool_name="FILEPOOL01", min_free_scratch=2, min_free_scratch_pct=20.0
        ),
        checks.ActivityLogAlertCheck(
            msg_numbers=[2578, 2579],
            server_timezone="UTC",
            lookback_minutes=60.0,
            min_occurrences=1,
            exclude_msg_numbers=[2579],
        ),
    ]
    for chk in instances:
        payload = chk.to_dict()
        assert payload["schema_version"] == 1
        assert checks.check_from_dict(payload) == chk
        sql, _ = next(chk.steps())
        validate_command(sql, transport="dsmadmc")
        assert "message" not in sql.lower()


# ---------------------------------------------------------------------------
# Airflow operator/sensor exports, atomic 0600 report, outlet metadata
# ---------------------------------------------------------------------------


def test_v022_exports_operator_and_sensors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("airflow", reason="Airflow is not installed")
    from storage_protect_airflow_provider._compat import AirflowFailException
    from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
    from storage_protect_airflow_provider.operators import (
        StorageProtectAdminPrivilegeAuditOperator,
    )
    from storage_protect_airflow_provider.sensors import (
        StorageProtectActivityLogAlertSensor,
        StorageProtectDbSpaceSensor,
        StorageProtectFileScratchHeadroomSensor,
        StorageProtectRecoveryLogUsageSensor,
    )

    for name in (
        "StorageProtectAdminPrivilegeAuditOperator",
        "StorageProtectRecoveryLogUsageSensor",
        "StorageProtectDbSpaceSensor",
        "StorageProtectActivityLogAlertSensor",
        "StorageProtectFileScratchHeadroomSensor",
    ):
        assert hasattr(provider, name)

    conn = SimpleNamespace(
        host="oc.example.test",
        port=11090,
        schema="SP_TEST_01",
        login="reader",
        password="Synthetic#1",
        extra_dejson={"transport": "rest", "server_timezone": "UTC"},
    )
    monkeypatch.setattr(StorageProtectHook, "get_connection", lambda self, conn_id: conn)

    def fake_admins(self: Any, sql: str, *, expected_columns: int | None = None) -> CommandResult:
        return CommandResult(
            columns=ADMIN_PRIVILEGE_COLUMNS,
            rows=[
                ["ADMIN", "Yes", "No", "No", "No", "No", "No", "NO", 0, "No", "Default"],
            ],
        )

    monkeypatch.setattr(StorageProtectHook, "execute", fake_admins)
    report = tmp_path / "admins.jsonl"
    with pytest.raises(AirflowFailException, match="unexpected=1"):
        StorageProtectAdminPrivilegeAuditOperator(
            task_id="adm",
            allowed_system_admins=[],
            fail_on_unexpected_system_admin=True,
            output_path=str(report),
        ).execute({})
    assert report.is_file()
    if sys.platform != "win32":
        assert stat.S_IMODE(report.stat().st_mode) == 0o600

    class _LazyEvents(Mapping[Any, Any]):
        def __init__(self) -> None:
            self._items: dict[Any, Any] = {}

        def __getitem__(self, key: Any) -> Any:
            return self._items.setdefault(key, SimpleNamespace(extra={}))

        def __iter__(self) -> Iterator[Any]:
            return iter(self._items)

        def __len__(self) -> int:
            return len(self._items)

    def fake_sensors(self: Any, sql: str, *, expected_columns: int | None = None) -> CommandResult:
        if " from log" in sql:
            return CommandResult(
                columns=RECOVERY_LOG_COLUMNS, rows=[["/tsm/actlog", 8192, 100, 8092]]
            )
        if " from dbspace" in sql:
            return CommandResult(columns=DB_SPACE_COLUMNS, rows=[["/tsm/db1", 1, 10000, 500, 9500]])
        if " from stgpools" in sql:
            return CommandResult(
                columns=FILE_SCRATCH_COLUMNS, rows=[["FILEPOOL01", "FILEDEV", 10, 2, "READWRITE"]]
            )
        if " from devclasses" in sql:
            return CommandResult(columns=DEVCLASS_COLUMNS, rows=[["FILEDEV", "FILE"]])
        return CommandResult(columns=ACTLOG_ALERT_COLUMNS, rows=[])

    monkeypatch.setattr(StorageProtectHook, "execute", fake_sensors)
    for sensor_obj, expected_check in (
        (StorageProtectRecoveryLogUsageSensor(task_id="s1"), "recovery_log_usage"),
        (StorageProtectDbSpaceSensor(task_id="s2"), "db_space"),
        (
            StorageProtectFileScratchHeadroomSensor(task_id="s3", stgpool_name="FILEPOOL01"),
            "file_scratch_headroom",
        ),
        (
            StorageProtectActivityLogAlertSensor(task_id="s4", msg_numbers=[2578]),
            "activity_log_alert",
        ),
    ):
        outlet = f"x-storage-protect://sp01/{expected_check}"
        sensor_obj.outlets = [outlet]
        lazy = _LazyEvents()
        assert sensor_obj.poke({"outlet_events": lazy}) is True
        assert lazy[outlet].extra["check"] == expected_check
