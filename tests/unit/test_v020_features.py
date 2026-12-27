# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for v0.2.0 read-only features: Node freshness, Coverage Audit, DB ACTLOG, outlets."""

from __future__ import annotations

import json
import stat
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from storage_protect_airflow_provider import checks
from storage_protect_airflow_provider.evaluators import (
    DB_ACTLOG_COLUMNS,
    FILESPACE_COLUMNS,
    NODE_COLUMNS,
    STATUS_RETENTION_COLUMNS,
    EvalStatus,
    evaluate_db_backup_actlog,
    evaluate_node_freshness,
)
from storage_protect_airflow_provider.exceptions import StorageProtectConfigError
from storage_protect_airflow_provider.parsers.cli_parser import parse_cli_output
from storage_protect_airflow_provider.parsers.rest_parser import parse_rest_response
from storage_protect_airflow_provider.result import CommandResult
from storage_protect_airflow_provider.sql import build_in_batches

NOW = datetime(2026, 12, 26, 12, 0, tzinfo=UTC)
FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "sp_8_2_3"


def _nodes(*rows: tuple[Any, ...]) -> CommandResult:
    return CommandResult(columns=NODE_COLUMNS, rows=[list(r) for r in rows])


def _spaces(*rows: tuple[Any, ...]) -> CommandResult:
    return CommandResult(columns=FILESPACE_COLUMNS, rows=[list(r) for r in rows])


# ---------------------------------------------------------------------------
# NodeBackupFreshness evaluator & Check matrix
# ---------------------------------------------------------------------------


def test_node_freshness_missing_node_is_failure() -> None:
    out = evaluate_node_freshness(
        _nodes(),
        _spaces(),
        node_name="APP01",
        filespaces=None,
        now=NOW,
        max_age=timedelta(hours=24),
        server_timezone="UTC",
    )
    assert out.status is EvalStatus.FAILURE
    assert out.details["reasons"] == ["missing_node"]


def test_node_freshness_inconsistent_inventory_is_unknown() -> None:
    out = evaluate_node_freshness(
        _nodes(),
        _spaces(("APP01", "/", "EXT4", "2026-12-26 01:00:00", "2026-12-26 02:00:00", 1)),
        node_name="APP01",
        filespaces=None,
        now=NOW,
        max_age=timedelta(hours=24),
        server_timezone="UTC",
    )
    assert out.status is EvalStatus.UNKNOWN
    assert out.details["reasons"] == ["inconsistent_inventory"]


def test_node_freshness_fresh_and_stale_and_explicit_scope() -> None:
    nodes = _nodes(("APP01", "PROD"))
    spaces = _spaces(
        (None, "/TSMDB1", "API:DB2/LINUXX8664", None, None, 888),
        ("APP01", "/", "EXT4", "2026-12-26 01:00:00", "2026-12-26 02:00:00", 1),
        ("APP01", "/archive", "XFS", "2026-12-20 01:00:00", "2026-12-20 02:00:00", 2),
    )
    all_out = evaluate_node_freshness(
        nodes,
        spaces,
        node_name="APP01",
        filespaces=None,
        now=NOW,
        max_age=timedelta(hours=24),
        server_timezone="UTC",
    )
    assert all_out.status is EvalStatus.WAIT
    assert all_out.details["reasons"] == ["stale"]

    explicit_out = evaluate_node_freshness(
        nodes,
        spaces,
        node_name="APP01",
        filespaces=["/"],
        now=NOW,
        max_age=timedelta(hours=24),
        server_timezone="UTC",
    )
    assert explicit_out.status is EvalStatus.SUCCESS
    assert explicit_out.details["checked_filespaces"] == 1
    assert explicit_out.details["oldest_backup_end_utc"] == "2026-12-26T02:00:00+00:00"


def test_node_freshness_api_type_and_ignore_policy() -> None:
    nodes = _nodes(("APP01", "PROD"))
    spaces = _spaces(
        ("APP01", "/db", "API:ORACLE", "2026-12-26 01:00:00", "2026-12-26 02:00:00", 1),
        ("APP01", "/", "EXT4", "2026-12-26 01:00:00", "2026-12-26 02:00:00", 2),
    )
    unknown = evaluate_node_freshness(
        nodes,
        spaces,
        node_name="APP01",
        filespaces=None,
        now=NOW,
        max_age=timedelta(hours=24),
        server_timezone="UTC",
    )
    assert unknown.status is EvalStatus.UNKNOWN
    assert unknown.details["reasons"] == ["unsupported_type"]

    ignored = evaluate_node_freshness(
        nodes,
        spaces,
        node_name="APP01",
        filespaces=None,
        now=NOW,
        max_age=timedelta(hours=24),
        server_timezone="UTC",
        unsupported_filespace_behavior="ignore",
    )
    assert ignored.status is EvalStatus.SUCCESS
    assert ignored.details["ignored_filespaces"] == 1

    # Ignoring every filespace must yield UNKNOWN, never vacuous SUCCESS.
    only_api = _spaces(
        ("APP01", "/db", "API:ORACLE", "2026-12-26 01:00:00", "2026-12-26 02:00:00", 1),
    )
    all_ignored = evaluate_node_freshness(
        nodes,
        only_api,
        node_name="APP01",
        filespaces=None,
        now=NOW,
        max_age=timedelta(hours=24),
        server_timezone="UTC",
        unsupported_filespace_behavior="ignore",
    )
    assert all_ignored.status is EvalStatus.UNKNOWN
    assert all_ignored.details["reasons"] == ["no_supported_filespaces"]

    # Explicit filespaces + ignore is a configuration error.
    with pytest.raises(StorageProtectConfigError, match="ignore"):
        evaluate_node_freshness(
            nodes,
            spaces,
            node_name="APP01",
            filespaces=["/"],
            now=NOW,
            max_age=timedelta(hours=24),
            server_timezone="UTC",
            unsupported_filespace_behavior="ignore",
        )


def test_node_freshness_start_after_end_and_exact_boundary_and_dst() -> None:
    nodes = _nodes(("APP01", "PROD"))
    # START > END even though earlier END is fresh -> WAIT (unfinished backup).
    running = evaluate_node_freshness(
        nodes,
        _spaces(("APP01", "/", "EXT4", "2026-12-26 11:30:00", "2026-12-26 02:00:00", 1)),
        node_name="APP01",
        filespaces=None,
        now=NOW,
        max_age=timedelta(hours=24),
        server_timezone="UTC",
    )
    assert running.status is EvalStatus.WAIT
    assert running.details["reasons"] == ["unfinished_backup"]

    # Exact max_age boundary -> SUCCESS.
    boundary = evaluate_node_freshness(
        nodes,
        _spaces(("APP01", "/", "EXT4", "2026-12-25 11:00:00", "2026-12-25 12:00:00", 1)),
        node_name="APP01",
        filespaces=None,
        now=NOW,
        max_age=timedelta(hours=24),
        server_timezone="UTC",
    )
    assert boundary.status is EvalStatus.SUCCESS

    # DST repeated hour: 2026-10-25 02:30 Europe/Budapest is 00:30Z (fold=0) or 01:30Z (fold=1).
    dst_now = datetime(2026, 10, 26, 1, 0, tzinfo=UTC)
    dst_out = evaluate_node_freshness(
        nodes,
        _spaces(("APP01", "/", "EXT4", "2026-10-25 00:15:00", "2026-10-25 02:30:00", 1)),
        node_name="APP01",
        filespaces=None,
        now=dst_now,
        max_age=timedelta(hours=24),
        server_timezone="Europe/Budapest",
    )
    assert dst_out.status is EvalStatus.UNKNOWN
    assert dst_out.details["reasons"] == ["dst_ambiguous"]

    # DST cross-fold ambiguity: START 02:10 and END 02:40 on fall-back day.
    # (start1=01:10Z, end0=00:40Z) yields start > end (unfinished_backup) whereas
    # (start0=00:10Z, end0=00:40Z) yields healthy -> must return dst_ambiguous.
    cross_fold = evaluate_node_freshness(
        nodes,
        _spaces(("APP01", "/", "EXT4", "2026-10-25 02:10:00", "2026-10-25 02:40:00", 1)),
        node_name="APP01",
        filespaces=None,
        now=datetime(2026, 10, 25, 10, 0, tzinfo=UTC),
        max_age=timedelta(hours=24),
        server_timezone="Europe/Budapest",
    )
    assert cross_fold.status is EvalStatus.UNKNOWN
    assert cross_fold.details["reasons"] == ["dst_ambiguous"]

    # Clock skew tolerance: +90s in the future is accepted (healthy), +180s is UNKNOWN.
    skew_ok = evaluate_node_freshness(
        nodes,
        _spaces(("APP01", "/", "EXT4", "2026-12-26 11:00:00", "2026-12-26 12:01:30", 1)),
        node_name="APP01",
        filespaces=None,
        now=NOW,
        max_age=timedelta(hours=24),
        server_timezone="UTC",
    )
    assert skew_ok.status is EvalStatus.SUCCESS
    skew_too_far = evaluate_node_freshness(
        nodes,
        _spaces(("APP01", "/", "EXT4", "2026-12-26 11:00:00", "2026-12-26 12:03:00", 1)),
        node_name="APP01",
        filespaces=None,
        now=NOW,
        max_age=timedelta(hours=24),
        server_timezone="UTC",
    )
    assert skew_too_far.status is EvalStatus.UNKNOWN
    assert skew_too_far.details["reasons"] == ["future_timestamp"]


def test_node_freshness_check_json_roundtrip() -> None:
    check = checks.NodeFreshnessCheck(
        node_name="APP01",
        filespaces=["/", "/data"],
        max_age_seconds=86400.0,
        server_timezone="Europe/Budapest",
    )
    payload = check.to_dict()
    assert payload["schema_version"] == 1
    assert payload["kind"] == "node_freshness"
    assert checks.check_from_dict(payload) == check

    # Defense-in-depth: deserialized unsafe node_name must be rejected before yielding SQL.
    bad = checks.check_from_dict(
        {
            "schema_version": 1,
            "kind": "node_freshness",
            "node_name": "APP01' OR '1'='1",
            "filespaces": None,
            "max_age_seconds": 3600.0,
            "server_timezone": "UTC",
        }
    )
    with pytest.raises(StorageProtectConfigError, match="node_name"):
        next(bad.steps())


# ---------------------------------------------------------------------------
# DB Backup ACTLOG (FULL / INCR / SNAPSHOT / ANY) + RT2 retention check
# ---------------------------------------------------------------------------


def test_db_backup_check_v1_and_v2_rolling_upgrade_wire_format() -> None:
    # Default full check keeps v1 wire format for rolling triggerer upgrades.
    legacy_full = checks.DbBackupCheck(max_age_seconds=86400.0, server_timezone="UTC")
    d1 = legacy_full.to_dict()
    assert d1 == {
        "schema_version": 1,
        "kind": "db_backup",
        "max_age_seconds": 86400.0,
        "server_timezone": "UTC",
    }
    assert checks.check_from_dict(d1) == legacy_full

    # Incremental check emits v2 wire format.
    incr = checks.DbBackupCheck(
        max_age_seconds=86400.0, server_timezone="UTC", backup_type="incr", use_actlog=True
    )
    d2 = incr.to_dict()
    assert d2["schema_version"] == 2
    assert d2["backup_type"] == "incr"
    assert checks.check_from_dict(d2) == incr

    # Strict v1/v2 validation rejects mismatched or missing fields.
    with pytest.raises(StorageProtectConfigError, match="schema_version=1"):
        checks.check_from_dict(
            {
                "schema_version": 1,
                "kind": "db_backup",
                "max_age_seconds": 86400.0,
                "server_timezone": "UTC",
                "backup_type": "incr",
            }
        )
    with pytest.raises(StorageProtectConfigError, match="schema_version=2"):
        checks.check_from_dict(
            {
                "schema_version": 2,
                "kind": "db_backup",
                "max_age_seconds": 86400.0,
                "server_timezone": "UTC",
            }
        )
    with pytest.raises(StorageProtectConfigError, match="use_actlog"):
        checks.check_from_dict(
            {
                "schema_version": 2,
                "kind": "db_backup",
                "max_age_seconds": 86400.0,
                "server_timezone": "UTC",
                "backup_type": "incr",
                "use_actlog": "yes",
            }
        )
    # Unhashable JSON values for backup_type must raise ConfigError, never TypeError.
    with pytest.raises(StorageProtectConfigError, match="backup_type"):
        checks.check_from_dict(
            {
                "schema_version": 2,
                "kind": "db_backup",
                "max_age_seconds": 86400.0,
                "server_timezone": "UTC",
                "backup_type": ["incr"],
                "use_actlog": True,
            }
        )


@pytest.mark.parametrize("backup_type", ["full", "incr", "snapshot", "any"])
def test_recorded_823_actlog_db_backups_succeed_for_all_types(backup_type: str) -> None:
    rest_raw = (FIXTURES / "rest" / "actlog_db_msgnos.json").read_text(encoding="utf-8")
    cli_raw = (FIXTURES / "dsmadmc" / "actlog_db_msgnos.stdout.txt").read_text(encoding="utf-8")
    rest_res = parse_rest_response(200, rest_raw)
    cli_res = parse_cli_output(
        cli_raw, "", 0, command="select * from actlog", expected_columns=len(DB_ACTLOG_COLUMNS)
    )
    # Recordings span 2026-12-25 19:43 CET (full) and 2026-12-26 17:29/17:30 CET (incr/snap).
    eval_now = datetime(2026, 12, 26, 18, 0, tzinfo=UTC)
    for res in (rest_res, cli_res):
        out = evaluate_db_backup_actlog(
            res,
            None,
            None,
            now=eval_now,
            max_age=timedelta(hours=36),
            backup_type=backup_type,
            server_timezone="Europe/Budapest",
        )
        assert out.status is EvalStatus.SUCCESS


def test_db_backup_actlog_retention_72h_vs_24h_returns_unknown_and_ignores_remote() -> None:
    # Remote forwarded message (SERVERNAME='REMOTE_SP') must NOT count as local DB backup.
    remote_only = CommandResult(
        columns=DB_ACTLOG_COLUMNS,
        rows=[
            [
                "2026-12-26 11:00:00",
                4551,
                "SERVER",
                "REMOTE_SP",
                2,
                "ANR4551I Incremental database backup completed.",
            ]
        ],
    )
    status_1d = CommandResult(columns=STATUS_RETENTION_COLUMNS, rows=[["SP01", 1]])
    coverage_1d = CommandResult(columns=(), rows=[["2026-12-25 12:00:00", 500]])

    # 72h max_age with 24h retention and no local match -> UNKNOWN (never false WAIT).
    out = evaluate_db_backup_actlog(
        remote_only,
        status_1d,
        coverage_1d,
        now=NOW,
        max_age=timedelta(hours=72),
        backup_type="incr",
        server_timezone="UTC",
    )
    assert out.status is EvalStatus.UNKNOWN

    # Even with 24h retention, a fresh 3h-old local completion is SUCCESS!
    local_fresh = CommandResult(
        columns=DB_ACTLOG_COLUMNS,
        rows=[
            [
                "2026-12-26 09:00:00",
                4551,
                "SERVER",
                None,
                2,
                "ANR4551I Incremental database backup completed.",
            ]
        ],
    )
    ok = evaluate_db_backup_actlog(
        local_fresh,
        status_1d,
        coverage_1d,
        now=NOW,
        max_age=timedelta(hours=72),
        backup_type="incr",
        server_timezone="UTC",
    )
    assert ok.status is EvalStatus.SUCCESS

    # 30-day configured retention, full coverage -> WAIT when no match.
    status_30d = CommandResult(columns=STATUS_RETENTION_COLUMNS, rows=[["SP01", 30]])
    coverage_full = CommandResult(columns=(), rows=[["2026-12-20 00:00:00", 10000]])
    waiting = evaluate_db_backup_actlog(
        CommandResult(columns=DB_ACTLOG_COLUMNS, rows=[]),
        status_30d,
        coverage_full,
        now=NOW,
        max_age=timedelta(hours=72),
        backup_type="incr",
        server_timezone="UTC",
    )
    assert waiting.status is EvalStatus.WAIT

    # DST fold ambiguity on earliest ACTLOG timestamp: 2026-10-25 02:30 Europe/Budapest
    # is 00:30Z (fold=0 <= window_start 01:00Z) or 01:30Z (fold=1 > window_start 01:00Z) -> UNKNOWN.
    dst_cov = CommandResult(columns=(), rows=[["2026-10-25 02:30:00", 500]])
    dst_unknown = evaluate_db_backup_actlog(
        CommandResult(columns=DB_ACTLOG_COLUMNS, rows=[]),
        status_30d,
        dst_cov,
        now=datetime(2026, 10, 26, 1, 0, tzinfo=UTC),
        max_age=timedelta(hours=24),
        backup_type="incr",
        server_timezone="Europe/Budapest",
    )
    assert dst_unknown.status is EvalStatus.UNKNOWN


# ---------------------------------------------------------------------------
# Adaptive SQL IN batching & CoverageAuditOperator + Outlet metadata
# ---------------------------------------------------------------------------


def test_build_in_batches_enforces_1500_char_limit_for_250_nodes() -> None:
    nodes = [f"APPNODE_{i:04d}" for i in range(250)]
    batches = build_in_batches(FILESPACE_COLUMNS, "filespaces", "node_name", nodes, max_batches=20)
    assert 2 <= len(batches) <= 20
    for sql in batches:
        assert len(sql) <= 1500
        assert " where node_name in (" in sql

    with pytest.raises(StorageProtectConfigError, match="max_batches"):
        build_in_batches(FILESPACE_COLUMNS, "filespaces", "node_name", nodes, max_batches=1)

    # Oversized single identifier after a non-empty batch must also be rejected (not overflow).
    with pytest.raises(StorageProtectConfigError, match="exceeds max_command_length"):
        build_in_batches(
            NODE_COLUMNS,
            "nodes",
            "node_name",
            ["A", "B" * 60],
            max_command_length=80,
        )

    # Direct callers must not bypass SQL identifier validation.
    with pytest.raises(StorageProtectConfigError, match="IN value"):
        build_in_batches(NODE_COLUMNS, "nodes", "node_name", ["APP01' OR '1'='1"])


def test_coverage_audit_operator_and_atomic_report_before_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("airflow", reason="Airflow is not installed")
    from storage_protect_airflow_provider._compat import AirflowFailException
    from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
    from storage_protect_airflow_provider.operators.coverage_audit import (
        StorageProtectCoverageAuditOperator,
    )

    conn = SimpleNamespace(
        host="oc.example.test",
        port=11090,
        schema="SP_TEST_01",
        login="reader",
        password="Synthetic#1",
        extra_dejson={"transport": "rest", "server_timezone": "UTC"},
    )
    monkeypatch.setattr(StorageProtectHook, "get_connection", lambda self, conn_id: conn)

    recent_start = (datetime.now(UTC) - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
    recent_end = (datetime.now(UTC) - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
    stale_end = (datetime.now(UTC) - timedelta(days=5)).strftime("%Y-%m-%d %H:%M:%S")

    def fake_execute(self: Any, sql: str, *, expected_columns: int | None = None) -> CommandResult:
        if " from nodes " in sql:
            return _nodes(("APP01", "PROD"), ("APP02", "PROD"))
        if " from filespaces " in sql:
            return _spaces(
                ("APP01", "/", "EXT4", recent_start, recent_end, 1),
                ("APP02", "/", "EXT4", stale_end, stale_end, 2),
            )
        if " from associations " in sql:
            return CommandResult(
                columns=("NODE_NAME", "DOMAIN_NAME", "SCHEDULE_NAME"),
                rows=[["APP01", "PROD", "DAILY"]],
            )
        raise AssertionError(f"Unexpected SQL: {sql}")

    monkeypatch.setattr(StorageProtectHook, "execute", fake_execute)

    report_path = tmp_path / "audit.jsonl"
    op = StorageProtectCoverageAuditOperator(
        task_id="audit",
        expected_nodes=["APP01", "APP02", "APP03"],
        domain_name="PROD",
        schedule_name="DAILY",
        output_path=str(report_path),
    )
    with pytest.raises(AirflowFailException, match="2/3 violating nodes"):
        op.execute({})

    # Detail report MUST exist atomically (0600 on Linux) even when policy fails the task!
    assert report_path.is_file()
    if sys.platform != "win32":
        assert stat.S_IMODE(report_path.stat().st_mode) == 0o600
    rows = [json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()]
    by_node = {r["node_name"]: r for r in rows}
    assert by_node["APP01"]["classification"] == "healthy"
    assert by_node["APP02"]["classification"] == "stale"
    assert by_node["APP02"]["association_ok"] is False
    assert by_node["APP03"]["classification"] == "missing_node"

    # Overwriting a permissive existing report file must tighten permissions back to 0600.
    if sys.platform != "win32":
        report_path.chmod(0o644)
        StorageProtectCoverageAuditOperator(
            task_id="audit_overwrite_0600",
            expected_nodes=["APP01"],
            output_path=str(report_path),
        ).execute({})
        assert stat.S_IMODE(report_path.stat().st_mode) == 0o600

    # Multi-issue node (missing_filespace + stale) MUST still fail when
    # fail_on_missing=False and fail_on_stale=True (never masked by primary bucket collapse).
    multi_op = StorageProtectCoverageAuditOperator(
        task_id="audit_multi_issue",
        expected_nodes={"APP02": ["/", "/missing"]},
        fail_on_missing=False,
        fail_on_stale=True,
        fail_on_unknown=False,
    )
    with pytest.raises(AirflowFailException, match="1/1 violating nodes"):
        multi_op.execute({})

    # Existing node with NULL DOMAIN_NAME and required domain_name MUST fail (never false PASS).
    def fake_execute_null_domain(
        self: Any, sql: str, *, expected_columns: int | None = None
    ) -> CommandResult:
        if " from nodes " in sql:
            return _nodes(("APP_NULL_DOM", None))
        if " from filespaces " in sql:
            return _spaces(("APP_NULL_DOM", "/", "EXT4", recent_start, recent_end, 1))
        raise AssertionError(f"Unexpected SQL: {sql}")

    monkeypatch.setattr(StorageProtectHook, "execute", fake_execute_null_domain)
    with pytest.raises(AirflowFailException, match="wrong_domain=1"):
        StorageProtectCoverageAuditOperator(
            task_id="audit_null_domain",
            expected_nodes=["APP_NULL_DOM"],
            domain_name="PROD",
        ).execute({})
    monkeypatch.setattr(StorageProtectHook, "execute", fake_execute)

    # With relaxed policy (min_healthy_ratio=0.3), returns compact XCom summary cleanly.
    ok_summary = StorageProtectCoverageAuditOperator(
        task_id="audit_ok",
        expected_nodes=["APP01", "APP02", "APP03"],
        fail_on_missing=False,
        fail_on_stale=False,
        fail_on_unknown=False,
        min_healthy_ratio=0.3,
    ).execute({})
    assert ok_summary["passed"] is True
    assert ok_summary["expected_nodes"] == 3
    assert ok_summary["counts"]["healthy"] == 1
    assert ok_summary["batch_count"] == 2


def test_sensor_publishes_outlet_metadata_in_sync_and_deferrable_modes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pytest.importorskip("airflow", reason="Airflow is not installed")
    from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
    from storage_protect_airflow_provider.sensors.node_backup_freshness import (
        StorageProtectNodeBackupFreshnessSensor,
    )

    conn = SimpleNamespace(
        host="oc.example.test",
        port=11090,
        schema="SP_TEST_01",
        login="reader",
        password="Synthetic#1",
        extra_dejson={"transport": "rest", "server_timezone": "UTC"},
    )
    monkeypatch.setattr(StorageProtectHook, "get_connection", lambda self, conn_id: conn)
    recent_start = (datetime.now(UTC) - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
    recent_end = (datetime.now(UTC) - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")

    def fake_execute(self: Any, sql: str, *, expected_columns: int | None = None) -> CommandResult:
        if " from nodes " in sql:
            return _nodes(("APP01", "PROD"))
        return _spaces(("APP01", "/", "EXT4", recent_start, recent_end, 1))

    monkeypatch.setattr(StorageProtectHook, "execute", fake_execute)

    outlet = "x-storage-protect://sp01/app01"
    sync_slot = SimpleNamespace(extra={})
    sensor = StorageProtectNodeBackupFreshnessSensor(
        task_id="node_fresh", node_name="APP01", deferrable=False
    )
    sensor.outlets = [outlet]
    assert sensor.poke({"outlet_events": {outlet: sync_slot}}) is True
    assert sync_slot.extra["check"] == "node_freshness"
    assert sync_slot.extra["node_name"] == "APP01"

    defer_slot = SimpleNamespace(extra={})
    event = {
        "status": "success",
        "message": "ok",
        "details": {"node_name": "APP01", "check": "node_freshness"},
    }
    assert sensor.execute_complete({"outlet_events": {outlet: defer_slot}}, event) is True
    assert defer_slot.extra == {"node_name": "APP01", "check": "node_freshness"}

    # Airflow's real Context / OutletEventAccessors can be custom Mappings whose bool() is False
    # until an outlet key is accessed via __getitem__.
    from collections.abc import Iterator, Mapping

    class _LazyOutletEvents(Mapping[Any, Any]):
        def __init__(self) -> None:
            self._items: dict[Any, Any] = {}

        def __getitem__(self, key: Any) -> Any:
            return self._items.setdefault(key, SimpleNamespace(extra={}))

        def __iter__(self) -> Iterator[Any]:
            return iter(self._items)

        def __len__(self) -> int:
            return len(self._items)

    class _ReadOnlyContext(Mapping[str, Any]):
        def __init__(self, data: dict[str, Any]) -> None:
            self._data = data

        def __getitem__(self, key: str) -> Any:
            return self._data[key]

        def __iter__(self) -> Iterator[str]:
            return iter(self._data)

        def __len__(self) -> int:
            return len(self._data)

    lazy_events = _LazyOutletEvents()
    assert bool(lazy_events) is False
    assert sensor.execute_complete(_ReadOnlyContext({"outlet_events": lazy_events}), event) is True
    assert lazy_events[outlet].extra == {"node_name": "APP01", "check": "node_freshness"}
