# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for v0.2.1 read-only operational monitoring components."""

from __future__ import annotations

import stat
import sys
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import storage_protect_airflow_provider as provider
from storage_protect_airflow_provider import checks
from storage_protect_airflow_provider.evaluators import (
    AUDIT_ASSOCIATION_COLUMNS,
    AUDITOCC_COLUMNS,
    CERT_STATUS_COLUMNS,
    DB_BACKUP_COLUMNS,
    GOVERNANCE_NODE_COLUMNS,
    SERVER_STATUS_COLUMNS,
    STGPOOL_COLUMNS,
    VOLUME_COLUMNS,
    EvalStatus,
    evaluate_capacity,
    evaluate_certificate_expiry,
    evaluate_node_governance,
    evaluate_server_health,
    evaluate_stgpool_usage,
    evaluate_volume_errors,
)
from storage_protect_airflow_provider.exceptions import (
    StorageProtectConfigError,
    StorageProtectProtocolError,
)
from storage_protect_airflow_provider.parsers.cli_parser import parse_cli_output
from storage_protect_airflow_provider.parsers.rest_parser import parse_rest_response
from storage_protect_airflow_provider.result import CommandResult
from storage_protect_airflow_provider.sql import build_filtered_select
from storage_protect_airflow_provider.validation import validate_command

NOW = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)
FIXTURES_823 = Path(__file__).resolve().parent.parent / "fixtures" / "sp_8_2_3"


def _pools(*rows: tuple[Any, ...]) -> CommandResult:
    return CommandResult(columns=STGPOOL_COLUMNS, rows=[list(r) for r in rows])


def _auditocc(*rows: tuple[Any, ...]) -> CommandResult:
    return CommandResult(columns=AUDITOCC_COLUMNS, rows=[list(r) for r in rows])


def _volumes(*rows: tuple[Any, ...]) -> CommandResult:
    return CommandResult(columns=VOLUME_COLUMNS, rows=[list(r) for r in rows])


def _status(*rows: tuple[Any, ...]) -> CommandResult:
    return CommandResult(columns=SERVER_STATUS_COLUMNS, rows=[list(r) for r in rows])


def _cert(*rows: tuple[Any, ...]) -> CommandResult:
    return CommandResult(columns=CERT_STATUS_COLUMNS, rows=[list(r) for r in rows])


def _db(*rows: tuple[Any, ...]) -> CommandResult:
    return CommandResult(columns=DB_BACKUP_COLUMNS, rows=[list(r) for r in rows])


def _gov_nodes(*rows: tuple[Any, ...]) -> CommandResult:
    return CommandResult(columns=GOVERNANCE_NODE_COLUMNS, rows=[list(r) for r in rows])


def _assocs(*rows: tuple[Any, ...]) -> CommandResult:
    return CommandResult(columns=AUDIT_ASSOCIATION_COLUMNS, rows=[list(r) for r in rows])


# ---------------------------------------------------------------------------
# SQL filter safety & check JSON roundtrips
# ---------------------------------------------------------------------------


def test_build_filtered_select_validates_dsmadmc_rules() -> None:
    sql_all = build_filtered_select(VOLUME_COLUMNS, "volumes", "stgpool_name", None)
    validate_command(sql_all, transport="dsmadmc")
    assert " where " not in sql_all

    sql_one = build_filtered_select(STGPOOL_COLUMNS, "stgpools", "stgpool_name", "labpool01")
    validate_command(sql_one, transport="dsmadmc")
    assert "where stgpool_name='LABPOOL01'" in sql_one

    with pytest.raises(StorageProtectConfigError):
        build_filtered_select(STGPOOL_COLUMNS, "stgpools", "stgpool_name", "BAD' OR '1'='1")


def test_v021_checks_json_roundtrip_and_sql_compliance() -> None:
    instances = [
        checks.StgpoolUsageCheck(stgpool_name="FILEPOOL01", max_pct_utilized=80.0, min_free_mb=500),
        checks.CertificateExpiryCheck(min_days_remaining=30.0, server_timezone="UTC"),
        checks.VolumeErrorCheck(
            stgpool_name="FILEPOOL01",
            max_read_errors=1,
            max_write_errors=0,
            require_readwrite=True,
        ),
    ]
    for chk in instances:
        payload = chk.to_dict()
        assert payload["schema_version"] == 1
        assert checks.check_from_dict(payload) == chk
        sql, _ = next(chk.steps())
        validate_command(sql, transport="dsmadmc")


# ---------------------------------------------------------------------------
# StgpoolUsage evaluator
# ---------------------------------------------------------------------------


def test_evaluate_stgpool_usage_matrix() -> None:
    ok = evaluate_stgpool_usage(
        _pools(("FILEPOOL01", "PRIMARY", "FILEDEV", "READWRITE", 40.0, 1000.0)),
        stgpool_name="FILEPOOL01",
        max_pct_utilized=80.0,
        min_free_mb=500.0,
    )
    assert ok.status is EvalStatus.SUCCESS
    assert ok.details["free_mb"] == pytest.approx(600.0)

    wait_pct = evaluate_stgpool_usage(
        _pools(("FILEPOOL01", "PRIMARY", "FILEDEV", "READWRITE", 90.0, 1000.0)),
        stgpool_name="FILEPOOL01",
        max_pct_utilized=80.0,
    )
    assert wait_pct.status is EvalStatus.WAIT

    wait_free = evaluate_stgpool_usage(
        _pools(("FILEPOOL01", "PRIMARY", "FILEDEV", "READWRITE", 50.0, 800.0)),
        stgpool_name="FILEPOOL01",
        max_pct_utilized=80.0,
        min_free_mb=500.0,
    )
    assert wait_free.status is EvalStatus.WAIT

    missing = evaluate_stgpool_usage(_pools(), stgpool_name="NOPE")
    assert missing.status is EvalStatus.FAILURE

    readonly = evaluate_stgpool_usage(
        _pools(("FILEPOOL01", "PRIMARY", "FILEDEV", "READONLY", 10.0, 1000.0)),
        stgpool_name="FILEPOOL01",
    )
    assert readonly.status is EvalStatus.UNKNOWN

    null_pct = evaluate_stgpool_usage(
        _pools(("FILEPOOL01", "PRIMARY", "FILEDEV", "READWRITE", None, 1000.0)),
        stgpool_name="FILEPOOL01",
    )
    assert null_pct.status is EvalStatus.UNKNOWN

    zero_cap = evaluate_stgpool_usage(
        _pools(("ARCHIVEPOOL", "PRIMARY", "DISK", "READWRITE", 0.0, 0.0)),
        stgpool_name="ARCHIVEPOOL",
    )
    assert zero_cap.status is EvalStatus.UNKNOWN


# ---------------------------------------------------------------------------
# CertificateExpiry evaluator (including DST ambiguity)
# ---------------------------------------------------------------------------


def test_evaluate_certificate_expiry_matrix() -> None:
    ok = evaluate_certificate_expiry(
        _cert(("SP01", "2027-03-01 12:00:00")),
        now=NOW,
        min_days_remaining=30.0,
        server_timezone="UTC",
    )
    assert ok.status is EvalStatus.SUCCESS
    assert ok.details["days_remaining"] > 60

    expiring = evaluate_certificate_expiry(
        _cert(("SP01", "2027-01-05 12:00:00")),
        now=NOW,
        min_days_remaining=30.0,
        server_timezone="UTC",
    )
    assert expiring.status is EvalStatus.FAILURE

    missing = evaluate_certificate_expiry(
        _cert(("SP01", None)),
        now=NOW,
        min_days_remaining=30.0,
        server_timezone="UTC",
    )
    assert missing.status is EvalStatus.UNKNOWN

    # DST repeated hour: 2026-10-25 02:30 Europe/Budapest is 00:30Z (fold=0) or 01:30Z (fold=1).
    # With now = 2026-09-25 01:00Z and min_days_remaining=30.0:
    # fold=0 -> 29.979 days (<30), fold=1 -> 30.021 days (>=30) -> UNKNOWN.
    dst_now = datetime(2026, 9, 25, 1, 0, tzinfo=UTC)
    dst = evaluate_certificate_expiry(
        _cert(("SP01", "2026-10-25 02:30:00")),
        now=dst_now,
        min_days_remaining=30.0,
        server_timezone="Europe/Budapest",
    )
    assert dst.status is EvalStatus.UNKNOWN
    assert "DST" in dst.reason


# ---------------------------------------------------------------------------
# VolumeErrors evaluator
# ---------------------------------------------------------------------------


def test_evaluate_volume_errors_matrix() -> None:
    clean = evaluate_volume_errors(_volumes(("/tsm/v1.bfs", "FILEPOOL01", "READWRITE", "NO", 0, 0)))
    assert clean.status is EvalStatus.SUCCESS

    err = evaluate_volume_errors(
        _volumes(
            ("/tsm/v1.bfs", "FILEPOOL01", "READWRITE", "NO", 2, 0),
            ("/tsm/v2.bfs", "FILEPOOL01", "READONLY", "NO", 0, 0),
            ("/tsm/v3.bfs", "OTHERPOOL", "READWRITE", "YES", 0, 0),
        ),
        stgpool_name="FILEPOOL01",
    )
    assert err.status is EvalStatus.FAILURE
    assert err.details["checked_volumes"] == 2
    assert err.details["error_volume_count"] == 2
    assert err.details["sample_volumes"] == ["/tsm/v1.bfs", "/tsm/v2.bfs"]

    bad_count = evaluate_volume_errors(
        _volumes(("/tsm/v1.bfs", "FILEPOOL01", "READWRITE", "NO", None, 0))
    )
    assert bad_count.status is EvalStatus.UNKNOWN

    # NULL ERROR_STATE or ACCESS MUST yield UNKNOWN (never silently healthy).
    null_err_state = evaluate_volume_errors(
        _volumes(("/tsm/v1.bfs", "FILEPOOL01", "READWRITE", None, 0, 0))
    )
    assert null_err_state.status is EvalStatus.UNKNOWN
    null_access = evaluate_volume_errors(_volumes(("/tsm/v1.bfs", "FILEPOOL01", None, "NO", 0, 0)))
    assert null_access.status is EvalStatus.UNKNOWN


# ---------------------------------------------------------------------------
# Capacity & NodeGovernance evaluators
# ---------------------------------------------------------------------------


def test_evaluate_capacity_and_null_handling() -> None:
    summary, rows = evaluate_capacity(
        [
            _pools(
                ("FILEPOOL01", "PRIMARY", "FILEDEV", "READWRITE", 90.0, 1000.0),
                ("FILEPOOL02", "PRIMARY", "FILEDEV", "READWRITE", None, 500.0),
            )
        ],
        [_auditocc(("APP01", 100.0, 0.0, 0.0, 0.0, 0.0, 100.0))],
        max_pct_utilized=80.0,
    )
    assert summary["pool_count"] == 2
    assert summary["node_count"] == 1
    assert summary["total_est_capacity_mb"] == 1500.0
    assert summary["total_auditocc_mb"] == 100.0
    assert summary["pools_over_threshold"] == 1
    assert summary["pools_unknown_utilization"] == 1
    assert summary["passed"] is False
    assert len(rows) == 3

    # Null capacity yields unknown total rather than coercing to 0.0.
    s_null, _ = evaluate_capacity(
        [_pools(("FILEPOOL01", "PRIMARY", "FILEDEV", "READWRITE", 10.0, None))],
        [],
    )
    assert s_null["total_est_capacity_mb"] is None
    assert s_null["pools_unknown_capacity"] == 1

    # Threshold policy MUST fail on unknown utilization or 0 matching pools.
    s_unknown_util, _ = evaluate_capacity(
        [_pools(("FILEPOOL01", "PRIMARY", "FILEDEV", "READWRITE", None, 1000.0))],
        [],
        max_pct_utilized=80.0,
    )
    assert s_unknown_util["passed"] is False

    s_empty, _ = evaluate_capacity([], [], max_pct_utilized=80.0)
    assert s_empty["passed"] is False

    # Requested pools or nodes missing from the server response MUST fail and appear in report.
    s_missing, missing_rows = evaluate_capacity(
        [_pools(("FILEPOOL01", "PRIMARY", "FILEDEV", "READWRITE", 20.0, 1000.0))],
        [_auditocc(("APP01", 10.0, 0.0, 0.0, 0.0, 0.0, 10.0))],
        expected_pools=["FILEPOOL01", "MISSING_POOL"],
        expected_nodes=["APP01", "MISSING_NODE"],
    )
    assert s_missing["passed"] is False
    assert s_missing["pool_count"] == 1
    assert s_missing["missing_pools"] == ["MISSING_POOL"]
    assert s_missing["missing_nodes"] == ["MISSING_NODE"]
    assert {"record_type": "missing_stgpool", "stgpool_name": "MISSING_POOL"} in missing_rows
    assert {"record_type": "missing_auditocc", "node_name": "MISSING_NODE"} in missing_rows


def test_evaluate_node_governance_matrix() -> None:
    nodes = _gov_nodes(
        ("APP01", "PROD", "NO"),
        ("APP02", "PROD", "YES"),
        ("APP03", "DEV", "NO"),
    )
    assocs = _assocs(("APP01", "PROD", "DAILY"), ("APP01", "PROD", "WEEKLY"))
    summary, rows = evaluate_node_governance(
        nodes, assocs, domain_name="PROD", fail_on_locked=True, fail_on_unassociated=True
    )
    assert summary["total_nodes"] == 2
    assert summary["locked_nodes"] == 1
    assert summary["unassociated_nodes"] == 1
    assert summary["passed"] is False
    by_name = {r["node_name"]: r for r in rows}
    assert by_name["APP01"]["unassociated"] is False
    assert by_name["APP02"]["locked"] is True
    assert by_name["APP02"]["unassociated"] is True

    with pytest.raises(StorageProtectProtocolError):
        evaluate_node_governance(_gov_nodes(("APP01", "PROD", "MAYBE")), _assocs())

    # Typo / empty domain with strict policy MUST fail rather than silently pass.
    s_empty_dom, _ = evaluate_node_governance(
        nodes, assocs, domain_name="NO_SUCH_DOMAIN", fail_on_locked=True
    )
    assert s_empty_dom["empty_domain"] is True
    assert s_empty_dom["passed"] is False

    # Zero NODES rows even WITHOUT domain_name MUST fail under strict policy.
    s_empty_all, _ = evaluate_node_governance(_gov_nodes(), _assocs(), fail_on_unassociated=True)
    assert s_empty_all["empty_nodes"] is True
    assert s_empty_all["passed"] is False


def test_evaluate_server_health_and_unsupported_cert() -> None:
    recent = (NOW - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
    healthy = evaluate_server_health(
        _status(("SP01", 8, 2, 3, 0, 30)),
        _db(("TSMDB1", recent)),
        _pools(("FILEPOOL01", "PRIMARY", "FILEDEV", "READWRITE", 10.0, 1000.0)),
        _volumes(),
        None,  # simulates SP 8.1.27 unsupported CERTIFICATE_EXPIRE_DATE
        now=NOW,
        server_timezone="UTC",
        certificate_unsupported="ignore",
    )
    assert healthy["healthy"] is True
    assert healthy["certificate"]["certificate_status"] == "unsupported"

    unhealthy = evaluate_server_health(
        _status(("SP01", 8, 2, 3, 0, 30)),
        _db(("TSMDB1", (NOW - timedelta(days=5)).strftime("%Y-%m-%d %H:%M:%S"))),
        _pools(("FILEPOOL01", "PRIMARY", "FILEDEV", "READONLY", 10.0, 1000.0)),
        _volumes(("/tsm/bad.bfs", "FILEPOOL01", "READWRITE", "YES", 0, 0)),
        _cert(("SP01", "2027-01-01 00:00:00")),
        now=NOW,
        server_timezone="UTC",
    )
    assert unhealthy["healthy"] is False
    assert set(unhealthy["issues"]) == {
        "db_backup",
        "pool_access",
        "volume_errors",
        "certificate_expiry",
    }

    # DB backup timestamp slightly ahead of local clock (+90s) is accepted; +180s fails.
    skew_ok = evaluate_server_health(
        _status(("SP01", 8, 2, 3, 0, 30)),
        _db(("TSMDB1", (NOW + timedelta(seconds=90)).strftime("%Y-%m-%d %H:%M:%S"))),
        _pools(("FILEPOOL01", "PRIMARY", "FILEDEV", "READWRITE", 10.0, 1000.0)),
        _volumes(),
        None,
        now=NOW,
        server_timezone="UTC",
        certificate_unsupported="ignore",
    )
    assert skew_ok["healthy"] is True
    assert skew_ok["db_backup"]["age_hours"] == 0.0

    skew_bad = evaluate_server_health(
        _status(("SP01", 8, 2, 3, 0, 30)),
        _db(("TSMDB1", (NOW + timedelta(seconds=180)).strftime("%Y-%m-%d %H:%M:%S"))),
        _pools(("FILEPOOL01", "PRIMARY", "FILEDEV", "READWRITE", 10.0, 1000.0)),
        _volumes(),
        None,
        now=NOW,
        server_timezone="UTC",
    )
    assert skew_bad["healthy"] is False
    assert "db_backup" in skew_bad["issues"]

    # Zero pools returned MUST be reported unhealthy when fail_on_pool_access is enabled.
    no_pools = evaluate_server_health(
        _status(("SP01", 8, 2, 3, 0, 30)),
        _db(("TSMDB1", recent)),
        _pools(),
        _volumes(),
        None,
        now=NOW,
        server_timezone="UTC",
    )
    assert no_pools["healthy"] is False
    assert "no_pools" in no_pools["issues"]


def test_recorded_823_stgpools_rest_and_cli_parity() -> None:
    rest_raw = (FIXTURES_823 / "rest" / "stgpools.json").read_text(encoding="utf-8")
    cli_raw = (FIXTURES_823 / "dsmadmc" / "stgpools.stdout.txt").read_text(encoding="utf-8")
    rest_res = parse_rest_response(200, rest_raw)
    cli_res = parse_cli_output(
        cli_raw, "", 0, command="select stgpool_name from stgpools", expected_columns=4
    )
    assert len(rest_res.rows) == len(cli_res.rows) == 4


# ---------------------------------------------------------------------------
# Airflow operators, sensors, atomic 0600 reports, and exports
# ---------------------------------------------------------------------------


def _mock_conn(monkeypatch: pytest.MonkeyPatch) -> None:
    from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook

    conn = SimpleNamespace(
        host="oc.example.test",
        port=11090,
        schema="SP_TEST_01",
        login="reader",
        password="Synthetic#1",
        extra_dejson={"transport": "rest", "server_timezone": "UTC"},
    )
    monkeypatch.setattr(StorageProtectHook, "get_connection", lambda self, conn_id: conn)


def test_v021_exports_and_operators_and_sensors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("airflow", reason="Airflow is not installed")
    from storage_protect_airflow_provider._compat import AirflowFailException
    from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
    from storage_protect_airflow_provider.operators import (
        StorageProtectCapacityReportOperator,
        StorageProtectNodeGovernanceAuditOperator,
        StorageProtectServerHealthOperator,
    )
    from storage_protect_airflow_provider.sensors import (
        StorageProtectCertificateExpirySensor,
        StorageProtectStgpoolUsageSensor,
        StorageProtectVolumeErrorSensor,
    )

    for name in (
        "StorageProtectCapacityReportOperator",
        "StorageProtectNodeGovernanceAuditOperator",
        "StorageProtectServerHealthOperator",
        "StorageProtectStgpoolUsageSensor",
        "StorageProtectCertificateExpirySensor",
        "StorageProtectVolumeErrorSensor",
    ):
        assert hasattr(provider, name)

    _mock_conn(monkeypatch)

    # 1. CapacityReportOperator writes atomic 0600 report BEFORE raising on threshold violation.
    def fake_cap(self: Any, sql: str, *, expected_columns: int | None = None) -> CommandResult:
        if " from stgpools" in sql:
            return _pools(("FILEPOOL01", "PRIMARY", "FILEDEV", "READWRITE", 95.0, 1000.0))
        return _auditocc(("APP01", 10.0, 0.0, 0.0, 0.0, 0.0, 10.0))

    monkeypatch.setattr(StorageProtectHook, "execute", fake_cap)
    cap_report = tmp_path / "cap.jsonl"
    cap_report.write_text("old", encoding="utf-8")
    if sys.platform != "win32":
        cap_report.chmod(0o644)
    with pytest.raises(AirflowFailException, match="over_threshold=1"):
        StorageProtectCapacityReportOperator(
            task_id="cap",
            max_pct_utilized=80.0,
            output_path=str(cap_report),
        ).execute({})
    assert cap_report.is_file()
    if sys.platform != "win32":
        assert stat.S_IMODE(cap_report.stat().st_mode) == 0o600
    assert len(cap_report.read_text(encoding="utf-8").splitlines()) == 2

    # 2. NodeGovernanceAuditOperator writes atomic 0600 CSV before failing.
    def fake_gov(self: Any, sql: str, *, expected_columns: int | None = None) -> CommandResult:
        if " from nodes" in sql:
            return _gov_nodes(("APP01", "PROD", "YES"))
        return _assocs()

    monkeypatch.setattr(StorageProtectHook, "execute", fake_gov)
    gov_report = tmp_path / "gov.csv"
    with pytest.raises(AirflowFailException, match="locked=1"):
        StorageProtectNodeGovernanceAuditOperator(
            task_id="gov",
            domain_name="PROD",
            fail_on_locked=True,
            output_path=str(gov_report),
            output_format="csv",
        ).execute({})
    assert gov_report.is_file()
    if sys.platform != "win32":
        assert stat.S_IMODE(gov_report.stat().st_mode) == 0o600

    # 3. ServerHealthOperator checks COLUMNS before CERTIFICATE_EXPIRE_DATE (SP 8.1.27 safe).
    recent = (datetime.now(UTC) - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")

    def fake_health(self: Any, sql: str, *, expected_columns: int | None = None) -> CommandResult:
        if " from columns" in sql:
            return CommandResult(columns=("TABNAME", "COLNAME"), rows=[])
        if "certificate_expire_date" in sql:
            raise AssertionError("Should not query CERTIFICATE_EXPIRE_DATE when missing in COLUMNS")
        if " from status" in sql:
            return _status(("SP01", 8, 1, 27, 0, 30))
        if " from db" in sql:
            return _db(("TSMDB1", recent))
        if " from stgpools" in sql:
            return _pools(("FILEPOOL01", "PRIMARY", "FILEDEV", "READWRITE", 10.0, 1000.0))
        return _volumes()

    monkeypatch.setattr(StorageProtectHook, "execute", fake_health)
    with pytest.raises(AirflowFailException, match="certificate_unsupported"):
        StorageProtectServerHealthOperator(task_id="health").execute({})
    health = StorageProtectServerHealthOperator(
        task_id="health_ignore", certificate_unsupported="ignore"
    ).execute({})
    assert health["healthy"] is True
    assert health["certificate"]["certificate_status"] == "unsupported"

    # 4. All 3 sensors support sync poke + lazy outlet_events metadata.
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
        if " from columns" in sql:
            return CommandResult(
                columns=("TABNAME", "COLNAME"), rows=[["STATUS", "CERTIFICATE_EXPIRE_DATE"]]
            )
        if " from stgpools" in sql and "pct_utilized" not in sql:
            return CommandResult(
                columns=("STGPOOL_NAME", "ACCESS"), rows=[["FILEPOOL01", "READWRITE"]]
            )
        if " from stgpools" in sql:
            return _pools(("FILEPOOL01", "PRIMARY", "FILEDEV", "READWRITE", 20.0, 1000.0))
        if "certificate_expire_date" in sql:
            exp = (datetime.now(UTC) + timedelta(days=90)).strftime("%Y-%m-%d %H:%M:%S")
            return _cert(("SP01", exp))
        return _volumes()

    monkeypatch.setattr(StorageProtectHook, "execute", fake_sensors)
    for sensor_obj, expected_check in (
        (
            StorageProtectStgpoolUsageSensor(task_id="s1", stgpool_name="FILEPOOL01"),
            "stgpool_usage",
        ),
        (
            StorageProtectCertificateExpirySensor(task_id="s2", min_days_remaining=30),
            "certificate_expiry",
        ),
        (
            StorageProtectVolumeErrorSensor(task_id="s3", stgpool_name="FILEPOOL01"),
            "volume_error",
        ),
    ):
        outlet = f"x-storage-protect://sp01/{expected_check}"
        sensor_obj.outlets = [outlet]
        lazy = _LazyEvents()
        assert sensor_obj.poke({"outlet_events": lazy}) is True
        assert lazy[outlet].extra["check"] == expected_check

    # VolumeErrorCheck on a nonexistent pool MUST fail (never false SUCCESS).
    missing_chk = checks.VolumeErrorCheck(stgpool_name="NO_SUCH_POOL")
    missing_out = checks.run_check(
        missing_chk,
        lambda sql, *, expected_columns=None: CommandResult(
            columns=("STGPOOL_NAME", "ACCESS"), rows=[]
        ),
    )
    assert missing_out.status is EvalStatus.FAILURE

    # Lowercase pool name normalizes consistently for both populated and empty pools.
    def fake_lower_populated(sql: str, *, expected_columns: int | None = None) -> CommandResult:
        if " from stgpools" in sql:
            assert "FILEPOOL01" in sql
            return CommandResult(
                columns=("STGPOOL_NAME", "ACCESS"), rows=[["FILEPOOL01", "READWRITE"]]
            )
        assert "FILEPOOL01" in sql
        return _volumes(("/tsm/bad.bfs", "FILEPOOL01", "READWRITE", "YES", 0, 0))

    assert (
        checks.run_check(
            checks.VolumeErrorCheck(stgpool_name="filepool01"), fake_lower_populated
        ).status
        is EvalStatus.FAILURE
    )

    def fake_lower_empty(sql: str, *, expected_columns: int | None = None) -> CommandResult:
        if " from stgpools" in sql:
            return CommandResult(
                columns=("STGPOOL_NAME", "ACCESS"), rows=[["EMPTYPOOL", "READWRITE"]]
            )
        return _volumes()

    assert (
        checks.run_check(checks.VolumeErrorCheck(stgpool_name="emptypool"), fake_lower_empty).status
        is EvalStatus.SUCCESS
    )
