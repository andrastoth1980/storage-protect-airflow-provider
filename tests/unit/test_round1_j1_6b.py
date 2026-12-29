# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Regression tests for J1 (empty-result confirmation & ANR0213E) and 6/b (ACTLOG process IDs)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from storage_protect_airflow_provider.checks import (
    ActivityLogAlertCheck,
    ProcessCheck,
    StgpoolUsageCheck,
    VolumeErrorCheck,
    run_check,
)
from storage_protect_airflow_provider.evaluators import (
    ACTLOG_ALERT_COLUMNS,
    ACTLOG_COLUMNS,
    PROCESS_COLUMNS,
    STGPOOL_COLUMNS,
    VOLUME_COLUMNS,
    EvalStatus,
    evaluate_process,
    evaluate_volume_errors,
)
from storage_protect_airflow_provider.parsers.anr import is_failure_code, is_no_match_codes
from storage_protect_airflow_provider.result import CommandResult
from storage_protect_airflow_provider.validation import validate_command

START = datetime(2026, 12, 28, 10, 0, tzinfo=UTC)
GONE = CommandResult(columns=PROCESS_COLUMNS, rows=[])


def test_anr0213e_is_empty_result_not_failure() -> None:
    assert is_no_match_codes(["ANR0213E"]) is True
    assert is_failure_code("ANR0213E") is False


def test_j1_empty_result_confirmed_before_success_or_not_found() -> None:
    # 1. ActivityLogAlertCheck: first empty -> second returns 5 alerts -> FAILURE.
    alert_calls = 0

    def fake_alert(sql: str, *, expected_columns: int | None = None) -> CommandResult:
        nonlocal alert_calls
        alert_calls += 1
        if alert_calls == 1:
            return CommandResult(columns=ACTLOG_ALERT_COLUMNS, rows=[])
        return CommandResult(columns=ACTLOG_ALERT_COLUMNS, rows=[[2578, 5]])

    alert_out = run_check(
        ActivityLogAlertCheck(msg_numbers=[2578], server_timezone="UTC", lookback_minutes=60.0),
        fake_alert,
    )
    assert alert_calls == 2
    assert alert_out.status is EvalStatus.FAILURE
    assert alert_out.details["total_matches"] == 5

    # 2. VolumeErrorCheck: transient empty STGPOOLS -> exists on retry;
    #    transient empty VOLUMES -> error volume on retry -> FAILURE.
    pool_calls = 0
    vol_calls = 0

    def fake_vol(sql: str, *, expected_columns: int | None = None) -> CommandResult:
        nonlocal pool_calls, vol_calls
        if " from stgpools" in sql:
            pool_calls += 1
            if pool_calls == 1:
                return CommandResult(columns=("STGPOOL_NAME", "ACCESS"), rows=[])
            return CommandResult(
                columns=("STGPOOL_NAME", "ACCESS"), rows=[["FILEPOOL01", "READWRITE"]]
            )
        vol_calls += 1
        if vol_calls == 1:
            return CommandResult(columns=VOLUME_COLUMNS, rows=[])
        return CommandResult(
            columns=VOLUME_COLUMNS,
            rows=[["/tsm/bad.bfs", "FILEPOOL01", "READWRITE", "YES", 0, 0]],
        )

    vol_out = run_check(VolumeErrorCheck(stgpool_name="FILEPOOL01"), fake_vol)
    assert pool_calls == 2
    assert vol_calls == 2
    assert vol_out.status is EvalStatus.FAILURE

    # 3. StgpoolUsageCheck: transient empty -> exists on retry -> SUCCESS.
    stg_calls = 0

    def fake_stg(sql: str, *, expected_columns: int | None = None) -> CommandResult:
        nonlocal stg_calls
        stg_calls += 1
        if stg_calls == 1:
            return CommandResult(columns=STGPOOL_COLUMNS, rows=[])
        return CommandResult(
            columns=STGPOOL_COLUMNS,
            rows=[["FILEPOOL01", "PRIMARY", "FILEDEV", "READWRITE", 10.0, 1000.0]],
        )

    stg_out = run_check(StgpoolUsageCheck(stgpool_name="FILEPOOL01"), fake_stg)
    assert stg_calls == 2
    assert stg_out.status is EvalStatus.SUCCESS

    # 4. VolumeErrorCheck with genuinely 0 volumes says so explicitly.
    empty_out = evaluate_volume_errors(
        CommandResult(columns=VOLUME_COLUMNS, rows=[]), stgpool_name="EMPTYPOOL"
    )
    assert empty_out.status is EvalStatus.SUCCESS
    assert "0 checked" in empty_out.reason


def test_6b_process_matches_message_text_id_and_skips_other_processes() -> None:
    # Sub-process 20 logs BOTH parent 15's and its own closing message under PROCESS=20.
    actlog = CommandResult(
        columns=ACTLOG_COLUMNS,
        rows=[
            [
                "2026-12-28 10:05:00",
                985,
                20,
                "ANR0985I Process 15 for Update Stgpooldir running in the BACKGROUND "
                "completed with completion state SUCCESS at 10:05:00.",
            ],
            [
                "2026-12-28 10:05:01",
                985,
                20,
                "ANR0985I Process 20 for Update Stgpooldir running in the BACKGROUND "
                "completed with completion state SUCCESS at 10:05:01.",
            ],
            [
                "2026-12-28 10:06:00",
                985,
                150,
                "ANR0985I Process 150 for Backup DB running in the BACKGROUND "
                "completed with completion state FAILURE at 10:06:00.",
            ],
        ],
    )
    # Watching parent 15 finds its closing message logged under PROCESS=20, and ignores 20 & 150.
    parent_out = evaluate_process(
        GONE, actlog, process_id=15, start_time=START, grace_expired=True, server_timezone="UTC"
    )
    assert parent_out.status is EvalStatus.SUCCESS

    # Watching sub-process 20 skips parent 15's message and uses its own closing message.
    child_out = evaluate_process(
        GONE, actlog, process_id=20, start_time=START, grace_expired=True, server_timezone="UTC"
    )
    assert child_out.status is EvalStatus.SUCCESS


def test_6b_anr0984i_message_text_detects_reused_process_id() -> None:
    later_start = (START + timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
    later_close = (START + timedelta(hours=2, minutes=1)).strftime("%Y-%m-%d %H:%M:%S")
    actlog = CommandResult(
        columns=ACTLOG_COLUMNS,
        rows=[
            [
                later_start,
                984,
                99,  # wrong column ID, real ID is 15 in message text!
                "ANR0984I Process 15 for Backup DB started in the BACKGROUND at 12:00:00.",
            ],
            [
                later_close,
                985,
                99,
                "ANR0985I Process 15 for Backup DB running in the BACKGROUND "
                "completed with completion state SUCCESS at 12:01:00.",
            ],
        ],
    )
    out = evaluate_process(
        GONE, actlog, process_id=15, start_time=START, grace_expired=True, server_timezone="UTC"
    )
    assert out.status is EvalStatus.UNKNOWN


def test_6b_process_check_sql_has_no_upper_bound_or_process_column_filter() -> None:
    chk = ProcessCheck(
        process_id=15,
        start_time=START.isoformat(),
        start_tolerance_seconds=300,
        grace_seconds=60,
        process_name=None,
        server_timezone="UTC",
        disappeared_ts=0.0,
    )
    sql, width = next(chk.steps())
    validate_command(sql, transport="dsmadmc")
    assert width == len(ACTLOG_COLUMNS)
    assert "process=" not in sql.lower()
    assert "date_time<=" not in sql.lower()
    assert "msgno in (984,985,986)" in sql.lower()
    assert "message like '%15%'" in sql.lower()
