# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from storage_protect_airflow_provider.evaluators import (
    ACTLOG_COLUMNS,
    DB_BACKUP_COLUMNS,
    EVENT_COLUMNS,
    PROCESS_COLUMNS,
    VM_BACKUP_COLUMNS,
    EvalOutcome,
    EvalStatus,
    evaluate_db_backup,
    evaluate_event,
    evaluate_process,
    evaluate_vm_freshness,
)
from storage_protect_airflow_provider.exceptions import (
    StorageProtectConfigError,
    StorageProtectProtocolError,
)
from storage_protect_airflow_provider.parsers.cli_parser import parse_cli_output
from storage_protect_airflow_provider.result import CommandResult
from storage_protect_airflow_provider.sql import build_select
from storage_protect_airflow_provider.time_window import TimeWindow

ZONE = "Europe/Budapest"
NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
DAY = timedelta(hours=24)
WINDOW = TimeWindow(datetime(2026, 12, 24, tzinfo=UTC), datetime(2026, 12, 25, tzinfo=UTC))
START = datetime(2026, 12, 24, 9, 0, tzinfo=UTC)


def _cli(*rows: list[Any]) -> CommandResult:
    return CommandResult((), list(rows))


def _closing(state: str = "SUCCESS", code: str = "ANR0985I", number: int = 28) -> str:
    if code == "ANR0985I":
        middle = "completed with completion state"
    else:
        middle = "processed 5 items for a total of 1,024 bytes with a completion state of"
    return f"{code} Process {number} for BACKUP DB running in the BACKGROUND {middle} {state} at x."


def _log(message: str, *, at: str = "2026-12-24 11:00:00", msgno: str = "985") -> list[Any]:
    return [at, msgno, "28", message]


def _process(
    actlog: CommandResult | None, *, processes: CommandResult | None = None, **kwargs: Any
) -> EvalStatus:
    options: dict[str, Any] = {"grace_expired": False, **kwargs}
    return evaluate_process(
        processes or _cli(),
        actlog,
        process_id=28,
        start_time=START,
        server_timezone=ZONE,
        **options,
    ).status


def test_process_running_or_not_yet_logged() -> None:
    assert (
        _process(None, processes=_cli(["28", "BACKUP DB", "2026-12-24 10:00:00"]))
        is EvalStatus.WAIT
    )
    assert _process(None) is EvalStatus.WAIT
    assert _process(_cli()) is EvalStatus.WAIT
    assert _process(_cli(), grace_expired=True) is EvalStatus.UNKNOWN


@pytest.mark.parametrize(
    ("code", "state", "expected"),
    [
        ("ANR0985I", "SUCCESS", EvalStatus.SUCCESS),
        ("ANR0985I", "FAILURE", EvalStatus.FAILURE),
        ("ANR0986I", "SUCCESS", EvalStatus.SUCCESS),
        ("ANR0986I", "FAILURE", EvalStatus.FAILURE),
    ],
)
def test_process_completion_state(code: str, state: str, expected: EvalStatus) -> None:
    row = _log(_closing(state, code), msgno=code[4:7])
    assert _process(_cli(row)) is expected


def test_process_ignores_other_messages() -> None:
    rows = [
        _log("ANR2017I Administrator X issued command: select ANR0985I", msgno="2017"),
        _log(_closing(), at="2026-12-24 09:59:59"),
        ["2026-12-24 11:00:00", "985", "29", _closing(number=29)],
    ]
    assert _process(_cli(*rows), grace_expired=True) is EvalStatus.UNKNOWN


def test_process_ambiguous_or_unreadable_closing_message() -> None:
    twice = _cli(_log(_closing()), _log(_closing("FAILURE")))
    assert _process(twice) is EvalStatus.FAILURE
    assert _process(_cli(_log("ANR0985I translated text"))) is EvalStatus.UNKNOWN
    # Under 6/b, another process's closing message (e.g. parent 5 logged under child 28)
    # is skipped: WAIT before grace expires, UNKNOWN once grace expires.
    assert _process(_cli(_log(_closing(number=5)))) is EvalStatus.WAIT
    assert _process(_cli(_log(_closing(number=5))), grace_expired=True) is EvalStatus.UNKNOWN


def test_process_name_guards_against_reused_number() -> None:
    reused = _cli(["28", "EXPIRATION", "2026-12-24 10:00:00"])
    done = _cli(_log(_closing()))
    assert _process(done, processes=reused) is EvalStatus.WAIT
    assert _process(done, processes=reused, process_name="backup db") is EvalStatus.SUCCESS


def _event(
    status: str, result: Any = "0", node: str = "APP01", at: str = "2026-12-24 02:00:00"
) -> list[Any]:
    return ["DOM", "DAILY", node, at, status, result]


def _events(
    *rows: list[Any], nodes: Any = ("app01",), deadline_reached: bool = False, **kwargs: Any
) -> EvalOutcome:
    return evaluate_event(
        _cli(*rows),
        domain_name="dom",
        schedule_name="daily",
        expected_nodes=nodes,
        window=WINDOW,
        deadline_reached=deadline_reached,
        server_timezone=ZONE,
        **kwargs,
    )


@pytest.mark.parametrize(
    ("status", "result", "before", "after"),
    [
        ("Completed", "0", EvalStatus.SUCCESS, EvalStatus.SUCCESS),
        ("Completed", 4, EvalStatus.SUCCESS, EvalStatus.SUCCESS),
        ("Completed", "8", EvalStatus.FAILURE, EvalStatus.FAILURE),
        ("Completed", "-1", EvalStatus.FAILURE, EvalStatus.FAILURE),
        ("Completed", None, EvalStatus.UNKNOWN, EvalStatus.UNKNOWN),
        ("Completed", "", EvalStatus.UNKNOWN, EvalStatus.UNKNOWN),
        ("Failed", "12", EvalStatus.FAILURE, EvalStatus.FAILURE),
        ("Missed", None, EvalStatus.FAILURE, EvalStatus.FAILURE),
        ("Failed - no restart", None, EvalStatus.WAIT, EvalStatus.WAIT),
        ("Future", None, EvalStatus.WAIT, EvalStatus.WAIT),
        ("Pending", None, EvalStatus.WAIT, EvalStatus.WAIT),
        ("Started", None, EvalStatus.WAIT, EvalStatus.WAIT),
        ("In Progress", None, EvalStatus.WAIT, EvalStatus.WAIT),
        ("Restarted", None, EvalStatus.WAIT, EvalStatus.WAIT),
        ("Severed", None, EvalStatus.WAIT, EvalStatus.UNKNOWN),
        ("Uncertain", None, EvalStatus.WAIT, EvalStatus.UNKNOWN),
        ("Something new", None, EvalStatus.WAIT, EvalStatus.UNKNOWN),
    ],
)
def test_event_status_table(
    status: str, result: Any, before: EvalStatus, after: EvalStatus
) -> None:
    assert _events(_event(status, result)).status is before
    assert _events(_event(status, result), deadline_reached=True).status is after


def test_event_needs_every_node_and_every_run() -> None:
    ok = _event("Completed")
    waiting = _events(ok, nodes=["APP01", "APP02"])
    assert waiting.status is EvalStatus.WAIT
    assert waiting.details["missing_runs"] == {"APP02": 1}
    later_failure = _event("Failed", "12", at="2026-12-24 03:00:00")
    assert _events(ok, later_failure).status is EvalStatus.FAILURE


def test_event_outside_the_utc_window_is_ignored() -> None:
    # 00:30 in Budapest is still the previous day in UTC.
    assert _events(_event("Completed", at="2026-12-24 00:30:00")).status is EvalStatus.WAIT
    assert _events(_event("Completed", at="2026-12-25 00:30:00")).status is EvalStatus.SUCCESS


@pytest.mark.parametrize("nodes", [[], (), "APP01", [""]])
def test_event_requires_node_list(nodes: Any) -> None:
    with pytest.raises(StorageProtectConfigError):
        _events(_event("Completed"), nodes=nodes)


def _db(value: Any, **kwargs: Any) -> EvalStatus:
    return evaluate_db_backup(
        _cli(["TSMDB1", value]), now=NOW, max_age=DAY, server_timezone=ZONE, **kwargs
    ).status


def test_db_backup_age() -> None:
    assert _db("2026-12-24 01:00:00.000000") is EvalStatus.SUCCESS
    assert _db("2026-12-23 12:59:59") is EvalStatus.WAIT
    assert _db("2026-12-24 13:00:01") is EvalStatus.WAIT
    assert _db(None) is EvalStatus.WAIT
    with pytest.raises(StorageProtectConfigError):
        _db("2026-12-24 01:00:00", backup_type="incr")
    with pytest.raises(StorageProtectProtocolError):
        evaluate_db_backup(_cli(), now=NOW, max_age=DAY, server_timezone=ZONE)


def test_recorded_null_backup_date_means_wait() -> None:
    fixture = Path(__file__).parents[1] / "fixtures" / "recorded_823_cli_db_null.txt"
    database = parse_cli_output(
        fixture.read_bytes().decode("utf-8"),
        "",
        0,
        command=build_select(DB_BACKUP_COLUMNS, "db"),
        expected_columns=len(DB_BACKUP_COLUMNS),
    )
    outcome = evaluate_db_backup(database, now=NOW, max_age=DAY, server_timezone=ZONE)
    assert outcome.status is EvalStatus.WAIT
    assert outcome.reason == "No database backup is recorded."


def _vm(*rows: list[Any]) -> EvalStatus:
    return evaluate_vm_freshness(
        _cli(*rows),
        proxy_node="dc_01",
        vm_name="app_01",
        now=NOW,
        max_age=DAY,
        server_timezone=ZONE,
    ).status


def test_vm_exact_match() -> None:
    fresh = "2026-12-24 01:00:00"
    full = "\\FULL\\"
    assert _vm(["DC_01", "\\VMFULL-app_01", full, fresh]) is EvalStatus.SUCCESS
    assert _vm(["DC_01", "\\VMFULL-appX01", full, fresh]) is EvalStatus.WAIT
    assert _vm(["DC_02", "\\VMFULL-app_01", full, fresh]) is EvalStatus.WAIT
    assert _vm(["DC_01", "\\VMFULL-app_01", "\\CTL\\", fresh]) is EvalStatus.WAIT
    assert _vm(["DC_01", "\\VMFULL-app_01", full, "2026-12-20 01:00:00"]) is EvalStatus.WAIT
    assert _vm(["DC_01", "\\VMFULL-app_01", full, None]) is EvalStatus.UNKNOWN
    assert _vm() is EvalStatus.WAIT


def test_rest_columns_are_matched_by_name() -> None:
    reversed_columns = tuple(name.lower() for name in reversed(VM_BACKUP_COLUMNS))
    stamp = {"secs": int(START.timestamp()), "tzo": -3600}
    result = CommandResult(reversed_columns, [[stamp, "\\FULL\\", "\\VMFULL-APP_01", "DC_01"]])
    outcome = evaluate_vm_freshness(
        result, proxy_node="DC_01", vm_name="APP_01", now=NOW, max_age=DAY
    )
    assert outcome.status is EvalStatus.SUCCESS


def test_unexpected_columns_are_an_error() -> None:
    with pytest.raises(StorageProtectProtocolError):
        evaluate_db_backup(CommandResult(("OTHER",), [["x"]]), now=NOW, max_age=DAY)
    for columns in (PROCESS_COLUMNS, ACTLOG_COLUMNS, EVENT_COLUMNS, DB_BACKUP_COLUMNS):
        assert len(set(columns)) == len(columns)


def test_evaluators_do_not_import_airflow() -> None:
    code = (
        "import sys, storage_protect_airflow_provider.evaluators;"
        "sys.exit(any(name.split('.')[0] == 'airflow' for name in sys.modules))"
    )
    assert subprocess.run([sys.executable, "-c", code], check=False).returncode == 0  # noqa: S603


def test_process_contradictory_closing_message() -> None:
    assert _process(_cli(_log(_closing() + " completion state FAILURE"))) is EvalStatus.UNKNOWN
    assert _process(_cli(_log(_closing(), msgno="986"))) is EvalStatus.UNKNOWN
    with pytest.raises(StorageProtectProtocolError):
        _process(_cli(_log(_closing()), _log(_closing("FAILURE"), at="")))


@pytest.mark.parametrize("result", ["0_4", "4.0", "x", True, 3.5])
def test_malformed_result_is_an_error(result: Any) -> None:
    with pytest.raises(StorageProtectProtocolError):
        _events(_event("Completed", result))


def test_event_in_the_repeated_hour_at_the_window_edge() -> None:
    def evaluate(end_hour: int) -> EvalStatus:
        return evaluate_event(
            _cli(_event("Completed", at="2026-10-25 02:30:00")),
            domain_name="DOM",
            schedule_name="DAILY",
            expected_nodes=["APP01"],
            window=TimeWindow(
                datetime(2026, 10, 25, 0, tzinfo=UTC), datetime(2026, 10, 25, end_hour, tzinfo=UTC)
            ),
            deadline_reached=False,
            server_timezone=ZONE,
        ).status

    assert evaluate(1) is EvalStatus.UNKNOWN
    assert evaluate(2) is EvalStatus.SUCCESS


@pytest.mark.parametrize("max_age", [timedelta(0), timedelta(hours=-1)])
def test_invalid_max_age_is_reported_without_data(max_age: timedelta) -> None:
    with pytest.raises(StorageProtectConfigError):
        evaluate_db_backup(_cli(["TSMDB1", None]), now=NOW, max_age=max_age)
    with pytest.raises(StorageProtectConfigError):
        evaluate_vm_freshness(
            _cli(), proxy_node="DC_01", vm_name="APP_01", now=NOW, max_age=max_age
        )


def test_vm_future_restore_point_is_not_reported_as_newest() -> None:
    rows = [
        ["DC_01", "\\VMFULL-APP_01", "\\FULL\\", stamp]
        for stamp in ("2026-12-24 12:00:00", "2026-12-24 14:00:00")
    ]
    outcome = evaluate_vm_freshness(
        _cli(*rows),
        proxy_node="DC_01",
        vm_name="APP_01",
        now=NOW,
        max_age=DAY,
        server_timezone=ZONE,
    )
    assert outcome.status is EvalStatus.SUCCESS
    assert outcome.details["newest_restore_point_utc"] == "2026-12-24T11:00:00+00:00"


@pytest.mark.parametrize(
    ("started", "running"),
    [
        ("2026-12-24 10:00:00", True),
        ("2026-12-24 10:05:00", True),
        ("2026-12-24 09:55:00", True),
        ("2026-12-24 10:05:01", False),
        ("2026-12-23 10:00:00", False),
        (None, True),
    ],
)
def test_reused_process_number_is_recognized_by_its_start(started: Any, running: bool) -> None:
    processes = _cli(["28", "BACKUP DB", started])
    expected = EvalStatus.WAIT if running else EvalStatus.SUCCESS
    assert _process(_cli(_log(_closing())), processes=processes) is expected


def test_min_runs_per_node_counts_different_starts() -> None:
    first, second = _event("Completed"), _event("Completed", at="2026-12-24 03:00:00")
    waiting = _events(first, first, min_runs_per_node=2)
    assert waiting.status is EvalStatus.WAIT
    assert waiting.details["missing_runs"] == {"APP01": 1}
    assert _events(first, second, min_runs_per_node=2).status is EvalStatus.SUCCESS
    for value in (0, -1, True, float("nan"), "2"):
        with pytest.raises(StorageProtectConfigError):
            _events(first, min_runs_per_node=value)


def test_events_of_other_nodes() -> None:
    rows = (_event("Completed"), _event("Failed", "12", node="APP09"))
    assert _events(*rows).status is EvalStatus.SUCCESS
    assert _events(*rows, include_other_nodes=True).status is EvalStatus.FAILURE


def _started(at: str) -> list[Any]:
    return _log("ANR0984I Process 28 for BACKUP DB started in the BACKGROUND.", at=at, msgno="984")


def test_completion_of_a_later_process_with_the_same_number_is_ignored() -> None:
    own, other = _started("2026-12-24 10:00:01"), _started("2026-12-24 10:50:00")
    done = _log(_closing())
    assert _process(_cli(own, done)) is EvalStatus.SUCCESS
    # The server was restarted before the expected process could complete.
    assert _process(_cli(done, other, own), grace_expired=True) is EvalStatus.UNKNOWN
    assert _process(_cli(other, done), grace_expired=True) is EvalStatus.UNKNOWN
    # The expected process completed, then its number was used again.
    late = _started("2026-12-24 11:30:00")
    failed = _log(_closing("FAILURE"), at="2026-12-24 11:40:00")
    assert _process(_cli(own, done, late, failed)) is EvalStatus.SUCCESS


def test_closing_message_in_the_repeated_hour_at_the_start() -> None:
    outcome = evaluate_process(
        _cli(),
        _cli(
            _log(_closing("FAILURE"), at="2026-10-25 02:30:00"),
            _log(_closing(), at="2026-10-25 03:10:00"),
        ),
        process_id=28,
        start_time=datetime(2026, 10, 25, 1, 10, tzinfo=UTC),
        grace_expired=False,
        server_timezone=ZONE,
    )
    assert outcome.status is EvalStatus.UNKNOWN


def test_recorded_823_db_backup_and_events_success() -> None:
    from pathlib import Path

    from storage_protect_airflow_provider.parsers.cli_parser import parse_cli_output
    from storage_protect_airflow_provider.parsers.rest_parser import parse_rest_response

    fixtures = Path(__file__).parents[1] / "fixtures"
    now = datetime(2026, 12, 25, 19, 0, tzinfo=UTC)

    db_rest = parse_rest_response(
        200, (fixtures / "recorded_823_rest_db_backup.json").read_text(encoding="utf-8")
    )
    db_cli = parse_cli_output(
        (fixtures / "recorded_823_cli_db_backup.txt").read_text(encoding="utf-8"),
        "",
        0,
        command="select database_name,last_backup_date from db",
        expected_columns=2,
    )
    for result in (db_rest, db_cli):
        out = evaluate_db_backup(result, now=now, max_age=DAY, server_timezone="Europe/Budapest")
        assert out.status is EvalStatus.SUCCESS
        assert out.details["last_backup_utc"] == "2026-12-25T18:43:10+00:00"

    ev_rest = parse_rest_response(
        200, (fixtures / "recorded_823_rest_events_completed.json").read_text(encoding="utf-8")
    )
    ev_cli = parse_cli_output(
        (fixtures / "recorded_823_cli_events_completed.txt").read_text(encoding="utf-8"),
        "",
        0,
        command="select domain_name,schedule_name,node_name,scheduled_start,status,result "
        "from events",
        expected_columns=6,
    )
    window = TimeWindow(
        datetime(2026, 12, 25, 18, 0, tzinfo=UTC), datetime(2026, 12, 25, 19, 0, tzinfo=UTC)
    )
    for result in (ev_rest, ev_cli):
        out = evaluate_event(
            result,
            domain_name="STANDARD",
            schedule_name="DAILY_INCR",
            expected_nodes=["NODE01", "NODE02"],
            window=window,
            deadline_reached=False,
            max_result=0,
            server_timezone="Europe/Budapest",
        )
        assert out.status is EvalStatus.SUCCESS
