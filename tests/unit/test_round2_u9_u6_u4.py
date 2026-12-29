# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Storage pool directories, archive log, administrative schedules and damaged data.

The message texts and cell shapes follow lab recordings of 8.1.27 and 8.2.3; all names,
numbers and times are invented.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterator, Mapping
from types import SimpleNamespace
from typing import Any

import pytest

import storage_protect_airflow_provider as provider
from storage_protect_airflow_provider.checks import (
    AdminEventCheck,
    Check,
    DamagedDataCheck,
    RecoveryLogUsageCheck,
    StgpoolDirectoryCheck,
    check_from_dict,
    run_check,
)
from storage_protect_airflow_provider.evaluators import (
    ARCHIVE_LOG_COLUMNS,
    CONTAINER_COLUMNS,
    STGPOOL_DIRECTORY_COLUMNS,
    EvalOutcome,
    EvalStatus,
    admin_command_mode,
    evaluate_damaged_data,
    evaluate_stgpool_directories,
)
from storage_protect_airflow_provider.exceptions import (
    StorageProtectConfigError,
    StorageProtectProtocolError,
)
from storage_protect_airflow_provider.result import CommandResult
from storage_protect_airflow_provider.validation import validate_command

Rows = list[list[Any]]


class FakeServer:
    """Answers by table name; a list of responses is consumed one per query."""

    def __init__(self, **tables: Any) -> None:
        self.tables = tables
        self.queries: list[str] = []

    def execute(self, sql: str, *, expected_columns: int | None = None) -> CommandResult:
        validate_command(sql, transport="dsmadmc")
        self.queries.append(sql)
        table = sql.split(" from ")[1].split()[0]
        answer = self.tables[table]
        if callable(answer):
            answer = answer(sql)
        elif answer and isinstance(answer[0], tuple):
            answer = answer[0][0] if len(answer) == 1 else answer.pop(0)[0]
        assert all(len(row) == expected_columns for row in answer)
        return CommandResult(columns=(), rows=[list(row) for row in answer])

    def run(self, check: Check) -> EvalOutcome:
        return run_check(check, self.execute)


# --------------------------------------------------------------------------- directories

DIR_A = ["DIRPOOL", "/sp/dir1", "READWRITE", 957, 973, "/sp/fs1"]
DIR_B = ["DIRPOOL", "/sp/dir2", "READWRITE", 957, 973, "/sp/fs2"]


def directories(*rows: list[Any], **limits: Any) -> EvalOutcome:
    return evaluate_stgpool_directories(
        CommandResult(columns=STGPOOL_DIRECTORY_COLUMNS, rows=list(rows)), **limits
    )


def changed(row: list[Any], **values: Any) -> list[Any]:
    return [values.get(c, v) for c, v in zip(STGPOOL_DIRECTORY_COLUMNS, row, strict=True)]


def test_directories_success_and_cli_text() -> None:
    assert directories(DIR_A, DIR_B).status is EvalStatus.SUCCESS
    as_text = [str(value) for value in DIR_A]
    assert directories(as_text).status is EvalStatus.SUCCESS


def test_free_space_of_a_shared_file_system_is_not_added() -> None:
    first = changed(DIR_A, FREE_SPACE_MB=600, FILE_SYSTEM="/sp/shared")
    second = changed(DIR_B, FREE_SPACE_MB=600, FILE_SYSTEM="/sp/shared")
    outcome = directories(first, second, min_free_mb=1000)
    assert outcome.status is EvalStatus.WAIT
    assert outcome.details["min_free_mb_observed"] == 600
    assert outcome.details["file_system_count"] == 1
    assert outcome.details["low_space_count"] == 2


def test_one_full_directory_waits() -> None:
    outcome = directories(DIR_A, changed(DIR_B, FREE_SPACE_MB=7))
    assert outcome.status is EvalStatus.WAIT
    assert outcome.details["sample_directories"] == ["DIRPOOL /sp/dir2: 7 MB free"]


@pytest.mark.parametrize("access", ["READONLY", "UNAVAILABLE", "DESTROYED"])
def test_one_unusable_directory_fails(access: str) -> None:
    outcome = directories(DIR_A, changed(DIR_B, ACCESS=access))
    assert outcome.status is EvalStatus.FAILURE
    assert outcome.details["sample_directories"] == [f"DIRPOOL /sp/dir2: {access}"]


def test_readonly_can_be_accepted_but_not_everywhere() -> None:
    read_only = changed(DIR_B, ACCESS="READONLY", FREE_SPACE_MB=0)
    assert directories(DIR_A, read_only, require_readwrite=False).status is EvalStatus.SUCCESS
    unavailable = changed(DIR_B, ACCESS="UNAVAILABLE")
    assert directories(DIR_A, unavailable, require_readwrite=False).status is EvalStatus.FAILURE
    alone = directories(read_only, require_readwrite=False)
    assert alone.status is EvalStatus.FAILURE
    assert "No writable directory in DIRPOOL" in alone.reason


@pytest.mark.parametrize("total", [0, "0", -1])
def test_unmounted_file_system_fails(total: Any) -> None:
    # Recorded: ACCESS stays READWRITE and both sizes become 0.
    outcome = directories(DIR_A, changed(DIR_B, FREE_SPACE_MB=0, TOTAL_SPACE_MB=total))
    assert outcome.status is EvalStatus.FAILURE


@pytest.mark.parametrize(
    "values",
    [
        {"TOTAL_SPACE_MB": None},
        {"FREE_SPACE_MB": None},
        {"FREE_SPACE_MB": 2000},
        {"ACCESS": None},
        {"ACCESS": "SOMETHING NEW"},
    ],
)
def test_unclear_directory_is_unknown(values: dict[str, Any]) -> None:
    assert directories(DIR_A, changed(DIR_B, **values)).status is EvalStatus.UNKNOWN


def test_directory_check_confirms_pool_and_directories() -> None:
    server = FakeServer(stgpools=[([],), ([["DIRPOOL", "DIRECTORY"]],)], stgpool_dirs=[DIR_A])
    assert server.run(StgpoolDirectoryCheck(stgpool_name="dirpool")).status is EvalStatus.SUCCESS
    assert len(server.queries) == 3

    missing = FakeServer(stgpools=[], stgpool_dirs=[])
    outcome = missing.run(StgpoolDirectoryCheck(stgpool_name="NOPOOL"))
    assert outcome.status is EvalStatus.FAILURE
    assert "does not exist" in outcome.reason
    assert len(missing.queries) == 2

    no_directory = FakeServer(stgpools=[["FILEPOOL", "DEVCLASS"]], stgpool_dirs=[])
    outcome = no_directory.run(StgpoolDirectoryCheck(stgpool_name="FILEPOOL"))
    assert outcome.status is EvalStatus.UNKNOWN

    pools = [["DIRPOOL", "DIRECTORY"], ["OTHER", "DIRECTORY"], ["FILEPOOL", "DEVCLASS"]]
    both = FakeServer(stgpools=pools, stgpool_dirs=[DIR_A, changed(DIR_B, STGPOOL_NAME="OTHER")])
    outcome = both.run(StgpoolDirectoryCheck())
    assert outcome.status is EvalStatus.SUCCESS
    assert outcome.details["directory_count"] == 2
    one = FakeServer(stgpools=pools, stgpool_dirs=[DIR_A])
    outcome = one.run(StgpoolDirectoryCheck())
    assert outcome.status is EvalStatus.UNKNOWN
    assert "OTHER" in outcome.reason


# --------------------------------------------------------------------------- archive log

ACTIVE = ["/sp/actlog", 8192, 100, 8092]
ARCHIVE = ["/sp/archlog", 100220.93, 7940.77, 92280.16]
ARCHIVE_PROBE = [["LOG", name] for name in ARCHIVE_LOG_COLUMNS]


def log_server(archive: list[Any], probe: Rows = ARCHIVE_PROBE) -> FakeServer:
    return FakeServer(
        log=lambda sql: [archive] if "arch_log_dir" in sql else [ACTIVE], columns=probe
    )


def test_archive_log_is_off_by_default() -> None:
    server = log_server(["/sp/archlog", 0, 0, 0])
    outcome = server.run(RecoveryLogUsageCheck())
    assert outcome.status is EvalStatus.SUCCESS
    assert len(server.queries) == 1
    assert "archive_log" not in outcome.details


def test_archive_log_check() -> None:
    check = RecoveryLogUsageCheck(check_archive_log=True)
    ok = log_server(ARCHIVE).run(check)
    assert ok.status is EvalStatus.SUCCESS
    assert ok.details["archive_log"]["free_mb"] == 92280.16
    assert "/sp/archlog" not in str(ok)

    full = log_server(["/sp/archlog", "1000", "900", "100"]).run(check)
    assert full.status is EvalStatus.WAIT
    assert "archive" in full.reason

    strict = RecoveryLogUsageCheck(check_archive_log=True, archive_min_free_mb=100000)
    assert log_server(ARCHIVE).run(strict).status is EvalStatus.WAIT
    assert log_server(["/sp/archlog", 0, 0, 0]).run(check).status is EvalStatus.UNKNOWN
    assert log_server(ARCHIVE, probe=[]).run(check).status is EvalStatus.UNKNOWN


def test_archive_limits_without_the_check_are_an_error() -> None:
    with pytest.raises(StorageProtectConfigError, match="check_archive_log"):
        log_server(ARCHIVE).run(RecoveryLogUsageCheck(archive_min_free_mb=1))


def test_default_recovery_log_check_keeps_the_old_wire_format() -> None:
    assert RecoveryLogUsageCheck().to_dict() == {
        "schema_version": 1,
        "kind": "recovery_log_usage",
        "max_pct_utilized": 80.0,
        "min_free_mb": None,
    }


# --------------------------------------------------------------------------- admin schedules

DAY = "2026-12-28 "
SCHEDULE = "DBSNAP"


def event(
    status: str = "Completed",
    result: Any = 0,
    *,
    start: str = "21:04",
    completed: str | None = "21:04:28",
    domain: str | None = None,
) -> list[Any]:
    return [
        SCHEDULE,
        domain,
        None if domain is None else "NODE01",
        f"{DAY}{start}:00.000000",
        f"{DAY}{start}:27.000000",
        None if completed is None else f"{DAY}{completed}.000000",
        status,
        result,
    ]


def log_row(at: str, msgno: int, process: int | None, text: str) -> list[Any]:
    return [f"{DAY}{at}.000000", msgno, process, text]


def started(process: int = 6, session: int = 2719, at: str = "21:04:28") -> Rows:
    """Messages of a WAIT=NO schedule as the server writes them."""
    return [
        log_row(
            "21:04:27",
            2750,
            None,
            f"ANR2750I Starting scheduled command {SCHEDULE} ( backup db devclass=DBDEV "
            f"type=dbsnapshot wait=no ). (SESSION: {session})",
        ),
        log_row(
            at,
            2753,
            None,
            f"ANR2753I ({SCHEDULE}):ANR2287I Snapshot database backup started as process "
            f"{process}.  (SESSION: {session})",
        ),
        log_row(
            at,
            984,
            process,
            f"ANR0984I Process {process} for Database Backup started in the BACKGROUND at "
            f"{at}. (SESSION: {session}, PROCESS: {process})",
        ),
    ]


def finished(state: str, process: int = 6, session: int = 2719, at: str = "21:04:55") -> Rows:
    return [
        log_row(
            at,
            985,
            process,
            f"ANR0985I Process {process} for Database Backup running in the BACKGROUND "
            f"completed with completion state {state} at {at}. "
            f"(SESSION: {session}, PROCESS: {process})",
        )
    ]


def admin_check(**values: Any) -> AdminEventCheck:
    options: dict[str, Any] = {
        "schedule_name": SCHEDULE,
        "window_start": "2026-12-28T21:00:00+00:00",
        "window_end": "2026-12-28T22:00:00+00:00",
        "min_runs": 1,
        "accept_started": False,
        "grace_seconds": 0.0,
        "server_timezone": "UTC",
    }
    return AdminEventCheck(**{**options, **values})


def admin_server(
    command: str,
    events: Rows,
    actlog: Rows | None = None,
    processes: Rows | None = None,
    changed_at: str | None = "2026-12-01 08:00:00.000000",
) -> FakeServer:
    def select_log(sql: str) -> Rows:
        wanted = (984, 985, 986) if "985" in sql else (984, 2750, 2753)
        return [row for row in actlog or [] if row[1] in wanted]

    return FakeServer(
        admin_schedules=[[SCHEDULE, changed_at, command]],
        events=events,
        actlog=select_log,
        processes=processes or [],
    )


WAIT_YES = "backup db devclass=DBDEV type=dbsnapshot wait=yes"
WAIT_NO = "backup db devclass=DBDEV type=dbsnapshot wait=no"


@pytest.mark.parametrize(
    ("command", "mode"),
    [
        (WAIT_YES, "wait"),
        ("BACKUP DB DEVCLASS=X WAIT=YES", "wait"),
        ("expire inventory w=yes", "wait"),
        ("expire inventory Wait = Yes", "wait"),
        (WAIT_NO, "background"),
        ("expire inventory", "background"),
        ("backup db wait=yes wait=no", "background"),
        ("backup db wait=yesterday", "background"),
        ("move data /vol/WAIT=YES", "background"),
        ("update devclass X mountwait=yes", "background"),
        ('define x desc="wait=yes"', "background"),
        ("define x desc='please wait=yes'", "background"),
        ("run nightly", "script"),
        ("RUN nightly wait=yes", "script"),
        ("ru nightly", "script"),
        ("runaway wait=no", "background"),
        ("srv1: backup db wait=yes", "routed"),
        ("(srv1,srv2) backup db wait=yes", "routed"),
    ],
)
def test_admin_command_mode(command: str, mode: str) -> None:
    assert admin_command_mode(command) == mode


def test_wait_yes_success_and_failure() -> None:
    good = admin_server(WAIT_YES, [event()])
    assert good.run(admin_check()).status is EvalStatus.SUCCESS
    assert not any("actlog" in sql for sql in good.queries)
    bad = admin_server(WAIT_YES, [event("Failed", 4, completed=None)])
    assert bad.run(admin_check()).status is EvalStatus.FAILURE


@pytest.mark.parametrize(
    ("status", "result", "expected"),
    [
        ("Started", None, EvalStatus.WAIT),
        ("In Progress", None, EvalStatus.WAIT),
        ("Future", None, EvalStatus.WAIT),
        ("Missed", None, EvalStatus.FAILURE),
        ("Completed", 4, EvalStatus.FAILURE),
        ("Completed", None, EvalStatus.UNKNOWN),
    ],
)
def test_event_states(status: str, result: Any, expected: EvalStatus) -> None:
    server = admin_server(WAIT_YES, [event(status, result, completed=None)])
    assert server.run(admin_check()).status is expected


def test_uncertain_event_is_unknown_only_at_the_deadline() -> None:
    check = admin_check()
    server = admin_server(WAIT_YES, [event("Uncertain", None, completed=None)])
    assert server.run(check).status is EvalStatus.WAIT
    late = check.at_deadline()
    assert late is not None and late.status is EvalStatus.UNKNOWN


@pytest.mark.parametrize(
    ("state", "expected"), [("SUCCESS", EvalStatus.SUCCESS), ("FAILURE", EvalStatus.FAILURE)]
)
def test_wait_no_follows_the_process(state: str, expected: EvalStatus) -> None:
    server = admin_server(WAIT_NO, [event()], started() + finished(state))
    outcome = server.run(admin_check())
    assert outcome.status is expected
    assert "Process 6 completed with state" in str(outcome.details)


def test_wait_no_waits_for_the_running_process() -> None:
    running = [[6, "Database Backup", f"{DAY}21:04:28.000000"]]
    server = admin_server(WAIT_NO, [event()], started(), running)
    assert server.run(admin_check()).status is EvalStatus.WAIT


def test_wait_no_grace_period_for_the_closing_message() -> None:
    check = admin_check(grace_seconds=60.0)
    server = admin_server(WAIT_NO, [event()], started())
    assert server.run(check).status is EvalStatus.WAIT
    delay = check.short_delay()
    assert delay is not None and 0 < delay <= 10
    # The state survives the way to the trigger, and the grace period is not restarted.
    restored = check_from_dict(check.to_dict())
    assert restored == check
    assert isinstance(restored, AdminEventCheck)
    restored.missing_since = {key: time.time() - 61 for key in restored.missing_since}
    assert server.run(restored).status is EvalStatus.UNKNOWN


def without(rows: Rows, msgno: int) -> Rows:
    return [row for row in rows if row[1] != msgno]


@pytest.mark.parametrize(
    "actlog",
    [
        pytest.param([], id="no messages"),
        pytest.param(without(started(), 2750) + finished("SUCCESS"), id="no command message"),
        pytest.param(without(started(), 984) + finished("SUCCESS"), id="no process"),
        pytest.param(
            [*started(), log_row("21:04:28", 2753, None, started(9)[1][3]), *finished("SUCCESS")],
            id="an announced process is missing",
        ),
        pytest.param(
            started()[:2] + started(session=99)[2:] + finished("SUCCESS"), id="other session"
        ),
        pytest.param(
            [*started(), *started(7, session=2720), *finished("SUCCESS")], id="two sessions"
        ),
        pytest.param(
            started()[:2] + started(at="21:20:00")[2:] + finished("SUCCESS"), id="other time"
        ),
    ],
)
def test_unproven_link_is_unknown(actlog: Rows) -> None:
    outcome = admin_server(WAIT_NO, [event()], actlog).run(admin_check())
    assert outcome.status is EvalStatus.UNKNOWN


def test_link_messages_can_arrive_late() -> None:
    check = admin_check(grace_seconds=60.0)
    assert admin_server(WAIT_NO, [event()], []).run(check).status is EvalStatus.WAIT
    assert check.short_delay() is not None
    server = admin_server(WAIT_NO, [event()], started() + finished("SUCCESS"))
    assert server.run(check).status is EvalStatus.SUCCESS
    assert check.short_delay() is None


def test_every_process_of_the_command_must_succeed() -> None:
    both = started() + started(7)[2:]
    good = both + finished("SUCCESS") + finished("SUCCESS", 7)
    assert admin_server(WAIT_NO, [event()], good).run(admin_check()).status is EvalStatus.SUCCESS
    bad = both + finished("SUCCESS") + finished("FAILURE", 7)
    assert admin_server(WAIT_NO, [event()], bad).run(admin_check()).status is EvalStatus.FAILURE


@pytest.mark.parametrize("command", ["run nightly", "RUN nightly wait=yes", "srv1: q pr wait=yes"])
def test_script_and_routed_command_are_unknown(command: str) -> None:
    server = admin_server(command, [event()])
    assert server.run(admin_check()).status is EvalStatus.UNKNOWN
    accepted = server.run(admin_check(accept_started=True))
    assert accepted.status is EvalStatus.SUCCESS
    assert "the result was not checked" in accepted.reason


def test_accept_started() -> None:
    server = admin_server(WAIT_NO, [event()])
    outcome = server.run(admin_check(accept_started=True))
    assert outcome.status is EvalStatus.SUCCESS
    assert not any("actlog" in sql for sql in server.queries)
    failed = admin_server(WAIT_NO, [event("Failed", 3, completed=None)])
    assert failed.run(admin_check(accept_started=True)).status is EvalStatus.FAILURE


@pytest.mark.parametrize("changed_at", [f"{DAY}21:30:00.000000", None])
def test_wait_yes_is_not_proven_for_runs_before_a_change(changed_at: str | None) -> None:
    server = admin_server(WAIT_YES, [event()], changed_at=changed_at)
    outcome = server.run(admin_check())
    assert outcome.status is EvalStatus.UNKNOWN
    assert "not proven" in str(outcome.details)
    assert server.run(admin_check(accept_started=True)).status is EvalStatus.SUCCESS


def test_two_runs_with_the_same_scheduled_start() -> None:
    second = event(completed="21:06:28")
    second[4] = f"{DAY}21:06:27.000000"
    later = [
        [row[0].replace("21:04", "21:06"), *row[1:]] for row in started(7, 2800, at="21:04:28")
    ]
    log = started() + later + finished("FAILURE") + finished("SUCCESS", 7, at="21:07:00")
    outcome = admin_server(WAIT_NO, [event(), second], log).run(admin_check())
    assert outcome.status is EvalStatus.FAILURE


def test_unreadable_process_number() -> None:
    broken = log_row("21:04:28", 984, None, "ANR0984I ??? (SESSION: 99)")
    log = [*started(), broken, *finished("SUCCESS")]
    assert admin_server(WAIT_NO, [event()], log).run(admin_check()).status is EvalStatus.SUCCESS
    broken[3] = "ANR0984I ??? (SESSION: 2719)"
    assert admin_server(WAIT_NO, [event()], log).run(admin_check()).status is EvalStatus.UNKNOWN


def test_missing_end_time_gets_the_grace_period() -> None:
    server = admin_server(WAIT_NO, [event(completed=None)], started() + finished("SUCCESS"))
    assert server.run(admin_check(grace_seconds=60.0)).status is EvalStatus.WAIT
    assert server.run(admin_check()).status is EvalStatus.UNKNOWN


def test_schedule_and_runs() -> None:
    missing = FakeServer(admin_schedules=[], events=[])
    outcome = missing.run(admin_check())
    assert outcome.status is EvalStatus.FAILURE
    assert len(missing.queries) == 2

    # No run yet, and a client schedule with the same name.
    for events in ([], [event(domain="STANDARD")]):
        assert admin_server(WAIT_YES, events).run(admin_check()).status is EvalStatus.WAIT
    one = admin_server(WAIT_YES, [event(), event(start="20:04", completed="20:05:00")])
    outcome = one.run(admin_check(min_runs=2))
    assert outcome.status is EvalStatus.WAIT
    assert outcome.details["missing_runs"] == 1
    two = admin_server(WAIT_YES, [event(), event("Failed", 4, start="21:34", completed=None)])
    assert two.run(admin_check()).status is EvalStatus.FAILURE


def test_repeated_hour_is_unknown() -> None:
    row = event()
    row[3] = "2026-10-25 02:30:00.000000"
    check = admin_check(
        window_start="2026-10-25T01:00:00+00:00",
        window_end="2026-10-25T02:00:00+00:00",
        server_timezone="Europe/Budapest",
    )
    assert admin_server(WAIT_YES, [row]).run(check).status is EvalStatus.UNKNOWN


def test_command_text_is_not_published() -> None:
    server = admin_server("update admin X Secret#Pw wait=yes", [event()])
    assert "Secret#Pw" not in str(server.run(admin_check()))


@pytest.mark.parametrize("values", [{"min_runs": 0}, {"min_runs": True}, {"accept_started": "no"}])
def test_invalid_admin_options(values: dict[str, Any]) -> None:
    with pytest.raises(StorageProtectConfigError):
        admin_server(WAIT_YES, [event()]).run(admin_check(**values))


# --------------------------------------------------------------------------- damaged data


def container(state: Any = "AVAILABLE", audited: Any = None, number: int = 1) -> list[Any]:
    return [f"/sp/dir1/00/{number:016x}.dcf", state, audited]


def damaged(count: Any, *rows: list[Any]) -> EvalOutcome:
    return evaluate_damaged_data(
        CommandResult(columns=("CNT",), rows=[[count]]),
        CommandResult(columns=CONTAINER_COLUMNS, rows=list(rows)),
        stgpool_name="DIRPOOL",
        server_timezone="UTC",
    )


@pytest.mark.parametrize("count", [0, "0"])
def test_no_known_damage(count: Any) -> None:
    outcome = damaged(count, container(), container("AVAILABLE", number=2))
    assert outcome.status is EvalStatus.SUCCESS
    assert outcome.reason.startswith("No known damage")
    assert "intact" not in outcome.reason


def test_damaged_files_and_unavailable_containers_are_reported_apart() -> None:
    files = damaged(1, container())
    assert files.status is EvalStatus.FAILURE
    assert files.details["damaged_files_count"] == 1
    assert files.details["damaged_files_scope"] == "server"
    assert files.details["unavailable_containers"] == 0

    lost = damaged(0, container(), container("UNAVAILABLE", number=2))
    assert lost.status is EvalStatus.FAILURE
    assert lost.details["damaged_files_count"] == 0
    assert lost.details["sample_unavailable_containers"] == [container(number=2)[0]]


@pytest.mark.parametrize("state", ["PENDING", "READONLY", "READ ONLY", "Read-Only"])
def test_pending_and_read_only_containers_do_not_fail(state: str) -> None:
    outcome = damaged(0, container(), container(state))
    assert outcome.status is EvalStatus.SUCCESS
    assert outcome.details["pending_containers"] + outcome.details["read_only_containers"] == 1


@pytest.mark.parametrize("state", ["SOMETHING NEW", None, ""])
def test_unknown_container_state(state: Any) -> None:
    assert damaged(0, container(), container(state)).status is EvalStatus.UNKNOWN
    # Proven damage is still reported as damage.
    assert damaged(1, container(state)).status is EvalStatus.FAILURE


def test_oldest_audit_date_from_both_transports() -> None:
    outcome = damaged(
        0,
        container(),
        container(audited="2026-12-28 22:45:32.000000"),
        container(audited={"type": 0, "secs": 1767225600, "tzo": 3600}),
    )
    assert outcome.details["oldest_last_audit_utc"] == "2026-01-01T00:00:00+00:00"
    assert outcome.details["never_audited_containers"] == 1


@pytest.mark.parametrize("count", [None, "", -1, "many"])
def test_invalid_damage_count(count: Any) -> None:
    with pytest.raises(StorageProtectProtocolError):
        damaged(count, container())


def test_damaged_data_check() -> None:
    server = FakeServer(
        stgpools=[([],), ([["DIRPOOL", "DIRECTORY"]],)],
        damaged_files=[[0]],
        containers=[([],), ([container("UNAVAILABLE")],)],
    )
    outcome = server.run(DamagedDataCheck(stgpool_name="dirpool"))
    assert outcome.status is EvalStatus.FAILURE
    assert len(server.queries) == 5

    empty = FakeServer(stgpools=[["CLOUDPOOL", "CLOUD"]], damaged_files=[[0]], containers=[])
    assert empty.run(DamagedDataCheck(stgpool_name="CLOUDPOOL")).status is EvalStatus.SUCCESS


@pytest.mark.parametrize(
    ("pools", "expected"),
    [
        ([], EvalStatus.FAILURE),
        ([["DIRPOOL", "DEVCLASS"]], EvalStatus.UNKNOWN),
        ([["DIRPOOL", None]], EvalStatus.UNKNOWN),
    ],
)
def test_damaged_data_needs_a_container_pool(pools: Rows, expected: EvalStatus) -> None:
    server = FakeServer(stgpools=pools)
    assert server.run(DamagedDataCheck(stgpool_name="DIRPOOL")).status is expected


# --------------------------------------------------------------------------- integration

NEW_CHECKS: list[Check] = [
    StgpoolDirectoryCheck(stgpool_name="DIRPOOL", min_free_mb=10.0, require_readwrite=False),
    DamagedDataCheck(stgpool_name="DIRPOOL", server_timezone="UTC"),
    admin_check(min_runs=2),
    RecoveryLogUsageCheck(check_archive_log=True, archive_min_free_mb=5.0),
]


@pytest.mark.parametrize("check", NEW_CHECKS, ids=lambda check: check.kind)
def test_roundtrip(check: Check) -> None:
    payload = check.to_dict()
    assert payload["schema_version"] == 1
    assert check_from_dict(payload) == check


def test_longest_names_fit_the_client_limit() -> None:
    name = "S" * 30
    server = admin_server(WAIT_NO, [])
    server.tables["admin_schedules"] = [[name, None, WAIT_NO]]
    server.tables["events"] = [[name, *event()[1:]]]
    server.run(admin_check(schedule_name=name))  # FakeServer validates every command.
    assert any("actlog" in sql for sql in server.queries)


class LazyEvents(Mapping[Any, Any]):
    """Creates an entry on first access, like Airflow does."""

    def __init__(self) -> None:
        self.items_: dict[Any, Any] = {}

    def __getitem__(self, key: Any) -> Any:
        return self.items_.setdefault(key, SimpleNamespace(extra={}))

    def __iter__(self) -> Iterator[Any]:
        return iter(self.items_)

    def __len__(self) -> int:
        return len(self.items_)


NEW_SENSORS = (
    "StorageProtectStgpoolDirectorySensor",
    "StorageProtectAdminEventSensor",
    "StorageProtectDamagedDataSensor",
)


def test_provider_info_lists_the_new_modules() -> None:
    modules = provider.get_provider_info()["sensors"][0]["python-modules"]
    for name in ("stgpool_directory", "admin_event", "damaged_data"):
        assert f"storage_protect_airflow_provider.sensors.{name}" in modules
    assert set(NEW_SENSORS) <= set(provider.__all__)


def test_sensors(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("airflow", reason="Airflow is not installed")
    from storage_protect_airflow_provider import sensors
    from storage_protect_airflow_provider._compat import AirflowFailException
    from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook

    connection = SimpleNamespace(
        host="oc.example.test",
        port=11090,
        schema="SP_TEST_01",
        login="reader",
        password="Synthetic#1",
        extra_dejson={"transport": "rest", "server_timezone": "UTC"},
    )
    monkeypatch.setattr(StorageProtectHook, "get_connection", lambda self, conn_id: connection)

    def use(server: FakeServer) -> None:
        execute: Callable[..., CommandResult] = server.execute
        monkeypatch.setattr(
            StorageProtectHook, "execute", lambda self, sql, **kwargs: execute(sql, **kwargs)
        )

    pool = {"stgpools": [["DIRPOOL", "DIRECTORY"]]}
    window = {
        "window_start": "2026-12-28T21:00:00+00:00",
        "window_end": "2026-12-28T22:00:00+00:00",
    }
    cases = [
        (
            provider.StorageProtectStgpoolDirectorySensor(task_id="a", stgpool_name="DIRPOOL"),
            FakeServer(**pool, stgpool_dirs=[DIR_A]),
            FakeServer(**pool, stgpool_dirs=[changed(DIR_A, ACCESS="UNAVAILABLE")]),
            "stgpool_directory",
        ),
        (
            provider.StorageProtectDamagedDataSensor(task_id="b", stgpool_name="DIRPOOL"),
            FakeServer(**pool, damaged_files=[[0]], containers=[container()]),
            FakeServer(**pool, damaged_files=[[2]], containers=[container()]),
            "damaged_data",
        ),
        (
            provider.StorageProtectAdminEventSensor(
                task_id="c", schedule_name=SCHEDULE, grace_seconds=0, **window
            ),
            admin_server(WAIT_NO, [event()], started() + finished("SUCCESS")),
            admin_server(WAIT_NO, [event()], started() + finished("FAILURE")),
            "admin_event",
        ),
        (
            provider.StorageProtectRecoveryLogUsageSensor(task_id="d", check_archive_log=True),
            log_server(ARCHIVE),
            log_server(["/sp/archlog", 0, 0, 0]),
            "recovery_log_usage",
        ),
    ]
    for sensor, good, bad, kind in cases:
        outlet = f"x-storage-protect://sp01/{kind}"
        sensor.outlets = [outlet]
        events = LazyEvents()
        use(good)
        assert sensor.poke({"outlet_events": events}) is True
        assert events[outlet].extra["check"] == kind
        use(bad)
        with pytest.raises(AirflowFailException):
            sensor.poke({})
    for name in NEW_SENSORS:
        assert name in sensors.__all__
        assert "transport" in getattr(sensors, name).template_fields
