# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import Mock
from zoneinfo import ZoneInfo

import httpx
import pytest

pytest.importorskip("airflow.providers.common.compat.sdk", reason="Airflow is not installed")

from airflow.providers.common.compat.sdk import (  # noqa: E402
    AirflowFailException,
    AirflowSensorTimeout,
    AirflowSkipException,
    TaskDeferred,
)

from storage_protect_airflow_provider import checks  # noqa: E402
from storage_protect_airflow_provider._compat import BaseSensorOperator  # noqa: E402
from storage_protect_airflow_provider.exceptions import (  # noqa: E402
    StorageProtectAuthError,
    StorageProtectCommandError,
    StorageProtectConfigError,
    StorageProtectError,
    StorageProtectProtocolError,
)
from storage_protect_airflow_provider.hooks.storage_protect import (  # noqa: E402
    StorageProtectHook,
)
from storage_protect_airflow_provider.hooks.transports.rest import (  # noqa: E402
    OperationsCenterRestTransport,
)
from storage_protect_airflow_provider.result import CommandResult  # noqa: E402
from storage_protect_airflow_provider.sensors import (  # noqa: E402
    StorageProtectBackupFreshnessSensor,
    StorageProtectDbBackupSensor,
    StorageProtectEventSensor,
    StorageProtectProcessSensor,
    _base,
)
from storage_protect_airflow_provider.triggers import StorageProtectSensorTrigger  # noqa: E402
from storage_protect_airflow_provider.validation import validate_command  # noqa: E402

ZONE = "Europe/Budapest"
CONTEXT = {
    "data_interval_start": datetime(2026, 12, 23, 23, 0, tzinfo=UTC),
    "data_interval_end": datetime(2026, 12, 24, 23, 0, tzinfo=UTC),
}
FULL = "\\FULL\\"


class FakeServer:
    """Answers queries by table and records them."""

    def __init__(self) -> None:
        self.tables: dict[str, Any] = {}
        self.queries: list[str] = []
        self.zone: str | None = ZONE

    def execute(self, command: str, *, expected_columns: int | None = None) -> CommandResult:
        # Every generated statement has to pass the filters of both transports.
        validate_command(command, transport="rest")
        validate_command(command, transport="dsmadmc")
        self.queries.append(command)
        match = re.fullmatch(r"select (\S+) from (\w+)(?: where .+)?", command)
        assert match is not None
        assert expected_columns == match.group(1).count(",") + 1
        rows = self.tables[match.group(2)]
        if isinstance(rows, Exception):
            raise rows
        if callable(rows):
            rows = rows()
        assert all(len(row) == expected_columns for row in rows)
        return CommandResult((), rows)


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> FakeServer:
    fake = FakeServer()
    monkeypatch.setattr(
        StorageProtectHook, "execute", lambda self, command, **kw: fake.execute(command, **kw)
    )
    monkeypatch.setattr(StorageProtectHook, "get_server_timezone", lambda self: fake.zone)
    return fake


def _process(**kwargs: Any) -> StorageProtectProcessSensor:
    options: dict[str, Any] = {
        "task_id": "process",
        "process_id": "28",
        "start_time": "2026-12-24T10:00:00",
        "grace_seconds": 0,
        **kwargs,
    }
    return StorageProtectProcessSensor(**options)


def _event(**kwargs: Any) -> StorageProtectEventSensor:
    options: dict[str, Any] = {
        "task_id": "event",
        "domain_name": "dom",
        "schedule_name": "daily",
        "node_names": ["APP01", "APP02"],
        **kwargs,
    }
    return StorageProtectEventSensor(**options)


def _db(**kwargs: Any) -> StorageProtectDbBackupSensor:
    return StorageProtectDbBackupSensor(task_id="db", **kwargs)


def _vm(**kwargs: Any) -> StorageProtectBackupFreshnessSensor:
    options: dict[str, Any] = {
        "task_id": "vm",
        "proxy_node": "dc_01",
        "vm_name": "App_01",
        **kwargs,
    }
    return StorageProtectBackupFreshnessSensor(**options)


ALL_SENSORS: list[Callable[..., BaseSensorOperator]] = [_process, _event, _db, _vm]


# --- all sensors


@pytest.mark.parametrize("make", ALL_SENSORS)
def test_authentication_error_is_not_retried(server: FakeServer, make: Any) -> None:
    error = StorageProtectAuthError("rejected")
    server.tables = dict.fromkeys(("processes", "events", "db", "backups"), error)
    with pytest.raises(AirflowFailException):
        make().poke(CONTEXT)
    assert len(server.queries) == 1


@pytest.mark.parametrize("make", ALL_SENSORS)
def test_other_errors_are_raised(server: FakeServer, make: Any) -> None:
    for error in (StorageProtectCommandError("x"), StorageProtectProtocolError("x")):
        server.tables = dict.fromkeys(("processes", "events", "db", "backups"), error)
        with pytest.raises(type(error)):
            make().poke(CONTEXT)


@pytest.mark.parametrize("make", ALL_SENSORS)
@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, text="<html>Sign in</html>"),
        httpx.Response(200, json={"status": "ok"}),
        httpx.Response(200, json=[]),
        httpx.Response(200, json=[[{"hdr": ["X"], "items": [{"X": 1}]}]]),
        httpx.Response(500, text="failure"),
    ],
)
def test_uninterpretable_response_is_never_a_success(
    monkeypatch: pytest.MonkeyPatch, make: Any, response: httpx.Response
) -> None:
    transport = OperationsCenterRestTransport(
        "https://oc.example.test:11090",
        username="reader",
        password="Synthetic#1",
        server_name="SP_TEST_01",
        client_transport=httpx.MockTransport(lambda request: response),
    )
    monkeypatch.setattr(StorageProtectHook, "get_transport", lambda self: transport)
    monkeypatch.setattr(StorageProtectHook, "get_server_timezone", lambda self: ZONE)
    with pytest.raises((StorageProtectProtocolError, StorageProtectCommandError)):
        make().poke(CONTEXT)


# --- deferrable mode


@pytest.fixture
def connection_transport(monkeypatch: pytest.MonkeyPatch) -> Callable[[str], None]:
    def use(name: str) -> None:
        monkeypatch.setattr(
            StorageProtectHook, "get_transport_name", lambda self: self.transport_override or name
        )

    return use


WAITING = {
    "processes": [["28", "BACKUP DB", "2026-12-24 10:00:05"]],
    "events": [],
    "db": [["TSMDB1", None]],
    "backups": [],
}


@pytest.mark.parametrize("make", ALL_SENSORS)
def test_waiting_sensor_is_deferred(
    server: FakeServer, connection_transport: Callable[[str], None], make: Any
) -> None:
    connection_transport("rest")
    server.tables = dict(WAITING)
    before = time.time()
    with pytest.raises(TaskDeferred) as exc_info:
        make(deferrable=True, timeout=1000, poke_interval=30).execute(CONTEXT)
    deferred = exc_info.value
    assert len(server.queries) == 1
    assert deferred.method_name == "execute_complete"
    assert isinstance(deferred.trigger, StorageProtectSensorTrigger)
    assert deferred.trigger.poll_interval_seconds == 30
    assert before + 1000 <= deferred.trigger.deadline_ts <= time.time() + 1000
    # Airflow's own limit must be later than the deadline of the trigger.
    assert deferred.timeout is not None
    assert 1000 < deferred.timeout.total_seconds() < 1200
    kwargs = deferred.trigger.serialize()[1]
    assert json.loads(json.dumps(kwargs)) == kwargs


def test_first_check_of_a_deferrable_sensor_can_decide(
    server: FakeServer, connection_transport: Callable[[str], None]
) -> None:
    connection_transport("rest")
    server.tables = {"events": [_row("APP01"), _row("APP02")]}
    assert _event(deferrable=True).execute(CONTEXT) is True
    server.tables = {"events": [_row("APP01"), _row("APP02", "Failed", "12")]}
    with pytest.raises(AirflowFailException):
        _event(deferrable=True).execute(CONTEXT)
    server.tables = {"events": StorageProtectAuthError("rejected")}
    with pytest.raises(AirflowFailException):
        _event(deferrable=True).execute(CONTEXT)


def test_first_check_of_a_deferrable_sensor_respects_soft_fail(
    server: FakeServer, connection_transport: Callable[[str], None]
) -> None:
    connection_transport("rest")
    server.tables = {"events": [_row("APP01"), _row("APP02", "Failed", "12")]}
    with pytest.raises(AirflowSkipException):
        _event(deferrable=True, soft_fail=True).execute(CONTEXT)


def test_deferrable_process_does_not_block_the_worker_in_the_grace_period(
    server: FakeServer, connection_transport: Callable[[str], None]
) -> None:
    connection_transport("rest")
    server.tables = {"processes": [], "actlog": []}
    with pytest.raises(TaskDeferred) as exc_info:
        _process(deferrable=True, grace_seconds=600).execute(CONTEXT)
    trigger = exc_info.value.trigger
    assert isinstance(trigger, StorageProtectSensorTrigger)
    assert trigger.check["disappeared_ts"] == pytest.approx(time.time(), abs=5)


@pytest.mark.parametrize("make", ALL_SENSORS)
def test_explicit_deferrable_needs_rest(
    server: FakeServer, connection_transport: Callable[[str], None], make: Any
) -> None:
    connection_transport("dsmadmc")
    sensor = make(deferrable=True)
    with pytest.raises(StorageProtectConfigError, match="rest"):
        sensor.execute(CONTEXT)
    assert server.queries == []


@pytest.mark.parametrize("make", ALL_SENSORS)
def test_default_deferrable_falls_back_with_dsmadmc(
    server: FakeServer,
    connection_transport: Callable[[str], None],
    monkeypatch: pytest.MonkeyPatch,
    make: Any,
) -> None:
    monkeypatch.setenv("AIRFLOW__OPERATORS__DEFAULT_DEFERRABLE", "True")
    connection_transport("dsmadmc")
    sensor = make()
    assert sensor.deferrable is True
    log = Mock()
    monkeypatch.setattr(type(sensor), "log", log)
    monkeypatch.setattr(BaseSensorOperator, "execute", lambda self, context: "synchronous")
    assert sensor.execute(CONTEXT) == "synchronous"
    assert "default_deferrable" in log.warning.call_args.args[0]
    assert make(deferrable=False).deferrable is False


@pytest.mark.parametrize(
    ("event", "error"),
    [
        ({"status": "failure", "message": "m"}, AirflowFailException),
        ({"status": "unknown", "message": "m"}, AirflowFailException),
        ({"status": "auth_error", "message": "m"}, AirflowFailException),
        ({"status": "timeout", "message": "m"}, AirflowSensorTimeout),
        (
            {"status": "error", "error_type": "StorageProtectProtocolError", "message": "m"},
            StorageProtectProtocolError,
        ),
        ({"status": "error", "error_type": "KeyError", "message": "m"}, StorageProtectError),
        ({"status": "wait"}, StorageProtectError),
        ({}, StorageProtectError),
        (None, StorageProtectError),
    ],
)
def test_execute_complete_failures(event: Any, error: type[Exception]) -> None:
    with pytest.raises(error):
        _db().execute_complete(CONTEXT, event)


def test_execute_complete_success() -> None:
    assert _db().execute_complete(CONTEXT, {"status": "success", "message": "m"}) is True


def test_associations_in_reschedule_and_deferrable_mode(
    server: FakeServer, connection_transport: Callable[[str], None]
) -> None:
    options: dict[str, Any] = {
        "node_names": None,
        "resolve_from_associations": True,
        "mode": "reschedule",
    }
    server.tables = {"associations": [["APP02"], ["APP01"]], "events": []}
    connection_transport("rest")
    with pytest.raises(StorageProtectConfigError, match="upstream"):
        _event(**options).poke(CONTEXT)
    assert server.queries == []
    with pytest.raises(TaskDeferred) as exc_info:
        _event(**options, deferrable=True).execute(CONTEXT)
    trigger = exc_info.value.trigger
    assert isinstance(trigger, StorageProtectSensorTrigger)
    assert trigger.check["expected_nodes"] == ["APP01", "APP02"]
    server.tables["associations"] = []
    with pytest.raises(StorageProtectConfigError):
        _event(**options, deferrable=True).execute(CONTEXT)


# --- process


def _closing(state: str = "SUCCESS", code: str = "ANR0985I") -> list[Any]:
    middle = (
        "completed with completion state"
        if code == "ANR0985I"
        else "processed 5 items for a total of 1,024 bytes with a completion state of"
    )
    text = f"{code} Process 28 for BACKUP DB running in the BACKGROUND {middle} {state} at 11:00."
    return ["2026-12-24 11:00:00", code[4:7], "28", text]


def test_process_running(server: FakeServer) -> None:
    server.tables = {"processes": [["28", "BACKUP DB", "2026-12-24 10:00:05"]]}
    assert _process().poke(CONTEXT) is False
    assert server.queries == [
        "select process_num,process,start_time from processes where process_num=28"
    ]


@pytest.mark.parametrize("code", ["ANR0985I", "ANR0986I"])
def test_process_completed(server: FakeServer, code: str) -> None:
    server.tables = {"processes": [], "actlog": [_closing(code=code)]}
    assert _process().poke(CONTEXT) is True
    assert server.queries[1] == (
        "select date_time,msgno,process,message from actlog "
        "where '2026-12-24 07:00:00'<=date_time and msgno in (984,985,986) and process=28"
    )


def test_process_failed(server: FakeServer) -> None:
    server.tables = {"processes": [], "actlog": [_closing("FAILURE", "ANR0986I")]}
    with pytest.raises(AirflowFailException, match="FAILURE"):
        _process().poke(CONTEXT)


def test_reused_process_number(server: FakeServer) -> None:
    server.tables = {
        "processes": [["28", "BACKUP DB", "2026-12-24 13:00:00"]],
        "actlog": [_closing()],
    }
    assert _process().poke(CONTEXT) is True


def test_grace_period_is_waited_within_one_poke(
    server: FakeServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = [1000.0]
    monkeypatch.setattr(checks.time, "time", lambda: clock[0])
    monkeypatch.setattr(
        _base.time, "sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds)
    )
    server.tables = {"processes": [], "actlog": []}
    with pytest.raises(AirflowFailException, match="without a closing message"):
        _process(grace_seconds=25).poke(CONTEXT)
    assert clock[0] == 1025.0
    # Read at 0, 10, 20 and once more after the grace period.
    assert len(server.queries) == 1 + 4

    server.tables["actlog"] = lambda: [_closing()] if clock[0] >= 1045.0 else []
    assert _process(grace_seconds=25).poke(CONTEXT) is True


@pytest.mark.parametrize(
    "options",
    [
        {"process_id": "28 or 1=1"},
        {"process_id": "-1"},
        {"process_id": "0"},
        {"process_id": True},
        {"process_id": "None"},
        {"process_id": "\u0662"},
        {"start_time": "None"},
        {"start_time": "yesterday"},
        {"process_name": ""},
        {"grace_seconds": -1},
        {"start_tolerance_seconds": 0},
    ],
)
def test_invalid_process_options(server: FakeServer, options: dict[str, Any]) -> None:
    with pytest.raises(StorageProtectConfigError):
        _process(**options).poke(CONTEXT)
    assert server.queries == []


def test_process_requires_the_server_timezone(server: FakeServer) -> None:
    server.zone = None
    with pytest.raises(StorageProtectConfigError, match="server_timezone"):
        _process(start_time=datetime(2026, 12, 24, 9, tzinfo=UTC)).poke(CONTEXT)


# --- event


def _row(
    node: str, status: str = "Completed", result: Any = "0", at: str = "2026-12-24 02:00:00"
) -> list[Any]:
    return ["DOM", "DAILY", node, at, status, result]


def test_events_completed_on_every_node(server: FakeServer) -> None:
    server.tables = {"events": [_row("APP01"), _row("APP02", result="4")]}
    sensor = _event()
    assert sensor.poke_interval == 300
    assert sensor.poke(CONTEXT) is True
    assert server.queries == [
        "select domain_name,schedule_name,node_name,scheduled_start,status,result from events "
        "where domain_name='DOM' and schedule_name='DAILY' "
        "and '2026-12-23 21:00:00'<=scheduled_start and scheduled_start<='2026-12-25 03:00:00'"
    ]


@pytest.mark.parametrize(
    ("rows", "options"),
    [
        ([], {}),
        ([_row("APP01")], {}),
        ([_row("APP01"), _row("APP02")], {"min_runs_per_node": 2}),
        ([_row("APP01"), _row("APP02", "Failed - no restart", None)], {}),
        ([_row("APP01"), _row("APP02", "Severed", None)], {}),
    ],
)
def test_events_still_waiting(server: FakeServer, rows: list[Any], options: dict[str, Any]) -> None:
    server.tables = {"events": rows}
    assert _event(**options).poke(CONTEXT) is False


@pytest.mark.parametrize(
    "row",
    [
        _row("APP02", "Failed", "12"),
        _row("APP02", "Missed", None),
        _row("APP02", result="12"),
        _row("APP02", result="-1"),
        _row("APP02", result=None),
    ],
)
def test_events_failed(server: FakeServer, row: list[Any]) -> None:
    server.tables = {"events": [_row("APP01"), row]}
    with pytest.raises(AirflowFailException):
        _event().poke(CONTEXT)


def test_nodes_from_associations_are_pinned_at_the_first_poke(server: FakeServer) -> None:
    server.tables = {"associations": [["APP01"], ["APP02"]], "events": [_row("APP01")]}
    sensor = _event(node_names=None, resolve_from_associations=True)
    assert sensor.poke(CONTEXT) is False
    server.tables["associations"] = [["APP01"]]
    assert sensor.poke(CONTEXT) is False
    assert server.queries[0] == (
        "select node_name from associations where domain_name='DOM' and schedule_name='DAILY'"
    )
    assert len(server.queries) == 3


def test_event_of_a_node_without_association_still_counts(server: FakeServer) -> None:
    server.tables = {
        "associations": [["APP01"]],
        "events": [_row("APP01"), _row("APP02", "Failed", "12")],
    }
    with pytest.raises(AirflowFailException):
        _event(node_names=None, resolve_from_associations=True).poke(CONTEXT)


@pytest.mark.parametrize(
    "options",
    [
        {"node_names": None},
        {"node_names": []},
        {"node_names": "APP01"},
        {"node_names": ["A'B"]},
        {"node_names": None, "resolve_from_associations": True},
        {"domain_name": "D'M"},
        {"schedule_name": ""},
        {"min_runs_per_node": 0},
        {"min_runs_per_node": float("nan")},
        {"max_result": "4"},
        {"window_start": "2026-12-25", "window_end": "2026-12-24"},
    ],
)
def test_invalid_event_options(server: FakeServer, options: dict[str, Any]) -> None:
    server.tables = {"associations": [], "events": [_row("APP01"), _row("APP02")]}
    with pytest.raises(StorageProtectConfigError):
        _event(**options).poke(CONTEXT)
    assert not any(" from events " in query for query in server.queries)


@pytest.mark.parametrize("context", [{}, {"data_interval_start": None, "data_interval_end": None}])
def test_event_window_is_required(server: FakeServer, context: dict[str, Any]) -> None:
    with pytest.raises(StorageProtectConfigError, match="window_start"):
        _event().poke(context)


def _run_until_timeout(monkeypatch: pytest.MonkeyPatch, sensor: BaseSensorOperator) -> None:
    """Replace the Airflow loop by one poke that is followed by the sensor timeout."""

    monkeypatch.setattr(StorageProtectHook, "get_transport_name", lambda self: "rest")

    def execute(self: Any, context: Any) -> None:
        assert self.poke(context) is False
        raise AirflowSensorTimeout("synthetic timeout")

    monkeypatch.setattr(BaseSensorOperator, "execute", execute)
    sensor.execute(CONTEXT)


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        ("Severed", AirflowFailException),
        ("Uncertain", AirflowFailException),
        ("Something new", AirflowFailException),
        ("Started", AirflowSensorTimeout),
    ],
)
def test_undecided_event_at_the_timeout(
    server: FakeServer, monkeypatch: pytest.MonkeyPatch, status: str, expected: type[Exception]
) -> None:
    server.tables = {"events": [_row("APP01"), _row("APP02", status, None)]}
    with pytest.raises(expected):
        _run_until_timeout(monkeypatch, _event())
    assert len(server.queries) == 1


# --- database backup and VM


def _local(age: timedelta) -> str:
    return (datetime.now(UTC) - age).astimezone(ZoneInfo(ZONE)).strftime("%Y-%m-%d %H:%M:%S")


def test_db_backup(server: FakeServer) -> None:
    server.tables = {"db": [["TSMDB1", _local(timedelta(hours=3))]]}
    assert _db().poke(CONTEXT) is True
    assert _db(max_age_hours=1.5).poke(CONTEXT) is False
    assert server.queries[0] == "select database_name,last_backup_date from db"
    for options in ({"backup_type": "incr"}, {"max_age_hours": 0}, {"max_age_hours": "x"}):
        with pytest.raises(StorageProtectConfigError):
            _db(**options).poke(CONTEXT)


def test_vm_freshness(server: FakeServer) -> None:
    fresh, old = _local(timedelta(hours=3)), _local(timedelta(hours=30))
    server.tables = {"backups": [["DC_01", "\\VMFULL-App_01", FULL, fresh]]}
    assert _vm().poke(CONTEXT) is True
    assert server.queries == [
        "select node_name,filespace_name,hl_name,backup_date from backups "
        "where node_name='DC_01' and hl_name='\\FULL\\' "
        "and upper(filespace_name) like '%VMFULL-APP_01'"
    ]
    server.tables = {
        "backups": [
            ["DC_01", "\\VMFULL-AppX01", FULL, fresh],
            ["DC_01", "\\VMFULL-App_01", FULL, old],
        ]
    }
    assert _vm().poke(CONTEXT) is False
    server.tables = {"backups": []}
    assert _vm().poke(CONTEXT) is False


@pytest.mark.parametrize("options", [{"proxy_node": ""}, {"vm_name": "a' or 1=1"}])
def test_invalid_vm_options(server: FakeServer, options: dict[str, Any]) -> None:
    with pytest.raises(StorageProtectConfigError):
        _vm(**options).poke(CONTEXT)
    assert server.queries == []


def test_final_failure_with_soft_fail_is_logged(
    server: FakeServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = Mock()
    monkeypatch.setattr(StorageProtectProcessSensor, "log", log)
    server.tables = {"processes": [], "actlog": [_closing("FAILURE")]}
    for soft_fail in (False, True):
        with pytest.raises(AirflowFailException):
            _process(soft_fail=soft_fail).poke(CONTEXT)
        assert log.warning.called is soft_fail
