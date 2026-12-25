# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import asyncio
import importlib
import json
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

pytest.importorskip("airflow.providers.common.compat.sdk", reason="Airflow is not installed")

from airflow.providers.common.compat.sdk import Connection  # noqa: E402

from storage_protect_airflow_provider import checks  # noqa: E402
from storage_protect_airflow_provider.exceptions import (  # noqa: E402
    StorageProtectAuthError,
    StorageProtectCommandError,
    StorageProtectConfigError,
    StorageProtectError,
    StorageProtectProtocolError,
    StorageProtectTimeoutError,
)
from storage_protect_airflow_provider.hooks import storage_protect as hook_module  # noqa: E402
from storage_protect_airflow_provider.hooks.transports.rest import (  # noqa: E402
    OperationsCenterRestTransport,
)
from storage_protect_airflow_provider.result import CommandResult  # noqa: E402
from storage_protect_airflow_provider.triggers import (  # noqa: E402
    StorageProtectSensorTrigger,
)
from storage_protect_airflow_provider.triggers import (  # noqa: E402
    storage_protect as trigger_module,
)
from storage_protect_airflow_provider.validation import validate_command  # noqa: E402

ZONE = "Europe/Budapest"
NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC).timestamp()

PROCESS = checks.ProcessCheck(
    process_id=28,
    start_time="2026-12-24T09:00:00+00:00",
    start_tolerance_seconds=300.0,
    grace_seconds=25.0,
    process_name=None,
    server_timezone=ZONE,
)
EVENT = checks.EventCheck(
    domain_name="DOM",
    schedule_name="DAILY",
    expected_nodes=["APP01", "APP02"],
    include_other_nodes=False,
    window_start="2026-12-23T23:00:00+00:00",
    window_end="2026-12-24T23:00:00+00:00",
    min_runs_per_node=1,
    max_result=4,
    server_timezone=ZONE,
)
DB_BACKUP = checks.DbBackupCheck(max_age_seconds=86400.0, server_timezone=ZONE)
VM = checks.VmFreshnessCheck(
    proxy_node="DC_01", vm_name="APP_01", max_age_seconds=86400.0, server_timezone=ZONE
)
ALL_CHECKS: list[checks.Check] = [PROCESS, EVENT, DB_BACKUP, VM]


class FakeServer:
    """Answers with one scripted response per query and simulates the clock."""

    def __init__(self) -> None:
        self.now = NOW
        self.responses: list[Any] = []
        self.queries: list[str] = []
        self.sleeps: list[float] = []

    async def aexecute(self, command: str, *, expected_columns: int | None = None) -> CommandResult:
        validate_command(command, transport="rest")
        self.queries.append(command)
        response = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        if isinstance(response, Exception):
            raise response
        assert all(len(row) == expected_columns for row in response)
        return CommandResult((), response)

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> FakeServer:
    fake = FakeServer()
    connection = Connection(
        conn_id="sp",
        conn_type="ibm_storage_protect",
        host="oc.example.test",
        login="reader",
        password="Synthetic#1",
        extra=json.dumps({"server_name": "SP_TEST_01"}),
    )

    async def get_async_connection(conn_id: str, hook: Any = None) -> Any:
        assert conn_id == "sp"
        return connection

    def forbidden(*args: Any, **kwargs: Any) -> None:
        pytest.fail("The synchronous get_connection() blocks the event loop.")

    class FakeDatetime(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return datetime.fromtimestamp(fake.now, tz)

    monkeypatch.setattr(hook_module, "get_async_connection", get_async_connection)
    monkeypatch.setattr(hook_module.StorageProtectHook, "get_connection", forbidden)
    monkeypatch.setattr(
        OperationsCenterRestTransport,
        "aexecute",
        lambda self, command, **kwargs: fake.aexecute(command, **kwargs),
    )
    monkeypatch.setattr(checks, "datetime", FakeDatetime)
    monkeypatch.setattr(checks.time, "time", lambda: fake.now)
    monkeypatch.setattr(trigger_module.asyncio, "sleep", fake.sleep)
    return fake


def _trigger(check: checks.Check, **kwargs: Any) -> StorageProtectSensorTrigger:
    options: dict[str, Any] = {
        "check": check.to_dict(),
        "storage_protect_conn_id": "sp",
        "poll_interval_seconds": 60.0,
        "deadline_ts": NOW + 3600,
        **kwargs,
    }
    return StorageProtectSensorTrigger(**options)


async def _run(trigger: StorageProtectSensorTrigger) -> dict[str, Any]:
    events = [event async for event in trigger.run()]
    assert len(events) == 1
    payload = events[0].payload
    assert json.loads(json.dumps(payload)) == payload
    return dict(payload)


def _closing(state: str = "SUCCESS", code: str = "ANR0985I", at: str = "11:00:00") -> list[Any]:
    middle = (
        "completed with completion state"
        if code == "ANR0985I"
        else "processed 5 items for a total of 1,024 bytes with a completion state of"
    )
    text = f"{code} Process 28 for BACKUP DB running in the BACKGROUND {middle} {state} at x."
    return [f"2026-12-24 {at}", code[4:7], "28", text]


def _row(node: str, status: str = "Completed", result: Any = "0", hour: int = 2) -> list[Any]:
    return ["DOM", "DAILY", node, f"2026-12-24 0{hour}:00:00", status, result]


RUNNING = [["28", "BACKUP DB", "2026-12-24 10:00:05"]]
BOTH = [_row("APP01"), _row("APP02")]
FULL = "\\FULL\\"
FRESH = "2026-12-24 01:00:00"
OLD = "2026-12-20 01:00:00"


@pytest.mark.parametrize("check", ALL_CHECKS, ids=lambda check: check.kind)
def test_serialize_round_trip(check: checks.Check) -> None:
    path, kwargs = _trigger(check).serialize()
    assert json.loads(json.dumps(kwargs)) == kwargs
    module, name = path.rsplit(".", 1)
    copy = getattr(importlib.import_module(module), name)(**json.loads(json.dumps(kwargs)))
    assert copy.serialize() == (path, kwargs)
    assert checks.check_from_dict(copy.check) == check


@pytest.mark.parametrize("data", [{}, {"kind": "other"}, {"kind": "db_backup", "x": 1}])
def test_invalid_check(data: dict[str, Any]) -> None:
    with pytest.raises(StorageProtectConfigError):
        checks.check_from_dict(data)


@pytest.mark.parametrize(
    ("check", "responses"),
    [
        (PROCESS, [RUNNING, [], [_closing()]]),
        (PROCESS, [RUNNING, [], [_closing(code="ANR0986I")]]),
        (EVENT, [[], [_row("APP01")], BOTH]),
        (DB_BACKUP, [[["TSMDB1", None]], [["TSMDB1", OLD]], [["TSMDB1", FRESH]]]),
        (
            VM,
            [
                [],
                [["DC_01", "\\VMFULL-APPX01", FULL, FRESH]],
                [["DC_01", "\\VMFULL-APP_01", FULL, FRESH]],
            ],
        ),
    ],
)
async def test_wait_then_success(
    server: FakeServer, check: checks.Check, responses: list[Any]
) -> None:
    server.responses = responses
    assert (await _run(_trigger(check)))["status"] == "success"
    assert len(server.queries) == 3
    # The sensor has just asked, so the trigger waits before its first query.
    assert server.sleeps[0] == 60


@pytest.mark.parametrize(
    ("check", "responses", "status"),
    [
        (PROCESS, [[], [_closing("FAILURE")]], "failure"),
        (EVENT, [[_row("APP01"), _row("APP02", "Failed", "12")]], "failure"),
        (EVENT, [[_row("APP01"), _row("APP02", result=None)]], "unknown"),
        (VM, [[["DC_01", "\\VMFULL-APP_01", FULL, None]]], "unknown"),
    ],
)
async def test_final_outcome(
    server: FakeServer, check: checks.Check, responses: list[Any], status: str
) -> None:
    server.responses = list(responses)
    event = await _run(_trigger(check))
    assert event["status"] == status
    assert len(server.queries) == len(responses)


async def test_process_grace_period(server: FakeServer) -> None:
    server.responses = [[], []]
    event = await _run(_trigger(PROCESS))
    assert event["status"] == "unknown"
    # PROCESSES once, then the log at 0, 10, 20 and once more after 25 seconds.
    assert server.sleeps == [60, 10, 10, 5]
    assert ["processes" in query for query in server.queries] == [True] + [False] * 4


async def test_process_message_arrives_in_the_grace_period(server: FakeServer) -> None:
    server.responses = [[], [], [], [_closing(code="ANR0986I")]]
    assert (await _run(_trigger(PROCESS)))["status"] == "success"


async def test_process_state_survives_a_restart(server: FakeServer) -> None:
    check = checks.ProcessCheck(**{**vars(PROCESS), "disappeared_ts": NOW - 20})
    server.responses = [[]]
    assert (await _run(_trigger(check)))["status"] == "unknown"
    assert server.sleeps == [5]
    assert all("actlog" in query for query in server.queries)


async def test_process_number_reused_after_a_restart(server: FakeServer) -> None:
    other = ["2026-12-24 10:50:00", "984", "28", "ANR0984I Process 28 for BACKUP DB started."]
    server.responses = [[], [other, _closing()]]
    assert (await _run(_trigger(PROCESS)))["status"] == "unknown"


@pytest.mark.parametrize(
    ("status", "expected"),
    [("Severed", "unknown"), ("Uncertain", "unknown"), ("New", "unknown"), ("Started", "timeout")],
)
async def test_event_at_the_deadline(server: FakeServer, status: str, expected: str) -> None:
    server.responses = [[_row("APP01"), _row("APP02", status, None)]]
    event = await _run(_trigger(EVENT, deadline_ts=NOW + 150))
    assert event["status"] == expected
    assert server.sleeps == [60, 60, 30]
    assert len(server.queries) == 2


async def test_first_response_of_the_sensor_decides_at_the_deadline(server: FakeServer) -> None:
    check = checks.check_from_dict(EVENT.to_dict())
    undecided = CommandResult((), [_row("APP01"), _row("APP02", "Severed", None)])
    assert checks.run_check(check, lambda sql, **kwargs: undecided).status.value == "wait"
    event = await _run(_trigger(check, deadline_ts=NOW + 30))
    assert event["status"] == "unknown"
    assert "Severed" in event["message"]
    assert server.queries == []


async def test_event_min_runs_per_node(server: FakeServer) -> None:
    check = checks.check_from_dict({**EVENT.to_dict(), "min_runs_per_node": 2})
    server.responses = [BOTH, [*BOTH, _row("APP01", hour=3), _row("APP02", hour=3)]]
    assert (await _run(_trigger(check)))["status"] == "success"
    assert len(server.queries) == 2


async def test_running_query_is_stopped_at_the_deadline(
    server: FakeServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def hang(self: Any, command: str, **kwargs: Any) -> CommandResult:
        await asyncio.Event().wait()
        raise AssertionError

    monkeypatch.setattr(OperationsCenterRestTransport, "aexecute", hang)
    event = await asyncio.wait_for(_run(_trigger(EVENT, deadline_ts=NOW + 0.2)), timeout=5)
    assert event["status"] == "timeout"


# --- errors

TRANSIENT = [
    StorageProtectTimeoutError("slow"),
    StorageProtectError("connection refused"),
    StorageProtectCommandError("HTTP 503", return_code=503),
    StorageProtectCommandError("severed", return_code=200, anr_codes=("ANR0480W",)),
]


@pytest.mark.parametrize("check", ALL_CHECKS, ids=lambda check: check.kind)
async def test_authentication_error_is_not_repeated(
    server: FakeServer, check: checks.Check
) -> None:
    server.responses = [StorageProtectAuthError("rejected passw=TopSecret")]
    event = await _run(_trigger(check))
    assert event["status"] == "auth_error"
    assert "TopSecret" not in event["message"]
    assert len(server.queries) == 1


async def test_http_401_is_requested_exactly_once(
    server: FakeServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(401)

    transport = OperationsCenterRestTransport(
        "https://oc.example.test:11090",
        username="reader",
        password="Synthetic#1",
        server_name="SP_TEST_01",
        client_transport=httpx.MockTransport(handler),
    )
    monkeypatch.undo()

    async def get_async_transport(self: Any) -> OperationsCenterRestTransport:
        return transport

    monkeypatch.setattr(hook_module.StorageProtectHook, "get_async_transport", get_async_transport)
    deadline = datetime.now(UTC) + timedelta(minutes=5)
    trigger = _trigger(DB_BACKUP, poll_interval_seconds=0.01, deadline_ts=deadline.timestamp())
    assert (await _run(trigger))["status"] == "auth_error"
    assert len(requests) == 1


@pytest.mark.parametrize("error", TRANSIENT, ids=repr)
async def test_recovery_after_transient_errors(server: FakeServer, error: Exception) -> None:
    server.responses = [error, error, [["TSMDB1", OLD]], error, [["TSMDB1", FRESH]]]
    assert (await _run(_trigger(DB_BACKUP)))["status"] == "success"
    # The backoff starts again after a successful query.
    assert server.sleeps == [60, 5, 10, 60, 5]


async def test_too_many_transient_errors(server: FakeServer) -> None:
    server.responses = [StorageProtectTimeoutError("slow")]
    event = await _run(_trigger(DB_BACKUP, max_transient_errors=3))
    assert (event["status"], event["error_type"]) == ("error", "StorageProtectTimeoutError")
    assert server.sleeps == [60, 5, 10, 20]
    assert len(server.queries) == 4


@pytest.mark.parametrize(
    "error",
    [
        StorageProtectConfigError("x"),
        StorageProtectProtocolError("x"),
        StorageProtectCommandError("HTTP 404", return_code=404),
        StorageProtectCommandError("bad SQL", return_code=500, anr_codes=("ANR2904E",)),
        KeyError("unexpected"),
    ],
    ids=repr,
)
async def test_permanent_errors_are_not_repeated(server: FakeServer, error: Exception) -> None:
    server.responses = [error]
    event = await _run(_trigger(DB_BACKUP))
    assert (event["status"], event["error_type"]) == ("error", type(error).__name__)
    assert len(server.queries) == 1


async def test_unusable_connection(server: FakeServer, monkeypatch: pytest.MonkeyPatch) -> None:
    async def get_async_connection(conn_id: str, hook: Any = None) -> Any:
        raise LookupError("no such connection")

    monkeypatch.setattr(hook_module, "get_async_connection", get_async_connection)
    event = await _run(_trigger(DB_BACKUP))
    assert (event["status"], event["error_type"]) == ("error", "LookupError")


def test_every_check_uses_read_only_sql_without_redirection() -> None:
    executed: list[str] = []

    def execute(command: str, *, expected_columns: int) -> CommandResult:
        validate_command(command, transport="dsmadmc")
        assert re.match(r"select \S+ from \w+", command)
        executed.append(command)
        rows = [["TSMDB1", None]] if command.endswith(" from db") else []
        return CommandResult((), rows)

    run: Callable[..., Any] = checks.run_check
    for check in ALL_CHECKS:
        run(checks.check_from_dict(check.to_dict()), execute)
    # Two queries for the process, one for every other check.
    assert len(executed) == 5
