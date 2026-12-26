# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""What each sensor asks the server and how it decides, without Airflow or network code.

A check yields its queries and receives the responses, so the synchronous sensors and the
async trigger run exactly the same logic. All constructor arguments are JSON values, because
Airflow stores the arguments of a trigger in its database.
"""

from __future__ import annotations

import dataclasses
import time
from collections.abc import Awaitable, Callable, Generator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar

from storage_protect_airflow_provider.evaluators import (
    ACTLOG_COLUMNS,
    DB_BACKUP_COLUMNS,
    EVENT_COLUMNS,
    PROCESS_COLUMNS,
    PROCESS_COMPLETION_MSGNOS,
    PROCESS_START_MSGNO,
    VM_BACKUP_COLUMNS,
    VM_FILESPACE_PREFIX,
    VM_RESTORE_POINT_HL_NAME,
    EvalOutcome,
    EvalStatus,
    evaluate_db_backup,
    evaluate_event,
    evaluate_process,
    evaluate_vm_freshness,
    is_process_running,
)
from storage_protect_airflow_provider.exceptions import StorageProtectConfigError
from storage_protect_airflow_provider.result import CommandResult
from storage_protect_airflow_provider.sql import build_select, time_lower_bound, time_upper_bound
from storage_protect_airflow_provider.time_window import TimeWindow

# SQL text and number of selected columns.
Query = tuple[str, int]
Steps = Generator[Query, CommandResult, EvalOutcome]

_GRACE_POLL_SECONDS = 10.0
CHECK_SCHEMA_VERSION = 1


@dataclass
class Check:
    """Base class; subclasses set ``kind`` and implement ``steps``."""

    kind: ClassVar[str]

    def steps(self) -> Steps:
        """Yield queries, receive their results and return the outcome."""
        raise NotImplementedError

    def short_delay(self) -> float | None:
        """Return the seconds to the next evaluation if it must not wait for a full poll."""
        return None

    def at_deadline(self) -> EvalOutcome | None:
        """Return the final outcome at the time limit, or None if nothing was decided."""
        return None

    def to_dict(self) -> dict[str, Any]:
        """Return the versioned JSON representation, including state for restarts."""
        values = {f.name: getattr(self, f.name) for f in dataclasses.fields(self)}
        return {"schema_version": CHECK_SCHEMA_VERSION, "kind": self.kind, **values}


@dataclass
class ProcessCheck(Check):
    """Background process: ``PROCESSES`` first, then its closing message in ``ACTLOG``."""

    kind: ClassVar[str] = "process"

    process_id: int
    start_time: str
    start_tolerance_seconds: float
    grace_seconds: float
    process_name: str | None
    server_timezone: str | None
    # Unix time when the process was first missing from PROCESSES.
    disappeared_ts: float | None = None

    def _criteria(self) -> dict[str, Any]:
        return {
            "process_id": self.process_id,
            "start_time": datetime.fromisoformat(self.start_time),
            "start_tolerance": timedelta(seconds=self.start_tolerance_seconds),
            "process_name": self.process_name,
            "server_timezone": self.server_timezone,
        }

    def _grace_left(self) -> float:
        if self.disappeared_ts is None:
            return self.grace_seconds
        return max(0.0, self.disappeared_ts + self.grace_seconds - time.time())

    def steps(self) -> Steps:
        criteria = self._criteria()
        msgnos = ",".join(map(str, (PROCESS_START_MSGNO, *PROCESS_COMPLETION_MSGNOS)))
        # Built first, so a missing time zone is reported before anything is sent.
        actlog_query = (
            build_select(
                ACTLOG_COLUMNS,
                "actlog",
                [
                    time_lower_bound("date_time", criteria["start_time"], self.server_timezone),
                    f"msgno in ({msgnos})",
                    f"process={self.process_id}",
                ],
            ),
            len(ACTLOG_COLUMNS),
        )
        if self.disappeared_ts is None:
            condition = f"process_num={self.process_id}"
            processes = yield (
                build_select(PROCESS_COLUMNS, "processes", [condition]),
                len(PROCESS_COLUMNS),
            )
            if is_process_running(processes, **criteria):
                return EvalOutcome(EvalStatus.WAIT, f"Process {self.process_id} is running.")
            self.disappeared_ts = time.time()

        # Computed before the query, so the log is read once more after the grace period.
        grace_expired = self._grace_left() == 0
        actlog = yield actlog_query
        gone = CommandResult(columns=(), rows=[])
        return evaluate_process(gone, actlog, grace_expired=grace_expired, **criteria)

    def short_delay(self) -> float | None:
        if self.disappeared_ts is None:
            return None
        return min(_GRACE_POLL_SECONDS, self._grace_left())


@dataclass
class EventCheck(Check):
    """Scheduled client events of a fixed list of nodes."""

    kind: ClassVar[str] = "event"

    domain_name: str
    schedule_name: str
    expected_nodes: list[str]
    include_other_nodes: bool
    window_start: str
    window_end: str
    min_runs_per_node: int
    max_result: int
    server_timezone: str | None
    # Why the last response would be an unknown outcome at the deadline, if it would.
    unknown_reason: str | None = None

    def _window(self) -> TimeWindow:
        return TimeWindow(
            datetime.fromisoformat(self.window_start), datetime.fromisoformat(self.window_end)
        )

    def _evaluate(self, events: CommandResult, *, deadline_reached: bool) -> EvalOutcome:
        return evaluate_event(
            events,
            domain_name=self.domain_name,
            schedule_name=self.schedule_name,
            expected_nodes=self.expected_nodes,
            include_other_nodes=self.include_other_nodes,
            window=self._window(),
            deadline_reached=deadline_reached,
            min_runs_per_node=self.min_runs_per_node,
            max_result=self.max_result,
            server_timezone=self.server_timezone,
        )

    def steps(self) -> Steps:
        window = self._window()
        events = yield (
            build_select(
                EVENT_COLUMNS,
                "events",
                [
                    f"domain_name='{self.domain_name}'",
                    f"schedule_name='{self.schedule_name}'",
                    time_lower_bound("scheduled_start", window.start_utc, self.server_timezone),
                    time_upper_bound("scheduled_start", window.end_utc, self.server_timezone),
                ],
            ),
            len(EVENT_COLUMNS),
        )
        # The deadline only matters for responses that would be unknown then.
        self.unknown_reason = None
        late = self._evaluate(events, deadline_reached=True)
        if late.status is not EvalStatus.UNKNOWN:
            return late
        self.unknown_reason = f"{late.reason} {dict(late.details)}"
        return self._evaluate(events, deadline_reached=False)

    def at_deadline(self) -> EvalOutcome | None:
        if self.unknown_reason is None:
            return None
        return EvalOutcome(EvalStatus.UNKNOWN, self.unknown_reason)


@dataclass
class DbBackupCheck(Check):
    """Age of the last full database backup."""

    kind: ClassVar[str] = "db_backup"

    max_age_seconds: float
    server_timezone: str | None

    def steps(self) -> Steps:
        database = yield build_select(DB_BACKUP_COLUMNS, "db"), len(DB_BACKUP_COLUMNS)
        return evaluate_db_backup(
            database,
            now=datetime.now(UTC),
            max_age=timedelta(seconds=self.max_age_seconds),
            server_timezone=self.server_timezone,
        )


@dataclass
class VmFreshnessCheck(Check):
    """Age of the newest restore point of a virtual machine."""

    kind: ClassVar[str] = "vm_freshness"

    proxy_node: str
    vm_name: str
    max_age_seconds: float
    server_timezone: str | None

    def steps(self) -> Steps:
        # Restore points are directory entries, so there must be no TYPE='FILE' condition.
        backups = yield (
            build_select(
                VM_BACKUP_COLUMNS,
                "backups",
                [
                    f"node_name='{self.proxy_node}'",
                    f"hl_name='{VM_RESTORE_POINT_HL_NAME}'",
                    f"upper(filespace_name) like '%{VM_FILESPACE_PREFIX}{self.vm_name.upper()}'",
                ],
            ),
            len(VM_BACKUP_COLUMNS),
        )
        return evaluate_vm_freshness(
            backups,
            proxy_node=self.proxy_node,
            vm_name=self.vm_name,
            now=datetime.now(UTC),
            max_age=timedelta(seconds=self.max_age_seconds),
            server_timezone=self.server_timezone,
        )


_CHECK_TYPES: dict[str, type[Check]] = {
    check_type.kind: check_type
    for check_type in (ProcessCheck, EventCheck, DbBackupCheck, VmFreshnessCheck)
}


def check_from_dict(data: Mapping[str, Any]) -> Check:
    """Rebuild a check from ``Check.to_dict()``."""
    values = dict(data)
    schema_version = values.pop("schema_version", 1)
    if type(schema_version) is not int or schema_version != CHECK_SCHEMA_VERSION:
        raise StorageProtectConfigError(
            f"Unsupported check schema_version: {schema_version!r}; "
            f"expected {CHECK_SCHEMA_VERSION}."
        )
    check_type = _CHECK_TYPES.get(str(values.pop("kind", None)))
    if check_type is None:
        raise StorageProtectConfigError(f"Unknown check: {data.get('kind')!r}.")
    try:
        return check_type(**values)
    except TypeError as exc:
        raise StorageProtectConfigError(f"Invalid arguments of check {check_type.kind}.") from exc


def run_check(check: Check, execute: Callable[..., CommandResult]) -> EvalOutcome:
    """Evaluate a check once; ``execute`` has the signature of ``StorageProtectHook.execute``."""
    steps = check.steps()
    try:
        sql, column_count = next(steps)
        while True:
            sql, column_count = steps.send(execute(sql, expected_columns=column_count))
    except StopIteration as stop:
        outcome: EvalOutcome = stop.value
        return outcome


async def arun_check(
    check: Check, aexecute: Callable[..., Awaitable[CommandResult]]
) -> EvalOutcome:
    """Evaluate a check once without blocking the event loop."""
    steps = check.steps()
    try:
        sql, column_count = next(steps)
        while True:
            sql, column_count = steps.send(await aexecute(sql, expected_columns=column_count))
    except StopIteration as stop:
        outcome: EvalOutcome = stop.value
        return outcome
