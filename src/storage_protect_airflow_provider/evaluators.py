# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Airflow-independent decisions shared by the sensors and the async trigger.

Every evaluator names the columns its query must select, in that order. A response that
does not have this shape raises ``StorageProtectProtocolError``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any

from storage_protect_airflow_provider.exceptions import (
    StorageProtectConfigError,
    StorageProtectProtocolError,
)
from storage_protect_airflow_provider.parsers.anr import parse_process_completion
from storage_protect_airflow_provider.result import CommandResult
from storage_protect_airflow_provider.time_window import (
    TimeWindow,
    is_within_max_age,
    parse_server_timestamp,
    to_utc,
    validate_max_age,
)

PROCESS_COLUMNS = ("PROCESS_NUM", "PROCESS", "START_TIME")
# The free-text MESSAGE must not be the first column (data rule T2).
ACTLOG_COLUMNS = ("DATE_TIME", "MSGNO", "PROCESS", "MESSAGE")
EVENT_COLUMNS = (
    "DOMAIN_NAME",
    "SCHEDULE_NAME",
    "NODE_NAME",
    "SCHEDULED_START",
    "STATUS",
    "RESULT",
)
ASSOCIATION_COLUMNS = ("NODE_NAME",)
# Include DATABASE_NAME so a NULL LAST_BACKUP_DATE on a fresh server produces "TSMDB1\t\n"
# instead of a lone blank line "\n" under dsmadmc -dataonly=yes -tab.
DB_BACKUP_COLUMNS = ("DATABASE_NAME", "LAST_BACKUP_DATE")
VM_BACKUP_COLUMNS = ("NODE_NAME", "FILESPACE_NAME", "HL_NAME", "BACKUP_DATE")

# ANR0984I, and ANR0985I and ANR0986I.
PROCESS_START_MSGNO = 984
PROCESS_COMPLETION_MSGNOS = (985, 986)

VM_FILESPACE_PREFIX = "VMFULL-"
VM_RESTORE_POINT_HL_NAME = "\\FULL\\"

DEFAULT_START_TOLERANCE = timedelta(minutes=5)

_INTEGER_RE = re.compile(r"[+-]?[0-9]+")

_WAIT_STATUSES = frozenset(
    {"FAILED - NO RESTART", "FUTURE", "PENDING", "STARTED", "IN PROGRESS", "RESTARTED"}
)
_FAILURE_STATUSES = frozenset({"FAILED", "MISSED"})


class EvalStatus(Enum):
    """Outcome of one evaluation."""

    WAIT = "wait"
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class EvalOutcome:
    """Decision with a human-readable reason and JSON-serializable details."""

    status: EvalStatus
    reason: str
    details: Mapping[str, Any] = field(default_factory=dict)


def _records(result: CommandResult, columns: tuple[str, ...]) -> list[dict[str, Any]]:
    """Return rows keyed by ``columns``, independent of the transport."""
    if not result.columns:
        return result.as_dicts(columns)
    if {name.upper() for name in result.columns} != set(columns):
        raise StorageProtectProtocolError(
            f"Unexpected columns {result.columns}, expected {columns}."
        )
    return [{name.upper(): value for name, value in record.items()} for record in result.as_dicts()]


def _optional_int(value: Any, column: str) -> int | None:
    if isinstance(value, str):
        value = value.strip()
    if value is None or value == "":
        return None
    if isinstance(value, str) and not _INTEGER_RE.fullmatch(value):
        raise StorageProtectProtocolError(f"{column} is not a number: {value!r}.")
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise StorageProtectProtocolError(f"{column} is not a number: {value!r}.") from exc
    if isinstance(value, bool) or (isinstance(value, float) and value != number):
        raise StorageProtectProtocolError(f"{column} is not a whole number: {value!r}.")
    return number


def _name(value: Any) -> str:
    return "" if value is None else str(value).strip().upper()


def _required_name(value: str, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise StorageProtectConfigError(f"{label} must not be empty.")
    return _name(value)


def is_process_running(
    processes: CommandResult,
    *,
    process_id: int,
    start_time: datetime,
    start_tolerance: timedelta = DEFAULT_START_TOLERANCE,
    process_name: str | None = None,
    server_timezone: str | None = None,
) -> bool:
    """Return True if ``PROCESSES`` still contains the expected process.

    Process numbers start again after a server restart. A process with another name, or
    whose start differs from ``start_time`` by more than ``start_tolerance``, is not ours.
    """
    start_utc = to_utc(start_time, server_timezone)
    wanted_name = None if process_name is None else _required_name(process_name, "process_name")
    for row in _records(processes, PROCESS_COLUMNS):
        if _optional_int(row["PROCESS_NUM"], "PROCESS_NUM") != process_id:
            continue
        if wanted_name is not None and _name(row["PROCESS"]) != wanted_name:
            continue
        # Both instants of the repeated hour at the end of daylight saving time.
        starts = [
            parse_server_timestamp(row["START_TIME"], server_timezone, fold=fold) for fold in (0, 1)
        ]
        if any(start is None or abs(start - start_utc) <= start_tolerance for start in starts):
            return True
    return False


def evaluate_process(
    processes: CommandResult,
    actlog: CommandResult | None,
    *,
    process_id: int,
    start_time: datetime,
    grace_expired: bool,
    start_tolerance: timedelta = DEFAULT_START_TOLERANCE,
    process_name: str | None = None,
    server_timezone: str | None = None,
) -> EvalOutcome:
    """Evaluate a background process from ``PROCESSES`` and then ``ACTLOG``.

    Pass ``actlog=None`` while the activity log has not been queried yet. The caller
    tracks when the process disappeared and sets ``grace_expired`` accordingly.
    ``start_time`` must be the start of the process, not later: closing messages logged
    before it are ignored. A later ``ANR0984I`` for the same number belongs to another
    process, so messages from there on are ignored too.
    """
    start_utc = to_utc(start_time, server_timezone)
    details: dict[str, Any] = {"process_id": process_id}
    wanted_name = None if process_name is None else _required_name(process_name, "process_name")

    if is_process_running(
        processes,
        process_id=process_id,
        start_time=start_time,
        start_tolerance=start_tolerance,
        process_name=process_name,
        server_timezone=server_timezone,
    ):
        return EvalOutcome(EvalStatus.WAIT, f"Process {process_id} is running.", details)

    # Messages of this process number since its start, in the order of the log.
    messages: list[tuple[datetime, int, str]] = []
    for row in _records(actlog, ACTLOG_COLUMNS) if actlog is not None else []:
        msgno = _optional_int(row["MSGNO"], "MSGNO")
        if (
            msgno is None
            or msgno not in (PROCESS_START_MSGNO, *PROCESS_COMPLETION_MSGNOS)
            or _optional_int(row["PROCESS"], "PROCESS") != process_id
        ):
            continue
        logged_at = parse_server_timestamp(row["DATE_TIME"], server_timezone)
        later = parse_server_timestamp(row["DATE_TIME"], server_timezone, fold=1)
        if logged_at is None or later is None:
            raise StorageProtectProtocolError(f"A message of process {process_id} has no time.")
        if logged_at < start_utc <= later:
            return EvalOutcome(
                EvalStatus.UNKNOWN,
                "Daylight saving time makes it unclear whether a message was logged before "
                f"process {process_id} started.",
                details,
            )
        if logged_at >= start_utc:
            messages.append((logged_at, msgno, str(row["MESSAGE"])))
    messages.sort(key=lambda message: message[0])

    completions = []
    own_start_seen = False
    for logged_at, msgno, text in messages:
        if msgno == PROCESS_START_MSGNO:
            if own_start_seen or logged_at > start_utc + start_tolerance:
                # After a server restart another process got the same number.
                break
            own_start_seen = True
            continue
        completion = parse_process_completion(text)
        if (
            completion is None
            or completion.process_id != process_id
            or int(completion.code[3:7]) != msgno
        ):
            return EvalOutcome(
                EvalStatus.UNKNOWN,
                f"The closing message of process {process_id} cannot be interpreted.",
                details,
            )
        if wanted_name is None or _name(completion.process_name) == wanted_name:
            completions.append(completion)

    if not completions:
        if grace_expired:
            return EvalOutcome(
                EvalStatus.UNKNOWN,
                f"Process {process_id} disappeared without a closing message.",
                details,
            )
        return EvalOutcome(
            EvalStatus.WAIT, f"Waiting for the closing message of process {process_id}.", details
        )

    details["completions"] = [f"{c.code} {c.process_name}: {c.state}" for c in completions]
    if len(completions) > 1:
        return EvalOutcome(
            EvalStatus.FAILURE,
            f"Several closing messages match process {process_id}; the result is ambiguous.",
            details,
        )
    state = completions[0].state
    if state is None:
        return EvalOutcome(
            EvalStatus.UNKNOWN, f"Process {process_id} has no completion state.", details
        )
    return EvalOutcome(
        EvalStatus.SUCCESS if state == "SUCCESS" else EvalStatus.FAILURE,
        f"Process {process_id} completed with state {state}.",
        details,
    )


def _event_status(row: dict[str, Any], max_result: int, deadline_reached: bool) -> EvalStatus:
    status = " ".join(_name(row["STATUS"]).split())
    if status == "COMPLETED":
        code = _optional_int(row["RESULT"], "RESULT")
        if code is None:
            return EvalStatus.UNKNOWN
        return EvalStatus.SUCCESS if 0 <= code <= max_result else EvalStatus.FAILURE
    if status in _FAILURE_STATUSES:
        return EvalStatus.FAILURE
    if status in _WAIT_STATUSES:
        return EvalStatus.WAIT
    # SEVERED, UNCERTAIN and any status this version does not know.
    return EvalStatus.UNKNOWN if deadline_reached else EvalStatus.WAIT


def validate_event_limits(min_runs_per_node: Any, max_result: Any) -> None:
    """Reject limits that would make every comparison meaningless (e.g. NaN or text)."""
    for label, value, lowest in (
        ("min_runs_per_node", min_runs_per_node, 1),
        ("max_result", max_result, 0),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value < lowest:
            raise StorageProtectConfigError(f"{label} must be an integer of at least {lowest}.")


def association_nodes(associations: CommandResult) -> list[str]:
    """Return the nodes associated with a schedule; no node is an error."""
    nodes = sorted({_name(row["NODE_NAME"]) for row in _records(associations, ASSOCIATION_COLUMNS)})
    if not nodes or "" in nodes:
        raise StorageProtectConfigError("The schedule has no associated nodes.")
    return nodes


def evaluate_event(
    events: CommandResult,
    *,
    domain_name: str,
    schedule_name: str,
    expected_nodes: Sequence[str],
    window: TimeWindow,
    deadline_reached: bool,
    min_runs_per_node: int = 1,
    include_other_nodes: bool = False,
    max_result: int = 4,
    server_timezone: str | None = None,
) -> EvalOutcome:
    """Evaluate all runs of a schedule in the window for every expected node.

    One failed run fails the evaluation even if another run of the node succeeded. Fewer
    than ``min_runs_per_node`` runs (different scheduled starts) mean waiting; set it if the
    schedule runs several times in the window, because a run missing from ``events`` cannot
    be recognized otherwise. ``include_other_nodes`` also checks the events of nodes that
    are not in ``expected_nodes``.
    """
    validate_event_limits(min_runs_per_node, max_result)
    if isinstance(expected_nodes, str) or not expected_nodes:
        raise StorageProtectConfigError("expected_nodes must be a non-empty list of names.")
    nodes = {_required_name(node, "expected_nodes item") for node in expected_nodes}
    domain = _required_name(domain_name, "domain_name")
    schedule = _required_name(schedule_name, "schedule_name")

    runs: dict[str, set[datetime]] = {node: set() for node in nodes}
    by_status: dict[EvalStatus, list[str]] = {status: [] for status in EvalStatus}
    for row in _records(events, EVENT_COLUMNS):
        node = _name(row["NODE_NAME"])
        if (
            (node not in nodes and not include_other_nodes)
            or _name(row["DOMAIN_NAME"]) != domain
            or _name(row["SCHEDULE_NAME"]) != schedule
        ):
            continue
        scheduled = parse_server_timestamp(row["SCHEDULED_START"], server_timezone)
        if scheduled is None:
            raise StorageProtectProtocolError(f"Event of node {node} has no scheduled start.")
        # In the repeated hour at the end of daylight saving time both instants are possible.
        later = parse_server_timestamp(row["SCHEDULED_START"], server_timezone, fold=1)
        in_window = window.contains(scheduled)
        if later is not None and window.contains(later) != in_window:
            return EvalOutcome(
                EvalStatus.UNKNOWN,
                f"Daylight saving time makes it unclear whether the {row['SCHEDULED_START']} "
                f"event of {node} belongs to the window.",
            )
        if not in_window:
            continue
        runs.setdefault(node, set()).add(scheduled)
        by_status[_event_status(row, max_result, deadline_reached)].append(
            f"{node} {scheduled.isoformat()}: {row['STATUS']} (result={row['RESULT']})"
        )

    details: dict[str, Any] = {
        status.value: sorted(entries) for status, entries in by_status.items() if entries
    }
    missing = {
        node: min_runs_per_node - len(starts)
        for node, starts in sorted(runs.items())
        if len(starts) < min_runs_per_node
    }
    if missing:
        details["missing_runs"] = missing

    if by_status[EvalStatus.FAILURE]:
        return EvalOutcome(EvalStatus.FAILURE, "At least one event failed.", details)
    if by_status[EvalStatus.UNKNOWN]:
        return EvalOutcome(
            EvalStatus.UNKNOWN, "The outcome of at least one event is unknown.", details
        )
    if by_status[EvalStatus.WAIT] or missing:
        return EvalOutcome(EvalStatus.WAIT, "Not every expected event has finished.", details)
    return EvalOutcome(EvalStatus.SUCCESS, "Every expected event completed.", details)


def evaluate_db_backup(
    database: CommandResult,
    *,
    now: datetime,
    max_age: timedelta,
    backup_type: str = "full",
    server_timezone: str | None = None,
) -> EvalOutcome:
    """Evaluate the age of the last full database backup (``DB.LAST_BACKUP_DATE``)."""
    if backup_type != "full":
        raise StorageProtectConfigError(
            f"Unsupported backup_type {backup_type!r}; v0.1 supports only 'full'."
        )
    validate_max_age(max_age)
    now_utc = to_utc(now, None)
    records = _records(database, DB_BACKUP_COLUMNS)
    if len(records) != 1:
        raise StorageProtectProtocolError(
            f"The DB table returned {len(records)} rows, expected exactly one."
        )
    finished = parse_server_timestamp(records[0]["LAST_BACKUP_DATE"], server_timezone)
    if finished is None:
        return EvalOutcome(EvalStatus.WAIT, "No full database backup is recorded.")
    details = {"last_backup_utc": finished.isoformat()}
    if is_within_max_age(finished, now_utc, max_age):
        return EvalOutcome(EvalStatus.SUCCESS, "The full database backup is recent.", details)
    return EvalOutcome(
        EvalStatus.WAIT, "The last full database backup is too old or in the future.", details
    )


def evaluate_vm_freshness(
    backups: CommandResult,
    *,
    proxy_node: str,
    vm_name: str,
    now: datetime,
    max_age: timedelta,
    server_timezone: str | None = None,
) -> EvalOutcome:
    """Check whether one VM has a recent restore point.

    The names are compared exactly (ignoring case), because ``_`` in the VM name is a
    wildcard in the SQL ``LIKE`` that selected the rows.
    """
    validate_max_age(max_age)
    now_utc = to_utc(now, None)
    node = _required_name(proxy_node, "proxy_node")
    filespace = VM_FILESPACE_PREFIX + _required_name(vm_name, "vm_name")

    restore_points: list[datetime] = []
    undated = 0
    for row in _records(backups, VM_BACKUP_COLUMNS):
        if (
            _name(row["NODE_NAME"]) != node
            or _name(row["FILESPACE_NAME"]).lstrip("\\/") != filespace
            or _name(row["HL_NAME"]) != VM_RESTORE_POINT_HL_NAME
        ):
            continue
        created = parse_server_timestamp(row["BACKUP_DATE"], server_timezone)
        if created is None:
            undated += 1
        else:
            restore_points.append(created)

    if not restore_points:
        if undated:
            return EvalOutcome(EvalStatus.UNKNOWN, f"Restore points of {vm_name} have no date.")
        return EvalOutcome(EvalStatus.WAIT, f"No restore point found for {vm_name}.")

    # Prefer the newest point that is not in the future.
    newest = max(restore_points, key=lambda point: (point <= now_utc, point))
    details = {"newest_restore_point_utc": newest.isoformat()}
    if is_within_max_age(newest, now_utc, max_age):
        return EvalOutcome(EvalStatus.SUCCESS, f"{vm_name} has a recent restore point.", details)
    return EvalOutcome(
        EvalStatus.WAIT, f"The restore points of {vm_name} are too old or in the future.", details
    )
