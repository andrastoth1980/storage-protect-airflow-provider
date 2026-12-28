# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Airflow-independent decisions shared by the sensors and the async trigger.

Every evaluator names the columns its query must select, in that order. A response that
does not have this shape raises ``StorageProtectProtocolError``.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any

from storage_protect_airflow_provider.coercion import (
    normalize_server_row,
    to_optional_float,
    to_optional_int,
    to_yes_no,
)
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
AUDIT_ASSOCIATION_COLUMNS = ("NODE_NAME", "DOMAIN_NAME", "SCHEDULE_NAME")
NODE_COLUMNS = ("NODE_NAME", "DOMAIN_NAME")
# Trailing non-null FILESPACE_ID protects CLI -tab parsing when BACKUP_START/BACKUP_END are NULL.
FILESPACE_COLUMNS = (
    "NODE_NAME",
    "FILESPACE_NAME",
    "FILESPACE_TYPE",
    "BACKUP_START",
    "BACKUP_END",
    "FILESPACE_ID",
)
# Include DATABASE_NAME so a NULL LAST_BACKUP_DATE on a fresh server produces "TSMDB1\t\n"
# instead of a lone blank line "\n" under dsmadmc -dataonly=yes -tab.
DB_BACKUP_COLUMNS = ("DATABASE_NAME", "LAST_BACKUP_DATE")
DB_ACTLOG_COLUMNS = ("DATE_TIME", "MSGNO", "ORIGINATOR", "SERVERNAME", "PROCESS", "MESSAGE")
STATUS_RETENTION_COLUMNS = ("SERVER_NAME", "ACTLOGRETENTION")
SERVER_STATUS_COLUMNS = (
    "SERVER_NAME",
    "VERSION",
    "RELEASE",
    "LEVEL",
    "SUBLEVEL",
    "ACTLOGRETENTION",
)
CERT_STATUS_COLUMNS = ("SERVER_NAME", "CERTIFICATE_EXPIRE_DATE")
RECOVERY_LOG_COLUMNS = ("ACTIVE_LOG_DIR", "TOTAL_SPACE_MB", "USED_SPACE_MB", "FREE_SPACE_MB")
DB_SPACE_COLUMNS = (
    "LOCATION",
    "PATH_NUMBER",
    "TOTAL_FS_SIZE_MB",
    "USED_FS_SIZE_MB",
    "FREE_SPACE_MB",
)
ADMIN_PRIVILEGE_COLUMNS = (
    "ADMIN_NAME",
    "SYSTEM_PRIV",
    "POLICY_PRIV",
    "STORAGE_PRIV",
    "OPERATOR_PRIV",
    "CLIENT_ACCESS",
    "CMD_APPROVER",
    "LOCKED",
    "INVALID_PW_COUNT",
    "MFA_REQUIRED",
    "SSL_REQUIRED",
)
ACTLOG_ALERT_COLUMNS = ("MSGNO", "CNT")
FILE_SCRATCH_COLUMNS = ("STGPOOL_NAME", "DEVCLASS", "MAXSCRATCH", "NUMSCRATCHUSED", "ACCESS")
DEVCLASS_COLUMNS = ("DEVCLASS_NAME", "DEVTYPE")
STGPOOL_COLUMNS = (
    "STGPOOL_NAME",
    "POOLTYPE",
    "DEVCLASS",
    "ACCESS",
    "PCT_UTILIZED",
    "EST_CAPACITY_MB",
)
AUDITOCC_COLUMNS = (
    "NODE_NAME",
    "BACKUP_MB",
    "BACKUP_COPY_MB",
    "ARCHIVE_MB",
    "ARCHIVE_COPY_MB",
    "SPACEMG_MB",
    "TOTAL_MB",
)
GOVERNANCE_NODE_COLUMNS = ("NODE_NAME", "DOMAIN_NAME", "LOCKED")
VOLUME_COLUMNS = (
    "VOLUME_NAME",
    "STGPOOL_NAME",
    "ACCESS",
    "ERROR_STATE",
    "READ_ERRORS",
    "WRITE_ERRORS",
)
ACTLOG_COVERAGE_COLUMNS = ("MIN_DATE_TIME", "ROW_COUNT")
VM_BACKUP_COLUMNS = ("NODE_NAME", "FILESPACE_NAME", "HL_NAME", "BACKUP_DATE")

# ANR0984I, and ANR0985I and ANR0986I.
PROCESS_START_MSGNO = 984
PROCESS_COMPLETION_MSGNOS = (985, 986)

# ANR4550I (full), ANR4551I (incremental), ANR4558I (snapshot).
DB_COMPLETION_MSGNOS: dict[str, tuple[int, ...]] = {
    "full": (4550,),
    "incr": (4551,),
    "snapshot": (4558,),
    "any": (4550, 4551, 4558),
}

# Conservative positive allowlist of OS filesystems where FILESPACES.BACKUP_END tracks
# full-filespace incremental backups (API/TDP/VMWARE/NAS types return UNKNOWN).
SUPPORTED_FILESPACE_TYPES = frozenset(
    {"EXT2", "EXT3", "EXT4", "XFS", "BTRFS", "JFS", "JFS2", "NTFS", "REFS", "UFS", "ZFS"}
)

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
        return EvalOutcome(EvalStatus.WAIT, "No database backup is recorded.")
    details = {"last_backup_utc": finished.isoformat()}
    if is_within_max_age(finished, now_utc, max_age):
        return EvalOutcome(
            EvalStatus.SUCCESS,
            "The database backup is recent (DB.LAST_BACKUP_DATE updates on full and incremental "
            "backups).",
            details,
        )
    return EvalOutcome(
        EvalStatus.WAIT, "The last database backup is too old or in the future.", details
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


@dataclass(frozen=True)
class FilespaceAssessment:
    """Per-filespace (or synthetic missing-node) freshness evaluation shared by sensor & audit."""

    node_name: str
    filespace_name: str | None
    filespace_id: int | None
    filespace_type: str | None
    classification: str
    reason_code: str
    backup_start_utc: str | None
    backup_end_utc: str | None
    age_seconds: float | None


_FILESPACE_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def validate_filespaces_arg(
    filespaces: Sequence[str] | None, *, unsupported_filespace_behavior: str = "unknown"
) -> list[str] | None:
    """Validate explicit filespace names and ``unsupported_filespace_behavior``."""
    if unsupported_filespace_behavior not in ("unknown", "ignore"):
        raise StorageProtectConfigError(
            "unsupported_filespace_behavior must be 'unknown' or 'ignore'."
        )
    if filespaces is None:
        return None
    if isinstance(filespaces, str) or not filespaces:
        raise StorageProtectConfigError("filespaces must be None or a non-empty list of names.")
    if unsupported_filespace_behavior == "ignore":
        raise StorageProtectConfigError(
            "unsupported_filespace_behavior='ignore' is only allowed when filespaces=None."
        )
    seen: set[str] = set()
    cleaned: list[str] = []
    for name in filespaces:
        if not isinstance(name, str) or not name or _FILESPACE_CONTROL_RE.search(name):
            raise StorageProtectConfigError(f"Invalid filespace name: {name!r}.")
        if name in seen:
            raise StorageProtectConfigError(f"Duplicate filespace name: {name!r}.")
        seen.add(name)
        cleaned.append(name)
    return cleaned


def _parse_both_folds(
    value: Any, server_timezone: str | None
) -> tuple[datetime | None, datetime | None]:
    t0 = parse_server_timestamp(value, server_timezone, fold=0)
    t1 = parse_server_timestamp(value, server_timezone, fold=1)
    return t0, t1


def _assess_single_filespace(
    node: str,
    fs_name: str,
    fs_id: int | None,
    fs_type: str | None,
    raw_start: Any,
    raw_end: Any,
    *,
    now_utc: datetime,
    max_age: timedelta,
    server_timezone: str | None,
    clock_skew_tolerance: timedelta = timedelta(minutes=2),
) -> FilespaceAssessment:
    norm_type = (fs_type or "").strip().upper()
    if not norm_type or norm_type not in SUPPORTED_FILESPACE_TYPES:
        return FilespaceAssessment(
            node_name=node,
            filespace_name=fs_name,
            filespace_id=fs_id,
            filespace_type=fs_type or None,
            classification="unknown",
            reason_code="unsupported_type",
            backup_start_utc=None,
            backup_end_utc=None,
            age_seconds=None,
        )

    start0, start1 = _parse_both_folds(raw_start, server_timezone)
    end0, end1 = _parse_both_folds(raw_end, server_timezone)
    latest_allowed = now_utc + clock_skew_tolerance

    def _classify_pair(s: datetime | None, e: datetime | None) -> tuple[str, str, float | None]:
        if (s is not None and s > latest_allowed) or (e is not None and e > latest_allowed):
            return ("unknown", "future_timestamp", None)
        if s is None and e is None:
            return ("no_backup", "no_backup", None)
        if e is None:
            return ("unknown", "unfinished_backup", None)
        age = max(0.0, (now_utc - e).total_seconds())
        if s is not None and s > e:
            return ("unknown", "unfinished_backup", age)
        if age <= max_age.total_seconds():
            return ("healthy", "healthy", age)
        return ("stale", "stale", age)

    c0, r0, age0 = _classify_pair(start0, end0)
    outcomes = {_classify_pair(s, e)[:2] for s in (start0, start1) for e in (end0, end1)}
    if len(outcomes) > 1:
        return FilespaceAssessment(
            node_name=node,
            filespace_name=fs_name,
            filespace_id=fs_id,
            filespace_type=norm_type,
            classification="unknown",
            reason_code="dst_ambiguous",
            backup_start_utc=start0.isoformat() if start0 else None,
            backup_end_utc=end0.isoformat() if end0 else None,
            age_seconds=age0,
        )
    return FilespaceAssessment(
        node_name=node,
        filespace_name=fs_name,
        filespace_id=fs_id,
        filespace_type=norm_type,
        classification=c0,
        reason_code=r0,
        backup_start_utc=start0.isoformat() if start0 else None,
        backup_end_utc=end0.isoformat() if end0 else None,
        age_seconds=age0,
    )


def assess_node_freshness(
    node_records: Sequence[Mapping[str, Any]],
    filespace_records: Sequence[Mapping[str, Any]],
    *,
    node_name: str,
    filespaces: Sequence[str] | None,
    now: datetime,
    max_age: timedelta,
    server_timezone: str | None = None,
    unsupported_filespace_behavior: str = "unknown",
) -> tuple[list[FilespaceAssessment], int]:
    """Assess filespace backup freshness for one node; returns ``(assessments, ignored_count)``."""
    validate_max_age(max_age)
    wanted_spaces = validate_filespaces_arg(
        filespaces, unsupported_filespace_behavior=unsupported_filespace_behavior
    )
    now_utc = to_utc(now, None)
    node = _required_name(node_name, "node_name")

    node_exists = any(_name(r["NODE_NAME"]) == node for r in node_records)
    node_spaces = [r for r in filespace_records if _name(r["NODE_NAME"]) == node]

    if not node_exists:
        if node_spaces:
            return (
                [
                    FilespaceAssessment(
                        node_name=node,
                        filespace_name=None,
                        filespace_id=None,
                        filespace_type=None,
                        classification="unknown",
                        reason_code="inconsistent_inventory",
                        backup_start_utc=None,
                        backup_end_utc=None,
                        age_seconds=None,
                    )
                ],
                0,
            )
        return (
            [
                FilespaceAssessment(
                    node_name=node,
                    filespace_name=None,
                    filespace_id=None,
                    filespace_type=None,
                    classification="missing_node",
                    reason_code="missing_node",
                    backup_start_utc=None,
                    backup_end_utc=None,
                    age_seconds=None,
                )
            ],
            0,
        )

    # Group filespace records by exact (case-sensitive) FILESPACE_NAME.
    by_name: dict[str, list[Mapping[str, Any]]] = {}
    for row in node_spaces:
        raw_fs_name = row["FILESPACE_NAME"]
        fs_name = "" if raw_fs_name is None else str(raw_fs_name)
        by_name.setdefault(fs_name, []).append(row)

    target_names = list(wanted_spaces) if wanted_spaces is not None else sorted(by_name.keys())
    if not target_names:
        return (
            [
                FilespaceAssessment(
                    node_name=node,
                    filespace_name=None,
                    filespace_id=None,
                    filespace_type=None,
                    classification="missing_filespace",
                    reason_code="no_filespaces",
                    backup_start_utc=None,
                    backup_end_utc=None,
                    age_seconds=None,
                )
            ],
            0,
        )

    assessments: list[FilespaceAssessment] = []
    ignored_count = 0
    for fs_name in target_names:
        matching = by_name.get(fs_name)
        if not matching:
            assessments.append(
                FilespaceAssessment(
                    node_name=node,
                    filespace_name=fs_name,
                    filespace_id=None,
                    filespace_type=None,
                    classification="missing_filespace",
                    reason_code="missing_filespace",
                    backup_start_utc=None,
                    backup_end_utc=None,
                    age_seconds=None,
                )
            )
            continue
        ids = {_optional_int(r["FILESPACE_ID"], "FILESPACE_ID") for r in matching}
        if len(matching) > 1 or len(ids) > 1:
            assessments.append(
                FilespaceAssessment(
                    node_name=node,
                    filespace_name=fs_name,
                    filespace_id=None,
                    filespace_type=None,
                    classification="unknown",
                    reason_code="ambiguous_filespace",
                    backup_start_utc=None,
                    backup_end_utc=None,
                    age_seconds=None,
                )
            )
            continue
        row = matching[0]
        fs_id = _optional_int(row["FILESPACE_ID"], "FILESPACE_ID")
        raw_type = None if row["FILESPACE_TYPE"] is None else str(row["FILESPACE_TYPE"]).strip()
        norm_type = (raw_type or "").upper()
        if (
            unsupported_filespace_behavior == "ignore"
            and wanted_spaces is None
            and (not norm_type or norm_type not in SUPPORTED_FILESPACE_TYPES)
        ):
            ignored_count += 1
            continue
        assessments.append(
            _assess_single_filespace(
                node,
                fs_name,
                fs_id,
                raw_type,
                row["BACKUP_START"],
                row["BACKUP_END"],
                now_utc=now_utc,
                max_age=max_age,
                server_timezone=server_timezone,
            )
        )

    if not assessments:
        return (
            [
                FilespaceAssessment(
                    node_name=node,
                    filespace_name=None,
                    filespace_id=None,
                    filespace_type=None,
                    classification="unknown",
                    reason_code="no_supported_filespaces",
                    backup_start_utc=None,
                    backup_end_utc=None,
                    age_seconds=None,
                )
            ],
            ignored_count,
        )
    return assessments, ignored_count


def _assessment_to_sensor_status(item: FilespaceAssessment) -> EvalStatus:
    if item.reason_code == "missing_node":
        return EvalStatus.FAILURE
    if item.reason_code in (
        "inconsistent_inventory",
        "ambiguous_filespace",
        "unsupported_type",
        "no_supported_filespaces",
        "future_timestamp",
        "dst_ambiguous",
    ):
        return EvalStatus.UNKNOWN
    if item.reason_code in (
        "no_filespaces",
        "missing_filespace",
        "no_backup",
        "unfinished_backup",
        "stale",
    ):
        return EvalStatus.WAIT
    if item.reason_code == "healthy":
        return EvalStatus.SUCCESS
    return EvalStatus.UNKNOWN


def evaluate_node_freshness(
    nodes: CommandResult,
    spaces: CommandResult,
    *,
    node_name: str,
    filespaces: Sequence[str] | None,
    now: datetime,
    max_age: timedelta,
    server_timezone: str | None = None,
    unsupported_filespace_behavior: str = "unknown",
) -> EvalOutcome:
    """Evaluate regular OS filespace backup freshness for one Storage Protect node."""
    node_records = _records(nodes, NODE_COLUMNS)
    space_records = _records(spaces, FILESPACE_COLUMNS)
    now_utc = to_utc(now, None)
    node = _required_name(node_name, "node_name")

    assessments, ignored_count = assess_node_freshness(
        node_records,
        space_records,
        node_name=node,
        filespaces=filespaces,
        now=now_utc,
        max_age=max_age,
        server_timezone=server_timezone,
        unsupported_filespace_behavior=unsupported_filespace_behavior,
    )
    statuses = [_assessment_to_sensor_status(item) for item in assessments]
    backup_ends = [item.backup_end_utc for item in assessments if item.backup_end_utc is not None]
    details: dict[str, Any] = {
        "schema_version": 1,
        "check": "node_freshness",
        "node_name": node,
        "scope": "explicit" if filespaces is not None else "all",
        "checked_filespaces": len(assessments),
        "ignored_filespaces": ignored_count,
        "max_age_seconds": max_age.total_seconds(),
        "oldest_backup_end_utc": min(backup_ends) if backup_ends else None,
        "newest_backup_end_utc": max(backup_ends) if backup_ends else None,
        "evaluated_at_utc": now_utc.isoformat(),
    }
    reasons = sorted({item.reason_code for item in assessments if item.reason_code != "healthy"})
    if reasons:
        details["reasons"] = reasons

    # Precedence: FAILURE > UNKNOWN > WAIT > SUCCESS.
    if EvalStatus.FAILURE in statuses:
        return EvalOutcome(EvalStatus.FAILURE, f"Node {node} does not exist.", details)
    if EvalStatus.UNKNOWN in statuses:
        return EvalOutcome(
            EvalStatus.UNKNOWN,
            f"Backup freshness of node {node} cannot be determined ({', '.join(reasons)}).",
            details,
        )
    if EvalStatus.WAIT in statuses:
        return EvalOutcome(
            EvalStatus.WAIT,
            f"Node {node} does not have fresh backups on all required filespaces "
            f"({', '.join(reasons)}).",
            details,
        )
    return EvalOutcome(
        EvalStatus.SUCCESS, f"All checked filespaces of node {node} have recent backups.", details
    )


def evaluate_db_backup_actlog(
    actlog: CommandResult,
    status_retention: CommandResult | None,
    actlog_coverage: CommandResult | None,
    *,
    now: datetime,
    max_age: timedelta,
    backup_type: str,
    server_timezone: str | None = None,
) -> EvalOutcome:
    """Evaluate type-specific DB backup completion from ``ACTLOG`` with retention proof.

    Checks ``ANR4550I`` (full), ``ANR4551I`` (incr), ``ANR4558I`` (snapshot), or any of them.
    Local server messages have ``ORIGINATOR='SERVER'`` and ``SERVERNAME`` empty/NULL.
    When no completion is found, verifies ``STATUS.ACTLOGRETENTION`` and the earliest
    ``ACTLOG`` timestamp: if the activity log does not cover the full ``max_age`` window,
    returns ``UNKNOWN`` instead of a misleading ``WAIT``.
    """
    if not isinstance(backup_type, str) or backup_type not in DB_COMPLETION_MSGNOS:
        raise StorageProtectConfigError(
            f"Unsupported backup_type {backup_type!r}; choose 'full', 'incr', 'snapshot' or 'any'."
        )
    validate_max_age(max_age)
    now_utc = to_utc(now, None)
    wanted_msgnos = DB_COMPLETION_MSGNOS[backup_type]

    matches: list[tuple[datetime, int, int | None]] = []
    ambiguous_dst = False
    for row in _records(actlog, DB_ACTLOG_COLUMNS):
        msgno = _optional_int(row["MSGNO"], "MSGNO")
        if msgno not in wanted_msgnos:
            continue
        if _name(row["ORIGINATOR"]) != "SERVER":
            continue
        # Local server messages have SERVERNAME=NULL; forwarded remote events carry a server name.
        if _name(row["SERVERNAME"]) != "":
            continue
        t0, t1 = _parse_both_folds(row["DATE_TIME"], server_timezone)
        if t0 is None or t1 is None:
            raise StorageProtectProtocolError("DB backup ACTLOG completion row has no DATE_TIME.")
        in0 = is_within_max_age(t0, now_utc, max_age)
        in1 = is_within_max_age(t1, now_utc, max_age)
        if in0 != in1:
            ambiguous_dst = True
            continue
        if in0:
            proc_id = _optional_int(row["PROCESS"], "PROCESS")
            matches.append((t0, msgno, proc_id))

    if matches:
        newest_dt, newest_msgno, newest_proc = max(matches, key=lambda item: item[0])
        return EvalOutcome(
            EvalStatus.SUCCESS,
            f"Recent {backup_type} database backup completed (ANR{newest_msgno}I).",
            {
                "schema_version": 1,
                "check": "db_backup",
                "backup_type": backup_type,
                "completed_at_utc": newest_dt.isoformat(),
                "msgno": newest_msgno,
                "process_id": newest_proc,
            },
        )

    if ambiguous_dst:
        return EvalOutcome(
            EvalStatus.UNKNOWN,
            f"Daylight saving time makes a {backup_type} DB backup timestamp ambiguous.",
            {"backup_type": backup_type},
        )

    # Negative result: verify that ACTLOG actually covers the full max_age window.
    retention_days: int | None = None
    if status_retention is not None:
        status_rows = _records(status_retention, STATUS_RETENTION_COLUMNS)
        if len(status_rows) != 1:
            raise StorageProtectProtocolError(
                f"STATUS returned {len(status_rows)} rows, expected exactly one."
            )
        retention_days = _optional_int(status_rows[0]["ACTLOGRETENTION"], "ACTLOGRETENTION")

    earliest0: datetime | None = None
    earliest1: datetime | None = None
    if actlog_coverage is not None:
        if len(actlog_coverage.rows) != 1 or len(actlog_coverage.rows[0]) != 2:
            raise StorageProtectProtocolError(
                "ACTLOG coverage query must return exactly one row with two columns."
            )
        earliest0, earliest1 = _parse_both_folds(actlog_coverage.rows[0][0], server_timezone)

    window_start = now_utc - max_age
    cov_details: dict[str, Any] = {
        "backup_type": backup_type,
        "max_age_seconds": max_age.total_seconds(),
        "actlog_retention_days": retention_days,
        "earliest_actlog_utc": earliest1.isoformat() if earliest1 else None,
    }

    if retention_days is None or retention_days * 86400 < max_age.total_seconds():
        return EvalOutcome(
            EvalStatus.UNKNOWN,
            f"No {backup_type} DB backup found, and ACTLOG retention ({retention_days} days) "
            "is shorter than max_age_hours.",
            cov_details,
        )
    if (
        earliest0 is None
        or earliest1 is None
        or earliest0 > window_start
        or earliest1 > window_start
    ):
        return EvalOutcome(
            EvalStatus.UNKNOWN,
            f"No {backup_type} DB backup found, and actual ACTLOG history does not cover "
            "the full max_age_hours window.",
            cov_details,
        )

    return EvalOutcome(
        EvalStatus.WAIT,
        f"No recent {backup_type} database backup completion found in ACTLOG.",
        cov_details,
    )


def _nonnegative(value: Any) -> float | None:
    """Parse a finite, nonnegative measurement without treating blanks as zero."""
    number = to_optional_float(value)
    return number if number is not None and number >= 0 else None


def validate_threshold(value: float, label: str, *, percentage: bool = False) -> None:
    number = _nonnegative(value)
    if not isinstance(value, (int, float)) or number is None or (percentage and number > 100):
        bounds = "between 0 and 100" if percentage else "nonnegative"
        raise StorageProtectConfigError(f"{label} must be a finite number {bounds}.")


def _pool_metrics(row: Mapping[str, Any]) -> dict[str, Any]:
    pct = _nonnegative(row["PCT_UTILIZED"])
    capacity = _nonnegative(row["EST_CAPACITY_MB"])
    free = None
    if pct is not None and capacity is not None:
        free = capacity * (max(0.0, 100 - pct) / 100)
    return {
        "stgpool_name": _name(row["STGPOOL_NAME"]),
        "access": _name(row["ACCESS"]),
        "pct_utilized": pct,
        "est_capacity_mb": capacity,
        "free_mb": free,
    }


def evaluate_stgpool_usage(
    pools: CommandResult,
    *,
    stgpool_name: str,
    max_pct_utilized: float = 85.0,
    min_free_mb: float | None = None,
) -> EvalOutcome:
    """Wait for sufficient headroom only when the pool is writable and measurable."""
    validate_threshold(max_pct_utilized, "max_pct_utilized", percentage=True)
    if min_free_mb is not None:
        validate_threshold(min_free_mb, "min_free_mb")
    pool = _required_name(stgpool_name, "stgpool_name")
    rows = [r for r in _records(pools, STGPOOL_COLUMNS) if _name(r["STGPOOL_NAME"]) == pool]
    details: dict[str, Any] = {
        "schema_version": 1,
        "check": "stgpool_usage",
        "stgpool_name": pool,
        "max_pct_utilized": max_pct_utilized,
        "min_free_mb": min_free_mb,
    }
    if not rows:
        return EvalOutcome(EvalStatus.FAILURE, f"Storage pool {pool} does not exist.", details)
    if len(rows) != 1:
        return EvalOutcome(EvalStatus.UNKNOWN, f"Duplicate storage pool {pool}.", details)
    details.update(_pool_metrics(rows[0]))
    pct, free = details["pct_utilized"], details["free_mb"]
    capacity = details["est_capacity_mb"]
    if details["access"] != "READWRITE":
        return EvalOutcome(EvalStatus.UNKNOWN, f"Pool {pool} lacks READWRITE access.", details)
    if capacity is None or capacity <= 0:
        return EvalOutcome(
            EvalStatus.UNKNOWN, f"Pool {pool} has no usable positive capacity.", details
        )
    if pct is None or (min_free_mb is not None and free is None):
        return EvalOutcome(EvalStatus.UNKNOWN, f"Missing or invalid metrics for {pool}.", details)
    if pct > max_pct_utilized or (min_free_mb is not None and free < min_free_mb):
        return EvalOutcome(EvalStatus.WAIT, f"Insufficient free space in {pool}.", details)
    return EvalOutcome(EvalStatus.SUCCESS, f"Pool {pool} has sufficient free space.", details)


def _space_metrics(
    row: Mapping[str, Any], total_column: str, used_column: str
) -> tuple[float, float, float, float] | None:
    total = _nonnegative(row[total_column])
    used = _nonnegative(row[used_column])
    free = _nonnegative(row["FREE_SPACE_MB"])
    if total is None or total == 0 or used is None or free is None:
        return None
    pct = used / total * 100
    return (total, used, free, pct) if math.isfinite(pct) else None


def _space_limits(check: str, max_pct: float, min_free: float | None) -> dict[str, Any]:
    validate_threshold(max_pct, "max_pct_utilized", percentage=True)
    if min_free is not None:
        validate_threshold(min_free, "min_free_mb")
    return {
        "schema_version": 1,
        "check": check,
        "max_pct_utilized": max_pct,
        "min_free_mb": min_free,
    }


def evaluate_recovery_log_usage(
    log: CommandResult, *, max_pct_utilized: float = 80.0, min_free_mb: float | None = None
) -> EvalOutcome:
    """Check recovery log capacity without exposing its directory."""
    details = _space_limits("recovery_log_usage", max_pct_utilized, min_free_mb)
    rows = _records(log, RECOVERY_LOG_COLUMNS)
    if len(rows) != 1:
        return EvalOutcome(EvalStatus.UNKNOWN, "Expected one recovery log row.", details)
    metrics = _space_metrics(rows[0], "TOTAL_SPACE_MB", "USED_SPACE_MB")
    if metrics is None:
        return EvalOutcome(EvalStatus.UNKNOWN, "Invalid recovery log metrics.", details)
    total, used, free, pct = metrics
    details.update(total_mb=total, used_mb=used, free_mb=free, pct_utilized=pct)
    if pct > max_pct_utilized or (min_free_mb is not None and free < min_free_mb):
        return EvalOutcome(EvalStatus.WAIT, "Insufficient recovery log space.", details)
    return EvalOutcome(EvalStatus.SUCCESS, "Recovery log space is sufficient.", details)


def evaluate_db_space(
    dbspace: CommandResult, *, max_pct_utilized: float = 85.0, min_free_mb: float | None = None
) -> EvalOutcome:
    """Require every database filesystem to meet both limits."""
    details = _space_limits("db_space", max_pct_utilized, min_free_mb)
    rows = _records(dbspace, DB_SPACE_COLUMNS)
    details.update(
        location_count=len(rows),
        worst_pct_utilized=None,
        min_free_mb_observed=None,
        breached_count=None,
    )
    if not rows:
        return EvalOutcome(EvalStatus.UNKNOWN, "No database filesystems returned.", details)
    worst = 0.0
    least_free = math.inf
    breached = 0
    for row in rows:
        metrics = _space_metrics(row, "TOTAL_FS_SIZE_MB", "USED_FS_SIZE_MB")
        if metrics is None:
            return EvalOutcome(EvalStatus.UNKNOWN, "Invalid database filesystem metrics.", details)
        _, _, free, pct = metrics
        worst = max(worst, pct)
        least_free = min(least_free, free)
        if pct > max_pct_utilized or (min_free_mb is not None and free < min_free_mb):
            breached += 1
    details.update(
        worst_pct_utilized=worst, min_free_mb_observed=least_free, breached_count=breached
    )
    if breached:
        return EvalOutcome(EvalStatus.WAIT, "Insufficient database filesystem space.", details)
    return EvalOutcome(EvalStatus.SUCCESS, "All database filesystems meet limits.", details)


def evaluate_file_scratch_headroom(
    pools: CommandResult,
    devclasses: CommandResult,
    *,
    stgpool_name: str,
    min_free_scratch: int = 1,
    min_free_scratch_pct: float | None = None,
) -> EvalOutcome:
    """Check the FILE scratch quota, independent of physical disk space."""
    if type(min_free_scratch) is not int or min_free_scratch < 0:
        raise StorageProtectConfigError("min_free_scratch must be a nonnegative integer.")
    if min_free_scratch_pct is not None:
        validate_threshold(min_free_scratch_pct, "min_free_scratch_pct", percentage=True)
    pool = _required_name(stgpool_name, "stgpool_name")
    details: dict[str, Any] = {
        "schema_version": 1,
        "check": "file_scratch_headroom",
        "scope": "scratch_quota_only",
        "stgpool_name": pool,
        "min_free_scratch": min_free_scratch,
        "min_free_scratch_pct": min_free_scratch_pct,
    }
    rows = [r for r in _records(pools, FILE_SCRATCH_COLUMNS) if _name(r["STGPOOL_NAME"]) == pool]
    if not rows:
        return EvalOutcome(EvalStatus.FAILURE, f"Storage pool {pool} does not exist.", details)
    if len(rows) != 1:
        return EvalOutcome(EvalStatus.UNKNOWN, "Duplicate storage pool.", details)
    row = rows[0]
    devclass = _name(row["DEVCLASS"])
    types = [
        _name(r["DEVTYPE"])
        for r in _records(devclasses, DEVCLASS_COLUMNS)
        if _name(r["DEVCLASS_NAME"]) == devclass
    ]
    if not devclass or types != ["FILE"]:
        return EvalOutcome(EvalStatus.UNKNOWN, "Expected one FILE device class.", details)
    if _name(row["ACCESS"]) != "READWRITE":
        return EvalOutcome(EvalStatus.UNKNOWN, "Pool lacks READWRITE access.", details)
    maximum = to_optional_int(row["MAXSCRATCH"])
    used = to_optional_int(row["NUMSCRATCHUSED"])
    if maximum is None or maximum <= 0 or used is None or not 0 <= used <= maximum:
        return EvalOutcome(EvalStatus.UNKNOWN, "Invalid scratch quota metrics.", details)
    free = maximum - used
    pct = free / maximum * 100
    details.update(maxscratch=maximum, numscratchused=used, free_scratch=free, free_scratch_pct=pct)
    if free < min_free_scratch or (min_free_scratch_pct is not None and pct < min_free_scratch_pct):
        return EvalOutcome(EvalStatus.WAIT, "Insufficient free scratch quota.", details)
    return EvalOutcome(EvalStatus.SUCCESS, "Free scratch quota is sufficient.", details)


def monitored_msg_numbers(
    msg_numbers: Sequence[int], exclude_msg_numbers: Sequence[int] | None, min_occurrences: int
) -> list[int]:
    """Validate message numbers before embedding them in SQL."""
    if type(min_occurrences) is not int or min_occurrences < 1:
        raise StorageProtectConfigError("min_occurrences must be a positive integer.")
    if not msg_numbers:
        raise StorageProtectConfigError("msg_numbers must not be empty.")
    excluded = () if exclude_msg_numbers is None else exclude_msg_numbers
    for numbers in (msg_numbers, excluded):
        if (
            not isinstance(numbers, Sequence)
            or isinstance(numbers, (str, bytes))
            or any(type(n) is not int or n < 0 for n in numbers)
        ):
            raise StorageProtectConfigError("Message numbers must be nonnegative integers.")
    active = sorted(set(msg_numbers).difference(excluded))
    if not active:
        raise StorageProtectConfigError("All msg_numbers are excluded by exclude_msg_numbers.")
    return active


def evaluate_activity_log_alerts(
    actlog: CommandResult,
    *,
    msg_numbers: Sequence[int],
    min_occurrences: int = 1,
    exclude_msg_numbers: Sequence[int] | None = None,
) -> EvalOutcome:
    """Apply the threshold per message number, even across repeated result rows."""
    wanted = set(monitored_msg_numbers(msg_numbers, exclude_msg_numbers, min_occurrences))
    details: dict[str, Any] = {
        "schema_version": 1,
        "check": "activity_log_alert",
        "min_occurrences": min_occurrences,
    }
    counts: dict[int, int] = {}
    for row in _records(actlog, ACTLOG_ALERT_COLUMNS):
        number = to_optional_int(row["MSGNO"])
        count = to_optional_int(row["CNT"])
        if number is None or number < 0 or count is None or count < 0:
            return EvalOutcome(EvalStatus.UNKNOWN, "Invalid activity log counts.", details)
        if number in wanted:
            counts[number] = counts.get(number, 0) + count
    alerts = sorted(n for n, count in counts.items() if count >= min_occurrences)
    details.update(
        total_matches=sum(counts[n] for n in alerts),
        alert_counts={str(n): counts[n] for n in alerts[:20]},
    )
    if alerts:
        return EvalOutcome(EvalStatus.FAILURE, "Activity log alert threshold reached.", details)
    return EvalOutcome(EvalStatus.SUCCESS, "No activity log alert threshold reached.", details)


def evaluate_certificate_expiry(
    status: CommandResult,
    *,
    now: datetime,
    min_days_remaining: float = 30.0,
    server_timezone: str | None = None,
) -> EvalOutcome:
    """Compare both possible UTC instants during a repeated local hour."""
    validate_threshold(min_days_remaining, "min_days_remaining")
    now_utc = to_utc(now, None)
    details: dict[str, Any] = {
        "schema_version": 1,
        "check": "certificate_expiry",
        "min_days_remaining": min_days_remaining,
        "days_remaining": None,
        "expires_at_utc": None,
    }
    rows = _records(status, CERT_STATUS_COLUMNS)
    if len(rows) != 1:
        return EvalOutcome(EvalStatus.UNKNOWN, "Expected one certificate status row.", details)
    details["server_name"] = _name(rows[0]["SERVER_NAME"])
    try:
        early, late = _parse_both_folds(rows[0]["CERTIFICATE_EXPIRE_DATE"], server_timezone)
    except (StorageProtectProtocolError, StorageProtectConfigError) as exc:
        return EvalOutcome(EvalStatus.UNKNOWN, str(exc), details)
    if early is None or late is None:
        return EvalOutcome(EvalStatus.UNKNOWN, "Certificate expiry is missing.", details)
    days = (early - now_utc).total_seconds() / 86400
    later_days = (late - now_utc).total_seconds() / 86400
    if (days < min_days_remaining) != (later_days < min_days_remaining):
        return EvalOutcome(EvalStatus.UNKNOWN, "DST makes certificate expiry ambiguous.", details)
    details.update(days_remaining=days, expires_at_utc=early.isoformat())
    if days < min_days_remaining:
        return EvalOutcome(EvalStatus.FAILURE, "Certificate lifetime is too short.", details)
    return EvalOutcome(EvalStatus.SUCCESS, "Certificate lifetime is sufficient.", details)


def _error_count(value: Any, column: str) -> int | None:
    try:
        count = _optional_int(value, column)
    except (StorageProtectProtocolError, OverflowError):
        return None
    return count if count is not None and count >= 0 else None


def evaluate_volume_errors(
    volumes: CommandResult,
    *,
    stgpool_name: str | None = None,
    max_read_errors: int = 0,
    max_write_errors: int = 0,
    require_readwrite: bool = True,
) -> EvalOutcome:
    """Count affected volumes, retaining at most 20 names for event metadata."""
    for label, limit in (
        ("max_read_errors", max_read_errors),
        ("max_write_errors", max_write_errors),
    ):
        if type(limit) is not int or limit < 0:
            raise StorageProtectConfigError(f"{label} must be a nonnegative integer.")
    if not isinstance(require_readwrite, bool):
        raise StorageProtectConfigError("require_readwrite must be a boolean.")
    pool = None if stgpool_name is None else _required_name(stgpool_name, "stgpool_name")
    sample: list[str] = []
    errors = unknown = checked = 0
    for row in _records(volumes, VOLUME_COLUMNS):
        if pool is not None and _name(row["STGPOOL_NAME"]) != pool:
            continue
        checked += 1
        reads = _error_count(row["READ_ERRORS"], "READ_ERRORS")
        writes = _error_count(row["WRITE_ERRORS"], "WRITE_ERRORS")
        if reads is None or writes is None:
            unknown += 1
        if (
            (require_readwrite and _name(row["ACCESS"]) != "READWRITE")
            or _name(row["ERROR_STATE"]) == "YES"
            or (reads is not None and reads > max_read_errors)
            or (writes is not None and writes > max_write_errors)
        ):
            errors += 1
            if len(sample) < 20:
                sample.append(str(row["VOLUME_NAME"]))
    details = {
        "schema_version": 1,
        "check": "volume_error",
        "stgpool_name": pool,
        "checked_volumes": checked,
        "error_volume_count": errors,
        "unknown_volume_count": unknown,
        "sample_volumes": sample,
    }
    if errors:
        return EvalOutcome(EvalStatus.FAILURE, f"{errors} volume(s) failed policy.", details)
    if unknown:
        return EvalOutcome(EvalStatus.UNKNOWN, "Invalid volume error counts.", details)
    return EvalOutcome(EvalStatus.SUCCESS, "No volume errors exceed policy.", details)


def _total_mb(rows: Sequence[dict[str, Any]], column: str) -> float | None:
    """An incomplete total is unknown, even when some measurements are available."""
    total = 0.0
    for row in rows:
        if row[column] is None:
            return None
        total += row[column]
    return total if math.isfinite(total) else None


def evaluate_capacity(
    pools: Sequence[CommandResult],
    occupancy: Sequence[CommandResult],
    *,
    max_pct_utilized: float | None = None,
    expected_pools: Sequence[str] | None = None,
    expected_nodes: Sequence[str] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Normalize each batch independently, including reordered REST headers."""
    if max_pct_utilized is not None:
        validate_threshold(max_pct_utilized, "max_pct_utilized", percentage=True)
    pool_rows: list[dict[str, Any]] = []
    node_rows: list[dict[str, Any]] = []
    for batch in pools:
        for row in _records(batch, STGPOOL_COLUMNS):
            metrics = _pool_metrics(row)
            pct = metrics["pct_utilized"]
            pool_rows.append(
                {
                    "record_type": "stgpool",
                    **metrics,
                    "pooltype": row["POOLTYPE"],
                    "devclass": row["DEVCLASS"],
                    "over_threshold": (
                        None if pct is None or max_pct_utilized is None else pct > max_pct_utilized
                    ),
                }
            )
    for batch in occupancy:
        for row in _records(batch, AUDITOCC_COLUMNS):
            node_rows.append(
                {
                    "record_type": "auditocc",
                    "node_name": _name(row["NODE_NAME"]),
                    **{key.lower(): _nonnegative(row[key]) for key in AUDITOCC_COLUMNS[1:]},
                }
            )
    seen_pools = {r["stgpool_name"] for r in pool_rows if r["stgpool_name"]}
    seen_nodes = {r["node_name"] for r in node_rows if r["node_name"]}
    missing_pools = (
        sorted({_required_name(p, "stgpool_names item") for p in expected_pools} - seen_pools)
        if expected_pools is not None
        else []
    )
    missing_nodes = (
        sorted({_required_name(n, "node_names item") for n in expected_nodes} - seen_nodes)
        if expected_nodes is not None
        else []
    )
    missing_rows: list[dict[str, Any]] = [
        {"record_type": "missing_stgpool", "stgpool_name": name} for name in missing_pools
    ] + [{"record_type": "missing_auditocc", "node_name": name} for name in missing_nodes]
    over = sum(r["over_threshold"] is True for r in pool_rows)
    unknown_util = sum(r["pct_utilized"] is None for r in pool_rows)
    threshold_ok = (
        True
        if max_pct_utilized is None
        else (over == 0 and unknown_util == 0 and len(pool_rows) > 0)
    )
    passed = threshold_ok and not missing_pools and not missing_nodes
    summary = {
        "schema_version": 1,
        "pool_count": len(pool_rows),
        "node_count": len(node_rows),
        "missing_pools": missing_pools,
        "missing_nodes": missing_nodes,
        "total_est_capacity_mb": _total_mb(pool_rows, "est_capacity_mb"),
        "total_auditocc_mb": _total_mb(node_rows, "total_mb"),
        "pools_over_threshold": over,
        "pools_unknown_utilization": unknown_util,
        "pools_unknown_capacity": sum(r["est_capacity_mb"] is None for r in pool_rows),
        "passed": passed,
    }
    return summary, pool_rows + node_rows + missing_rows


def evaluate_node_governance(
    nodes: CommandResult,
    associations: CommandResult,
    *,
    domain_name: str | None = None,
    fail_on_locked: bool = False,
    fail_on_unassociated: bool = False,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Join on both domain and node. Multiple schedules still count as one association."""
    domain = None if domain_name is None else _required_name(domain_name, "domain_name")
    associated = {
        (_name(row["DOMAIN_NAME"]), _name(row["NODE_NAME"]))
        for row in _records(associations, AUDIT_ASSOCIATION_COLUMNS)
        if _name(row["SCHEDULE_NAME"]) and _name(row["DOMAIN_NAME"]) and _name(row["NODE_NAME"])
    }
    rows: list[dict[str, Any]] = []
    for row in _records(nodes, GOVERNANCE_NODE_COLUMNS):
        node_domain, node = _name(row["DOMAIN_NAME"]), _name(row["NODE_NAME"])
        if domain is not None and node_domain != domain:
            continue
        locked = _name(row["LOCKED"])
        if not node or locked not in ("YES", "NO"):
            raise StorageProtectProtocolError("Invalid NODE_NAME or LOCKED in NODES.")
        rows.append(
            {
                "node_name": node,
                "domain_name": node_domain or None,
                "locked": locked == "YES",
                "unassociated": (node_domain, node) not in associated,
            }
        )
    locked_count = sum(r["locked"] for r in rows)
    unassociated_count = sum(r["unassociated"] for r in rows)
    empty_domain = domain is not None and len(rows) == 0
    summary = {
        "schema_version": 1,
        "total_nodes": len(rows),
        "locked_nodes": locked_count,
        "unassociated_nodes": unassociated_count,
        "empty_domain": empty_domain,
        "passed": not (
            (fail_on_locked and locked_count)
            or (fail_on_unassociated and unassociated_count)
            or (empty_domain and (fail_on_locked or fail_on_unassociated))
        ),
        "report_rows": len(rows),
    }
    return summary, rows


def _effective_privilege(value: object, system: bool) -> bool | None:
    if system and _name(value) == "** INCLUDED WITH SYSTEM PRIVILEGE **":
        return True
    return to_yes_no(value)


def evaluate_admin_privileges(
    admins: CommandResult,
    *,
    allowed_system_admins: Sequence[str] | None = None,
    fail_on_unexpected_system_admin: bool = False,
    fail_on_locked: bool = False,
    require_mfa_for_system: bool = False,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Audit effective privileges. An empty allowlist permits no system administrators."""
    if isinstance(allowed_system_admins, str):
        raise StorageProtectConfigError("allowed_system_admins must be a sequence of names.")
    allowed = (
        {_required_name(name, "administrator") for name in allowed_system_admins}
        if allowed_system_admins is not None
        else None
    )
    rows: list[dict[str, Any]] = []
    unexpected_names: list[str] = []
    for row in _records(admins, ADMIN_PRIVILEGE_COLUMNS):
        name = _name(row["ADMIN_NAME"])
        system = to_yes_no(row["SYSTEM_PRIV"])
        locked = to_yes_no(row["LOCKED"])
        if not name or system is None or locked is None:
            raise StorageProtectProtocolError("Invalid ADMIN_NAME, SYSTEM_PRIV or LOCKED.")
        mfa = to_yes_no(row["MFA_REQUIRED"])
        ssl = row["SSL_REQUIRED"]
        unexpected = system and allowed is not None and name not in allowed
        if unexpected and len(unexpected_names) < 20:
            unexpected_names.append(name)
        rows.append(
            {
                "admin_name": name,
                "system_priv": system,
                "policy_priv": _effective_privilege(row["POLICY_PRIV"], system),
                "storage_priv": _effective_privilege(row["STORAGE_PRIV"], system),
                "operator_priv": _effective_privilege(row["OPERATOR_PRIV"], system),
                "client_access": _effective_privilege(row["CLIENT_ACCESS"], system),
                "cmd_approver": to_yes_no(row["CMD_APPROVER"]),
                "locked": locked,
                "invalid_pw_count": to_optional_int(row["INVALID_PW_COUNT"]),
                "mfa_required": mfa,
                "ssl_required": "Default" if _name(ssl) == "DEFAULT" else to_yes_no(ssl),
                "unexpected_system_admin": unexpected,
                "mfa_missing_system_admin": system and mfa is not True,
            }
        )
    locked_count = sum(r["locked"] for r in rows)
    unexpected_count = sum(r["unexpected_system_admin"] for r in rows)
    missing_count = sum(r["mfa_missing_system_admin"] for r in rows)
    summary = {
        "schema_version": 1,
        "total_admins": len(rows),
        "system_admins": sum(r["system_priv"] for r in rows),
        "unexpected_system_admins": unexpected_count,
        "unexpected_system_admin_names": unexpected_names,
        "locked_admins": locked_count,
        "mfa_missing_system_admins": missing_count,
        "passed": not (
            (fail_on_unexpected_system_admin and unexpected_count)
            or (fail_on_locked and locked_count)
            or (require_mfa_for_system and missing_count)
        ),
        "report_rows": len(rows),
    }
    return summary, rows


def evaluate_server_health(
    status: CommandResult,
    database: CommandResult,
    pools: CommandResult,
    volumes: CommandResult,
    certificate: CommandResult | None = None,
    *,
    now: datetime,
    server_timezone: str | None = None,
    max_db_backup_age_hours: float | None = 24,
    fail_on_pool_access: bool = True,
    fail_on_volume_errors: bool = True,
    check_certificate_expiry: bool = True,
    min_certificate_days: float = 30.0,
    clock_skew_tolerance: timedelta = timedelta(minutes=2),
) -> dict[str, Any]:
    """Combine the independent snapshot queries into a bounded health summary."""
    now_utc = to_utc(now, None)
    servers = _records(status, SERVER_STATUS_COLUMNS)
    databases = _records(database, DB_BACKUP_COLUMNS)
    if len(servers) != 1 or len(databases) != 1:
        raise StorageProtectProtocolError("Expected exactly one STATUS row and one DB row.")
    server = normalize_server_row(servers[0])
    issues: list[str] = []
    if max_db_backup_age_hours is not None:
        validate_threshold(max_db_backup_age_hours, "max_db_backup_age_hours")
    try:
        backup, later = _parse_both_folds(databases[0]["LAST_BACKUP_DATE"], server_timezone)
    except (StorageProtectConfigError, StorageProtectProtocolError):
        backup = later = None
    age = max(0.0, (now_utc - backup).total_seconds() / 3600) if backup is not None else None
    latest_allowed = now_utc + clock_skew_tolerance
    if max_db_backup_age_hours is not None and (
        age is None or age > max_db_backup_age_hours or later is None or later > latest_allowed
    ):
        issues.append("db_backup")
    pool_rows = _records(pools, STGPOOL_COLUMNS)
    unavailable = [
        _name(row["STGPOOL_NAME"]) for row in pool_rows if _name(row["ACCESS"]) != "READWRITE"
    ]
    if fail_on_pool_access and not pool_rows:
        issues.append("no_pools")
    if fail_on_pool_access and unavailable:
        issues.append("pool_access")
    volume = evaluate_volume_errors(volumes)
    if fail_on_volume_errors and volume.status is not EvalStatus.SUCCESS:
        issues.append("volume_errors")

    cert: dict[str, Any]
    if not check_certificate_expiry:
        cert = {"certificate_status": "disabled"}
    elif certificate is None:
        cert = {"certificate_status": "unsupported"}
    else:
        expiry = evaluate_certificate_expiry(
            certificate,
            now=now_utc,
            server_timezone=server_timezone,
            min_days_remaining=min_certificate_days,
        )
        cert = {"certificate_status": expiry.status.value, **expiry.details}
        if expiry.status is not EvalStatus.SUCCESS:
            issues.append("certificate_expiry")
    return {
        "schema_version": 1,
        "server": server,
        "db_backup": {
            "database_name": databases[0]["DATABASE_NAME"],
            "last_backup_utc": backup.isoformat() if backup else None,
            "age_hours": age,
        },
        "pools": {
            "pool_count": len(pool_rows),
            "non_readwrite_count": len(unavailable),
            "sample_pools": unavailable[:20],
        },
        "volumes": dict(volume.details),
        "certificate": cert,
        "healthy": not issues,
        "issues": issues,
    }
