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
    CERT_STATUS_COLUMNS,
    DB_ACTLOG_COLUMNS,
    DB_BACKUP_COLUMNS,
    DB_COMPLETION_MSGNOS,
    EVENT_COLUMNS,
    FILESPACE_COLUMNS,
    NODE_COLUMNS,
    PROCESS_COLUMNS,
    PROCESS_COMPLETION_MSGNOS,
    PROCESS_START_MSGNO,
    STATUS_RETENTION_COLUMNS,
    STGPOOL_COLUMNS,
    VM_BACKUP_COLUMNS,
    VM_FILESPACE_PREFIX,
    VM_RESTORE_POINT_HL_NAME,
    VOLUME_COLUMNS,
    EvalOutcome,
    EvalStatus,
    evaluate_certificate_expiry,
    evaluate_db_backup,
    evaluate_db_backup_actlog,
    evaluate_event,
    evaluate_node_freshness,
    evaluate_process,
    evaluate_stgpool_usage,
    evaluate_vm_freshness,
    evaluate_volume_errors,
    is_process_running,
)
from storage_protect_airflow_provider.exceptions import StorageProtectConfigError
from storage_protect_airflow_provider.result import CommandResult
from storage_protect_airflow_provider.sql import (
    build_filtered_select,
    build_select,
    time_lower_bound,
    time_upper_bound,
)
from storage_protect_airflow_provider.time_window import TimeWindow
from storage_protect_airflow_provider.validation import validate_identifier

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
    """Age of the last database backup (``DB`` table or type-specific ``ACTLOG``)."""

    kind: ClassVar[str] = "db_backup"

    max_age_seconds: float
    server_timezone: str | None
    backup_type: str = "full"
    use_actlog: bool = False

    def to_dict(self) -> dict[str, Any]:
        # Keep v1 wire format for default full DB.LAST_BACKUP_DATE checks (rolling upgrade safe).
        if self.backup_type == "full" and not self.use_actlog:
            return {
                "schema_version": 1,
                "kind": self.kind,
                "max_age_seconds": self.max_age_seconds,
                "server_timezone": self.server_timezone,
            }
        return {
            "schema_version": 2,
            "kind": self.kind,
            "max_age_seconds": self.max_age_seconds,
            "server_timezone": self.server_timezone,
            "backup_type": self.backup_type,
            "use_actlog": self.use_actlog,
        }

    def steps(self) -> Steps:
        if not isinstance(self.backup_type, str) or self.backup_type not in DB_COMPLETION_MSGNOS:
            raise StorageProtectConfigError(
                f"Unsupported backup_type {self.backup_type!r}; "
                "choose 'full', 'incr', 'snapshot' or 'any'."
            )
        if not isinstance(self.use_actlog, bool):
            raise StorageProtectConfigError("use_actlog must be a boolean.")
        max_age = timedelta(seconds=self.max_age_seconds)
        if self.backup_type == "full" and not self.use_actlog:
            database = yield build_select(DB_BACKUP_COLUMNS, "db"), len(DB_BACKUP_COLUMNS)
            return evaluate_db_backup(
                database,
                now=datetime.now(UTC),
                max_age=max_age,
                server_timezone=self.server_timezone,
            )

        query_now = datetime.now(UTC)
        msgnos = ",".join(map(str, DB_COMPLETION_MSGNOS[self.backup_type]))
        actlog_sql = build_select(
            DB_ACTLOG_COLUMNS,
            "actlog",
            [
                time_lower_bound("date_time", query_now - max_age, self.server_timezone),
                f"msgno in ({msgnos})",
                "originator='SERVER'",
            ],
        )
        actlog = yield actlog_sql, len(DB_ACTLOG_COLUMNS)
        # Fast path: if a valid completion is already present, skip retention queries.
        preliminary = evaluate_db_backup_actlog(
            actlog,
            None,
            None,
            now=datetime.now(UTC),
            max_age=max_age,
            backup_type=self.backup_type,
            server_timezone=self.server_timezone,
        )
        if preliminary.status is EvalStatus.SUCCESS:
            return preliminary
        status_ret = yield (
            build_select(STATUS_RETENTION_COLUMNS, "status"),
            len(STATUS_RETENTION_COLUMNS),
        )
        coverage = yield (
            "select min(date_time),count(*) from actlog "
            "where originator='SERVER' and servername is null",
            2,
        )
        return evaluate_db_backup_actlog(
            actlog,
            status_ret,
            coverage,
            now=datetime.now(UTC),
            max_age=max_age,
            backup_type=self.backup_type,
            server_timezone=self.server_timezone,
        )


@dataclass
class NodeFreshnessCheck(Check):
    """Regular OS filespace incremental backup freshness for one node."""

    kind: ClassVar[str] = "node_freshness"

    node_name: str
    filespaces: list[str] | None
    max_age_seconds: float
    server_timezone: str | None
    unsupported_filespace_behavior: str = "unknown"

    def steps(self) -> Steps:
        node = validate_identifier(self.node_name, "node_name").upper()
        condition = f"node_name='{node}'"
        nodes = yield build_select(NODE_COLUMNS, "nodes", [condition]), len(NODE_COLUMNS)
        spaces = yield (
            build_select(FILESPACE_COLUMNS, "filespaces", [condition]),
            len(FILESPACE_COLUMNS),
        )
        return evaluate_node_freshness(
            nodes,
            spaces,
            node_name=node,
            filespaces=self.filespaces,
            now=datetime.now(UTC),
            max_age=timedelta(seconds=self.max_age_seconds),
            server_timezone=self.server_timezone,
            unsupported_filespace_behavior=self.unsupported_filespace_behavior,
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


@dataclass
class StgpoolUsageCheck(Check):
    """Check a single storage pool for writable space."""

    kind: ClassVar[str] = "stgpool_usage"
    stgpool_name: str
    max_pct_utilized: float = 85.0
    min_free_mb: float | None = None

    def steps(self) -> Steps:
        pool = validate_identifier(self.stgpool_name, "stgpool_name")
        sql = build_filtered_select(STGPOOL_COLUMNS, "stgpools", "stgpool_name", pool)
        pools = yield sql, len(STGPOOL_COLUMNS)
        return evaluate_stgpool_usage(
            pools,
            stgpool_name=pool,
            max_pct_utilized=self.max_pct_utilized,
            min_free_mb=self.min_free_mb,
        )


@dataclass
class CertificateExpiryCheck(Check):
    """Check the server certificate using the connection's timezone for CLI timestamps."""

    kind: ClassVar[str] = "certificate_expiry"
    min_days_remaining: float = 30.0
    server_timezone: str | None = None

    def steps(self) -> Steps:
        # Probe COLUMNS first so older servers (e.g. SP 8.1.27) return UNKNOWN
        # instead of an empty HTTP 500 from REST API.
        col_check = yield (
            build_select(
                ("TABNAME", "COLNAME"),
                "columns",
                ("tabname='STATUS'", "colname='CERTIFICATE_EXPIRE_DATE'"),
            ),
            2,
        )
        if not col_check.rows:
            return EvalOutcome(
                EvalStatus.UNKNOWN,
                "STATUS.CERTIFICATE_EXPIRE_DATE is unsupported on this server.",
                {
                    "schema_version": 1,
                    "check": "certificate_expiry",
                    "min_days_remaining": self.min_days_remaining,
                    "days_remaining": None,
                    "expires_at_utc": None,
                },
            )
        status = yield build_select(CERT_STATUS_COLUMNS, "status"), len(CERT_STATUS_COLUMNS)
        return evaluate_certificate_expiry(
            status,
            now=datetime.now(UTC),
            min_days_remaining=self.min_days_remaining,
            server_timezone=self.server_timezone,
        )


@dataclass
class VolumeErrorCheck(Check):
    """Check all volumes or the volumes in a single storage pool."""

    kind: ClassVar[str] = "volume_error"
    stgpool_name: str | None = None
    max_read_errors: int = 0
    max_write_errors: int = 0
    require_readwrite: bool = True

    def steps(self) -> Steps:
        sql = build_filtered_select(VOLUME_COLUMNS, "volumes", "stgpool_name", self.stgpool_name)
        volumes = yield sql, len(VOLUME_COLUMNS)
        return evaluate_volume_errors(
            volumes,
            stgpool_name=self.stgpool_name,
            max_read_errors=self.max_read_errors,
            max_write_errors=self.max_write_errors,
            require_readwrite=self.require_readwrite,
        )


_CHECK_TYPES: dict[str, type[Check]] = {
    check_type.kind: check_type
    for check_type in (
        ProcessCheck,
        EventCheck,
        DbBackupCheck,
        VmFreshnessCheck,
        NodeFreshnessCheck,
        StgpoolUsageCheck,
        CertificateExpiryCheck,
        VolumeErrorCheck,
    )
}

_SUPPORTED_SCHEMA_VERSIONS = frozenset({1, 2})


def check_from_dict(data: Mapping[str, Any]) -> Check:
    """Rebuild a check from ``Check.to_dict()``."""
    values = dict(data)
    schema_version = values.pop("schema_version", 1)
    if type(schema_version) is not int or schema_version not in _SUPPORTED_SCHEMA_VERSIONS:
        raise StorageProtectConfigError(
            f"Unsupported check schema_version: {schema_version!r}; "
            f"expected one of {sorted(_SUPPORTED_SCHEMA_VERSIONS)}."
        )
    check_type = _CHECK_TYPES.get(str(values.pop("kind", None)))
    if check_type is None:
        raise StorageProtectConfigError(f"Unknown check: {data.get('kind')!r}.")
    if schema_version == 2 and check_type is not DbBackupCheck:
        raise StorageProtectConfigError(
            f"Unsupported check schema_version: 2 for check {check_type.kind!r}."
        )
    if check_type is DbBackupCheck:
        if schema_version == 1 and ("backup_type" in values or "use_actlog" in values):
            raise StorageProtectConfigError(
                "DbBackupCheck schema_version=1 does not allow 'backup_type' or 'use_actlog'."
            )
        if schema_version == 2:
            if "backup_type" not in values or "use_actlog" not in values:
                raise StorageProtectConfigError(
                    "DbBackupCheck schema_version=2 requires 'backup_type' and 'use_actlog'."
                )
            if not isinstance(values["use_actlog"], bool):
                raise StorageProtectConfigError("DbBackupCheck 'use_actlog' must be a boolean.")
            if (
                not isinstance(values["backup_type"], str)
                or values["backup_type"] not in DB_COMPLETION_MSGNOS
            ):
                raise StorageProtectConfigError(
                    f"Unsupported backup_type {values['backup_type']!r} in DbBackupCheck."
                )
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
