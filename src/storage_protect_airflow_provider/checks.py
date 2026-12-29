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
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar

from storage_protect_airflow_provider.evaluators import (
    ACTLOG_ALERT_COLUMNS,
    ACTLOG_COLUMNS,
    ADMIN_EVENT_COLUMNS,
    ADMIN_SCHEDULE_COLUMNS,
    ARCHIVE_LOG_COLUMNS,
    CERT_STATUS_COLUMNS,
    CONTAINER_COLUMNS,
    DAMAGED_FILES_COLUMNS,
    DB_ACTLOG_COLUMNS,
    DB_BACKUP_COLUMNS,
    DB_COMPLETION_MSGNOS,
    DB_SPACE_COLUMNS,
    DEVCLASS_COLUMNS,
    EVENT_COLUMNS,
    FILE_SCRATCH_COLUMNS,
    FILESPACE_COLUMNS,
    NODE_COLUMNS,
    PROCESS_COLUMNS,
    PROCESS_COMPLETION_MSGNOS,
    PROCESS_START_MSGNO,
    RECOVERY_LOG_COLUMNS,
    SCHEDULED_COMMAND_MSGNOS,
    STATUS_RETENTION_COLUMNS,
    STGPOOL_COLUMNS,
    STGPOOL_DIRECTORY_COLUMNS,
    STGPOOL_TYPE_COLUMNS,
    VM_BACKUP_COLUMNS,
    VM_FILESPACE_PREFIX,
    VM_RESTORE_POINT_HL_NAME,
    VOLUME_COLUMNS,
    AdminRun,
    EvalOutcome,
    EvalStatus,
    admin_command_mode,
    admin_schedule_command,
    container_pool_problem,
    directory_pools,
    evaluate_activity_log_alerts,
    evaluate_admin_event,
    evaluate_archive_log_usage,
    evaluate_certificate_expiry,
    evaluate_damaged_data,
    evaluate_db_backup,
    evaluate_db_backup_actlog,
    evaluate_db_space,
    evaluate_event,
    evaluate_file_scratch_headroom,
    evaluate_node_freshness,
    evaluate_process,
    evaluate_recovery_log_usage,
    evaluate_stgpool_directories,
    evaluate_stgpool_usage,
    evaluate_vm_freshness,
    evaluate_volume_errors,
    is_process_running,
    link_admin_processes,
    monitored_msg_numbers,
    parse_admin_runs,
)
from storage_protect_airflow_provider.exceptions import StorageProtectConfigError
from storage_protect_airflow_provider.result import CommandResult
from storage_protect_airflow_provider.schema import ColumnProbe
from storage_protect_airflow_provider.sql import (
    build_filtered_select,
    build_select,
    time_lower_bound,
    time_upper_bound,
)
from storage_protect_airflow_provider.time_window import (
    TimeWindow,
    format_server_time,
    parse_server_timestamp,
)
from storage_protect_airflow_provider.validation import (
    validate_command,
    validate_identifier,
    validate_timeout,
)

# SQL text and number of selected columns.
Query = tuple[str, int]
Steps = Generator[Query, CommandResult, EvalOutcome]

_GRACE_POLL_SECONDS = 10.0
CHECK_SCHEMA_VERSION = 1


def _confirm_empty(sql: str, width: int) -> Generator[Query, CommandResult, CommandResult]:
    """Re-issue a read once on an empty result to guard against lock-conflict ANR2034E."""
    result = yield sql, width
    if not result.rows:
        result = yield sql, width
    return result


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
        # Do not filter on ACTLOG.PROCESS (sub-processes can log the parent's closing
        # message under their own ID) and do not set an upper bound (long processes).
        actlog_conditions = [
            time_lower_bound("date_time", criteria["start_time"], self.server_timezone),
            f"msgno in ({msgnos})",
        ]
        if self.process_id < 1000:
            actlog_conditions.append(f"message like '%{self.process_id}%'")
        actlog_query = (
            build_select(ACTLOG_COLUMNS, "actlog", actlog_conditions),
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
        nodes = yield from _confirm_empty(
            build_select(NODE_COLUMNS, "nodes", [condition]), len(NODE_COLUMNS)
        )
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
        pools = yield from _confirm_empty(sql, len(STGPOOL_COLUMNS))
        return evaluate_stgpool_usage(
            pools,
            stgpool_name=pool,
            max_pct_utilized=self.max_pct_utilized,
            min_free_mb=self.min_free_mb,
        )


@dataclass
class RecoveryLogUsageCheck(Check):
    """Check the active recovery log and, on request, the file system of the archive log."""

    kind: ClassVar[str] = "recovery_log_usage"
    max_pct_utilized: float = 80.0
    min_free_mb: float | None = None
    check_archive_log: bool = False
    archive_max_pct_utilized: float | None = None
    archive_min_free_mb: float | None = None

    def to_dict(self) -> dict[str, Any]:
        data = super().to_dict()
        # A triggerer that still runs the previous version accepts the default check.
        for name in ("check_archive_log", "archive_max_pct_utilized", "archive_min_free_mb"):
            if data[name] is None or data[name] is False:
                del data[name]
        return data

    def steps(self) -> Steps:
        if not isinstance(self.check_archive_log, bool):
            raise StorageProtectConfigError("check_archive_log must be a boolean.")
        if not self.check_archive_log and (
            self.archive_max_pct_utilized is not None or self.archive_min_free_mb is not None
        ):
            raise StorageProtectConfigError("The archive_* limits need check_archive_log=True.")
        log = yield build_select(RECOVERY_LOG_COLUMNS, "log"), len(RECOVERY_LOG_COLUMNS)
        active = evaluate_recovery_log_usage(
            log, max_pct_utilized=self.max_pct_utilized, min_free_mb=self.min_free_mb
        )
        if not self.check_archive_log:
            return active
        probe = ColumnProbe("LOG", ARCHIVE_LOG_COLUMNS)
        found = probe.present((yield probe.query()))
        if found != set(ARCHIVE_LOG_COLUMNS):
            archive = EvalOutcome(
                EvalStatus.UNKNOWN, "The LOG table has no archive log columns on this server."
            )
        else:
            rows = yield build_select(ARCHIVE_LOG_COLUMNS, "log"), len(ARCHIVE_LOG_COLUMNS)
            archive = evaluate_archive_log_usage(
                rows,
                max_pct_utilized=(
                    80.0 if self.archive_max_pct_utilized is None else self.archive_max_pct_utilized
                ),
                min_free_mb=self.archive_min_free_mb,
            )
        details = {**active.details, "archive_log": dict(archive.details)}
        # UNKNOWN is final and must not be hidden behind waiting for the other log.
        for status in (EvalStatus.UNKNOWN, EvalStatus.WAIT):
            reasons = [o.reason for o in (active, archive) if o.status is status]
            if reasons:
                return EvalOutcome(status, " ".join(reasons), details)
        return EvalOutcome(
            EvalStatus.SUCCESS, "Active and archive log space is sufficient.", details
        )


@dataclass
class StgpoolDirectoryCheck(Check):
    """Check every directory of one or of all directory-container pools."""

    kind: ClassVar[str] = "stgpool_directory"
    stgpool_name: str | None = None
    max_pct_utilized: float = 85.0
    min_free_mb: float | None = None
    require_readwrite: bool = True

    def steps(self) -> Steps:
        pool: str | None = None
        if self.stgpool_name is not None:
            pool = validate_identifier(self.stgpool_name, "stgpool_name").upper()
            pools = yield from _confirm_empty(
                build_filtered_select(STGPOOL_TYPE_COLUMNS, "stgpools", "stgpool_name", pool),
                len(STGPOOL_TYPE_COLUMNS),
            )
            if not pools.rows:
                return EvalOutcome(
                    EvalStatus.FAILURE,
                    f"Storage pool {pool} does not exist.",
                    {"schema_version": 1, "check": self.kind, "stgpool_name": pool},
                )
        else:
            pools = yield from _confirm_empty(
                build_filtered_select(STGPOOL_TYPE_COLUMNS, "stgpools", "stgpool_name", None),
                len(STGPOOL_TYPE_COLUMNS),
            )
        directories = yield from _confirm_empty(
            build_filtered_select(STGPOOL_DIRECTORY_COLUMNS, "stgpool_dirs", "stgpool_name", pool),
            len(STGPOOL_DIRECTORY_COLUMNS),
        )
        return evaluate_stgpool_directories(
            directories,
            stgpool_name=pool,
            expected_pools=directory_pools(pools),
            max_pct_utilized=self.max_pct_utilized,
            min_free_mb=self.min_free_mb,
            require_readwrite=self.require_readwrite,
        )


@dataclass
class DamagedDataCheck(Check):
    """Look for damage that the server has already recorded."""

    kind: ClassVar[str] = "damaged_data"
    stgpool_name: str
    server_timezone: str | None = None

    def steps(self) -> Steps:
        pool = validate_identifier(self.stgpool_name, "stgpool_name").upper()
        pools = yield from _confirm_empty(
            build_filtered_select(STGPOOL_TYPE_COLUMNS, "stgpools", "stgpool_name", pool),
            len(STGPOOL_TYPE_COLUMNS),
        )
        problem = container_pool_problem(pools, stgpool_name=pool)
        if problem is not None:
            return problem
        # QUERY DAMAGED TYPE=STATUS is not used: it shows new damage one or two minutes late.
        damaged = yield (
            build_select(("COUNT(*) AS CNT",), "damaged_files"),
            len(DAMAGED_FILES_COLUMNS),
        )
        containers = yield from _confirm_empty(
            build_filtered_select(CONTAINER_COLUMNS, "containers", "stgpool_name", pool),
            len(CONTAINER_COLUMNS),
        )
        return evaluate_damaged_data(
            damaged, containers, stgpool_name=pool, server_timezone=self.server_timezone
        )


@dataclass
class AdminEventCheck(Check):
    """Runs of an administrative schedule, including the background work they started."""

    kind: ClassVar[str] = "admin_event"

    schedule_name: str
    window_start: str
    window_end: str
    min_runs: int
    accept_started: bool
    grace_seconds: float
    server_timezone: str | None
    # Unix time by which a message was first missing: by "<run>" while its processes are
    # not found, and by "<process> <start>" while a closing message is not found.
    missing_since: dict[str, float] = field(default_factory=dict)
    # Why the last response would be an unknown outcome at the deadline, if it would.
    unknown_reason: str | None = None

    def _window(self) -> TimeWindow:
        return TimeWindow(
            datetime.fromisoformat(self.window_start), datetime.fromisoformat(self.window_end)
        )

    def _follow(
        self, run: AdminRun, actlog: CommandResult, missing: dict[str, float]
    ) -> Generator[Query, CommandResult, EvalOutcome]:
        """Return the combined outcome of the background processes of one run."""
        linked = link_admin_processes(
            actlog, run, schedule_name=self.schedule_name, server_timezone=self.server_timezone
        )
        if linked is None:
            since = self.missing_since.get(run.key, time.time())
            if time.time() - since >= self.grace_seconds:
                return EvalOutcome(
                    EvalStatus.UNKNOWN, "its background process was not found in ACTLOG"
                )
            missing[run.key] = since
            return EvalOutcome(EvalStatus.WAIT, "looking for its background process in ACTLOG")
        outcomes = []
        for process_id, started in linked:
            key = f"{process_id} {started.isoformat()}"
            process = ProcessCheck(
                process_id=process_id,
                start_time=started.isoformat(),
                start_tolerance_seconds=300.0,
                grace_seconds=self.grace_seconds,
                process_name=None,
                server_timezone=self.server_timezone,
                disappeared_ts=self.missing_since.get(key),
            )
            outcome = yield from process.steps()
            if outcome.status is EvalStatus.WAIT and process.disappeared_ts is not None:
                missing[key] = process.disappeared_ts
            outcomes.append(outcome)
        for status in (EvalStatus.FAILURE, EvalStatus.UNKNOWN, EvalStatus.WAIT):
            reasons = [outcome.reason for outcome in outcomes if outcome.status is status]
            if reasons:
                return EvalOutcome(status, " ".join(reasons))
        return EvalOutcome(EvalStatus.SUCCESS, " ".join(outcome.reason for outcome in outcomes))

    def steps(self) -> Steps:
        self.unknown_reason = None
        schedule = validate_identifier(self.schedule_name, "schedule_name").upper()
        window = self._window()
        schedules = yield from _confirm_empty(
            build_filtered_select(
                ADMIN_SCHEDULE_COLUMNS, "admin_schedules", "schedule_name", schedule
            ),
            len(ADMIN_SCHEDULE_COLUMNS),
        )
        current = admin_schedule_command(
            schedules, schedule_name=schedule, server_timezone=self.server_timezone
        )
        if current is None:
            return EvalOutcome(
                EvalStatus.FAILURE,
                f"Administrative schedule {schedule} does not exist.",
                {"schema_version": 1, "check": self.kind, "schedule_name": schedule},
            )
        command, command_changed = current
        mode = admin_command_mode(command)
        events = yield (
            build_select(
                ADMIN_EVENT_COLUMNS,
                "events",
                [
                    f"schedule_name='{schedule}'",
                    time_lower_bound("scheduled_start", window.start_utc, self.server_timezone),
                    time_upper_bound("scheduled_start", window.end_utc, self.server_timezone),
                ],
            ),
            len(ADMIN_EVENT_COLUMNS),
        )
        runs = parse_admin_runs(
            events,
            schedule_name=schedule,
            window=window,
            server_timezone=self.server_timezone,
        )
        if runs is None:
            return EvalOutcome(
                EvalStatus.UNKNOWN,
                "Daylight saving time makes it unclear whether a run belongs to the window.",
                {"schema_version": 1, "check": self.kind, "schedule_name": schedule},
            )

        background = [r for r in runs if r.needs_process(mode, self.accept_started)]
        processes: dict[str, EvalOutcome] = {}
        missing: dict[str, float] = {}
        starts = [r.actual_start for r in background if r.actual_start is not None]
        ends = [r.completed for r in background if r.completed is not None]
        actlog = CommandResult(columns=(), rows=[])
        if starts and ends:
            command_msgnos = ",".join(map(str, SCHEDULED_COMMAND_MSGNOS))
            actlog = yield (
                build_select(
                    ACTLOG_COLUMNS,
                    "actlog",
                    [
                        time_lower_bound("date_time", min(starts), self.server_timezone),
                        time_upper_bound("date_time", max(ends), self.server_timezone),
                        "originator='SERVER'",
                        f"(msgno={PROCESS_START_MSGNO} or (msgno in ({command_msgnos}) "
                        f"and message like '%{schedule}%'))",
                    ],
                ),
                len(ACTLOG_COLUMNS),
            )
        for run in background:
            processes[run.key] = yield from self._follow(run, actlog, missing)
        self.missing_since = missing

        def evaluate(deadline_reached: bool) -> EvalOutcome:
            return evaluate_admin_event(
                runs,
                schedule_name=schedule,
                mode=mode,
                command_changed=command_changed,
                deadline_reached=deadline_reached,
                min_runs=self.min_runs,
                accept_started=self.accept_started,
                processes=processes,
            )

        # The deadline only matters for responses that would be unknown then.
        late = evaluate(deadline_reached=True)
        if late.status is not EvalStatus.UNKNOWN:
            return late
        now = evaluate(deadline_reached=False)
        if now.status is EvalStatus.WAIT:
            self.unknown_reason = f"{late.reason} {dict(late.details)}"
        return now

    def short_delay(self) -> float | None:
        if not self.missing_since:
            return None
        left = min(self.missing_since.values()) + self.grace_seconds - time.time()
        return min(_GRACE_POLL_SECONDS, max(0.0, left))

    def at_deadline(self) -> EvalOutcome | None:
        if self.unknown_reason is None:
            return None
        return EvalOutcome(EvalStatus.UNKNOWN, self.unknown_reason)


@dataclass
class DbSpaceCheck(Check):
    """Check capacity on each database filesystem."""

    kind: ClassVar[str] = "db_space"
    max_pct_utilized: float = 85.0
    min_free_mb: float | None = None

    def steps(self) -> Steps:
        spaces = yield build_select(DB_SPACE_COLUMNS, "dbspace"), len(DB_SPACE_COLUMNS)
        return evaluate_db_space(
            spaces, max_pct_utilized=self.max_pct_utilized, min_free_mb=self.min_free_mb
        )


@dataclass
class FileScratchHeadroomCheck(Check):
    """Check a pool's scratch quota only for FILE device classes."""

    kind: ClassVar[str] = "file_scratch_headroom"
    stgpool_name: str
    min_free_scratch: int = 1
    min_free_scratch_pct: float | None = None

    def steps(self) -> Steps:
        pool = validate_identifier(self.stgpool_name, "stgpool_name")
        sql = build_filtered_select(FILE_SCRATCH_COLUMNS, "stgpools", "stgpool_name", pool)
        pools = yield from _confirm_empty(sql, len(FILE_SCRATCH_COLUMNS))
        devclasses = yield build_select(DEVCLASS_COLUMNS, "devclasses"), len(DEVCLASS_COLUMNS)
        return evaluate_file_scratch_headroom(
            pools,
            devclasses,
            stgpool_name=pool,
            min_free_scratch=self.min_free_scratch,
            min_free_scratch_pct=self.min_free_scratch_pct,
        )


@dataclass
class ActivityLogAlertCheck(Check):
    """Count local server alerts within the exact lookback window."""

    kind: ClassVar[str] = "activity_log_alert"
    msg_numbers: list[int]
    server_timezone: str | None = None
    lookback_minutes: float = 60.0
    min_occurrences: int = 1
    exclude_msg_numbers: list[int] | None = None

    def steps(self) -> Steps:
        numbers = monitored_msg_numbers(
            self.msg_numbers, self.exclude_msg_numbers, self.min_occurrences
        )
        minutes = validate_timeout(self.lookback_minutes, "lookback_minutes")
        now = datetime.now(UTC)
        # Aggregation removes timestamps, so the usual DST margin cannot be filtered out.
        now_utc = now
        try:
            start_utc = now - timedelta(minutes=minutes)
            lower = format_server_time(start_utc, self.server_timezone)
        except OverflowError as exc:
            raise StorageProtectConfigError("lookback_minutes is too large.") from exc
        upper = format_server_time(now_utc, self.server_timezone)
        lower_f0 = parse_server_timestamp(lower, self.server_timezone, fold=0)
        lower_f1 = parse_server_timestamp(lower, self.server_timezone, fold=1)
        upper_f0 = parse_server_timestamp(upper, self.server_timezone, fold=0)
        upper_f1 = parse_server_timestamp(upper, self.server_timezone, fold=1)
        if (
            lower >= upper
            or lower_f0 is None
            or lower_f1 is None
            or upper_f0 is None
            or upper_f1 is None
            or lower_f0.astimezone(UTC) != lower_f1.astimezone(UTC)
            or upper_f0.astimezone(UTC) != upper_f1.astimezone(UTC)
        ):
            return EvalOutcome(
                EvalStatus.UNKNOWN,
                "Daylight saving time makes the ACTLOG alert window ambiguous or inverted.",
                {
                    "schema_version": 1,
                    "check": "activity_log_alert",
                    "min_occurrences": self.min_occurrences,
                },
            )
        sql = (
            build_select(
                ("MSGNO", "COUNT(*) AS CNT"),
                "actlog",
                [
                    "originator='SERVER'",
                    "servername is null",
                    f"'{lower}'<=date_time",
                    f"date_time<='{upper}'",
                    f"msgno in ({','.join(map(str, numbers))})",
                ],
            )
            + " group by msgno"
        )
        validate_command(sql, transport="dsmadmc")
        actlog = yield from _confirm_empty(sql, len(ACTLOG_ALERT_COLUMNS))
        return evaluate_activity_log_alerts(
            actlog,
            msg_numbers=self.msg_numbers,
            exclude_msg_numbers=self.exclude_msg_numbers,
            min_occurrences=self.min_occurrences,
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
        probe = ColumnProbe("STATUS", ("CERTIFICATE_EXPIRE_DATE",))
        col_check = yield probe.query()
        if not probe.present(col_check):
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
        pool: str | None = None
        if self.stgpool_name is not None:
            pool = validate_identifier(self.stgpool_name, "stgpool_name").upper()
            pool_sql = build_filtered_select(
                ("STGPOOL_NAME", "ACCESS"), "stgpools", "stgpool_name", pool
            )
            pool_res = yield from _confirm_empty(pool_sql, 2)
            if not pool_res.rows:
                return EvalOutcome(
                    EvalStatus.FAILURE,
                    f"Storage pool {pool} does not exist.",
                    {
                        "schema_version": 1,
                        "check": "volume_error",
                        "stgpool_name": pool,
                        "checked_volumes": 0,
                        "error_volume_count": 0,
                        "unknown_volume_count": 0,
                        "sample_volumes": [],
                    },
                )
        sql = build_filtered_select(VOLUME_COLUMNS, "volumes", "stgpool_name", pool)
        volumes = yield from _confirm_empty(sql, len(VOLUME_COLUMNS))
        return evaluate_volume_errors(
            volumes,
            stgpool_name=pool,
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
        RecoveryLogUsageCheck,
        DbSpaceCheck,
        ActivityLogAlertCheck,
        FileScratchHeadroomCheck,
        CertificateExpiryCheck,
        VolumeErrorCheck,
        StgpoolDirectoryCheck,
        AdminEventCheck,
        DamagedDataCheck,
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
