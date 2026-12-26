# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Backup coverage audit operator comparing expected nodes/filespaces against server state."""

from __future__ import annotations

import contextlib
import csv
import json
import os
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from storage_protect_airflow_provider._compat import (
    AirflowFailException,
    BaseOperator,
    fail_without_retry_on_auth_error,
)
from storage_protect_airflow_provider.evaluators import (
    AUDIT_ASSOCIATION_COLUMNS,
    FILESPACE_COLUMNS,
    NODE_COLUMNS,
    FilespaceAssessment,
    assess_node_freshness,
    validate_filespaces_arg,
)
from storage_protect_airflow_provider.exceptions import (
    StorageProtectConfigError,
    StorageProtectProtocolError,
)
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.result import CommandResult
from storage_protect_airflow_provider.sql import build_in_batches
from storage_protect_airflow_provider.validation import validate_identifier, validate_timeout

_BUCKET_PRECEDENCE = (
    "missing_node",
    "missing_filespace",
    "no_backup",
    "stale",
    "unknown",
    "healthy",
)
_REPORT_COLUMNS = (
    "node_name",
    "domain_name",
    "filespace_name",
    "filespace_id",
    "filespace_type",
    "classification",
    "reason_code",
    "backup_start_utc",
    "backup_end_utc",
    "age_seconds",
    "domain_ok",
    "association_ok",
)


def _records(result: CommandResult, columns: tuple[str, ...]) -> list[dict[str, Any]]:
    if not result.columns:
        return result.as_dicts(columns)
    if {name.upper() for name in result.columns} != set(columns):
        raise StorageProtectProtocolError(
            f"Unexpected columns {result.columns}, expected {columns}."
        )
    return [{name.upper(): value for name, value in record.items()} for record in result.as_dicts()]


def _normalize_expected(
    expected_nodes: Sequence[str] | Mapping[str, Sequence[str]],
    *,
    unsupported_filespace_behavior: str,
) -> dict[str, list[str] | None]:
    """Return deterministic ``{NODE_NAME: filespaces_or_None}`` mapping."""
    if isinstance(expected_nodes, str) or not expected_nodes:
        raise StorageProtectConfigError(
            "expected_nodes must be a non-empty list of node names or a node->filespaces mapping."
        )
    normalized: dict[str, list[str] | None] = {}
    if isinstance(expected_nodes, Mapping):
        for raw_node, raw_spaces in expected_nodes.items():
            node = validate_identifier(raw_node, "expected_nodes key").upper()
            if node in normalized:
                raise StorageProtectConfigError(f"Duplicate expected node: {node!r}.")
            cleaned = validate_filespaces_arg(
                raw_spaces,
                unsupported_filespace_behavior=unsupported_filespace_behavior,
            )
            if cleaned is None:
                raise StorageProtectConfigError(
                    f"expected_nodes[{raw_node!r}] must be a non-empty list of filespaces."
                )
            normalized[node] = cleaned
    else:
        for raw_node in expected_nodes:
            node = validate_identifier(raw_node, "expected_nodes item").upper()
            if node in normalized:
                raise StorageProtectConfigError(f"Duplicate expected node: {node!r}.")
            normalized[node] = None
    return dict(sorted(normalized.items()))


def _primary_bucket(assessments: list[FilespaceAssessment], *, membership_issue: bool) -> str:
    buckets = {item.classification for item in assessments}
    for bucket in _BUCKET_PRECEDENCE:
        if bucket in buckets:
            if bucket == "healthy" and membership_issue:
                return "unknown"
            return bucket
    return "unknown"


class StorageProtectCoverageAuditOperator(BaseOperator):
    """Audit backup freshness and schedule coverage for an expected set of nodes.

    Uses deterministic, length-bounded ``WHERE node_name IN (...)`` batches (never an
    unbounded full-table REST scan) and the same freshness evaluator as
    :class:`StorageProtectNodeBackupFreshnessSensor`. Because multiple batches execute
    sequentially, the returned summary explicitly records ``audit_started_at``,
    ``audit_finished_at``, and ``batch_count``.

    When ``output_path`` is set, the per-filespace detail report is written atomically
    (``0600``) **before** raising ``AirflowFailException`` on policy violation.
    """

    template_fields: Sequence[str] = (
        "expected_nodes",
        "domain_name",
        "schedule_name",
        "output_path",
        "transport",
    )
    ui_color = "#0f62fe"

    def __init__(
        self,
        *,
        expected_nodes: Sequence[str] | Mapping[str, Sequence[str]],
        max_age_hours: float = 24,
        domain_name: str | None = None,
        schedule_name: str | None = None,
        unsupported_filespace_behavior: str = "unknown",
        fail_on_missing: bool = True,
        fail_on_stale: bool = True,
        fail_on_unknown: bool = True,
        min_healthy_ratio: float | None = None,
        max_batches: int = 20,
        output_path: str | None = None,
        output_format: Literal["jsonl", "csv"] = "jsonl",
        storage_protect_conn_id: str = StorageProtectHook.default_conn_name,
        transport: str | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.expected_nodes = expected_nodes
        self.max_age_hours = max_age_hours
        self.domain_name = domain_name
        self.schedule_name = schedule_name
        self.unsupported_filespace_behavior = unsupported_filespace_behavior
        self.fail_on_missing = fail_on_missing
        self.fail_on_stale = fail_on_stale
        self.fail_on_unknown = fail_on_unknown
        self.min_healthy_ratio = min_healthy_ratio
        self.max_batches = max_batches
        self.output_path = output_path
        self.output_format = output_format
        self.storage_protect_conn_id = storage_protect_conn_id
        self.transport = transport

    def _validate(
        self,
    ) -> tuple[dict[str, list[str] | None], float, str | None, str | None]:
        expected = _normalize_expected(
            self.expected_nodes,
            unsupported_filespace_behavior=self.unsupported_filespace_behavior,
        )
        max_age_seconds = validate_timeout(self.max_age_hours, "max_age_hours") * 3600
        if self.output_format not in ("jsonl", "csv"):
            raise StorageProtectConfigError("output_format must be 'jsonl' or 'csv'.")
        if (
            isinstance(self.max_batches, bool)
            or not isinstance(self.max_batches, int)
            or self.max_batches < 1
        ):
            raise StorageProtectConfigError("max_batches must be a positive integer.")
        if self.min_healthy_ratio is not None and (
            isinstance(self.min_healthy_ratio, bool)
            or not isinstance(self.min_healthy_ratio, (int, float))
            or not (0.0 <= float(self.min_healthy_ratio) <= 1.0)
        ):
            raise StorageProtectConfigError("min_healthy_ratio must be a number in [0.0, 1.0].")
        if self.schedule_name is not None and self.domain_name is None:
            raise StorageProtectConfigError("schedule_name requires domain_name.")
        domain = (
            None
            if self.domain_name is None
            else validate_identifier(self.domain_name, "domain_name").upper()
        )
        schedule = (
            None
            if self.schedule_name is None
            else validate_identifier(self.schedule_name, "schedule_name").upper()
        )
        return expected, max_age_seconds, domain, schedule

    @staticmethod
    def _write_report_atomic(
        path_str: str,
        output_format: Literal["jsonl", "csv"],
        report_rows: list[dict[str, Any]],
    ) -> None:
        target = Path(path_str)
        if target.is_dir():
            raise StorageProtectConfigError(f"output_path is a directory: {target}.")
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(f"{target.name}.tmp.{uuid.uuid4().hex}")
        created = False
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created = True
            try:
                if hasattr(os, "fchmod"):
                    os.fchmod(fd, 0o600)
                raw_file = os.fdopen(fd, "w", encoding="utf-8", newline="")
            except BaseException:
                os.close(fd)
                raise
            with raw_file as file:
                if output_format == "jsonl":
                    for row in report_rows:
                        file.write(json.dumps(row, ensure_ascii=False) + "\n")
                else:
                    writer = csv.DictWriter(file, fieldnames=list(_REPORT_COLUMNS))
                    writer.writeheader()
                    writer.writerows(report_rows)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temporary, target)
        except BaseException:
            if created:
                with contextlib.suppress(OSError):
                    temporary.unlink(missing_ok=True)
            raise

    def execute(self, context: Any) -> dict[str, Any]:  # noqa: ARG002
        """Run the coverage audit, write optional detail report, and enforce failure policy."""
        expected, max_age_seconds, domain, schedule = self._validate()
        node_list = list(expected.keys())

        hook = StorageProtectHook(
            storage_protect_conn_id=self.storage_protect_conn_id,
            transport_override=self.transport,
        )

        audit_started = datetime.now(UTC)
        node_batches = build_in_batches(
            NODE_COLUMNS, "nodes", "node_name", node_list, max_batches=self.max_batches
        )
        space_batches = build_in_batches(
            FILESPACE_COLUMNS, "filespaces", "node_name", node_list, max_batches=self.max_batches
        )
        assoc_batches: list[str] = []
        if domain is not None and schedule is not None:
            assoc_batches = build_in_batches(
                AUDIT_ASSOCIATION_COLUMNS,
                "associations",
                "node_name",
                node_list,
                extra_conditions=[
                    f"domain_name='{domain}'",
                    f"schedule_name='{schedule}'",
                ],
                max_batches=self.max_batches,
            )

        node_rows: list[dict[str, Any]] = []
        space_rows: list[dict[str, Any]] = []
        assoc_rows: list[dict[str, Any]] = []
        with fail_without_retry_on_auth_error():
            server_timezone = hook.get_server_timezone()
            for sql in node_batches:
                res = hook.execute(sql, expected_columns=len(NODE_COLUMNS))
                node_rows.extend(_records(res, NODE_COLUMNS))
            for sql in space_batches:
                res = hook.execute(sql, expected_columns=len(FILESPACE_COLUMNS))
                space_rows.extend(_records(res, FILESPACE_COLUMNS))
            for sql in assoc_batches:
                res = hook.execute(sql, expected_columns=len(AUDIT_ASSOCIATION_COLUMNS))
                assoc_rows.extend(_records(res, AUDIT_ASSOCIATION_COLUMNS))
        audit_finished = datetime.now(UTC)

        # Index server rows by NODE_NAME in O(N + F + A).
        nodes_by_name: dict[str, list[dict[str, Any]]] = {}
        node_domain: dict[str, str | None] = {}
        for row in node_rows:
            n = "" if row["NODE_NAME"] is None else str(row["NODE_NAME"]).strip().upper()
            if n:
                nodes_by_name.setdefault(n, []).append(row)
                node_domain[n] = (
                    None if row["DOMAIN_NAME"] is None else str(row["DOMAIN_NAME"]).strip().upper()
                )
        spaces_by_name: dict[str, list[dict[str, Any]]] = {}
        for row in space_rows:
            n = "" if row["NODE_NAME"] is None else str(row["NODE_NAME"]).strip().upper()
            if n:
                spaces_by_name.setdefault(n, []).append(row)
        associated_nodes: set[str] = {
            str(r["NODE_NAME"]).strip().upper() for r in assoc_rows if r["NODE_NAME"] is not None
        }

        counts: dict[str, int] = {bucket: 0 for bucket in _BUCKET_PRECEDENCE}
        wrong_domain_count = 0
        missing_assoc_count = 0
        ignored_total = 0
        has_missing = False
        has_stale = False
        has_unknown = False
        report_rows: list[dict[str, Any]] = []
        max_age = timedelta(seconds=max_age_seconds)

        for node, req_spaces in expected.items():
            assessments, ignored = assess_node_freshness(
                nodes_by_name.get(node, ()),
                spaces_by_name.get(node, ()),
                node_name=node,
                filespaces=req_spaces,
                now=audit_finished,
                max_age=max_age,
                server_timezone=server_timezone,
                unsupported_filespace_behavior=self.unsupported_filespace_behavior,
            )
            ignored_total += ignored
            node_exists = node in nodes_by_name
            actual_domain = node_domain.get(node)
            domain_ok: bool | None = None
            if domain is not None:
                domain_ok = actual_domain == domain
                if node_exists and not domain_ok:
                    wrong_domain_count += 1
            association_ok: bool | None = None
            if schedule is not None:
                association_ok = node in associated_nodes
                if node_exists and not association_ok:
                    missing_assoc_count += 1

            membership_issue = (domain_ok is False) or (association_ok is False)
            bucket = _primary_bucket(assessments, membership_issue=membership_issue)
            counts[bucket] += 1

            for item in assessments:
                if item.classification in ("missing_node", "missing_filespace"):
                    has_missing = True
                elif item.classification in ("stale", "no_backup"):
                    has_stale = True
                elif item.classification == "unknown":
                    has_unknown = True
                reason_code = item.reason_code
                if reason_code == "healthy":
                    if domain_ok is False:
                        reason_code = "wrong_domain"
                    elif association_ok is False:
                        reason_code = "missing_association"
                report_rows.append(
                    {
                        "node_name": item.node_name,
                        "domain_name": actual_domain,
                        "filespace_name": item.filespace_name,
                        "filespace_id": item.filespace_id,
                        "filespace_type": item.filespace_type,
                        "classification": item.classification,
                        "reason_code": reason_code,
                        "backup_start_utc": item.backup_start_utc,
                        "backup_end_utc": item.backup_end_utc,
                        "age_seconds": item.age_seconds,
                        "domain_ok": domain_ok,
                        "association_ok": association_ok,
                    }
                )

        total_nodes = len(expected)
        healthy_ratio = counts["healthy"] / total_nodes
        violating_nodes = total_nodes - counts["healthy"]
        if wrong_domain_count > 0 or missing_assoc_count > 0:
            has_missing = True
        failed = (
            (self.fail_on_missing and has_missing)
            or (self.fail_on_stale and has_stale)
            or (self.fail_on_unknown and has_unknown)
            or (
                self.min_healthy_ratio is not None and healthy_ratio < float(self.min_healthy_ratio)
            )
        )

        if self.output_path is not None:
            self._write_report_atomic(self.output_path, self.output_format, report_rows)

        summary: dict[str, Any] = {
            "schema_version": 1,
            "audit_started_at": audit_started.isoformat(),
            "audit_finished_at": audit_finished.isoformat(),
            "batch_count": len(node_batches) + len(space_batches) + len(assoc_batches),
            "max_age_seconds": max_age_seconds,
            "expected_nodes": total_nodes,
            "counts": counts,
            "wrong_domain": wrong_domain_count,
            "missing_association": missing_assoc_count,
            "ignored_filespaces": ignored_total,
            "healthy_ratio": healthy_ratio,
            "violating_nodes": violating_nodes,
            "passed": not failed,
            "output_path": self.output_path,
            "report_rows": len(report_rows),
        }
        self.log.info("Coverage audit summary: %s", summary)
        if failed:
            raise AirflowFailException(
                f"Storage Protect coverage audit failed: {violating_nodes}/{total_nodes} "
                f"violating nodes (counts={counts}, wrong_domain={wrong_domain_count}, "
                f"missing_association={missing_assoc_count})."
            )
        return summary
