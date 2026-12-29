# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Report capacity and occupancy; fails on missing targets or threshold/unknown violations."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any, Literal

from storage_protect_airflow_provider._compat import (
    AirflowFailException,
    BaseOperator,
    fail_without_retry_on_auth_error,
)
from storage_protect_airflow_provider.evaluators import (
    AUDITOCC_COLUMNS,
    STGPOOL_COLUMNS,
    evaluate_capacity,
    validate_threshold,
)
from storage_protect_airflow_provider.exceptions import StorageProtectConfigError
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.operators._report import (
    validate_report_format,
    write_report_atomic,
)
from storage_protect_airflow_provider.sql import build_in_batches, build_select
from storage_protect_airflow_provider.validation import validate_identifier

_REPORT_COLUMNS = (
    "record_type",
    *(key.lower() for key in STGPOOL_COLUMNS),
    "free_mb",
    "over_threshold",
    *(key.lower() for key in AUDITOCC_COLUMNS),
)


def _queries(
    columns: tuple[str, ...], table: str, names: Sequence[str] | None, max_batches: int
) -> list[str]:
    if names is None:
        return [build_select(columns, table)]
    key = columns[0].lower()
    if isinstance(names, str) or not isinstance(names, Sequence):
        raise StorageProtectConfigError(f"{key} filter must be a sequence of names.")
    values = [validate_identifier(name, key).upper() for name in names]
    return build_in_batches(columns, table, key, values, max_batches=max_batches)


class StorageProtectCapacityReportOperator(BaseOperator):
    """Report capacity and occupancy; fails on missing targets or threshold/unknown violations."""

    template_fields: Sequence[str] = (
        "node_names",
        "stgpool_names",
        "output_path",
        "transport",
    )
    ui_color = "#0f62fe"

    def __init__(
        self,
        *,
        node_names: Sequence[str] | None = None,
        stgpool_names: Sequence[str] | None = None,
        max_pct_utilized: float | None = None,
        max_batches: int = 20,
        output_path: str | None = None,
        output_format: Literal["jsonl", "csv"] = "jsonl",
        storage_protect_conn_id: str = StorageProtectHook.default_conn_name,
        transport: str | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.node_names = node_names
        self.stgpool_names = stgpool_names
        self.max_pct_utilized = max_pct_utilized
        self.max_batches = max_batches
        self.output_path = output_path
        self.output_format = output_format
        self.storage_protect_conn_id = storage_protect_conn_id
        self.transport = transport

    def execute(self, context: Any) -> dict[str, Any]:
        validate_report_format(self.output_format)
        if type(self.max_batches) is not int or self.max_batches < 1:
            raise StorageProtectConfigError("max_batches must be a positive integer.")
        if self.max_pct_utilized is not None:
            validate_threshold(self.max_pct_utilized, "max_pct_utilized", percentage=True)
        pool_sql = _queries(STGPOOL_COLUMNS, "stgpools", self.stgpool_names, self.max_batches)
        node_sql = _queries(AUDITOCC_COLUMNS, "auditocc", self.node_names, self.max_batches)
        hook = StorageProtectHook(
            storage_protect_conn_id=self.storage_protect_conn_id,
            transport_override=self.transport,
        )
        started = datetime.now(UTC)
        with fail_without_retry_on_auth_error():
            pools = [hook.execute(sql, expected_columns=len(STGPOOL_COLUMNS)) for sql in pool_sql]
            nodes = [hook.execute(sql, expected_columns=len(AUDITOCC_COLUMNS)) for sql in node_sql]
        summary, rows = evaluate_capacity(
            pools,
            nodes,
            max_pct_utilized=self.max_pct_utilized,
            expected_pools=self.stgpool_names,
            expected_nodes=self.node_names,
        )
        if self.output_path is not None:
            write_report_atomic(self.output_path, self.output_format, rows, _REPORT_COLUMNS)
        summary.update(
            report_started_at=started.isoformat(),
            report_finished_at=datetime.now(UTC).isoformat(),
            output_path=self.output_path,
        )
        self.log.info("Capacity report summary: %s", summary)
        if not summary["passed"]:
            raise AirflowFailException(
                f"Capacity policy failed (pools={summary['pool_count']}, "
                f"missing_pools={summary['missing_pools']}, "
                f"missing_nodes={summary['missing_nodes']}, "
                f"over_threshold={summary['pools_over_threshold']}, "
                f"unknown_utilization={summary['pools_unknown_utilization']}, "
                f"max_pct_utilized={self.max_pct_utilized})."
            )
        return summary
