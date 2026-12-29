# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Audit locked nodes and missing schedule associations within an optional domain."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Literal

from storage_protect_airflow_provider._compat import (
    AirflowFailException,
    BaseOperator,
    fail_without_retry_on_auth_error,
)
from storage_protect_airflow_provider.evaluators import (
    AUDIT_ASSOCIATION_COLUMNS,
    GOVERNANCE_NODE_COLUMNS,
    evaluate_node_governance,
)
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.operators._report import (
    validate_report_format,
    write_report_atomic,
)
from storage_protect_airflow_provider.schema import execute_confirm_empty
from storage_protect_airflow_provider.sql import build_filtered_select

_REPORT_COLUMNS = ("node_name", "domain_name", "locked", "unassociated")


class StorageProtectNodeGovernanceAuditOperator(BaseOperator):
    """Audit locked nodes and missing schedule associations within an optional domain."""

    template_fields: Sequence[str] = (
        "domain_name",
        "output_path",
        "transport",
    )
    ui_color = "#0f62fe"

    def __init__(
        self,
        *,
        domain_name: str | None = None,
        fail_on_locked: bool = False,
        fail_on_unassociated: bool = False,
        output_path: str | None = None,
        output_format: Literal["jsonl", "csv"] = "jsonl",
        storage_protect_conn_id: str = StorageProtectHook.default_conn_name,
        transport: str | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.domain_name = domain_name
        self.fail_on_locked = fail_on_locked
        self.fail_on_unassociated = fail_on_unassociated
        self.output_path = output_path
        self.output_format = output_format
        self.storage_protect_conn_id = storage_protect_conn_id
        self.transport = transport

    def execute(self, context: Any) -> dict[str, Any]:
        validate_report_format(self.output_format)
        node_sql = build_filtered_select(
            GOVERNANCE_NODE_COLUMNS, "nodes", "domain_name", self.domain_name
        )
        assoc_sql = build_filtered_select(
            AUDIT_ASSOCIATION_COLUMNS, "associations", "domain_name", self.domain_name
        )
        hook = StorageProtectHook(
            storage_protect_conn_id=self.storage_protect_conn_id,
            transport_override=self.transport,
        )
        with fail_without_retry_on_auth_error():
            nodes = execute_confirm_empty(hook.execute, node_sql, len(GOVERNANCE_NODE_COLUMNS))
            associations = execute_confirm_empty(
                hook.execute, assoc_sql, len(AUDIT_ASSOCIATION_COLUMNS)
            )
        summary, rows = evaluate_node_governance(
            nodes,
            associations,
            domain_name=self.domain_name,
            fail_on_locked=self.fail_on_locked,
            fail_on_unassociated=self.fail_on_unassociated,
        )
        if self.output_path is not None:
            write_report_atomic(self.output_path, self.output_format, rows, _REPORT_COLUMNS)
        summary["output_path"] = self.output_path
        self.log.info("Node governance summary: %s", summary)
        if not summary["passed"]:
            raise AirflowFailException(
                f"Node governance policy failed (locked={summary['locked_nodes']}, "
                f"unassociated={summary['unassociated_nodes']}, "
                f"empty_domain={summary['empty_domain']})."
            )
        return summary
