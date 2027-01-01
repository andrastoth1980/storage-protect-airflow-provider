# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Audit administrator privileges and authentication policy."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Literal

from storage_protect_airflow_provider._compat import (
    AirflowFailException,
    BaseOperator,
    fail_without_retry_on_auth_error,
)
from storage_protect_airflow_provider.evaluators import (
    ADMIN_PRIVILEGE_COLUMNS,
    evaluate_admin_privileges,
    normalize_allowed_system_admins,
)
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.operators._report import (
    validate_report_format,
    write_report_atomic,
)
from storage_protect_airflow_provider.schema import execute_confirm_empty
from storage_protect_airflow_provider.sql import build_select

_REPORT_COLUMNS = (
    *(column.lower() for column in ADMIN_PRIVILEGE_COLUMNS),
    "unexpected_system_admin",
    "mfa_missing_system_admin",
)


class StorageProtectAdminPrivilegeAuditOperator(BaseOperator):
    """Report administrator privileges before enforcing the selected policies.

    ``fail_on_unexpected_system_admin=True`` requires ``allowed_system_admins``; an empty
    list permits no system administrators.
    """

    template_fields: Sequence[str] = ("output_path", "transport")
    ui_color = "#0f62fe"

    def __init__(
        self,
        *,
        allowed_system_admins: Sequence[str] | None = None,
        fail_on_unexpected_system_admin: bool = False,
        fail_on_locked: bool = False,
        require_mfa_for_system: bool = False,
        output_path: str | None = None,
        output_format: Literal["jsonl", "csv"] = "jsonl",
        storage_protect_conn_id: str = StorageProtectHook.default_conn_name,
        transport: str | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.allowed_system_admins = allowed_system_admins
        self.fail_on_unexpected_system_admin = fail_on_unexpected_system_admin
        self.fail_on_locked = fail_on_locked
        self.require_mfa_for_system = require_mfa_for_system
        self.output_path = output_path
        self.output_format = output_format
        self.storage_protect_conn_id = storage_protect_conn_id
        self.transport = transport

    def execute(self, context: Any) -> dict[str, Any]:
        validate_report_format(self.output_format)
        normalize_allowed_system_admins(
            self.allowed_system_admins,
            fail_on_unexpected=self.fail_on_unexpected_system_admin,
        )
        hook = StorageProtectHook(
            storage_protect_conn_id=self.storage_protect_conn_id,
            transport_override=self.transport,
        )
        with fail_without_retry_on_auth_error():
            admins = execute_confirm_empty(
                hook.execute,
                build_select(ADMIN_PRIVILEGE_COLUMNS, "admins"),
                len(ADMIN_PRIVILEGE_COLUMNS),
            )
        summary, rows = evaluate_admin_privileges(
            admins,
            allowed_system_admins=self.allowed_system_admins,
            fail_on_unexpected_system_admin=self.fail_on_unexpected_system_admin,
            fail_on_locked=self.fail_on_locked,
            require_mfa_for_system=self.require_mfa_for_system,
        )
        if self.output_path is not None:
            write_report_atomic(self.output_path, self.output_format, rows, _REPORT_COLUMNS)
        summary["output_path"] = self.output_path
        if not summary["passed"]:
            raise AirflowFailException(
                f"Administrator policy failed (empty_admins={summary['empty_admins']}, "
                f"unexpected={summary['unexpected_system_admins']}, "
                f"locked={summary['locked_admins']}, "
                f"missing MFA={summary['mfa_missing_system_admins']})."
            )
        return summary
