# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Collect a read-only health snapshot of the server."""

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
    CERT_STATUS_COLUMNS,
    DB_BACKUP_COLUMNS,
    SERVER_STATUS_COLUMNS,
    STGPOOL_COLUMNS,
    VOLUME_COLUMNS,
    evaluate_server_health,
    validate_threshold,
)
from storage_protect_airflow_provider.exceptions import StorageProtectConfigError
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.result import CommandResult
from storage_protect_airflow_provider.schema import execute_confirm_empty, has_columns
from storage_protect_airflow_provider.sql import build_select

# SQL negation avoids the administrative client's redirection character.
_VOLUME_FILTER = (
    "access is null or not (upper(access)='READWRITE') "
    "or error_state is null or upper(error_state)='YES' "
    "or read_errors is null or not (read_errors=0) "
    "or write_errors is null or not (write_errors=0)"
)


class StorageProtectServerHealthOperator(BaseOperator):
    """Collect a read-only health snapshot of the server.

    Servers such as SP 8.1.27 do not report when their certificate expires. By default this
    is the issue ``certificate_unsupported``; ``certificate_unsupported="ignore"`` only
    records it, and ``check_certificate_expiry=False`` turns the certificate check off.
    """

    template_fields: Sequence[str] = ("transport",)
    ui_color = "#0f62fe"

    def __init__(
        self,
        *,
        max_db_backup_age_hours: float | None = 24,
        fail_on_unhealthy: bool = True,
        fail_on_pool_access: bool = True,
        fail_on_volume_errors: bool = True,
        check_certificate_expiry: bool = True,
        min_certificate_days: float = 30.0,
        certificate_unsupported: Literal["fail", "ignore"] = "fail",
        storage_protect_conn_id: str = StorageProtectHook.default_conn_name,
        transport: str | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.max_db_backup_age_hours = max_db_backup_age_hours
        self.fail_on_unhealthy = fail_on_unhealthy
        self.fail_on_pool_access = fail_on_pool_access
        self.fail_on_volume_errors = fail_on_volume_errors
        self.check_certificate_expiry = check_certificate_expiry
        self.min_certificate_days = min_certificate_days
        self.certificate_unsupported = certificate_unsupported
        self.storage_protect_conn_id = storage_protect_conn_id
        self.transport = transport

    def execute(self, context: Any) -> dict[str, Any]:
        if self.max_db_backup_age_hours is not None:
            validate_threshold(self.max_db_backup_age_hours, "max_db_backup_age_hours")
        if self.check_certificate_expiry:
            validate_threshold(self.min_certificate_days, "min_certificate_days")
        if self.certificate_unsupported not in ("fail", "ignore"):
            raise StorageProtectConfigError("certificate_unsupported must be 'fail' or 'ignore'.")
        hook = StorageProtectHook(
            storage_protect_conn_id=self.storage_protect_conn_id,
            transport_override=self.transport,
        )

        def query(
            columns: tuple[str, ...], table: str, conditions: Sequence[str] = ()
        ) -> CommandResult:
            return execute_confirm_empty(
                hook.execute, build_select(columns, table, conditions), len(columns)
            )

        with fail_without_retry_on_auth_error():
            server_timezone = hook.get_server_timezone()
            status = query(SERVER_STATUS_COLUMNS, "status")
            database = query(DB_BACKUP_COLUMNS, "db")
            pools = query(STGPOOL_COLUMNS, "stgpools")
            volumes = query(VOLUME_COLUMNS, "volumes", [_VOLUME_FILTER])
            certificate = None
            if self.check_certificate_expiry:
                # Query COLUMNS first: on SP 8.1.27 REST returns an empty HTTP 500
                # (without ANR2940E) if CERTIFICATE_EXPIRE_DATE is selected directly.
                if has_columns(hook.execute, "STATUS", ("CERTIFICATE_EXPIRE_DATE",)):
                    certificate = query(CERT_STATUS_COLUMNS, "status")
                else:
                    self.log.warning(
                        "This server has no STATUS.CERTIFICATE_EXPIRE_DATE, so the certificate "
                        "expiry is unknown (certificate_unsupported=%r). Check it another way, "
                        "then set certificate_unsupported='ignore'.",
                        self.certificate_unsupported,
                    )
        summary = evaluate_server_health(
            status,
            database,
            pools,
            volumes,
            certificate,
            now=datetime.now(UTC),
            server_timezone=server_timezone,
            max_db_backup_age_hours=self.max_db_backup_age_hours,
            fail_on_pool_access=self.fail_on_pool_access,
            fail_on_volume_errors=self.fail_on_volume_errors,
            check_certificate_expiry=self.check_certificate_expiry,
            min_certificate_days=self.min_certificate_days,
            certificate_unsupported=self.certificate_unsupported,
        )
        self.log.info("Server health summary: %s", summary)
        if self.fail_on_unhealthy and not summary["healthy"]:
            raise AirflowFailException(f"Server health issues: {', '.join(summary['issues'])}.")
        return summary
