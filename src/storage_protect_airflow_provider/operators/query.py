# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Read-only query operator for IBM Storage Protect."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Literal

from storage_protect_airflow_provider._compat import (
    BaseOperator,
    fail_without_retry_on_auth_error,
)
from storage_protect_airflow_provider.exceptions import StorageProtectConfigError
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.validation import resolve_expected_columns


class StorageProtectQueryOperator(BaseOperator):
    """Run a ``SELECT`` or ``QUERY`` command and return its rows.

    :param query: a single-line command (templated).
    :param transport: ``"rest"`` or ``"dsmadmc"``; overrides the connection (templated).
    :param output_format: ``"rows"`` returns lists, ``"dicts"`` returns dictionaries.
    :param column_names: names for ``"dicts"``; required with ``dsmadmc``, which returns no
        header.
    :param expected_columns: number of selected columns; defaults to the length of
        ``column_names``. A different number in the response is an error.
    """

    template_fields: Sequence[str] = ("query", "transport")
    ui_color = "#0f62fe"

    def __init__(
        self,
        *,
        query: str,
        storage_protect_conn_id: str = StorageProtectHook.default_conn_name,
        transport: str | None = None,
        output_format: Literal["rows", "dicts"] = "rows",
        column_names: Sequence[str] | None = None,
        expected_columns: int | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.query = query
        self.storage_protect_conn_id = storage_protect_conn_id
        self.transport = transport
        self.output_format = output_format
        self.column_names = column_names
        self.expected_columns = expected_columns

    def execute(self, context: Any) -> list[list[Any]] | list[dict[str, Any]]:  # noqa: ARG002
        """Run the command and return its rows."""
        if self.output_format not in ("rows", "dicts"):
            raise StorageProtectConfigError("output_format must be 'rows' or 'dicts'.")
        expected_columns = resolve_expected_columns(self.column_names, self.expected_columns)
        hook = StorageProtectHook(
            storage_protect_conn_id=self.storage_protect_conn_id,
            transport_override=self.transport,
        )
        with fail_without_retry_on_auth_error():
            result = hook.execute(self.query.strip(), expected_columns=expected_columns)
        self.log.info("The query returned %d rows.", len(result.rows))
        if self.output_format == "dicts":
            return result.as_dicts(self.column_names)
        return result.rows
