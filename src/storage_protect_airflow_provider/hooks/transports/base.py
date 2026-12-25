# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Interfaces of the read-only Storage Protect transports."""

from __future__ import annotations

from collections.abc import Generator
from typing import Any, Protocol, runtime_checkable

from storage_protect_airflow_provider.result import CommandResult


class StorageProtectTransport(Protocol):
    """Executes one read-only command and returns the interpreted result."""

    def execute(self, command: str, *, expected_columns: int | None = None) -> CommandResult:
        """Execute a ``SELECT`` or ``QUERY`` command."""
        ...


@runtime_checkable
class StreamingTransport(Protocol):
    """Transport that can return rows without holding all of them in memory."""

    def stream_rows(
        self, query: str, *, expected_columns: int | None = None
    ) -> Generator[list[Any], None, None]:
        """Yield rows of a ``SELECT``.

        Rows are final only if the generator finishes without an exception.
        """
        ...
