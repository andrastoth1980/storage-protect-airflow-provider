# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Volume Error sensor."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from storage_protect_airflow_provider.checks import VolumeErrorCheck
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.sensors._base import StorageProtectBaseSensor


class StorageProtectVolumeErrorSensor(StorageProtectBaseSensor):
    """Fail if any volume exceeds an error limit or violates the access policy."""

    template_fields: Sequence[str] = (
        "stgpool_name",
        "transport",
    )

    def __init__(
        self,
        *,
        stgpool_name: str | None = None,
        max_read_errors: int = 0,
        max_write_errors: int = 0,
        require_readwrite: bool = True,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.stgpool_name = stgpool_name
        self.max_read_errors = max_read_errors
        self.max_write_errors = max_write_errors
        self.require_readwrite = require_readwrite

    def _build_check(self, hook: StorageProtectHook, context: Any) -> VolumeErrorCheck:
        return VolumeErrorCheck(
            stgpool_name=self.stgpool_name,
            max_read_errors=self.max_read_errors,
            max_write_errors=self.max_write_errors,
            require_readwrite=self.require_readwrite,
        )
