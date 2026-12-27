# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Wait for free FILE scratch quota, independent of physical space."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from storage_protect_airflow_provider.checks import FileScratchHeadroomCheck
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.sensors._base import StorageProtectBaseSensor


class StorageProtectFileScratchHeadroomSensor(StorageProtectBaseSensor):
    """Wait for free FILE scratch quota, independent of physical space."""

    template_fields: Sequence[str] = ("stgpool_name", "transport")

    def __init__(
        self,
        *,
        stgpool_name: str,
        min_free_scratch: int = 1,
        min_free_scratch_pct: float | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.stgpool_name = stgpool_name
        self.min_free_scratch = min_free_scratch
        self.min_free_scratch_pct = min_free_scratch_pct

    def _build_check(self, hook: StorageProtectHook, context: Any) -> FileScratchHeadroomCheck:
        return FileScratchHeadroomCheck(
            stgpool_name=self.stgpool_name,
            min_free_scratch=self.min_free_scratch,
            min_free_scratch_pct=self.min_free_scratch_pct,
        )
