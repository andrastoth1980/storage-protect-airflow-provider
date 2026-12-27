# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Stgpool Usage sensor."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from storage_protect_airflow_provider.checks import StgpoolUsageCheck
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.sensors._base import StorageProtectBaseSensor


class StorageProtectStgpoolUsageSensor(StorageProtectBaseSensor):
    """Wait for a writable pool to meet both utilization and free-space limits."""

    template_fields: Sequence[str] = (
        "stgpool_name",
        "transport",
    )

    def __init__(
        self,
        *,
        stgpool_name: str,
        max_pct_utilized: float = 85.0,
        min_free_mb: float | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.stgpool_name = stgpool_name
        self.max_pct_utilized = max_pct_utilized
        self.min_free_mb = min_free_mb

    def _build_check(self, hook: StorageProtectHook, context: Any) -> StgpoolUsageCheck:
        return StgpoolUsageCheck(
            stgpool_name=self.stgpool_name,
            max_pct_utilized=self.max_pct_utilized,
            min_free_mb=self.min_free_mb,
        )
