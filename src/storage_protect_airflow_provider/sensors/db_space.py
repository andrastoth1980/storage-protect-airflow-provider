# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Wait until every database filesystem meets the configured limits."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from storage_protect_airflow_provider.checks import DbSpaceCheck
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.sensors._base import StorageProtectBaseSensor


class StorageProtectDbSpaceSensor(StorageProtectBaseSensor):
    """Wait until every database filesystem meets the configured limits."""

    template_fields: Sequence[str] = ("transport",)

    def __init__(
        self,
        *,
        max_pct_utilized: float = 85.0,
        min_free_mb: float | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.max_pct_utilized = max_pct_utilized
        self.min_free_mb = min_free_mb

    def _build_check(self, hook: StorageProtectHook, context: Any) -> DbSpaceCheck:
        return DbSpaceCheck(
            max_pct_utilized=self.max_pct_utilized,
            min_free_mb=self.min_free_mb,
        )
