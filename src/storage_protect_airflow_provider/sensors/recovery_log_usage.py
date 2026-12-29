# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Wait for sufficient recovery log space."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from storage_protect_airflow_provider.checks import RecoveryLogUsageCheck
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.sensors._base import StorageProtectBaseSensor


class StorageProtectRecoveryLogUsageSensor(StorageProtectBaseSensor):
    """Wait for sufficient recovery log space.

    :param max_pct_utilized: highest accepted utilization of the active log.
    :param min_free_mb: lowest accepted free space of the active log.
    :param check_archive_log: also check the file system of the archive log. The values
        include files of other programs on that file system.
    :param archive_max_pct_utilized: limit for the archive log, 80 percent if omitted.
    :param archive_min_free_mb: lowest accepted free space for the archive log.
    """

    template_fields: Sequence[str] = ("transport",)

    def __init__(
        self,
        *,
        max_pct_utilized: float = 80.0,
        min_free_mb: float | None = None,
        check_archive_log: bool = False,
        archive_max_pct_utilized: float | None = None,
        archive_min_free_mb: float | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.max_pct_utilized = max_pct_utilized
        self.min_free_mb = min_free_mb
        self.check_archive_log = check_archive_log
        self.archive_max_pct_utilized = archive_max_pct_utilized
        self.archive_min_free_mb = archive_min_free_mb

    def _build_check(self, hook: StorageProtectHook, context: Any) -> RecoveryLogUsageCheck:
        return RecoveryLogUsageCheck(
            max_pct_utilized=self.max_pct_utilized,
            min_free_mb=self.min_free_mb,
            check_archive_log=self.check_archive_log,
            archive_max_pct_utilized=self.archive_max_pct_utilized,
            archive_min_free_mb=self.archive_min_free_mb,
        )
