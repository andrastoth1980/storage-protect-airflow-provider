# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Sensor for a recent database backup of the server (via ``DB.LAST_BACKUP_DATE``)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from storage_protect_airflow_provider.checks import DbBackupCheck
from storage_protect_airflow_provider.exceptions import StorageProtectConfigError
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.sensors._base import StorageProtectBaseSensor
from storage_protect_airflow_provider.validation import validate_timeout


class StorageProtectDbBackupSensor(StorageProtectBaseSensor):
    """Wait until ``DB.LAST_BACKUP_DATE`` is at most ``max_age_hours`` old.

    IBM Storage Protect updates ``DB.LAST_BACKUP_DATE`` on both **full** and **incremental**
    database backups (it does not update on ``DBSNAPSHOT``). Distinguishing full-only,
    incremental-only, and snapshot completions via ``ACTLOG`` is planned for v0.2.

    :param max_age_hours: highest accepted age.
    :param backup_type: in v0.1 only ``"full"`` is accepted as the legacy selector for
        ``DB.LAST_BACKUP_DATE`` (which covers both full and incremental backups).
    """

    template_fields: Sequence[str] = ("transport",)
    ui_color = "#198038"

    def __init__(
        self, *, max_age_hours: float = 24, backup_type: str = "full", **kwargs: Any
    ) -> None:
        super().__init__(**kwargs)
        self.max_age_hours = max_age_hours
        self.backup_type = backup_type

    def _build_check(self, hook: StorageProtectHook, context: Any) -> DbBackupCheck:  # noqa: ARG002
        if self.backup_type != "full":
            raise StorageProtectConfigError(
                f"Unsupported backup_type {self.backup_type!r}; only 'full' is supported."
            )
        return DbBackupCheck(
            max_age_seconds=validate_timeout(self.max_age_hours, "max_age_hours") * 3600,
            server_timezone=hook.get_server_timezone(),
        )
