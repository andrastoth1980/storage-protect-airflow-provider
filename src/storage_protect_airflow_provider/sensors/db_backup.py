# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Sensor for a recent full database backup of the server."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from storage_protect_airflow_provider.checks import DbBackupCheck
from storage_protect_airflow_provider.exceptions import StorageProtectConfigError
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.sensors._base import StorageProtectBaseSensor
from storage_protect_airflow_provider.validation import validate_timeout


class StorageProtectDbBackupSensor(StorageProtectBaseSensor):
    """Wait until the last full database backup is at most ``max_age_hours`` old.

    :param max_age_hours: highest accepted age.
    :param backup_type: only ``"full"`` is supported: the server records no reliable
        completion time for incremental and snapshot backups.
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
