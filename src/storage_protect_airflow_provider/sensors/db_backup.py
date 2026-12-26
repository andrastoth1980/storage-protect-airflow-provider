# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Sensor for a recent database backup of the server."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from storage_protect_airflow_provider.checks import DbBackupCheck
from storage_protect_airflow_provider.evaluators import DB_COMPLETION_MSGNOS
from storage_protect_airflow_provider.exceptions import StorageProtectConfigError
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.sensors._base import StorageProtectBaseSensor
from storage_protect_airflow_provider.validation import validate_timeout


class StorageProtectDbBackupSensor(StorageProtectBaseSensor):
    """Wait until a recent database backup is recorded within ``max_age_hours``.

    * Default (``backup_type="full"``, ``use_actlog=False``): queries ``DB.LAST_BACKUP_DATE``
      (fast single-row check; IBM Storage Protect updates this timestamp on both **full** and
      **incremental** database backups, not ``DBSNAPSHOT``).
    * Type-specific mode (``backup_type="incr" | "snapshot" | "any"``, or
      ``backup_type="full"`` with ``use_actlog=True``): checks ``ACTLOG`` completion messages
      (``ANR4550I`` full, ``ANR4551I`` incremental, ``ANR4558I`` snapshot) and verifies
      ``ACTLOG`` retention coverage before returning ``WAIT`` (returns ``UNKNOWN`` if
      ``ACTLOG`` does not cover the full ``max_age_hours`` window).

    :param max_age_hours: highest accepted age.
    :param backup_type: ``"full"``, ``"incr"``, ``"snapshot"`` or ``"any"``.
    :param use_actlog: force ``ACTLOG`` ``ANR4550I`` verification for ``backup_type="full"``
        so an incremental backup cannot satisfy a strict full-only check.
    """

    template_fields: Sequence[str] = ("transport",)
    ui_color = "#198038"

    def __init__(
        self,
        *,
        max_age_hours: float = 24,
        backup_type: str = "full",
        use_actlog: bool = False,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.max_age_hours = max_age_hours
        self.backup_type = backup_type
        self.use_actlog = use_actlog

    def _build_check(self, hook: StorageProtectHook, context: Any) -> DbBackupCheck:  # noqa: ARG002
        if not isinstance(self.backup_type, str) or self.backup_type not in DB_COMPLETION_MSGNOS:
            raise StorageProtectConfigError(
                f"Unsupported backup_type {self.backup_type!r}; "
                "choose 'full', 'incr', 'snapshot' or 'any'."
            )
        if not isinstance(self.use_actlog, bool):
            raise StorageProtectConfigError("use_actlog must be a boolean.")
        use_actlog = self.use_actlog or self.backup_type != "full"
        server_timezone = hook.get_server_timezone()
        if use_actlog and server_timezone is None:
            raise StorageProtectConfigError(
                "server_timezone is required in the connection extra when checking DB backups "
                "through ACTLOG."
            )
        return DbBackupCheck(
            max_age_seconds=validate_timeout(self.max_age_hours, "max_age_hours") * 3600,
            server_timezone=server_timezone,
            backup_type=self.backup_type,
            use_actlog=use_actlog,
        )
