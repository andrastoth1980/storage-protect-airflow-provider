# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Damaged data sensor."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from storage_protect_airflow_provider.checks import DamagedDataCheck
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.sensors._base import StorageProtectBaseSensor


class StorageProtectDamagedDataSensor(StorageProtectBaseSensor):
    """Fail if the server knows about damaged files or unavailable containers.

    Success means "no known damage", not that the data is intact: the server learns about
    damage from ``AUDIT CONTAINER`` or a failed read. The number of damaged files covers the
    whole server, while the containers are those of ``stgpool_name``.

    :param stgpool_name: directory-container or cloud-container storage pool (templated).
    """

    template_fields: Sequence[str] = (
        "stgpool_name",
        "transport",
    )

    def __init__(self, *, stgpool_name: str, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.stgpool_name = stgpool_name

    def _build_check(self, hook: StorageProtectHook, context: Any) -> DamagedDataCheck:
        return DamagedDataCheck(
            stgpool_name=self.stgpool_name,
            server_timezone=hook.get_server_timezone(),
        )
