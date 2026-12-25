# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Sensor for a recent restore point of a virtual machine."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from storage_protect_airflow_provider.checks import VmFreshnessCheck
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.sensors._base import StorageProtectBaseSensor
from storage_protect_airflow_provider.validation import validate_identifier, validate_timeout


class StorageProtectBackupFreshnessSensor(StorageProtectBaseSensor):
    """Wait until a VMware VM has a restore point at most ``max_age_hours`` old.

    :param proxy_node: node that owns the VM backups (templated). It is required, because
        another node can hold a VM with the same name.
    :param vm_name: display name of the VM (templated). Names with spaces or other special
        characters are not supported yet.
    :param max_age_hours: highest accepted age.
    """

    template_fields: Sequence[str] = ("proxy_node", "vm_name", "transport")
    ui_color = "#198038"

    def __init__(
        self, *, proxy_node: str, vm_name: str, max_age_hours: float = 24, **kwargs: Any
    ) -> None:
        super().__init__(**kwargs)
        self.proxy_node = proxy_node
        self.vm_name = vm_name
        self.max_age_hours = max_age_hours

    def _build_check(self, hook: StorageProtectHook, context: Any) -> VmFreshnessCheck:  # noqa: ARG002
        return VmFreshnessCheck(
            proxy_node=validate_identifier(self.proxy_node, "proxy_node").upper(),
            vm_name=validate_identifier(self.vm_name, "vm_name"),
            max_age_seconds=validate_timeout(self.max_age_hours, "max_age_hours") * 3600,
            server_timezone=hook.get_server_timezone(),
        )
