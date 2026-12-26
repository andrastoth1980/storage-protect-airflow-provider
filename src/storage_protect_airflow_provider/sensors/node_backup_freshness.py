# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Sensor for regular OS filespace incremental backup freshness of one node."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from storage_protect_airflow_provider.checks import NodeFreshnessCheck
from storage_protect_airflow_provider.evaluators import validate_filespaces_arg
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.sensors._base import StorageProtectBaseSensor
from storage_protect_airflow_provider.validation import validate_identifier, validate_timeout


class StorageProtectNodeBackupFreshnessSensor(StorageProtectBaseSensor):
    """Wait until required OS filespaces of a node have a recent incremental backup.

    Checks ``NODES`` and ``FILESPACES`` (``BACKUP_START``, ``BACKUP_END``,
    ``FILESPACE_TYPE``, ``FILESPACE_ID``). IBM Storage Protect updates ``BACKUP_END`` only on
    full-filespace incremental backups, not on subdirectory-scoped backups. Unsupported
    filespace types (such as ``API:*``, ``TDP*``, or ``VMWARE``) evaluate to ``UNKNOWN`` by
    default rather than producing a misleading success or failure.

    :param node_name: Storage Protect node name (templated).
    :param filespaces: exact case-sensitive filespace names to require, or ``None`` to check
        every filespace registered under the node (templated).
    :param max_age_hours: highest accepted age in hours.
    :param unsupported_filespace_behavior: ``"unknown"`` (default) or ``"ignore"`` (only
        allowed when ``filespaces=None``; if every filespace is ignored the outcome is still
        ``UNKNOWN``).
    """

    template_fields: Sequence[str] = ("node_name", "filespaces", "transport")
    ui_color = "#198038"

    def __init__(
        self,
        *,
        node_name: str,
        filespaces: Sequence[str] | None = None,
        max_age_hours: float = 24,
        unsupported_filespace_behavior: str = "unknown",
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.node_name = node_name
        self.filespaces = filespaces
        self.max_age_hours = max_age_hours
        self.unsupported_filespace_behavior = unsupported_filespace_behavior

    def _build_check(self, hook: StorageProtectHook, context: Any) -> NodeFreshnessCheck:  # noqa: ARG002
        node = validate_identifier(self.node_name, "node_name").upper()
        cleaned_spaces = validate_filespaces_arg(
            self.filespaces,
            unsupported_filespace_behavior=self.unsupported_filespace_behavior,
        )
        return NodeFreshnessCheck(
            node_name=node,
            filespaces=cleaned_spaces,
            max_age_seconds=validate_timeout(self.max_age_hours, "max_age_hours") * 3600,
            server_timezone=hook.get_server_timezone(),
            unsupported_filespace_behavior=self.unsupported_filespace_behavior,
        )
