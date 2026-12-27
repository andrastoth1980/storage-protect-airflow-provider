# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Fail when a local server message reaches its occurrence threshold."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from storage_protect_airflow_provider.checks import ActivityLogAlertCheck
from storage_protect_airflow_provider.exceptions import StorageProtectConfigError
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.sensors._base import StorageProtectBaseSensor


class StorageProtectActivityLogAlertSensor(StorageProtectBaseSensor):
    """Fail when a local server message reaches its occurrence threshold."""

    template_fields: Sequence[str] = ("transport",)

    def __init__(
        self,
        *,
        msg_numbers: Sequence[int],
        lookback_minutes: float = 60.0,
        min_occurrences: int = 1,
        exclude_msg_numbers: Sequence[int] | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.msg_numbers = msg_numbers
        self.lookback_minutes = lookback_minutes
        self.min_occurrences = min_occurrences
        self.exclude_msg_numbers = exclude_msg_numbers

    def _build_check(self, hook: StorageProtectHook, context: Any) -> ActivityLogAlertCheck:
        server_timezone = hook.get_server_timezone()
        if not server_timezone:
            raise StorageProtectConfigError(
                "server_timezone is required in the connection extra for ACTLOG alerts."
            )
        return ActivityLogAlertCheck(
            msg_numbers=list(self.msg_numbers),
            server_timezone=server_timezone,
            lookback_minutes=self.lookback_minutes,
            min_occurrences=self.min_occurrences,
            exclude_msg_numbers=(
                list(self.exclude_msg_numbers) if self.exclude_msg_numbers is not None else None
            ),
        )
