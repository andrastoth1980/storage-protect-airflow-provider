# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Sensor for the runs of an administrative schedule."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from typing import Any

from storage_protect_airflow_provider.checks import AdminEventCheck
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.sensors._base import StorageProtectBaseSensor
from storage_protect_airflow_provider.time_window import resolve_window
from storage_protect_airflow_provider.validation import validate_identifier, validate_timeout


class StorageProtectAdminEventSensor(StorageProtectBaseSensor):
    """Wait until an administrative schedule has completed, including its background work.

    For a command without ``WAIT=YES`` the server reports ``Completed`` as soon as the
    command has started, even if the work fails later. The sensor then finds the background
    process in the activity log and checks its closing message. If that is not possible, for
    example for ``RUN <script>``, the outcome is unknown and the task fails without retries.

    Only the current command of the schedule is known. If the schedule was changed after a
    run, its ``WAIT=YES`` proves nothing about that run, and the outcome is unknown.

    :param schedule_name: administrative schedule (templated).
    :param window_start: start of the window for the scheduled start, inclusive (templated);
        defaults to ``data_interval_start``.
    :param window_end: end of the window, exclusive (templated); defaults to
        ``data_interval_end``.
    :param min_runs: number of runs that the window must have.
    :param accept_started: accept ``Completed`` without ``WAIT=YES``. This only proves that
        the command was started.
    :param grace_seconds: how long to wait for a missing activity log message.
    """

    template_fields: Sequence[str] = ("schedule_name", "window_start", "window_end", "transport")

    def __init__(
        self,
        *,
        schedule_name: str,
        window_start: datetime | str | None = None,
        window_end: datetime | str | None = None,
        min_runs: int = 1,
        accept_started: bool = False,
        grace_seconds: float = 60.0,
        poke_interval: float = 300,
        **kwargs: Any,
    ) -> None:
        super().__init__(poke_interval=poke_interval, **kwargs)
        self.schedule_name = schedule_name
        self.window_start = window_start
        self.window_end = window_end
        self.min_runs = min_runs
        self.accept_started = accept_started
        self.grace_seconds = grace_seconds

    def _build_check(self, hook: StorageProtectHook, context: Any) -> AdminEventCheck:
        zone = hook.get_server_timezone()
        window = resolve_window(
            self.window_start,
            self.window_end,
            data_interval_start=context.get("data_interval_start"),
            data_interval_end=context.get("data_interval_end"),
            server_timezone=zone,
        )
        return AdminEventCheck(
            schedule_name=validate_identifier(self.schedule_name, "schedule_name").upper(),
            window_start=window.start_utc.isoformat(),
            window_end=window.end_utc.isoformat(),
            min_runs=self.min_runs,
            accept_started=self.accept_started,
            grace_seconds=(
                0.0
                if self.grace_seconds == 0
                else validate_timeout(self.grace_seconds, "grace_seconds")
            ),
            server_timezone=zone,
        )
