# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Sensor for the end of a background server process."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from typing import Any

from storage_protect_airflow_provider.checks import ProcessCheck
from storage_protect_airflow_provider.exceptions import StorageProtectConfigError
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.sensors._base import StorageProtectBaseSensor
from storage_protect_airflow_provider.time_window import parse_time_option
from storage_protect_airflow_provider.validation import validate_timeout


def _parse_process_id(value: Any) -> int:
    text = str(value).strip()
    if isinstance(value, bool) or not (text.isascii() and text.isdecimal()) or int(text) < 1:
        raise StorageProtectConfigError(f"Invalid process_id: {value!r}.")
    return int(text)


class StorageProtectProcessSensor(StorageProtectBaseSensor):
    """Wait until a background process has completed successfully.

    A process that disappeared from ``PROCESSES`` is not a success by itself: the sensor
    then looks for its closing message (``ANR0985I`` or ``ANR0986I``) in the activity log.

    The message may be logged slightly after the process disappears. A deferrable sensor
    waits for it in the trigger. Otherwise the sensor waits for up to ``grace_seconds``
    within one poke, also in ``reschedule`` mode: Airflow deletes the XComs of a sensor at
    every reschedule, so it could not remember when the process disappeared.

    :param process_id: process number from ``ANR0984I`` (templated).
    :param start_time: start of the process, as ``datetime`` or ISO text (templated). Without
        a UTC offset it is server local time. It must not be later than the real start.
    :param process_name: optional name, e.g. ``"BACKUP DB"``.
    :param grace_seconds: how long to wait for the closing message.
    :param start_tolerance_seconds: a running process whose start differs more than this
        from ``start_time`` is another process that reuses the number.
    """

    template_fields: Sequence[str] = ("process_id", "start_time", "process_name", "transport")

    def __init__(
        self,
        *,
        process_id: int | str,
        start_time: datetime | str,
        process_name: str | None = None,
        grace_seconds: float = 60.0,
        start_tolerance_seconds: float = 300.0,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.process_id = process_id
        self.start_time = start_time
        self.process_name = process_name
        self.grace_seconds = grace_seconds
        self.start_tolerance_seconds = start_tolerance_seconds

    def _build_check(self, hook: StorageProtectHook, context: Any) -> ProcessCheck:  # noqa: ARG002
        if self.process_name is not None and not str(self.process_name).strip():
            raise StorageProtectConfigError("process_name must not be empty; omit it instead.")
        zone = hook.get_server_timezone()
        return ProcessCheck(
            process_id=_parse_process_id(self.process_id),
            start_time=parse_time_option(self.start_time, "start_time", zone).isoformat(),
            start_tolerance_seconds=validate_timeout(
                self.start_tolerance_seconds, "start_tolerance_seconds"
            ),
            grace_seconds=(
                0.0
                if self.grace_seconds == 0
                else validate_timeout(self.grace_seconds, "grace_seconds")
            ),
            process_name=self.process_name,
            server_timezone=zone,
        )
