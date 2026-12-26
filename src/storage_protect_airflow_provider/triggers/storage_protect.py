# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Async trigger behind ``deferrable=True`` of the Storage Protect sensors."""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator
from typing import Any

from storage_protect_airflow_provider._compat import BaseTrigger, TriggerEvent
from storage_protect_airflow_provider.checks import Check, arun_check, check_from_dict
from storage_protect_airflow_provider.evaluators import EvalOutcome, EvalStatus
from storage_protect_airflow_provider.exceptions import (
    StorageProtectAuthError,
    StorageProtectError,
    StorageProtectUncertainStateError,
)
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.parsers.anr import is_transient_error
from storage_protect_airflow_provider.parsers.redact import redacted_excerpt

_FIRST_BACKOFF_SECONDS = 5.0
_MAX_BACKOFF_SECONDS = 300.0


def _outcome_event(outcome: EvalOutcome) -> dict[str, Any]:
    event: dict[str, Any] = {
        "status": outcome.status.value,
        "message": f"{outcome.reason} {dict(outcome.details) or ''}".strip(),
    }
    if outcome.status is EvalStatus.SUCCESS and outcome.details:
        event["details"] = dict(outcome.details)
    return event


def _error_event(exc: Exception) -> dict[str, Any]:
    if isinstance(exc, StorageProtectAuthError):
        status = "auth_error"
    elif isinstance(exc, StorageProtectUncertainStateError):
        status = "uncertain_state"
    else:
        status = "error"
    return {
        "status": status,
        "error_type": type(exc).__name__,
        "message": redacted_excerpt(str(exc)),
    }


class StorageProtectSensorTrigger(BaseTrigger):
    """Repeat one check through the REST API until it is decided.

    The single event has a ``status``: ``success``, ``failure``, ``unknown``,
    ``auth_error`` (never retried), ``error`` (also after more than
    ``max_transient_errors`` consecutive transient errors) or ``timeout``.

    :param check: ``Check.to_dict()`` of the sensor's check.
    :param deadline_ts: absolute time limit as Unix time. A restart of the triggerer does
        not extend it, but it resets the error counter and starts the grace period of a
        process again, because Airflow restores only the original arguments.
    """

    def __init__(
        self,
        *,
        check: dict[str, Any],
        storage_protect_conn_id: str,
        poll_interval_seconds: float,
        deadline_ts: float,
        max_transient_errors: int = 5,
    ) -> None:
        super().__init__()
        self.check = check
        self.storage_protect_conn_id = storage_protect_conn_id
        self.poll_interval_seconds = poll_interval_seconds
        self.deadline_ts = deadline_ts
        self.max_transient_errors = max_transient_errors

    def serialize(self) -> tuple[str, dict[str, Any]]:
        """Return the import path and the JSON arguments of this trigger."""
        return (
            f"{type(self).__module__}.{type(self).__qualname__}",
            {
                "check": self.check,
                "storage_protect_conn_id": self.storage_protect_conn_id,
                "poll_interval_seconds": self.poll_interval_seconds,
                "deadline_ts": self.deadline_ts,
                "max_transient_errors": self.max_transient_errors,
            },
        )

    async def run(self) -> AsyncIterator[TriggerEvent]:
        """Yield exactly one event."""
        try:
            event = await self._watch()
        except Exception as exc:
            if not isinstance(exc, StorageProtectError):
                self.log.exception("Unexpected error in the Storage Protect trigger.")
            event = _error_event(exc)
        yield TriggerEvent(event)

    def _seconds_left(self) -> float:
        return max(0.0, self.deadline_ts - time.time())

    def _deadline_event(self, check: Check) -> dict[str, Any]:
        outcome = check.at_deadline()
        if outcome is not None:
            return _outcome_event(outcome)
        return {"status": "timeout", "message": "The sensor timed out before a decision."}

    async def _watch(self) -> dict[str, Any]:
        check = check_from_dict(self.check)
        hook = StorageProtectHook(
            storage_protect_conn_id=self.storage_protect_conn_id, transport_override="rest"
        )
        try:
            async with asyncio.timeout(self._seconds_left()):
                transport = await hook.get_async_transport()
        except TimeoutError:
            return self._deadline_event(check)

        # The sensor has just run the same check, so the first repetition can wait.
        delay = self._next_delay(check)
        error_count = 0
        while True:
            await asyncio.sleep(min(delay, self._seconds_left()))
            if self._seconds_left() == 0:
                return self._deadline_event(check)
            try:
                async with asyncio.timeout(self._seconds_left()):
                    outcome = await arun_check(check, transport.aexecute)
            except TimeoutError:
                return self._deadline_event(check)
            except StorageProtectError as exc:
                if not is_transient_error(exc):
                    raise
                error_count += 1
                if error_count > self.max_transient_errors:
                    raise
                delay = min(_FIRST_BACKOFF_SECONDS * 2 ** (error_count - 1), _MAX_BACKOFF_SECONDS)
                self.log.warning(
                    "Transient error %d of at most %d, next attempt in %.0f s: %s",
                    error_count,
                    self.max_transient_errors,
                    delay,
                    exc,
                )
                continue
            error_count = 0
            if outcome.status is not EvalStatus.WAIT:
                return _outcome_event(outcome)
            self.log.info("%s %s", outcome.reason, dict(outcome.details))
            delay = self._next_delay(check)

    def _next_delay(self, check: Check) -> float:
        short_delay = check.short_delay()
        if short_delay is None:
            return self.poll_interval_seconds
        return min(short_delay, self.poll_interval_seconds)
