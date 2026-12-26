# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Common behavior of the Storage Protect sensors."""

from __future__ import annotations

import time
from collections.abc import Mapping
from datetime import timedelta
from typing import Any

from storage_protect_airflow_provider import exceptions
from storage_protect_airflow_provider._compat import (
    AirflowFailException,
    AirflowSensorTimeout,
    AirflowSkipException,
    BaseSensorOperator,
    conf,
    fail_without_retry_on_auth_error,
)
from storage_protect_airflow_provider.checks import Check, run_check
from storage_protect_airflow_provider.evaluators import EvalOutcome, EvalStatus
from storage_protect_airflow_provider.exceptions import (
    StorageProtectConfigError,
    StorageProtectError,
)
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.triggers.storage_protect import StorageProtectSensorTrigger

# The trigger itself reports the time limit. Airflow's own limit is only a safety net for a
# stopped triggerer, and it must not win the race.
_DEFER_TIMEOUT_MARGIN = timedelta(minutes=2)

_ERROR_TYPES: dict[str, type[StorageProtectError]] = {
    error_type.__name__: error_type
    for error_type in (
        exceptions.StorageProtectCommandError,
        exceptions.StorageProtectConfigError,
        exceptions.StorageProtectProtocolError,
        exceptions.StorageProtectTimeoutError,
    )
}


class StorageProtectBaseSensor(BaseSensorOperator):
    """Run a ``Check`` in ``poke``, ``reschedule`` or deferrable mode.

    ``SUCCESS`` ends the sensor and ``WAIT`` continues it. ``FAILURE`` and ``UNKNOWN`` are
    final, so they fail the task without retries. Any other error is raised: a response
    that cannot be interpreted is never a success.

    :param storage_protect_conn_id: Airflow connection.
    :param transport: ``"rest"`` or ``"dsmadmc"``; overrides the connection (templated).
    :param deferrable: wait in the triggerer; only with the ``rest`` transport. The default
        is the Airflow option ``[operators] default_deferrable``, which is ignored with
        ``dsmadmc``.
    """

    ui_color = "#6929c4"

    def __init__(
        self,
        *,
        storage_protect_conn_id: str = StorageProtectHook.default_conn_name,
        transport: str | None = None,
        deferrable: bool | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.storage_protect_conn_id = storage_protect_conn_id
        self.transport = transport
        self._deferrable_explicit = deferrable is not None
        self.deferrable: bool = (
            conf.getboolean("operators", "default_deferrable", fallback=False)
            if deferrable is None
            else deferrable
        )
        self._is_deferring = False
        self._check: Check | None = None

    def _build_check(self, hook: StorageProtectHook, context: Any) -> Check:
        """Validate the options and describe what to ask the server."""
        raise NotImplementedError

    def _get_hook(self) -> StorageProtectHook:
        return StorageProtectHook(
            storage_protect_conn_id=self.storage_protect_conn_id,
            transport_override=self.transport,
        )

    def _skips_failures(self) -> bool:
        return bool(self.soft_fail or getattr(self, "never_fail", False))

    def _fail(self, message: str) -> AirflowFailException:
        """Build the exception for a final failure and log how Airflow will show it."""
        if self._skips_failures():
            self.log.warning(
                "soft_fail or never_fail is set: Airflow marks this task as skipped, not "
                "failed: %s",
                message,
            )
        return AirflowFailException(message)

    def _publish_outlet_metadata(self, context: Any, details: Any) -> None:
        """Attach JSON-safe check metadata to declared Airflow Asset/Dataset outlets."""
        if not details or not isinstance(details, Mapping):
            return
        if not isinstance(context, Mapping):
            return
        outlet_events = context.get("outlet_events")
        outlets = getattr(self, "outlets", None) or ()
        if outlet_events is None or not outlets:
            return
        for outlet in outlets:
            try:
                outlet_events[outlet].extra = dict(details)
            except (KeyError, TypeError, AttributeError):
                continue

    def _run_check(self, hook: StorageProtectHook, context: Any, *, wait: bool) -> bool:
        """Evaluate the check; with ``wait`` also sit out its short delays."""
        try:
            with fail_without_retry_on_auth_error():
                if self._check is None:
                    self._check = self._build_check(hook, context)
                outcome = run_check(self._check, hook.execute)
                while (
                    wait
                    and outcome.status is EvalStatus.WAIT
                    and (delay := self._check.short_delay()) is not None
                ):
                    self.log.info(outcome.reason)
                    time.sleep(delay)
                    outcome = run_check(self._check, hook.execute)
        except AirflowFailException as exc:
            raise self._fail(str(exc)) from exc
        self.log.info("%s: %s %s", outcome.status.name, outcome.reason, dict(outcome.details))
        if outcome.status is EvalStatus.SUCCESS:
            self._publish_outlet_metadata(context, dict(outcome.details))
            return True
        if outcome.status is EvalStatus.WAIT:
            return False
        raise self._final_failure(outcome)

    def _final_failure(self, outcome: EvalOutcome) -> AirflowFailException:
        return self._fail(f"{outcome.reason} {dict(outcome.details) or ''}".strip())

    def poke(self, context: Any) -> bool:
        """Return True on success and False while waiting."""
        return self._run_check(self._get_hook(), context, wait=True)

    def _can_defer(self) -> bool:
        """Decide at run time, because only the connection knows the transport."""
        if not self.deferrable:
            return False
        transport = self._get_hook().get_transport_name()
        if transport == "rest":
            return True
        if self._deferrable_explicit:
            raise StorageProtectConfigError(
                f"deferrable=True needs the 'rest' transport, not {transport!r}; use "
                "mode='reschedule' instead."
            )
        self.log.warning(
            "default_deferrable is ignored with the %r transport; running in %r mode.",
            transport,
            self.mode,
        )
        return False

    def execute(self, context: Any) -> Any:
        """Run the sensor; an undecided response at the time limit is an unknown outcome."""
        self._check = None
        self._is_deferring = self._can_defer()
        if self._is_deferring:
            return self._execute_deferrable(context)
        try:
            return super().execute(context)
        except AirflowSensorTimeout as exc:
            # Airflow alone knows the first start in reschedule mode, so its timeout is the
            # deadline. The decision comes from the last response, without another query.
            outcome = None if self._check is None else self._check.at_deadline()
            if outcome is not None:
                # With soft_fail Airflow has already raised a skip instead of the timeout.
                raise AirflowFailException(outcome.reason) from exc
            raise

    def _execute_deferrable(self, context: Any) -> bool:
        deadline_ts = time.time() + self.timeout
        try:
            if self._run_check(self._get_hook(), context, wait=False):
                return True
        except AirflowFailException as exc:
            # Airflow does this itself for synchronous sensors and for resumed ones.
            if self._skips_failures():
                raise AirflowSkipException(str(exc)) from exc
            raise
        if self._check is None:
            raise StorageProtectConfigError("The sensor has no check to defer.")
        self.defer(
            trigger=StorageProtectSensorTrigger(
                check=self._check.to_dict(),
                storage_protect_conn_id=self.storage_protect_conn_id,
                poll_interval_seconds=float(self.poke_interval),
                deadline_ts=deadline_ts,
            ),
            method_name="execute_complete",
            timeout=timedelta(seconds=max(0.0, deadline_ts - time.time())) + _DEFER_TIMEOUT_MARGIN,
        )
        return False  # not reached: defer() raises

    def execute_complete(self, context: Any, event: dict[str, Any] | None = None) -> bool:
        """Turn the event of the trigger into the result of the task."""
        event = event or {}
        status = event.get("status")
        message = str(event.get("message") or f"Unexpected trigger event: {event!r}")
        if status == "success":
            self.log.info(message)
            self._publish_outlet_metadata(context, event.get("details"))
            return True
        if status in ("failure", "unknown", "auth_error", "uncertain_state"):
            raise self._fail(message)
        if status == "timeout":
            raise AirflowSensorTimeout(message)
        raise _ERROR_TYPES.get(str(event.get("error_type")), StorageProtectError)(message)
