# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Sensor for the scheduled client events of a set of nodes."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from typing import Any

from storage_protect_airflow_provider.checks import EventCheck
from storage_protect_airflow_provider.evaluators import (
    ASSOCIATION_COLUMNS,
    association_nodes,
    validate_event_limits,
)
from storage_protect_airflow_provider.exceptions import StorageProtectConfigError
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.sensors._base import StorageProtectBaseSensor
from storage_protect_airflow_provider.sql import build_select
from storage_protect_airflow_provider.time_window import resolve_window
from storage_protect_airflow_provider.validation import validate_identifier


class StorageProtectEventSensor(StorageProtectBaseSensor):
    """Wait until a client schedule has completed on every expected node.

    One failed or missed event in the window fails the task without retries. The server can
    report ``Failed`` although the operation is still running after its startup window.

    :param domain_name: policy domain (templated).
    :param schedule_name: client schedule (templated).
    :param node_names: expected nodes, not empty (templated).
    :param resolve_from_associations: if ``node_names`` is not given, use the nodes that are
        associated with the schedule. The list is read once at the start, so this does not
        work with ``mode="reschedule"``, where Airflow keeps no state between two pokes; pass
        ``node_names`` from an upstream task there. Other nodes with an event in the window
        are checked too.
    :param min_runs_per_node: number of runs each node must have in the window. Set it if
        the schedule runs more than once in the window.
    :param max_result: highest accepted ``RESULT`` of a completed event (4 = warnings about
        skipped files).
    :param window_start: start of the window for the scheduled start, inclusive (templated);
        defaults to ``data_interval_start``.
    :param window_end: end of the window, exclusive (templated); defaults to
        ``data_interval_end``.
    :param poke_interval: 300 seconds by default, because reading ``EVENTS`` can take a
        minute on large servers.
    """

    template_fields: Sequence[str] = (
        "domain_name",
        "schedule_name",
        "node_names",
        "window_start",
        "window_end",
        "transport",
    )
    ui_color = "#4589ff"

    def __init__(
        self,
        *,
        domain_name: str,
        schedule_name: str,
        node_names: Sequence[str] | None = None,
        resolve_from_associations: bool = False,
        min_runs_per_node: int = 1,
        max_result: int = 4,
        window_start: datetime | str | None = None,
        window_end: datetime | str | None = None,
        poke_interval: float = 300,
        **kwargs: Any,
    ) -> None:
        super().__init__(poke_interval=poke_interval, **kwargs)
        self.domain_name = domain_name
        self.schedule_name = schedule_name
        self.node_names = node_names
        self.resolve_from_associations = resolve_from_associations
        self.min_runs_per_node = min_runs_per_node
        self.max_result = max_result
        self.window_start = window_start
        self.window_end = window_end

    def _get_expected_nodes(
        self, hook: StorageProtectHook, domain: str, schedule: str
    ) -> list[str]:
        if self.node_names is not None:
            if isinstance(self.node_names, str) or not self.node_names:
                raise StorageProtectConfigError("node_names must be a non-empty list of names.")
            return [validate_identifier(node, "node_names item") for node in self.node_names]
        if not self.resolve_from_associations:
            raise StorageProtectConfigError(
                "Set node_names or resolve_from_associations=True; otherwise a missing node "
                "would go unnoticed."
            )
        if self.reschedule and not self._is_deferring:
            raise StorageProtectConfigError(
                "resolve_from_associations=True cannot be used in reschedule mode, because the "
                "node list could change between two pokes. Pass node_names from an upstream "
                "StorageProtectQueryOperator, or use mode='poke' or deferrable=True."
            )
        sql = build_select(
            ASSOCIATION_COLUMNS,
            "associations",
            [f"domain_name='{domain}'", f"schedule_name='{schedule}'"],
        )
        return association_nodes(hook.execute(sql, expected_columns=len(ASSOCIATION_COLUMNS)))

    def _build_check(self, hook: StorageProtectHook, context: Any) -> EventCheck:
        validate_event_limits(self.min_runs_per_node, self.max_result)
        zone = hook.get_server_timezone()
        window = resolve_window(
            self.window_start,
            self.window_end,
            data_interval_start=context.get("data_interval_start"),
            data_interval_end=context.get("data_interval_end"),
            server_timezone=zone,
        )
        # The server stores both names in uppercase.
        domain = validate_identifier(self.domain_name, "domain_name").upper()
        schedule = validate_identifier(self.schedule_name, "schedule_name").upper()
        return EventCheck(
            domain_name=domain,
            schedule_name=schedule,
            expected_nodes=self._get_expected_nodes(hook, domain, schedule),
            include_other_nodes=self.node_names is None,
            window_start=window.start_utc.isoformat(),
            window_end=window.end_utc.isoformat(),
            min_runs_per_node=self.min_runs_per_node,
            max_result=self.max_result,
            server_timezone=zone,
        )
