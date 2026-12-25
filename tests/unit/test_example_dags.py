# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import runpy
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("airflow.providers.common.compat.sdk", reason="Airflow is not installed")

import storage_protect_airflow_provider  # noqa: E402
from storage_protect_airflow_provider.validation import validate_command  # noqa: E402

EXAMPLES = Path(storage_protect_airflow_provider.__file__).parent / "example_dags"


@pytest.fixture(params=["False", "True"], ids=["default", "default_deferrable"])
def example(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setenv("AIRFLOW__OPERATORS__DEFAULT_DEFERRABLE", request.param)
    return runpy.run_path(str(EXAMPLES / "example_rest_and_cli.py"))


def test_every_example_is_tested() -> None:
    assert [path.name for path in EXAMPLES.glob("*.py")] == ["example_rest_and_cli.py"]


def test_structure(example: dict[str, Any]) -> None:
    dag = example["dag"]
    assert {task.task_id: sorted(task.upstream_task_ids) for task in dag.tasks} == {
        "db_backup_is_recent": [],
        "scheduled_nodes": [],
        "flatten": ["scheduled_nodes"],
        "client_backups_completed": ["flatten"],
        "vm_restore_point_is_recent": [],
        "export_summary": [
            "client_backups_completed",
            "db_backup_is_recent",
            "vm_restore_point_is_recent",
        ],
    }
    assert dag.get_task("client_backups_completed").deferrable is False
    assert dag.get_task("db_backup_is_recent").deferrable is True
    assert {task.pool for task in dag.tasks} == {"storage_protect"}


def test_queries_are_accepted(example: dict[str, Any]) -> None:
    dag = example["dag"]
    validate_command(dag.get_task("scheduled_nodes").query, transport="rest")
    validate_command(dag.get_task("export_summary").query, transport="dsmadmc")


def test_flatten(example: dict[str, Any]) -> None:
    flatten = example["flatten"].function
    assert flatten([["APP01"], ["APP02"]]) == ["APP01", "APP02"]
    assert flatten([]) == []
