# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from typing import Any

import pytest

pytest.importorskip("airflow.providers.common.compat.sdk", reason="Airflow is not installed")

from airflow.providers.common.compat.sdk import AirflowFailException  # noqa: E402

from storage_protect_airflow_provider.exceptions import (  # noqa: E402
    StorageProtectAuthError,
    StorageProtectConfigError,
    StorageProtectProtocolError,
)
from storage_protect_airflow_provider.hooks.storage_protect import (  # noqa: E402
    StorageProtectHook,
)
from storage_protect_airflow_provider.operators.query import (  # noqa: E402
    StorageProtectQueryOperator,
)
from storage_protect_airflow_provider.result import CommandResult  # noqa: E402


def _run(monkeypatch: pytest.MonkeyPatch, outcome: Any, **kwargs: Any) -> tuple[Any, list[Any]]:
    calls: list[Any] = []

    def execute(self: Any, command: str, *, expected_columns: int | None = None) -> Any:
        calls.append((command, expected_columns, self.transport_override))
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(StorageProtectHook, "execute", execute)
    options: dict[str, Any] = {"task_id": "query", "query": " select a, b from t ", **kwargs}
    return StorageProtectQueryOperator(**options).execute({}), calls


def test_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    result = CommandResult(("A", "B"), [[1, 2]])
    rows, calls = _run(monkeypatch, result, transport="rest", expected_columns=2)
    assert rows == [[1, 2]]
    assert calls == [("select a, b from t", 2, "rest")]


def test_dicts_from_header_or_names(monkeypatch: pytest.MonkeyPatch) -> None:
    rows, _ = _run(monkeypatch, CommandResult(("A", "B"), [[1, 2]]), output_format="dicts")
    assert rows == [{"A": 1, "B": 2}]
    rows, calls = _run(
        monkeypatch, CommandResult((), [["1", "2"]]), output_format="dicts", column_names=["x", "y"]
    )
    assert rows == [{"x": "1", "y": "2"}]
    assert calls[0][1] == 2
    with pytest.raises(StorageProtectConfigError):
        _run(monkeypatch, CommandResult((), [["1", "2"]]), output_format="dicts")


@pytest.mark.parametrize(
    "options",
    [
        {"output_format": "raw"},
        {"column_names": "ab"},
        {"column_names": []},
        {"column_names": ["a", "A"]},
        {"column_names": ["a"], "expected_columns": 2},
        {"expected_columns": 0},
    ],
)
def test_invalid_options(monkeypatch: pytest.MonkeyPatch, options: dict[str, Any]) -> None:
    with pytest.raises(StorageProtectConfigError):
        _run(monkeypatch, CommandResult((), []), **options)


def test_only_authentication_errors_disable_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(AirflowFailException):
        _run(monkeypatch, StorageProtectAuthError("rejected"))
    with pytest.raises(StorageProtectProtocolError):
        _run(monkeypatch, StorageProtectProtocolError("unknown"))
