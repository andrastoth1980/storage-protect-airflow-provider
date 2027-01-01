# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import csv
import json
import os
import sys
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("airflow", reason="Airflow is not installed")

from storage_protect_airflow_provider._compat import AirflowFailException  # noqa: E402
from storage_protect_airflow_provider.exceptions import (  # noqa: E402
    StorageProtectCommandError,
    StorageProtectConfigError,
    StorageProtectProtocolError,
    StorageProtectTimeoutError,
)
from storage_protect_airflow_provider.hooks.storage_protect import (  # noqa: E402
    StorageProtectHook,
)
from storage_protect_airflow_provider.operators.export import (  # noqa: E402
    StorageProtectExportOperator,
)

Export = Callable[..., dict[str, Any]]


@pytest.fixture
def target(tmp_path: Path) -> Path:
    return tmp_path / "out" / "export.dat"


@pytest.fixture
def export(
    fake_client: Callable[[str], Any], target: Path, monkeypatch: pytest.MonkeyPatch
) -> Export:
    def run(case: str, *, timeout: float = 30, **kwargs: Any) -> dict[str, Any]:
        connection = SimpleNamespace(
            host="oc.example.test",
            port=None,
            schema="",
            login="reader",
            password="Synthetic#1",
            extra_dejson={
                "transport": "rest",
                "server_name": "SP_TEST_01",
                "dsmadmc_path": fake_client(case).path,
                "cli_timeout_seconds": timeout,
            },
        )
        monkeypatch.setattr(StorageProtectHook, "get_connection", lambda self, conn_id: connection)
        options: dict[str, Any] = {
            "task_id": "export",
            "query": "select a, b from t",
            "output_path": str(target),
            "column_names": ["a", "b"],
            **kwargs,
        }
        return StorageProtectExportOperator(**options).execute({})

    return run


def _read_csv(path: Path) -> list[list[str]]:
    with path.open(encoding="utf-8", newline="") as file:
        return list(csv.reader(file))


def test_csv_is_quoted_and_replaces_the_old_file(export: Export, target: Path) -> None:
    target.parent.mkdir()
    target.write_text("old", encoding="utf-8")
    summary = export("csv")
    assert summary == {"output_path": str(target), "row_count": 2, "format": "csv"}
    assert _read_csv(target) == [["a", "b"], ["a,b", 'say "hi"'], ["\u00e1rv\u00edz", ""]]
    assert list(target.parent.iterdir()) == [target]


@pytest.mark.parametrize("case", ["nullfirst", "manynulllast"])
def test_doubtful_one_column_result_keeps_the_old_file(
    export: Export, target: Path, case: str
) -> None:
    target.parent.mkdir()
    target.write_text("old", encoding="utf-8")
    with pytest.raises(StorageProtectProtocolError, match="Select a second column"):
        export(case, query="select a from t", column_names=["a"])
    assert target.read_text(encoding="utf-8") == "old"
    assert list(target.parent.iterdir()) == [target]


@pytest.mark.parametrize(
    ("old_mode", "options", "new_mode"),
    [
        (None, {}, 0o600),
        (0o666, {}, 0o600),
        (0o640, {}, 0o600),
        (None, {"preserve_existing_mode": True}, 0o600),
        (0o640, {"preserve_existing_mode": True}, 0o640),
        (0o666, {"preserve_existing_mode": True}, 0o660),
        (0o755, {"preserve_existing_mode": True}, 0o640),
    ],
)
def test_access_rights_of_the_export(
    export: Export, target: Path, old_mode: int | None, options: dict[str, Any], new_mode: int
) -> None:
    if old_mode is not None:
        target.parent.mkdir()
        target.write_text("old", encoding="utf-8")
        target.chmod(old_mode)
    export("rows", **options)
    assert target.stat().st_mode & 0o7777 == new_mode


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_mode_of_foreign_or_linked_files_is_not_preserved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    own = tmp_path / "own.csv"
    own.write_text("old", encoding="utf-8")
    own.chmod(0o666)
    link = tmp_path / "link.csv"
    link.symlink_to(own)
    assert StorageProtectExportOperator._preservable_mode(own) == 0o660
    assert StorageProtectExportOperator._preservable_mode(link) is None
    other_uid = os.geteuid() + 1
    monkeypatch.setattr(os, "geteuid", lambda: other_uid)
    assert StorageProtectExportOperator._preservable_mode(own) is None


def test_csv_formulas_are_neutralized(export: Export, target: Path) -> None:
    export("formulas", column_names=["=a", "b"])
    assert _read_csv(target) == [["'=a", "b"], ["'=1+1", "'-5"], ["'+x", "'@y"], ["A=1", "5"]]
    export("formulas", sanitize_formulas=False)
    assert _read_csv(target) == [["a", "b"], ["=1+1", "-5"], ["+x", "@y"], ["A=1", "5"]]


def test_jsonl_keeps_formulas(export: Export, target: Path) -> None:
    export("formulas", output_format="jsonl", column_names=None)
    lines = target.read_text(encoding="utf-8").splitlines()
    assert json.loads(lines[0]) == ["=1+1", "-5"]


def test_csv_without_header(export: Export, target: Path) -> None:
    export("rows", include_header=False, column_names=None)
    assert _read_csv(target) == [["APP01", "DOM_A"], ["APP02", ""]]


def test_jsonl(export: Export, target: Path) -> None:
    export("rows", output_format="jsonl")
    lines = target.read_text(encoding="utf-8").splitlines()
    assert json.loads(lines[0]) == {"a": "APP01", "b": "DOM_A"}
    export("rows", output_format="jsonl", column_names=None)
    assert json.loads(target.read_text(encoding="utf-8").splitlines()[1]) == ["APP02", ""]


@pytest.mark.parametrize(
    ("options", "content"),
    [
        ({}, "a,b\r\n"),
        ({"include_header": False}, ""),
        ({"empty_file_behavior": "empty"}, ""),
        ({"output_format": "jsonl"}, ""),
        ({"empty_file_behavior": "skip"}, None),
    ],
)
def test_no_rows(
    export: Export, target: Path, options: dict[str, Any], content: str | None
) -> None:
    summary = export("nomatch", **options)
    assert summary["row_count"] == 0
    if content is None:
        assert summary["output_path"] is None
        assert not target.exists()
    else:
        assert target.read_bytes().decode() == content
    assert [path for path in target.parent.iterdir() if path != target] == []


@pytest.mark.parametrize(
    ("case", "error"),
    [
        ("latefail", StorageProtectCommandError),
        ("silent11", StorageProtectCommandError),
        ("auth", AirflowFailException),
        ("trickle", StorageProtectTimeoutError),
    ],
)
def test_failure_keeps_the_old_file(
    export: Export, target: Path, case: str, error: type[Exception]
) -> None:
    target.parent.mkdir()
    target.write_text("old", encoding="utf-8")
    with pytest.raises(error):
        export(case, timeout=1 if case == "trickle" else 30)
    assert target.read_text(encoding="utf-8") == "old"
    assert list(target.parent.iterdir()) == [target]


@pytest.mark.parametrize(
    "options",
    [
        {"transport": "rest"},
        {"transport": "ssh"},
        {"output_format": "xml"},
        {"empty_file_behavior": "ignore"},
        {"column_names": None},
        {"column_names": ["a"], "expected_columns": 2},
        {"query": "delete filespace APP01 1"},
        {"query": "query status"},
    ],
)
def test_invalid_options_do_not_touch_the_file_system(
    export: Export, target: Path, options: dict[str, Any]
) -> None:
    with pytest.raises(StorageProtectConfigError):
        export("rows", **options)
    assert not target.parent.exists()
