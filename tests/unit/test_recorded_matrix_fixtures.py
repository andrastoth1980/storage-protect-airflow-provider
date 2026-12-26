# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Verify anonymized live recordings from IBM Storage Protect 8.1.27 and 8.2.3."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from storage_protect_airflow_provider.evaluators import EvalStatus, evaluate_db_backup
from storage_protect_airflow_provider.parsers.cli_parser import parse_cli_output
from storage_protect_airflow_provider.parsers.rest_parser import parse_rest_response

FIXTURES_ROOT = Path(__file__).resolve().parent.parent / "fixtures"


def _load_manifest_entries() -> list[tuple[str, dict[str, Any]]]:
    entries: list[tuple[str, dict[str, Any]]] = []
    for folder in ("sp_8_1_27", "sp_8_2_3"):
        manifest_path = FIXTURES_ROOT / folder / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for item in manifest:
            entries.append((folder, item))
    return entries


_MANIFEST_ENTRIES = _load_manifest_entries()


def _normalize_cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, dict) and "secs" in value:
        # REST returns structured timestamp objects while CLI returns formatted local strings.
        return "<TIMESTAMP>"
    return str(value).strip()


def _normalize_cli_cell(value: Any, rest_value: Any) -> str:
    if isinstance(rest_value, dict) and "secs" in rest_value and str(value).strip():
        return "<TIMESTAMP>"
    return _normalize_cell(value)


def test_manifest_integrity_and_unique_scenarios() -> None:
    seen: set[tuple[str, str]] = set()
    by_folder: dict[str, int] = {}
    for folder, entry in _MANIFEST_ENTRIES:
        key = (folder, str(entry["scenario"]))
        assert key not in seen, f"Duplicate manifest scenario: {key}"
        seen.add(key)
        by_folder[folder] = by_folder.get(folder, 0) + 1
    assert by_folder["sp_8_1_27"] >= 4
    assert by_folder["sp_8_2_3"] >= 9


@pytest.mark.parametrize(
    ("folder", "entry"),
    _MANIFEST_ENTRIES,
    ids=[f"{folder}/{entry['scenario']}" for folder, entry in _MANIFEST_ENTRIES],
)
def test_recorded_rest_and_cli_matrix_parity(folder: str, entry: dict[str, Any]) -> None:
    scenario = entry["scenario"]
    expected_columns = int(entry["expected_columns"])
    expected_rows = int(entry["expected_rows"])

    rest_raw = (FIXTURES_ROOT / folder / "rest" / f"{scenario}.json").read_text(encoding="utf-8")
    cli_stdout = (FIXTURES_ROOT / folder / "dsmadmc" / f"{scenario}.stdout.txt").read_text(
        encoding="utf-8"
    )

    rest_res = parse_rest_response(int(entry["rest_status"]), rest_raw)
    cli_res = parse_cli_output(
        cli_stdout,
        str(entry.get("cli_stderr", "")),
        int(entry["cli_rc"]),
        command="SELECT col1, col2 FROM recorded_table",
        expected_columns=expected_columns,
    )

    assert len(rest_res.rows) == expected_rows
    assert len(cli_res.rows) == expected_rows
    assert rest_res.is_empty == cli_res.is_empty == (expected_rows == 0)
    if expected_rows > 0:
        assert len(rest_res.columns) == expected_columns
        for rest_row, cli_row in zip(rest_res.rows, cli_res.rows, strict=True):
            assert len(rest_row) == expected_columns
            assert len(cli_row) == expected_columns
            norm_rest = [_normalize_cell(v) for v in rest_row]
            norm_cli = [
                _normalize_cli_cell(cv, rv) for cv, rv in zip(cli_row, rest_row, strict=True)
            ]
            assert norm_cli == norm_rest


def test_recorded_823_actlog_db_backup_messages_distinguish_full_incr_snapshot() -> None:
    rest_raw = (FIXTURES_ROOT / "sp_8_2_3" / "rest" / "actlog_db_msgnos.json").read_text(
        encoding="utf-8"
    )
    res = parse_rest_response(200, rest_raw)
    msgnos = [row[1] for row in res.rows]
    originators = {row[2] for row in res.rows}
    servernames = {row[3] for row in res.rows}
    assert msgnos == [4550, 4551, 4558]
    assert originators == {"SERVER"}
    # Local server messages carry NULL in ACTLOG.SERVERNAME on real Storage Protect servers.
    assert servernames == {None}


def test_recorded_823_filespaces_includes_internal_null_node_and_ext4() -> None:
    rest_raw = (FIXTURES_ROOT / "sp_8_2_3" / "rest" / "filespaces_all.json").read_text(
        encoding="utf-8"
    )
    res = parse_rest_response(200, rest_raw)
    assert res.rows[0][0] is None
    assert res.rows[0][1] == "/TSMDB1"
    assert res.rows[0][2] == "API:DB2/LINUXX8664"
    assert res.rows[0][5] == 888
    assert res.rows[1][0] == "APP01"
    assert res.rows[1][2] == "EXT4"


def test_recorded_8127_fresh_server_db_backup_null_evaluates_to_wait() -> None:
    rest_raw = (FIXTURES_ROOT / "sp_8_1_27" / "rest" / "db_backup_null.json").read_text(
        encoding="utf-8"
    )
    cli_raw = (FIXTURES_ROOT / "sp_8_1_27" / "dsmadmc" / "db_backup_null.stdout.txt").read_text(
        encoding="utf-8"
    )
    rest_res = parse_rest_response(200, rest_raw)
    cli_res = parse_cli_output(
        cli_raw, "", 0, command="SELECT database_name, last_backup_date FROM db", expected_columns=2
    )
    now = datetime(2026, 12, 26, 18, 0, tzinfo=UTC)
    for res in (rest_res, cli_res):
        outcome = evaluate_db_backup(
            res, now=now, max_age=timedelta(hours=24), server_timezone="Europe/Budapest"
        )
        assert outcome.status is EvalStatus.WAIT
