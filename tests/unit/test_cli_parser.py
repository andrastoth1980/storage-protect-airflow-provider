# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from pathlib import Path

import pytest

from storage_protect_airflow_provider.exceptions import (
    StorageProtectAuthError,
    StorageProtectCommandError,
    StorageProtectError,
    StorageProtectProtocolError,
)
from storage_protect_airflow_provider.parsers.cli_parser import parse_cli_output

FIXTURES = Path(__file__).parents[1] / "fixtures"
SELECT = "select a, b from t"
ECHO = "ANS8000I Server command: select"
NO_MATCH = "ANR2034E SELECT: No match found using this criteria."


def _fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def test_codes_in_data_rows_are_data() -> None:
    result = parse_cli_output(
        _fixture("synthetic_cli_actlog.txt"), "", 0, command=SELECT, expected_columns=4
    )
    assert [row[1:3] for row in result.rows] == [["2034", ""], ["2035", ""]]
    assert result.diagnostics == ()


def test_frame_lines_are_removed_and_empty_last_column_is_kept() -> None:
    result = parse_cli_output(
        _fixture("synthetic_cli_framed.txt"), "", 0, command=SELECT, expected_columns=2
    )
    assert result.rows == [["APP01", ""], ["APP02", "OPS"]]
    assert result.columns == ()


def test_data_that_looks_like_a_frame_line_is_kept() -> None:
    stdout = "Session established with server X\t42\nY\t43\n"
    result = parse_cli_output(stdout, "", 0, command=SELECT, expected_columns=2)
    assert result.rows == [["Session established with server X", "42"], ["Y", "43"]]


def test_only_line_feed_separates_rows() -> None:
    result = parse_cli_output("a\u2028b\tc\x0bd\r\n", "", 0, command=SELECT)
    assert result.rows == [["a\u2028b", "c\x0bd"]]


@pytest.mark.parametrize("stdout", ["a\tb\nc\n", "a\tb\n\nc\td\n", "a\tb\tc\n"])
def test_unexpected_row_width_is_an_error(stdout: str) -> None:
    with pytest.raises(StorageProtectProtocolError):
        parse_cli_output(stdout, "", 0, command=SELECT, expected_columns=2)


@pytest.mark.parametrize("stdout", ["", "\n", "ANS8002I Highest return code was 0.\n"])
def test_rc0_without_rows_is_an_error(stdout: str) -> None:
    with pytest.raises(StorageProtectProtocolError):
        parse_cli_output(stdout, "", 0, command=SELECT)


@pytest.mark.parametrize(
    ("stdout", "stderr"),
    [
        (NO_MATCH, ""),
        ("", NO_MATCH),
        ("ANR2034E SELECT: No match found using this\ncriteria.\nANS8001I Return code 11.\n", ""),
    ],
)
def test_standalone_no_match_is_empty(stdout: str, stderr: str) -> None:
    result = parse_cli_output(stdout, stderr, 11, command=SELECT)
    assert result.is_empty
    assert result.return_code == 11
    assert result.diagnostics[0].code == "ANR2034E"


@pytest.mark.parametrize(
    ("stdout", "stderr", "return_code", "error"),
    [
        ("", "", 11, StorageProtectCommandError),
        ("", "ANR2000E Unknown command.", 11, StorageProtectCommandError),
        (NO_MATCH, "ANR2000E Unknown command.", 11, StorageProtectCommandError),
        (f"a\tb\n{NO_MATCH}", "", 11, StorageProtectCommandError),
        (f"a\n{NO_MATCH}", "", 11, StorageProtectCommandError),
        ("a\tb\n", "", 4, StorageProtectCommandError),
        ("a\tb\n", "", -9, StorageProtectCommandError),
        ("a\tb\n", "ANR2000E Unknown command.", 0, StorageProtectCommandError),
        ("", "ANS1592E SSL.\nANS8023E No session.", 4, StorageProtectAuthError),
        ("ANS1051I Invalid user ID or password", "", 11, StorageProtectAuthError),
        ("ANR2035E\tnot authorized.\n", "", 11, StorageProtectAuthError),
        ("ANR2034E\tmaybe data\n", "", 11, StorageProtectCommandError),
        (f"{NO_MATCH}\n42\n", "", 11, StorageProtectCommandError),
        (f"{ECHO} a\nAPP01\n{NO_MATCH}\n", "", 11, StorageProtectCommandError),
        (f"ANS8000I\tAPP01\n{NO_MATCH}\n", "", 11, StorageProtectCommandError),
        (NO_MATCH, "", -9, StorageProtectCommandError),
        (f"{ECHO} 'ANR2034E'", "", 11, StorageProtectCommandError),
        ("", f"{ECHO} 'ANR2035E'", 4, StorageProtectCommandError),
        ("2026\tANR2035E logged\n", "", 4, StorageProtectCommandError),
    ],
)
def test_failures(
    stdout: str, stderr: str, return_code: int, error: type[StorageProtectError]
) -> None:
    with pytest.raises(error) as exc_info:
        parse_cli_output(stdout, stderr, return_code, command=SELECT)
    assert type(exc_info.value) is error


@pytest.mark.parametrize(
    "stdout",
    [
        "\n",
        "\n\n",
        "\nA\n",
        "A\n\n",
        "\nA\n\nB\n\n",
        "\r\nA\r\n",
        "IBM Storage Protect\nA\n",
        "A\nIBM Storage Protect\n",
        "A\nANS8002I Highest return code was 0.\n",
    ],
)
@pytest.mark.parametrize("expected_columns", [None, 1])
def test_one_column_never_loses_an_edge_value(stdout: str, expected_columns: int | None) -> None:
    with pytest.raises(StorageProtectProtocolError, match="Select a second column"):
        parse_cli_output(
            stdout, "", 0, command="select contact from nodes", expected_columns=expected_columns
        )


def test_one_column_without_doubtful_edges_is_complete() -> None:
    result = parse_cli_output(
        " \nA\n\nIBM Storage Protect\nB\n", "", 0, command="select contact from nodes"
    )
    assert result.rows == [[""], ["A"], [""], ["IBM Storage Protect"], ["B"]]


def test_two_columns_keep_null_rows_at_the_edges() -> None:
    result = parse_cli_output("\t\nA\t\n\t\n", "", 0, command=SELECT, expected_columns=2)
    assert result.rows == [["", ""], ["A", ""], ["", ""]]


def test_query_output_is_returned_as_raw_lines() -> None:
    result = parse_cli_output("Name\tValue  \n", "", 0, command="query status")
    assert result.rows == [["Name\tValue"]]


def test_recorded_823_cli_fixtures() -> None:
    db_null = parse_cli_output(
        _fixture("recorded_823_cli_db_null.txt"),
        "",
        0,
        command="select database_name,last_backup_date from db",
        expected_columns=2,
    )
    assert db_null.rows == [["TSMDB1", ""]]

    actlog = parse_cli_output(
        _fixture("recorded_823_cli_actlog.txt"),
        "",
        0,
        command="select date_time,msgno,process,message from actlog",
        expected_columns=4,
    )
    assert len(actlog.rows) == 2
    assert actlog.rows[1][1:3] == ["985", "2"]

    # Recorded 8.2.3 auth failure splits ANS8023E (stdout) and ANS1051I (stderr), RC=137.
    with pytest.raises(StorageProtectAuthError):
        parse_cli_output(
            "ANS8023E Unable to establish session with server.\n",
            "ANS1051I Invalid user id or password\n",
            137,
            command=SELECT,
        )

    # Recorded 8.2.3 dsmadmc -tab wraps embedded tabs in quotes without escaping inner quotes.
    with pytest.raises(StorageProtectProtocolError):
        parse_cli_output('K\t"a\tb"\n', "", 0, command=SELECT, expected_columns=2)
