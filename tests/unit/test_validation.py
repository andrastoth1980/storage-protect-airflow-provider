# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from typing import Any

import pytest

from storage_protect_airflow_provider.exceptions import StorageProtectConfigError
from storage_protect_airflow_provider.validation import (
    parse_strict_bool,
    validate_command,
    validate_identifier,
)


@pytest.mark.parametrize(
    ("value", "expected"),
    [(True, True), ("true", True), ("1", True), (1, True), ("YES", True)]
    + [(False, False), ("false", False), ("0", False), (0, False), (" no ", False)],
)
def test_strict_bool(value: Any, expected: bool) -> None:
    assert parse_strict_bool(value, default=not expected) is expected


def test_strict_bool_default_and_errors() -> None:
    assert parse_strict_bool(None) is False
    assert parse_strict_bool(None, default=True) is True
    for value in ("", "ture", 2, 1.0, [], {}):
        with pytest.raises(StorageProtectConfigError):
            parse_strict_bool(value)


@pytest.mark.parametrize("value", ["APP01", "R&D+TEST", "a.b-c_d"])
def test_identifier_accepts_node_name_characters(value: str) -> None:
    assert validate_identifier(value, "node_name") == value


@pytest.mark.parametrize("value", ["", "APP01\n", "A B", "A'B", "A;B", "É01", "A%", None])
def test_identifier_rejects_unsafe_values(value: Any) -> None:
    with pytest.raises(StorageProtectConfigError):
        validate_identifier(value, "node_name")


@pytest.mark.parametrize("transport", ["rest", "dsmadmc"])
@pytest.mark.parametrize(
    "command",
    [
        "",
        "   ",
        "delete filespace APP01 1",
        "selectx from nodes",
        "query",
        "que status",
        "select 1 from db\nhalt",
        "select 1 from db\rhalt",
        "query status\x00",
        "\tselect 1 from db",
        "query status\x7f",
    ],
)
def test_command_rejected_on_every_transport(command: str, transport: Any) -> None:
    with pytest.raises(StorageProtectConfigError):
        validate_command(command, transport=transport)


@pytest.mark.parametrize("transport", ["rest", "dsmadmc"])
@pytest.mark.parametrize(
    "command",
    [
        "select a from t where a>=b",
        "SELECT a FROM t WHERE a<>'X'",
        "select a from t where a>b",
        "select a || b from t",
        "select a from t where '2026-12-24 00:00:00' <= date_time",
        "Q STATUS",
        "query process",
    ],
)
def test_safe_command_accepted(command: str, transport: Any) -> None:
    validate_command(command, transport=transport)


@pytest.mark.parametrize(
    "command",
    [
        "select a from t where a > b",
        "select a from t where a >= b",
        "select a from t where a <> 'X'",
        "select a from t >file",
        "select a from t> file",
        "select a from t>>file",
        "select a from t>",
        "select ' > ' from t",
        "select a from t | sort",
        "select a from t|sort",
        "select a ||| b from t",
        "select " + "a" * 1494,
    ],
)
def test_redirection_and_length_only_matter_for_cli(command: str) -> None:
    validate_command(command, transport="rest")
    with pytest.raises(StorageProtectConfigError):
        validate_command(command, transport="dsmadmc")


def test_cli_length_limit_is_inclusive() -> None:
    validate_command("select " + "a" * 1493, transport="dsmadmc")


def test_unknown_transport_is_rejected() -> None:
    with pytest.raises(StorageProtectConfigError):
        validate_command("query status", transport="ssh")  # type: ignore[arg-type]
