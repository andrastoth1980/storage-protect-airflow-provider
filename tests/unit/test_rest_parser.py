# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from storage_protect_airflow_provider.exceptions import (
    StorageProtectAuthError,
    StorageProtectCommandError,
    StorageProtectError,
    StorageProtectProtocolError,
)
from storage_protect_airflow_provider.parsers.anr import is_transient_error
from storage_protect_airflow_provider.parsers.rest_parser import parse_rest_response

FIXTURES = Path(__file__).parents[1] / "fixtures"
NO_MATCH = "ANR2034E SELECT: No match found using this criteria."


def _fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def _table(items: Any, hdr: Any = ("A",)) -> Any:
    return {"hdr": list(hdr), "items": items}


def test_nested_select_table() -> None:
    result = parse_rest_response(200, _fixture("synthetic_rest_select.json"))
    assert result.columns == ("NODE_NAME", "DOMAIN_NAME", "LOCKED", "LASTACC_TIME")
    assert result.rows == [
        ["APP01", "DOM_A", None, {"secs": 1798106400, "tzo": -3600}],
        ["APP02", "DOM_B", 0, None],
    ]
    assert result.diagnostics == ()


def test_query_rows_are_matched_by_column_id() -> None:
    result = parse_rest_response(200, _fixture("synthetic_rest_query.json"))
    assert result.columns == ("Schedule Name", "Status", "Start Date", "Start Time", "Period")
    assert result.rows == [["DAILY", "Completed", "2026-12-24", "01:00:00", [1, "D"]]]


def test_codes_in_data_rows_are_data() -> None:
    result = parse_rest_response(200, _fixture("synthetic_rest_actlog.json"))
    assert [row[1] for row in result.rows] == [2034, 2035]
    assert result.diagnostics == ()


@pytest.mark.parametrize(
    "payload",
    [
        _table([{"A": 1}]),
        [_table([{"A": 1}])],
        [[[_table([{"A": 1}])]]],
        {"hdr": ["A"], "rows": [[1]]},
        {"items": [{"A": 1}]},
        [[_table([{"A": 1}])], []],
    ],
)
def test_supported_table_shapes(payload: Any) -> None:
    result = parse_rest_response(200, json.dumps(payload))
    assert (result.columns, result.rows) == (("A",), [[1]])


def test_tables_with_equal_headers_are_joined_and_others_rejected() -> None:
    same = [[_table([{"A": 1}]), _table([{"A": 2}])]]
    assert parse_rest_response(200, json.dumps(same)).rows == [[1], [2]]
    different = [[_table([{"A": 1}]), _table([{"B": 2}], ["B"])]]
    with pytest.raises(StorageProtectProtocolError):
        parse_rest_response(200, json.dumps(different))


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (200, "[[]]"),
        (200, json.dumps([[_table([])]])),
        (200, json.dumps({"message": NO_MATCH})),
        (500, json.dumps({"messages": [NO_MATCH]})),
        (500, NO_MATCH),
        (500, "ANR0944E QUERY PROCESS: No active processes found."),
        (500, json.dumps([[NO_MATCH]])),
    ],
)
def test_recognized_empty(status: int, body: str) -> None:
    result = parse_rest_response(status, body)
    assert result.is_empty


@pytest.mark.parametrize(
    ("status", "body", "error"),
    [
        (401, "", StorageProtectAuthError),
        (401, NO_MATCH, StorageProtectAuthError),
        (200, "ANR2035E QUERY: not authorized", StorageProtectAuthError),
        (500, "ANR2000E Unknown command. ANR2035E x", StorageProtectAuthError),
        (200, json.dumps({"message": "ANR2000E Unknown command - X."}), StorageProtectCommandError),
        (200, json.dumps({"surprise": "ANR2000E Unknown."}), StorageProtectCommandError),
        (500, json.dumps({"message": f"{NO_MATCH} ANR2000E x"}), StorageProtectCommandError),
        (200, json.dumps({"message": "ANR9999D Thread trace."}), StorageProtectCommandError),
        (200, json.dumps({"message": "ANR0480W Session severed."}), StorageProtectCommandError),
        (500, "", StorageProtectCommandError),
        (403, "Forbidden", StorageProtectCommandError),
        (500, json.dumps([[_table([{"A": 1}])]]), StorageProtectCommandError),
        (500, _fixture("synthetic_rest_actlog.json"), StorageProtectCommandError),
    ],
)
def test_failures(status: int, body: str, error: type[StorageProtectError]) -> None:
    with pytest.raises(error) as exc_info:
        parse_rest_response(status, body)
    assert type(exc_info.value) is error


@pytest.mark.parametrize(
    "body",
    [
        _fixture("synthetic_login_page.html"),
        f"<html><body>{NO_MATCH}</body></html>",
        _fixture("synthetic_rest_actlog.json")[:-20],
        "",
        "null",
        "42",
        "[]",
        "{}",
        '"OK"',
        json.dumps({"status": "ok"}),
        json.dumps([{"MESSAGE": NO_MATCH}]),
        json.dumps([["2026-12-24", NO_MATCH]]),
        json.dumps({"items": []}),
        json.dumps({"hdr": [], "items": []}),
        json.dumps({"hdr": ["A"], "items": None}),
        json.dumps(_table([{"B": 1}])),
        json.dumps(_table([{"A": 1, "B": 2}])),
        json.dumps(_table([[1, 2]])),
        json.dumps(_table([{"A": {"surprise": 1}}])),
        json.dumps(_table([{"NAME": 1}], ["NAME", "NAME"])),
        json.dumps([_table([{"A": 1}]), {"surprise": 1}]),
        json.dumps(_table([[1, 2]], ["A", "a"])),
        json.dumps(_table([["ANR2035E"], None])),
        '[[{"hdr": ["A"], "items": [[42]], "items": []}]]',
    ],
)
def test_unknown_response_is_never_empty(body: str) -> None:
    with pytest.raises(StorageProtectProtocolError):
        parse_rest_response(200, body)


@pytest.mark.parametrize(
    ("status", "error"),
    [
        (201, StorageProtectProtocolError),
        (302, StorageProtectProtocolError),
        (403, StorageProtectCommandError),
        (404, StorageProtectCommandError),
        (429, StorageProtectCommandError),
        (502, StorageProtectCommandError),
        (503, StorageProtectCommandError),
    ],
)
@pytest.mark.parametrize(
    "body", [NO_MATCH, json.dumps({"message": f"Access denied. Previous error: {NO_MATCH}"})]
)
def test_no_match_is_only_empty_with_http_200_or_500(
    status: int, error: type[StorageProtectError], body: str
) -> None:
    with pytest.raises(error) as exc_info:
        parse_rest_response(status, body)
    assert type(exc_info.value) is error


def test_http_error_shows_the_whole_message() -> None:
    with pytest.raises(StorageProtectCommandError, match="Access denied"):
        parse_rest_response(403, json.dumps({"message": f"Access denied. {NO_MATCH}"}))


def test_http_error_never_shows_data_rows() -> None:
    for payload in (
        {"message": NO_MATCH, "data": {"rows": [["CONFIDENTIAL"]]}},
        {"message": NO_MATCH, **_table([["CONFIDENTIAL"]])},
    ):
        with pytest.raises(StorageProtectCommandError) as exc_info:
            parse_rest_response(500, json.dumps(payload))
        assert "CONFIDENTIAL" not in str(exc_info.value)


@pytest.mark.parametrize("status", [200, 500])
@pytest.mark.parametrize(
    "fields",
    [
        {"error": "Authentication failed"},
        {"errors": ["Authentication failed"]},
        {"error": {"errorCode": 401}},
        {"error": True},
        {"error": "ANR20\n35E denied"},
        {"status": {"error": "Authentication failed"}},
        {"error": NO_MATCH},
    ],
)
@pytest.mark.parametrize("table", [_table([[1]]), _table([]), {}])
def test_error_field_is_never_a_success(status: int, fields: Any, table: Any) -> None:
    body = json.dumps({**table, **fields})
    for text in (body, f"[[{body}]]"):
        with pytest.raises(StorageProtectCommandError):
            parse_rest_response(status, text)


@pytest.mark.parametrize("value", [None, "", [], {}])
def test_empty_error_field_is_ignored(value: Any) -> None:
    body = json.dumps({**_table([[1]]), "error": value})
    assert parse_rest_response(200, body).rows == [[1]]


def test_column_named_error_is_data() -> None:
    body = json.dumps(_table([{"error": "Authentication failed"}], ["error"]))
    assert parse_rest_response(200, body).rows == [["Authentication failed"]]


def test_network_problem_is_an_authentication_error_without_retry() -> None:
    with pytest.raises(StorageProtectAuthError) as exc_info:
        parse_rest_response(401, _fixture("synthetic_rest_401_network_problem.json"))
    message = str(exc_info.value)
    assert "wrong credentials, or Operations Center cannot reach" in message
    assert "EXAMPLE_ADMIN" not in message
    assert is_transient_error(exc_info.value) is False


@pytest.mark.parametrize("body", ["", " \r\n"])
def test_empty_http_500_explains_the_possible_causes(body: str) -> None:
    with pytest.raises(StorageProtectCommandError, match="invalid SQL, missing privilege"):
        parse_rest_response(500, body)


def test_control_characters_never_reach_the_error_text() -> None:
    for text in ("ANR2000E failure\x1b[31m\nFAKE", "failure\r\nFAKE\x9b31m\u2028x\x00"):
        with pytest.raises(StorageProtectCommandError) as exc_info:
            parse_rest_response(500, json.dumps({"message": text}, ensure_ascii=False))
        assert str(exc_info.value).isprintable()


def test_redirect_is_not_a_result() -> None:
    with pytest.raises(StorageProtectProtocolError):
        parse_rest_response(302, "[[]]")


def test_error_text_is_redacted() -> None:
    with pytest.raises(StorageProtectCommandError) as exc_info:
        parse_rest_response(500, "ANR2000E Unknown command - x passw=TopSecret.")
    assert "TopSecret" not in str(exc_info.value)


def test_unauthorized_body_is_not_repeated() -> None:
    with pytest.raises(StorageProtectAuthError) as exc_info:
        parse_rest_response(401, '{"token": "Secret1"}')
    assert "Secret1" not in str(exc_info.value)


def test_query_may_repeat_a_column_title() -> None:
    hdr = [{"id": "1", "def": "Date"}, {"id": "2", "def": "Date"}]
    result = parse_rest_response(200, json.dumps(_table([{"1": "a", "2": "b"}], hdr)))
    assert result.rows == [["a", "b"]]
    with pytest.raises(StorageProtectProtocolError):
        result.as_dicts()


def test_recorded_823_fixtures() -> None:
    select = parse_rest_response(200, _fixture("recorded_823_rest_select.json"))
    assert select.columns == ("SERVER_NAME", "VERSION", "RELEASE", "LEVEL", "SUBLEVEL")
    assert select.rows == [["SP_SRV_01", 8, 2, 3, 0]]

    actlog = parse_rest_response(200, _fixture("recorded_823_rest_actlog.json"))
    assert actlog.columns == ("DATE_TIME", "MSGNO", "PROCESS", "MESSAGE")
    assert len(actlog.rows) == 2
    assert actlog.rows[0][0] == {"type": 0, "secs": 1798144365, "tzo": 3600}
    assert actlog.rows[1][1:3] == [985, 2]

    # Operations Center emits literal unescaped tab bytes inside JSON string cells.
    assert b"a\tb" in (FIXTURES / "recorded_823_rest_tab_cell.json").read_bytes()
    tab_cell = parse_rest_response(200, _fixture("recorded_823_rest_tab_cell.json"))
    assert tab_cell.rows == [["K", "a\tb"]]
