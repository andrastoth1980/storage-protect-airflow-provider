# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import os
import time
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from storage_protect_airflow_provider.exceptions import (
    StorageProtectAuthError,
    StorageProtectCommandError,
    StorageProtectConfigError,
    StorageProtectError,
    StorageProtectProtocolError,
    StorageProtectTimeoutError,
)
from storage_protect_airflow_provider.hooks.transports import _credentials
from storage_protect_airflow_provider.hooks.transports.cli import DsmadmcCliTransport

SELECT = "select a, b from t"
Fake = Callable[[str], Any]


def _transport(client: Any = None, **kwargs: Any) -> DsmadmcCliTransport:
    options: dict[str, Any] = {
        "server_name": "SP_TEST_01",
        "admin_id": "reader",
        "password": "Synthetic#1",
        "timeout_seconds": 30,
        **kwargs,
    }
    if client is not None:
        options["dsmadmc_path"] = client.path
    return DsmadmcCliTransport(**options)


def _assert_stopped(client: Any) -> None:
    """The client is gone and its credentials are deleted."""
    with pytest.raises(ProcessLookupError):
        os.kill(client.call["pid"], 0)
    assert list(client.credentials_base.iterdir()) == []


@pytest.mark.parametrize(
    "options",
    [
        {"password": None},
        {"password": ""},
        {"admin_id": None},
        {"admin_id": "a\nb"},
        {"password": "a\rb"},
        {"password": "a\x00b"},
        {"server_name": ""},
        {"server_name": "A B"},
        {"timeout_seconds": 0},
        {"timeout_seconds": "soon"},
        {"locale": "C"},
    ],
)
def test_invalid_configuration(options: dict[str, Any]) -> None:
    with pytest.raises(StorageProtectConfigError) as exc_info:
        _transport(**options)
    assert "Synthetic#1" not in str(exc_info.value)


def test_unsafe_commands_never_start_the_client(fake_client: Fake) -> None:
    client = fake_client("rows")
    transport = _transport(client)
    for command in ("delete filespace A 1", "select a from t where a > b", "query status | x"):
        with pytest.raises(StorageProtectConfigError):
            transport.execute(command)
        with pytest.raises(StorageProtectConfigError):
            transport.stream_rows(command)
    with pytest.raises(StorageProtectConfigError):
        transport.stream_rows("query status")
    assert not client.was_started


def test_missing_client_is_a_configuration_error(fake_client: Fake, tmp_path: Path) -> None:
    client = fake_client("rows")
    with pytest.raises(StorageProtectConfigError):
        _transport(dsmadmc_path=str(tmp_path / "missing" / "dsmadmc")).execute(SELECT)
    assert list(client.credentials_base.iterdir()) == []


def test_arguments_environment_and_credentials(
    fake_client: Fake, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = fake_client("rows")
    monkeypatch.setenv("HOME", "/synthetic/home")
    monkeypatch.setenv("LC_ALL", "C")
    result = _transport(
        client,
        optfile="/x/dsm.opt",
        dsm_dir="/x/dir",
        dsm_config="/x/dsm.opt",
        dsm_log="/x/log",
        errorlogname="/x/error.log",
    ).execute(SELECT, expected_columns=2)

    assert result.rows == [["APP01", "DOM_A"], ["APP02", ""]]
    call = client.call
    assert call["args"] == [
        "-se=SP_TEST_01",
        f"-credentialsfile={call['path']}",
        "-optfile=/x/dsm.opt",
        "-errorlogname=/x/error.log",
        "-tab",
        "-dataonly=yes",
        SELECT,
    ]
    assert "Synthetic#1" not in " ".join(call["args"])
    assert call["credentials"] == "reader\nSynthetic#1"
    assert call["env"] == {
        "HOME": "/synthetic/home",
        "LC_ALL": "en_US.UTF-8",
        "LANG": "en_US.UTF-8",
        "DSM_DIR": "/x/dir",
        "DSM_CONFIG": "/x/dsm.opt",
        "DSM_LOG": "/x/log",
    }
    _assert_stopped(client)


def test_codes_in_data_are_data(fake_client: Fake) -> None:
    result = _transport(fake_client("actlog")).execute(SELECT)
    assert [row[1][:8] for row in result.rows] == ["ANR0985I", "ANR0986I"]
    assert result.diagnostics == ()


def test_no_match_is_empty(fake_client: Fake) -> None:
    transport = _transport(fake_client("nomatch"))
    assert transport.execute(SELECT).is_empty
    assert list(transport.stream_rows(SELECT)) == []


@pytest.mark.parametrize(
    ("case", "error"),
    [
        ("silent11", StorageProtectCommandError),
        ("auth", StorageProtectAuthError),
        ("earlyauth", StorageProtectAuthError),
        ("latefail", StorageProtectCommandError),
        ("latenomatch", StorageProtectCommandError),
        ("latewidth", StorageProtectProtocolError),
    ],
)
def test_failures(fake_client: Fake, case: str, error: type[StorageProtectError]) -> None:
    client = fake_client(case)
    with pytest.raises(error):
        _transport(client).execute(SELECT)
    with pytest.raises(error):
        list(_transport(client).stream_rows(SELECT))
    _assert_stopped(client)


def test_error_lines_are_never_yielded_as_rows(fake_client: Fake) -> None:
    rows = []
    with pytest.raises(StorageProtectCommandError) as exc_info:
        for row in _transport(fake_client("latefail")).stream_rows(SELECT):
            rows.append(row)
    assert 0 < len(rows) < 500
    assert all(row[0].startswith("N") for row in rows)
    assert "ANR9999D" in exc_info.value.anr_codes


def test_streaming_returns_the_same_rows_as_execute(fake_client: Fake) -> None:
    transport = _transport(fake_client("many"))
    streamed = list(transport.stream_rows(SELECT, expected_columns=2))
    assert len(streamed) == 500
    assert streamed == transport.execute(SELECT, expected_columns=2).rows


def test_streaming_keeps_blank_rows_in_the_middle(fake_client: Fake) -> None:
    transport = _transport(fake_client("blank"))
    streamed = list(transport.stream_rows("select a from t"))
    assert len(streamed) == 85
    assert streamed == transport.execute("select a from t").rows


@pytest.mark.parametrize(
    "case",
    [
        "nullonly",
        "nullfirst",
        "nulllast",
        "bannerlast",
        "manynullfirst",
        "manynulllast",
        "manynulls",
    ],
)
@pytest.mark.parametrize("expected_columns", [None, 1])
def test_one_column_never_loses_an_edge_value(
    fake_client: Fake, case: str, expected_columns: int | None
) -> None:
    transport = _transport(fake_client(case))
    with pytest.raises(StorageProtectProtocolError, match="Select a second column"):
        transport.execute("select a from t", expected_columns=expected_columns)
    with pytest.raises(StorageProtectProtocolError, match="Select a second column"):
        list(transport.stream_rows("select a from t", expected_columns=expected_columns))


def test_blank_lines_after_the_last_row_are_ignored(fake_client: Fake) -> None:
    transport = _transport(fake_client("blanktail"))
    assert transport.execute(SELECT, expected_columns=2).rows == [["A", "B"]]
    assert list(transport.stream_rows(SELECT, expected_columns=2)) == [["A", "B"]]


@pytest.mark.parametrize("case", ["blankauth", "blanklateauth"])
def test_blank_line_before_an_error_does_not_hide_it(fake_client: Fake, case: str) -> None:
    transport = _transport(fake_client(case))
    with pytest.raises(StorageProtectAuthError):
        transport.execute("select a from t")
    with pytest.raises(StorageProtectAuthError):
        list(transport.stream_rows("select a from t"))


@pytest.mark.parametrize("case", ["hang", "hangchild", "escapedchild", "trickle"])
@pytest.mark.parametrize("streaming", [False, True])
def test_deadline_is_measured_from_the_start(fake_client: Fake, case: str, streaming: bool) -> None:
    client = fake_client(case)
    transport = _transport(client, timeout_seconds=1)
    started = time.monotonic()
    with pytest.raises(StorageProtectTimeoutError):
        if streaming:
            for _ in transport.stream_rows(SELECT):
                pass
        else:
            transport.execute(SELECT)
    assert time.monotonic() - started < 10
    _assert_stopped(client)


def test_early_authentication_error_survives_the_width_check(fake_client: Fake) -> None:
    with pytest.raises(StorageProtectAuthError):
        list(_transport(fake_client("earlyauth")).stream_rows(SELECT, expected_columns=2))


def test_children_left_behind_are_stopped(fake_client: Fake) -> None:
    child = int(_transport(fake_client("leftchild")).execute(SELECT).rows[0][0])
    for _ in range(50):
        try:
            state = Path(f"/proc/{child}/stat").read_text().rsplit(")", 1)[1].split()[0]
        except (FileNotFoundError, ProcessLookupError):
            return
        if state == "Z":
            return
        time.sleep(0.1)
    pytest.fail("The child of the client is still running.")


def test_large_stderr_does_not_block(fake_client: Fake) -> None:
    transport = _transport(fake_client("stderrflood"))
    assert transport.execute(SELECT).rows == [["APP01", "DOM_A"]]
    assert list(transport.stream_rows(SELECT)) == [["APP01", "DOM_A"]]


def test_abandoned_stream_stops_the_client(fake_client: Fake) -> None:
    client = fake_client("trickle")
    with closing(_transport(client, timeout_seconds=None).stream_rows(SELECT)) as rows:
        assert next(rows) == ["N", "1"]
    _assert_stopped(client)


def test_invalid_utf8_is_replaced_with_a_warning(
    fake_client: Fake, caplog: pytest.LogCaptureFixture
) -> None:
    result = _transport(fake_client("latin1")).execute(SELECT)
    assert result.rows == [["\ufffdRV\ufffdZ", "x"]]
    assert "UTF-8" in caplog.text


def test_only_orphaned_credentials_are_removed(fake_client: Fake) -> None:
    base = fake_client("rows").credentials_base
    old = time.time() - 3600
    names = ("orphan", "in-use", "young")
    paths = {name: base / f"{_credentials._DIRECTORY_PREFIX}{name}" for name in names}
    paths["unrelated"] = base / "unrelated"
    for path in paths.values():
        path.mkdir()
        (path / "credentials").write_text("synthetic")
        if path != paths["young"]:
            os.utime(path, (old, old))
    descriptor = _credentials._lock(paths["in-use"])
    assert descriptor is not None
    try:
        _credentials.remove_orphans(base)
    finally:
        os.close(descriptor)
    assert {name for name, path in paths.items() if path.exists()} == {
        "in-use",
        "young",
        "unrelated",
    }
