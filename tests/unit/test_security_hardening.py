# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the security audit findings M-1 and K-1 to K-6."""

from __future__ import annotations

import csv
import gzip
import json
import os
import sqlite3
import sys
import threading
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from storage_protect_airflow_provider.evaluators import (
    ADMIN_PRIVILEGE_COLUMNS,
    DB_BACKUP_COLUMNS,
    SERVER_STATUS_COLUMNS,
    STGPOOL_COLUMNS,
    VOLUME_COLUMNS,
    evaluate_admin_privileges,
    evaluate_server_health,
)
from storage_protect_airflow_provider.exceptions import (
    StorageProtectCommandError,
    StorageProtectConfigError,
    StorageProtectProtocolError,
)
from storage_protect_airflow_provider.hooks.transports import rest
from storage_protect_airflow_provider.hooks.transports.cli import DsmadmcCliTransport
from storage_protect_airflow_provider.hooks.transports.rest import OperationsCenterRestTransport
from storage_protect_airflow_provider.parsers import rest_parser
from storage_protect_airflow_provider.result import CommandResult
from storage_protect_airflow_provider.validation import validate_command

SELECT = "select a, b from t"
NOW = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)
ALLOWED_DIRS = "SP_ALLOWED_DSMADMC_DIRS"
Fake = Callable[[str], Any]


def _cli(**kwargs: Any) -> DsmadmcCliTransport:
    options: dict[str, Any] = {
        "server_name": "SP_TEST_01",
        "admin_id": "reader",
        "password": "Synthetic#1",
        "timeout_seconds": 30,
        **kwargs,
    }
    return DsmadmcCliTransport(**options)


def _rest(
    handler: Callable[[httpx.Request], httpx.Response], **kwargs: Any
) -> OperationsCenterRestTransport:
    return OperationsCenterRestTransport(
        "https://oc.example.test:11090",
        username="reader",
        password="Synthetic#1",
        server_name="SP_TEST_01",
        client_transport=httpx.MockTransport(handler),
        **kwargs,
    )


# M-1: environment and paths of the client


def _set_worker_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "AIRFLOW__DATABASE__SQL_ALCHEMY_CONN",
        "AIRFLOW__CORE__FERNET_KEY",
        "AIRFLOW_CONN_OTHER",
        "AWS_SECRET_ACCESS_KEY",
        "LD_PRELOAD_SYNTHETIC",
    ):
        monkeypatch.setenv(name, "synthetic-secret")
    monkeypatch.setenv("TZ", "UTC")
    monkeypatch.setenv("DSM_SYNTHETIC", "synthetic-secret")
    monkeypatch.setenv("DSM_DIR", "/opt/tivoli/tsm/client/ba/bin")


def test_environment_is_an_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_worker_environment(monkeypatch)
    env = _cli()._build_env()
    assert "synthetic-secret" not in env.values()
    assert env["PATH"] == os.environ["PATH"]
    assert env["TZ"] == "UTC"
    assert "DSM_SYNTHETIC" not in env
    assert env["DSM_DIR"] == "/opt/tivoli/tsm/client/ba/bin"
    assert env["HOME"]
    allowed = {
        "PATH",
        "HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TZ",
        "DSM_DIR",
        "DSM_CONFIG",
        "DSM_LOG",
    }
    assert set(env) <= allowed


def test_client_process_does_not_see_worker_secrets(
    fake_client: Fake, monkeypatch: pytest.MonkeyPatch
) -> None:
    _set_worker_environment(monkeypatch)
    client = fake_client("rows")
    assert _cli(dsmadmc_path=client.path).execute(SELECT).rows
    names = client.call["env_names"]
    assert "DSM_SYNTHETIC" not in names
    assert "DSM_DIR" in names
    assert [name for name in names if name.startswith(("AIRFLOW", "AWS", "LD_"))] == []


@pytest.mark.parametrize(
    "option", ["dsmadmc_path", "optfile", "dsm_dir", "dsm_config", "dsm_log", "errorlogname"]
)
@pytest.mark.parametrize("name", ["relative", "./dsmadmc", "nul\x00", "cr\r", "lf\n", "esc\x1b"])
def test_unsafe_client_paths_are_rejected(tmp_path: Path, option: str, name: str) -> None:
    value = name if name.isprintable() else f"{tmp_path}{os.sep}{name}{os.sep}dsmadmc"
    with pytest.raises(StorageProtectConfigError, match=option):
        _cli(**{option: value})


def test_client_must_be_called_dsmadmc(tmp_path: Path) -> None:
    path = str(tmp_path / "dsmadmc")
    assert _cli(dsmadmc_path=path).dsmadmc_path == path
    assert _cli().dsmadmc_path == "dsmadmc"
    for other in ("sh", "dsmadmc.sh"):
        with pytest.raises(StorageProtectConfigError, match="named 'dsmadmc'"):
            _cli(dsmadmc_path=str(tmp_path / other))


def test_deployment_can_restrict_the_client_directories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    allowed, other = tmp_path / "allowed", tmp_path / "other"
    allowed.mkdir()
    other.mkdir()
    monkeypatch.setenv(ALLOWED_DIRS, os.pathsep.join([str(tmp_path / "unused"), str(allowed)]))
    _cli(dsmadmc_path=str(allowed / "dsmadmc"))
    for directory in (other, allowed / ".." / "other", allowed / "x"):
        with pytest.raises(StorageProtectConfigError, match=ALLOWED_DIRS):
            _cli(dsmadmc_path=str(directory / "dsmadmc"))
    if sys.platform != "win32":
        (allowed / "link").symlink_to(other)
        with pytest.raises(StorageProtectConfigError, match=ALLOWED_DIRS):
            _cli(dsmadmc_path=str(allowed / "link" / "dsmadmc"))

    monkeypatch.setenv(ALLOWED_DIRS, "")
    _cli()
    with pytest.raises(StorageProtectConfigError, match=ALLOWED_DIRS):
        _cli(dsmadmc_path=str(allowed / "dsmadmc"))
    monkeypatch.setenv(ALLOWED_DIRS, "relative")
    with pytest.raises(StorageProtectConfigError, match=ALLOWED_DIRS):
        _cli(dsmadmc_path=str(allowed / "dsmadmc"))


# K-1: size of REST responses


def _table(rows: int) -> bytes:
    return json.dumps({"hdr": ["A"], "items": [{"A": "x" * 10}] * rows}).encode()


async def test_rest_response_limit_stops_reading() -> None:
    sent = 0

    async def body() -> AsyncIterator[bytes]:
        nonlocal sent
        for _ in range(1000):
            sent += 1
            yield b" " * 100

    transport = _rest(lambda request: httpx.Response(200, content=body()), max_response_bytes=1000)
    with pytest.raises(StorageProtectProtocolError, match="larger than 1000 bytes"):
        await transport.aexecute(SELECT)
    assert sent == 11


def test_rest_response_limit_counts_decompressed_bytes() -> None:
    packed = gzip.compress(b" " * 100_000)
    assert len(packed) < 1000

    async def body() -> AsyncIterator[bytes]:
        yield packed

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Encoding": "gzip"}, content=body())

    with pytest.raises(StorageProtectProtocolError, match="larger than 1000 bytes"):
        _rest(handler, max_response_bytes=1000).execute(SELECT)


def test_rest_response_of_exactly_the_limit_is_accepted() -> None:
    body = _table(20)
    transport = _rest(
        lambda request: httpx.Response(200, content=body), max_response_bytes=len(body)
    )
    assert len(transport.execute(SELECT).rows) == 20
    transport.max_response_bytes -= 1
    with pytest.raises(StorageProtectProtocolError, match="max_response_bytes"):
        transport.execute(SELECT)


def test_rest_response_keeps_its_charset() -> None:
    body = json.dumps({"hdr": ["A"], "items": [{"A": "árvíz"}]}, ensure_ascii=False)

    def handler(charset: str, encoding: str) -> Callable[[httpx.Request], httpx.Response]:
        headers = {"Content-Type": f"application/json; charset={charset}"}
        return lambda request: httpx.Response(200, headers=headers, content=body.encode(encoding))

    assert _rest(handler("iso-8859-1", "iso-8859-1")).execute(SELECT).rows == [["árvíz"]]
    assert _rest(handler("unknown", "utf-8")).execute(SELECT).rows == [["árvíz"]]
    with pytest.raises(StorageProtectProtocolError, match="charset"):
        _rest(handler("base64", "utf-8")).execute(SELECT)


async def test_async_parsing_leaves_the_event_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    threads: list[int] = []

    def parse(status_code: int, body: str) -> CommandResult:
        threads.append(threading.get_ident())
        return rest_parser.parse_rest_response(status_code, body)

    monkeypatch.setattr(rest, "parse_rest_response", parse)
    transport = _rest(lambda request: httpx.Response(200, content=_table(2)))
    assert len((await transport.aexecute(SELECT)).rows) == 2
    assert len(threads) == 1
    assert threads[0] != threading.get_ident()


def test_large_error_body_is_cut_before_redaction(monkeypatch: pytest.MonkeyPatch) -> None:
    lengths: list[int] = []
    original = rest_parser.redacted_excerpt

    def excerpt(text: str) -> str:
        lengths.append(len(text))
        return original(text)

    monkeypatch.setattr(rest_parser, "redacted_excerpt", excerpt)
    with pytest.raises(StorageProtectCommandError) as exc_info:
        rest_parser.parse_rest_response(400, "password=" + "s3cret" * 200_000)
    assert max(lengths) == 16 * 1024
    assert "s3cret" not in str(exc_info.value)
    assert "REDACTED" in str(exc_info.value)


# K-2: size of the client output


def test_cli_output_limit_applies_to_execute_only(fake_client: Fake) -> None:
    transport = _cli(dsmadmc_path=fake_client("many").path, max_bytes=1000)
    with pytest.raises(StorageProtectProtocolError, match="StorageProtectExportOperator"):
        transport.execute(SELECT)
    assert len(list(transport.stream_rows(SELECT))) == 500


def test_cli_line_limit_applies_to_both(fake_client: Fake) -> None:
    client = fake_client("longline")
    transport = _cli(dsmadmc_path=client.path, max_line_bytes=100_000)
    with pytest.raises(StorageProtectProtocolError, match="StorageProtectExportOperator"):
        transport.execute(SELECT)
    with pytest.raises(StorageProtectProtocolError, match="StorageProtectExportOperator"):
        list(transport.stream_rows(SELECT))
    assert list(client.credentials_base.iterdir()) == []
    assert len(_cli(dsmadmc_path=client.path).execute(SELECT).rows) == 2


@pytest.mark.parametrize("value", [0, -1, True, 1.5, "many", None])
def test_byte_limits_must_be_positive_whole_numbers(value: Any) -> None:
    with pytest.raises(StorageProtectConfigError, match="max_response_bytes"):
        _rest(lambda request: httpx.Response(200), max_response_bytes=value)
    for option in ("max_bytes", "max_line_bytes"):
        with pytest.raises(StorageProtectConfigError, match=option):
            _cli(**{option: value})


def _connect(monkeypatch: pytest.MonkeyPatch, **extra: Any) -> Any:
    pytest.importorskip("airflow", reason="Airflow is not installed")
    from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook

    connection = SimpleNamespace(
        host="oc.example.test",
        port=11090,
        schema="SP_TEST_01",
        login="reader",
        password="Synthetic#1",
        extra_dejson={"transport": "rest", "server_timezone": "UTC", **extra},
    )
    monkeypatch.setattr(StorageProtectHook, "get_connection", lambda self, conn_id: connection)
    return StorageProtectHook


def test_connection_extra_sets_the_response_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    hook_class = _connect(monkeypatch, max_response_bytes=5000)
    assert hook_class().get_transport().max_response_bytes == 5000
    assert hook_class(transport_override="dsmadmc").get_transport().max_bytes == 5000
    hook_class = _connect(monkeypatch)
    assert hook_class().get_transport().max_response_bytes == 64 * 1024 * 1024
    assert hook_class(transport_override="dsmadmc").get_transport().max_bytes == 64 * 1024 * 1024


# K-3: allowlist of system administrators


def _admins(*names: str) -> CommandResult:
    rest_of_row = ["Yes", "No", "No", "No", "No", "No", "NO", 0, "No", "Default"]
    return CommandResult(
        columns=ADMIN_PRIVILEGE_COLUMNS, rows=[[name, *rest_of_row] for name in names]
    )


BAD_ALLOWLISTS: list[Any] = [None, "ADMIN", ["ADMIN", ""], ["AD MIN"], ["A'B"], [5]]


@pytest.mark.parametrize("allowlist", BAD_ALLOWLISTS)
def test_enforced_allowlist_must_be_usable(allowlist: Any) -> None:
    with pytest.raises(StorageProtectConfigError):
        evaluate_admin_privileges(
            _admins("ADMIN"),
            allowed_system_admins=allowlist,
            fail_on_unexpected_system_admin=True,
        )


def test_allowlist_ignores_case_and_may_be_empty() -> None:
    def passed(allowlist: list[str]) -> bool:
        summary, _ = evaluate_admin_privileges(
            _admins("ADMIN"),
            allowed_system_admins=allowlist,
            fail_on_unexpected_system_admin=True,
        )
        return bool(summary["passed"])

    assert passed(["admin"])
    assert not passed([])
    assert evaluate_admin_privileges(_admins("ADMIN"))[0]["passed"] is True


@pytest.mark.parametrize("allowlist", BAD_ALLOWLISTS)
def test_admin_audit_checks_the_allowlist_before_any_query(
    monkeypatch: pytest.MonkeyPatch, allowlist: Any
) -> None:
    hook_class = _connect(monkeypatch)
    from storage_protect_airflow_provider.operators import (
        StorageProtectAdminPrivilegeAuditOperator,
    )

    queries: list[str] = []
    monkeypatch.setattr(hook_class, "execute", lambda self, sql, **kwargs: queries.append(sql))
    with pytest.raises(StorageProtectConfigError):
        StorageProtectAdminPrivilegeAuditOperator(
            task_id="audit",
            allowed_system_admins=allowlist,
            fail_on_unexpected_system_admin=True,
        ).execute({})
    assert queries == []


# K-4: server without a certificate expiry date


def _health(**kwargs: Any) -> dict[str, Any]:
    pool = ["FILEPOOL01", "PRIMARY", "FILEDEV", "READWRITE", 10.0, 1000.0]
    return evaluate_server_health(
        CommandResult(columns=SERVER_STATUS_COLUMNS, rows=[["SP01", 8, 1, 27, 0, 30]]),
        CommandResult(columns=DB_BACKUP_COLUMNS, rows=[["TSMDB1", "2026-12-27 11:00:00"]]),
        CommandResult(columns=STGPOOL_COLUMNS, rows=[pool]),
        CommandResult(columns=VOLUME_COLUMNS, rows=[]),
        None,
        now=NOW,
        server_timezone="UTC",
        **kwargs,
    )


@pytest.mark.parametrize(
    ("options", "issues", "status"),
    [
        ({}, ["certificate_unsupported"], "unsupported"),
        ({"certificate_unsupported": "fail"}, ["certificate_unsupported"], "unsupported"),
        ({"certificate_unsupported": "ignore"}, [], "unsupported"),
        ({"check_certificate_expiry": False}, [], "disabled"),
    ],
)
def test_unsupported_certificate_expiry(
    options: dict[str, Any], issues: list[str], status: str
) -> None:
    summary = _health(**options)
    assert summary["issues"] == issues
    assert summary["healthy"] is (not issues)
    assert summary["certificate"]["certificate_status"] == status


def test_health_operator_rejects_an_unknown_certificate_policy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hook_class = _connect(monkeypatch)
    from storage_protect_airflow_provider.operators import StorageProtectServerHealthOperator

    queries: list[str] = []
    monkeypatch.setattr(hook_class, "execute", lambda self, sql, **kwargs: queries.append(sql))
    policy: Any = "ignored"
    with pytest.raises(StorageProtectConfigError, match="certificate_unsupported"):
        StorageProtectServerHealthOperator(
            task_id="health", certificate_unsupported=policy
        ).execute({})
    assert queries == []


# K-5: volume filter


def test_volume_filter_ignores_case() -> None:
    pytest.importorskip("airflow", reason="Airflow is not installed")
    from storage_protect_airflow_provider.operators.server_health import _VOLUME_FILTER

    query = f"select name from volumes where {_VOLUME_FILTER}"  # noqa: S608
    validate_command(query, transport="dsmadmc")
    good = [("good1", "READWRITE", "NO", 0, 0), ("good2", "ReadWrite", "No", 0, 0)]
    bad = [
        ("error1", "READWRITE", "YES", 0, 0),
        ("error2", "ReadWrite", "Yes", 0, 0),
        ("access1", "READONLY", "NO", 0, 0),
        ("access2", "Unavailable", "No", 0, 0),
        ("null1", None, "NO", 0, 0),
        ("null2", "READWRITE", None, 0, 0),
        ("reads", "READWRITE", "NO", 1, 0),
        ("writes", "READWRITE", "NO", 0, None),
    ]
    # Only the logic is checked here; SQLite is not the SQL dialect of the server.
    with sqlite3.connect(":memory:") as database:
        database.execute(
            "create table volumes (name, access, error_state, read_errors, write_errors)"
        )
        database.executemany("insert into volumes values (?, ?, ?, ?, ?)", [*good, *bad])
        found = [name for (name,) in database.execute(query)]
    database.close()
    assert found == [row[0] for row in bad]


# K-6: formulas in reports (the export is covered in test_export_operator.py)


def test_reports_neutralize_formulas_in_csv_only(tmp_path: Path) -> None:
    pytest.importorskip("airflow", reason="Airflow is not installed")
    from storage_protect_airflow_provider.operators._report import write_report_atomic

    texts = ["=1+1", "+1", "-1", "@SUM(A1)", "\tx", "\rx", "x=1", "", "'=1"]
    rows: list[dict[str, Any]] = [{"text": text, "number": -5, "none": None} for text in texts]
    columns = ("text", "number", "none")

    def read(path: Path) -> list[dict[str, str]]:
        with path.open(encoding="utf-8", newline="") as file:
            return list(csv.DictReader(file))

    target = tmp_path / "report.csv"
    write_report_atomic(str(target), "csv", rows, columns)
    written = read(target)
    assert [row["text"] for row in written] == [*(f"'{text}" for text in texts[:6]), *texts[6:]]
    assert {(row["number"], row["none"]) for row in written} == {("-5", "")}

    write_report_atomic(str(target), "csv", rows, columns, sanitize_formulas=False)
    assert [row["text"] for row in read(target)] == texts

    write_report_atomic(str(target), "jsonl", rows, columns)
    lines = target.read_text(encoding="utf-8").splitlines()
    assert [json.loads(line) for line in lines] == rows


# Astra follow-up regressions


def test_cli_env_drops_unlisted_dsm_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DSM_PASSWORD", "top-secret")
    monkeypatch.setenv("DSM_TOKEN", "also-secret")
    monkeypatch.setenv("DSM_DIR", "/opt/tivoli/tsm/client/ba/bin")
    env = _cli()._build_env()
    assert "DSM_PASSWORD" not in env
    assert "DSM_TOKEN" not in env
    assert env["DSM_DIR"] == "/opt/tivoli/tsm/client/ba/bin"


@pytest.mark.parametrize("bad_path", [False, 0, [], ""])
def test_cli_rejects_falsy_optional_paths(bad_path: Any) -> None:
    with pytest.raises(StorageProtectConfigError, match="optfile"):
        _cli(optfile=bad_path)


@pytest.mark.parametrize("allowlist", [123, {"ADMIN": True}, b"ADMIN"])
def test_allowlist_rejects_non_sequence_containers(allowlist: Any) -> None:
    with pytest.raises(StorageProtectConfigError, match="sequence"):
        evaluate_admin_privileges(
            _admins("ADMIN"),
            allowed_system_admins=allowlist,
            fail_on_unexpected_system_admin=True,
        )


def test_csv_formula_neutralization_handles_leading_whitespace() -> None:
    pytest.importorskip("airflow", reason="Airflow is not installed")
    from storage_protect_airflow_provider.operators._report import sanitize_csv_cell

    assert sanitize_csv_cell("  =1+1") == "'  =1+1"
    assert sanitize_csv_cell(" \t+cmd") == "' \t+cmd"
    assert sanitize_csv_cell(-12.5) == -12.5
    assert sanitize_csv_cell("normal text") == "normal text"
