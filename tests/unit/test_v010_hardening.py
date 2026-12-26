# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Regression tests for v0.1.0 PyPI hardening, compatibility and public contracts."""

from __future__ import annotations

import importlib.util
import os
import stat
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from storage_protect_airflow_provider import checks
from storage_protect_airflow_provider.exceptions import (
    StorageProtectConfigError,
    StorageProtectUncertainStateError,
)
from storage_protect_airflow_provider.parsers.redact import redact_secrets, redacted_excerpt

# ---------------------------------------------------------------------------
# O8: Secret redaction hardening (truncated CLI flags, word boundaries, literals)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "flag",
    ["-pa", "-pas", "-pass", "-passw", "-passwo", "-passwor", "-password", "-PASSWORD"],
)
def test_redact_all_abbreviated_cli_password_flags(flag: str) -> None:
    masked = redact_secrets(f"dsmadmc -id=reader {flag}=TopSecret#9 query status")
    assert "TopSecret#9" not in masked
    assert f"{flag}=***REDACTED***" in masked
    assert "query status" in masked


def test_redact_word_boundary_avoids_false_positives_and_keeps_underscored_keys() -> None:
    text = "select bypassword=1, spa=2 from t"
    assert redact_secrets(text) == text
    masked = redact_secrets("db_password=Secret1 admin_password=Secret2 password=Secret3,mode=ok")
    assert "Secret1" not in masked
    assert "Secret2" not in masked
    assert "Secret3" not in masked
    assert ",mode=ok" in masked


def test_redact_escaped_quotes_and_overlapping_known_secrets() -> None:
    escaped = 'password="abc\\" def" ok'
    masked = redact_secrets(escaped)
    assert "abc" not in masked
    assert "def" not in masked
    assert masked.endswith(" ok")

    # Prefix secret must not leak suffix of a longer secret or break regex key matching.
    overlap = redact_secrets("tok=abcdef", known_secrets=("abc", "abcdef"))
    assert overlap == "tok=***REDACTED***"

    key_overlap = redact_secrets("password=SensitiveValue", known_secrets=("pass",))
    assert "SensitiveValue" not in key_overlap
    assert key_overlap.endswith("=***REDACTED***")


def test_redact_known_secret_literals_before_truncation() -> None:
    raw = "error: server rejected Super Secret Phrase with spaces\n" + ("x" * 600)
    excerpt = redacted_excerpt(raw, limit=80, known_secrets=("Super Secret Phrase",))
    assert "Super Secret Phrase" not in excerpt
    assert "***REDACTED***" in excerpt
    assert "\n" not in excerpt


# ---------------------------------------------------------------------------
# RT5: Check payload schema_version=1 contract
# ---------------------------------------------------------------------------


def test_check_to_dict_includes_schema_version_1() -> None:
    check = checks.DbBackupCheck(max_age_seconds=86400.0, server_timezone="UTC")
    payload = check.to_dict()
    assert payload == {
        "schema_version": 1,
        "kind": "db_backup",
        "max_age_seconds": 86400.0,
        "server_timezone": "UTC",
    }
    rebuilt = checks.check_from_dict(payload)
    assert rebuilt == check


def test_check_from_dict_accepts_legacy_versionless_payload() -> None:
    legacy = {"kind": "db_backup", "max_age_seconds": 3600.0, "server_timezone": None}
    rebuilt = checks.check_from_dict(legacy)
    assert isinstance(rebuilt, checks.DbBackupCheck)
    assert rebuilt.max_age_seconds == 3600.0


@pytest.mark.parametrize("bad_version", [0, 3, 1.0, "1", True, False, None])
def test_check_from_dict_rejects_unsupported_schema_version(bad_version: Any) -> None:
    payload = {
        "schema_version": bad_version,
        "kind": "db_backup",
        "max_age_seconds": 3600.0,
        "server_timezone": None,
    }
    with pytest.raises(StorageProtectConfigError, match="schema_version"):
        checks.check_from_dict(payload)
    # schema_version=2 is reserved for DbBackupCheck ACTLOG checks only.
    with pytest.raises(StorageProtectConfigError, match="schema_version"):
        checks.check_from_dict(
            {
                "schema_version": 2,
                "kind": "vm_freshness",
                "proxy_node": "DC01",
                "vm_name": "VM01",
                "max_age_seconds": 3600.0,
                "server_timezone": None,
            }
        )


# ---------------------------------------------------------------------------
# Airflow-dependent contract tests
# ---------------------------------------------------------------------------


def _require_airflow() -> None:
    pytest.importorskip("airflow", reason="Airflow is not installed")


def test_compat_version_parser() -> None:
    _require_airflow()
    from storage_protect_airflow_provider._compat import (
        _is_version_at_least,
        _parse_version_tuple,
    )

    assert _parse_version_tuple("1.7.0") == (1, 7, 0)
    assert _parse_version_tuple("1.23.1") == (1, 23, 1)
    assert _parse_version_tuple("2.0") == (2, 0, 0)
    assert _is_version_at_least("1.23.0", "1.23.0") is True
    assert _is_version_at_least("1.23.1", "1.23.0") is True
    assert _is_version_at_least("1.23.0rc1", "1.23.0") is False
    assert _is_version_at_least("1.14.0", "1.23.0") is False


@pytest.mark.parametrize("bad_value", ["true", "false", "yes", 1, 0, []])
def test_allow_write_must_be_strict_json_boolean(
    bad_value: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_airflow()
    from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook

    conn = SimpleNamespace(
        host="oc.example.test",
        port=11090,
        schema="SP_TEST_01",
        login="reader",
        password="Synthetic#1",
        extra_dejson={"transport": "rest", "allow_write": bad_value},
    )
    monkeypatch.setattr(StorageProtectHook, "get_connection", lambda self, conn_id: conn)
    hook = StorageProtectHook()
    with pytest.raises(StorageProtectConfigError, match="allow_write"):
        hook.get_transport()


def test_read_only_hook_stays_read_only_even_with_allow_write_true(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_airflow()
    from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook

    conn = SimpleNamespace(
        host="oc.example.test",
        port=11090,
        schema="SP_TEST_01",
        login="reader",
        password="Synthetic#1",
        extra_dejson={"transport": "rest", "allow_write": True},
    )
    monkeypatch.setattr(StorageProtectHook, "get_connection", lambda self, conn_id: conn)
    hook = StorageProtectHook()
    with pytest.raises(StorageProtectConfigError, match="Only SELECT and QUERY"):
        hook.execute("BACKUP DB DEVCLASS=FILE TYPE=FULL WAIT=NO")


def test_empty_string_normalization_for_tls_and_cli_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_airflow()
    from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
    from storage_protect_airflow_provider.hooks.transports.cli import (
        DEFAULT_CLI_TIMEOUT_SECONDS,
        DsmadmcCliTransport,
    )
    from storage_protect_airflow_provider.hooks.transports.rest import (
        OperationsCenterRestTransport,
    )

    rest_conn = SimpleNamespace(
        host="oc.example.test",
        port=None,
        schema="SP_TEST_01",
        login="reader",
        password="Synthetic#1",
        extra_dejson={"transport": "rest", "verify_ssl": "", "use_https": None},
    )
    monkeypatch.setattr(StorageProtectHook, "get_connection", lambda self, conn_id: rest_conn)
    rest_transport = StorageProtectHook().get_transport()
    assert isinstance(rest_transport, OperationsCenterRestTransport)
    assert rest_transport.base_url == "https://oc.example.test:11090"
    assert rest_transport.verify_ssl is True

    cli_conn = SimpleNamespace(
        host="",
        port=None,
        schema="SP_TEST_01",
        login="reader",
        password="Synthetic#1",
        extra_dejson={"transport": "dsmadmc", "cli_timeout_seconds": ""},
    )
    monkeypatch.setattr(StorageProtectHook, "get_connection", lambda self, conn_id: cli_conn)
    cli_transport = StorageProtectHook().get_transport()
    assert isinstance(cli_transport, DsmadmcCliTransport)
    assert cli_transport.timeout_seconds == DEFAULT_CLI_TIMEOUT_SECONDS


def test_uncertain_state_is_not_retried_in_query_sensor_and_trigger(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_airflow()
    from storage_protect_airflow_provider._compat import AirflowFailException
    from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
    from storage_protect_airflow_provider.operators.query import StorageProtectQueryOperator
    from storage_protect_airflow_provider.sensors.db_backup import StorageProtectDbBackupSensor
    from storage_protect_airflow_provider.triggers.storage_protect import _error_event

    def raise_uncertain(*args: Any, **kwargs: Any) -> Any:
        raise StorageProtectUncertainStateError("outcome unknown")

    conn = SimpleNamespace(
        host="oc.example.test",
        port=11090,
        schema="SP_TEST_01",
        login="reader",
        password="Synthetic#1",
        extra_dejson={"transport": "rest", "server_timezone": "UTC"},
    )
    monkeypatch.setattr(StorageProtectHook, "get_connection", lambda self, conn_id: conn)
    monkeypatch.setattr(StorageProtectHook, "execute", raise_uncertain)

    with pytest.raises(AirflowFailException, match="outcome unknown"):
        StorageProtectQueryOperator(task_id="q", query="SELECT 1 FROM status").execute({})

    sensor = StorageProtectDbBackupSensor(task_id="s", deferrable=False)
    with pytest.raises(AirflowFailException, match="outcome unknown"):
        sensor.poke({})

    event = _error_event(StorageProtectUncertainStateError("outcome unknown"))
    assert event["status"] == "uncertain_state"
    with pytest.raises(AirflowFailException, match="outcome unknown"):
        sensor.execute_complete({}, event)


def test_export_new_file_created_with_mode_0600(
    fake_client: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_airflow()
    if sys.platform == "win32":
        pytest.skip("POSIX file mode check runs on Linux only.")
    from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
    from storage_protect_airflow_provider.operators.export import StorageProtectExportOperator

    target = tmp_path / "out" / "new_export.csv"
    conn = SimpleNamespace(
        host="oc.example.test",
        port=None,
        schema="",
        login="reader",
        password="Synthetic#1",
        extra_dejson={
            "transport": "dsmadmc",
            "server_name": "SP_TEST_01",
            "dsmadmc_path": fake_client("rows").path,
        },
    )
    monkeypatch.setattr(StorageProtectHook, "get_connection", lambda self, conn_id: conn)
    old_umask = os.umask(0o022)
    try:
        StorageProtectExportOperator(
            task_id="export_private",
            query="select a, b from t",
            output_path=str(target),
            column_names=["a", "b"],
        ).execute({})
    finally:
        os.umask(old_umask)
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_export_replaces_symlink_without_modifying_referenced_file(
    fake_client: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_airflow()
    if sys.platform == "win32":
        pytest.skip("POSIX symlink/mode check runs on Linux only.")
    from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
    from storage_protect_airflow_provider.operators.export import StorageProtectExportOperator

    real_file = tmp_path / "protected.txt"
    real_file.write_text("do-not-touch", encoding="utf-8")
    real_file.chmod(0o644)
    link_target = tmp_path / "out" / "export_link.csv"
    link_target.parent.mkdir()
    link_target.symlink_to(real_file)

    conn = SimpleNamespace(
        host="oc.example.test",
        port=None,
        schema="",
        login="reader",
        password="Synthetic#1",
        extra_dejson={
            "transport": "dsmadmc",
            "server_name": "SP_TEST_01",
            "dsmadmc_path": fake_client("rows").path,
        },
    )
    monkeypatch.setattr(StorageProtectHook, "get_connection", lambda self, conn_id: conn)
    StorageProtectExportOperator(
        task_id="export_symlink",
        query="select a, b from t",
        output_path=str(link_target),
        column_names=["a", "b"],
    ).execute({})

    assert not link_target.is_symlink()
    assert stat.S_IMODE(link_target.stat().st_mode) == 0o600
    assert real_file.read_text(encoding="utf-8") == "do-not-touch"
    assert stat.S_IMODE(real_file.stat().st_mode) == 0o644


def test_export_does_not_delete_unowned_file_on_exclusive_create_collision(
    fake_client: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _require_airflow()
    if sys.platform == "win32":
        pytest.skip("POSIX exclusive create test runs on Linux only.")
    from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
    from storage_protect_airflow_provider.operators import export as export_mod

    target = tmp_path / "out" / "export.csv"
    target.parent.mkdir()
    fixed_hex = "deadbeef"
    existing_tmp = target.with_name(f"{target.name}.tmp.{fixed_hex}")
    existing_tmp.write_text("someone-elses-file", encoding="utf-8")

    conn = SimpleNamespace(
        host="oc.example.test",
        port=None,
        schema="",
        login="reader",
        password="Synthetic#1",
        extra_dejson={
            "transport": "dsmadmc",
            "server_name": "SP_TEST_01",
            "dsmadmc_path": fake_client("rows").path,
        },
    )
    monkeypatch.setattr(StorageProtectHook, "get_connection", lambda self, conn_id: conn)
    monkeypatch.setattr(export_mod.uuid, "uuid4", lambda: SimpleNamespace(hex=fixed_hex))

    with pytest.raises(FileExistsError):
        export_mod.StorageProtectExportOperator(
            task_id="export_collision",
            query="select a, b from t",
            output_path=str(target),
            column_names=["a", "b"],
        ).execute({})

    assert existing_tmp.read_text(encoding="utf-8") == "someone-elses-file"


def test_static_asset_or_dataset_outlet_accepted_by_deferrable_sensor() -> None:
    _require_airflow()
    from storage_protect_airflow_provider.sensors.db_backup import StorageProtectDbBackupSensor

    if importlib.util.find_spec("airflow.sdk") is not None:
        from airflow.sdk import Asset

        outlet: Any = Asset("x-storage-protect://sp01/db-backup")
    else:
        from airflow.datasets import Dataset

        outlet = Dataset("x-storage-protect://sp01/db-backup")

    sensor = StorageProtectDbBackupSensor(
        task_id="wait_for_db_backup",
        max_age_hours=24,
        deferrable=True,
        outlets=[outlet],
    )
    assert list(sensor.outlets) == [outlet]
    assert sensor.execute_complete({}, {"status": "success", "message": "ok"}) is True
