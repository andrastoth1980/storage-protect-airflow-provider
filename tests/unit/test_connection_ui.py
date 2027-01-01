# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Tests for Airflow 2.11–3.4 Connection UI metadata and form widgets."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from types import SimpleNamespace

import pytest

from storage_protect_airflow_provider import get_provider_info
from storage_protect_airflow_provider._connection_ui import (
    CONN_FIELDS,
    CONNECTION_TYPE,
    HOOK_NAME,
)

EXPECTED_WIDGET_KEYS = ("transport", "server_timezone", "api_version")


def test_provider_info_declares_conn_fields_without_importing_hook() -> None:
    info = get_provider_info()
    conn_types = info["connection-types"]
    assert len(conn_types) == 1
    entry = conn_types[0]
    assert entry["connection-type"] == CONNECTION_TYPE
    assert entry["hook-name"] == HOOK_NAME
    assert tuple(entry["conn-fields"].keys()) == EXPECTED_WIDGET_KEYS

    # Security-sensitive booleans and dual-meaning cli_timeout_seconds must never be UI checkboxes.
    for forbidden in ("verify_ssl", "use_https", "allow_write", "cli_timeout_seconds"):
        assert forbidden not in entry["conn-fields"]
    # These decide which program runs on the worker and with which options.
    for forbidden in ("dsmadmc_path", "optfile"):
        assert forbidden not in entry["conn-fields"]

    ui = entry["ui-field-behaviour"]
    assert ui["hidden-fields"] == []
    assert ui["relabeling"]["schema"] == "Storage Protect Server Name"

    # Defensive copy: mutating get_provider_info() must not alter module-level CONN_FIELDS.
    entry["conn-fields"]["transport"]["label"] = "MUTATED"
    assert get_provider_info()["connection-types"][0]["conn-fields"]["transport"]["label"] == (
        "Transport"
    )

    # Isolated subprocess check: get_provider_info() must not pull in hooks, httpx, or Airflow.
    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; "
                "from storage_protect_airflow_provider import get_provider_info; "
                "get_provider_info(); "
                "bad = [m for m in ('airflow', 'httpx', 'wtforms', 'flask_appbuilder', "
                "'storage_protect_airflow_provider.hooks.storage_protect') if m in sys.modules]; "
                "assert not bad, f'Unexpected imports: {bad}'"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert probe.returncode == 0, probe.stderr


def test_conn_fields_schema_allows_null_and_has_no_boolean_checkboxes() -> None:
    jsonschema = pytest.importorskip("jsonschema", reason="jsonschema not installed")
    for name, spec in CONN_FIELDS.items():
        schema = spec["schema"]
        assert "boolean" not in schema["type"], f"Field {name!r} must not be a boolean checkbox"
        assert "null" in schema["type"], f"Field {name!r} must accept null from Airflow UI"
        assert spec["label"]
        assert spec["description"]
        # Real JSON Schema validation: None MUST pass (including enum fields like transport).
        jsonschema.validate(None, schema)
    jsonschema.validate("rest", CONN_FIELDS["transport"]["schema"])
    jsonschema.validate("dsmadmc", CONN_FIELDS["transport"]["schema"])
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate("ssh", CONN_FIELDS["transport"]["schema"])


def test_hook_ui_widgets_and_prefixed_extra_roundtrip(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("airflow", reason="Airflow is not installed")
    from storage_protect_airflow_provider.exceptions import StorageProtectConfigError
    from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
    from storage_protect_airflow_provider.hooks.transports.cli import DsmadmcCliTransport
    from storage_protect_airflow_provider.hooks.transports.rest import (
        OperationsCenterRestTransport,
    )

    behaviour = StorageProtectHook.get_ui_field_behaviour()
    assert behaviour["hidden_fields"] == []
    assert behaviour["relabeling"]["login"] == "Admin ID"

    widgets = StorageProtectHook.get_connection_form_widgets()
    has_fab = (
        importlib.util.find_spec("flask_appbuilder") is not None
        and importlib.util.find_spec("wtforms") is not None
    )
    if has_fab:
        assert tuple(widgets.keys()) == EXPECTED_WIDGET_KEYS
    else:
        assert widgets == {}

    # Airflow 2.11 Connection UI can store widget values under extra__ibm_storage_protect__<key>.
    prefixed_conn = SimpleNamespace(
        host="oc.example.test",
        port=11090,
        schema="SP_UI_01",
        login="reader",
        password="Synthetic#1",
        extra_dejson={
            "extra__ibm_storage_protect__transport": "rest",
            "extra__ibm_storage_protect__server_timezone": "Europe/Budapest",
            "extra__ibm_storage_protect__api_version": "1.1",
            "extra__ibm_storage_protect__dsmadmc_path": "",
            "extra__ibm_storage_protect__optfile": None,
        },
    )
    monkeypatch.setattr(StorageProtectHook, "get_connection", lambda self, conn_id: prefixed_conn)
    hook = StorageProtectHook()
    transport = hook.get_transport()
    assert isinstance(transport, OperationsCenterRestTransport)
    assert transport.api_version == "1.1"
    assert hook.get_server_timezone() == "Europe/Budapest"

    # Empty strings / nulls from UI fall back cleanly to defaults.
    cli_conn = SimpleNamespace(
        host="",
        port=None,
        schema="SP_UI_CLI",
        login="reader",
        password="Synthetic#1",
        extra_dejson={
            "extra__ibm_storage_protect__transport": "dsmadmc",
            "extra__ibm_storage_protect__dsmadmc_path": "",
            "extra__ibm_storage_protect__optfile": "/etc/tsm/dsm.opt",
        },
    )
    monkeypatch.setattr(StorageProtectHook, "get_connection", lambda self, conn_id: cli_conn)
    cli_transport = StorageProtectHook().get_transport()
    assert isinstance(cli_transport, DsmadmcCliTransport)
    assert cli_transport.dsmadmc_path == "dsmadmc"
    assert cli_transport.optfile == "/etc/tsm/dsm.opt"

    # Conflicting plain and UI-prefixed keys must raise StorageProtectConfigError.
    conflict_conn = SimpleNamespace(
        host="oc.example.test",
        port=11090,
        schema="SP_UI_01",
        login="reader",
        password="Synthetic#1",
        extra_dejson={
            "transport": "rest",
            "extra__ibm_storage_protect__transport": "dsmadmc",
        },
    )
    monkeypatch.setattr(StorageProtectHook, "get_connection", lambda self, conn_id: conflict_conn)
    with pytest.raises(StorageProtectConfigError, match="Conflicting connection extra"):
        StorageProtectHook().get_transport()


def test_providers_manager_schema_validates_provider_info() -> None:
    pytest.importorskip("airflow", reason="Airflow is not installed")
    from airflow.providers_manager import ProvidersManager

    pm = ProvidersManager()
    # Validate our provider_info against Airflow's own JSON schema validator.
    pm._provider_schema_validator.validate(get_provider_info())
