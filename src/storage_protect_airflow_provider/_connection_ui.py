# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Pure-data Airflow Connection UI metadata shared by provider_info and StorageProtectHook.

Kept free of Airflow, WTForms, Flask-AppBuilder, and transport imports so
``get_provider_info()`` stays lightweight across all Airflow versions.
"""

from __future__ import annotations

import copy
from typing import Any

CONNECTION_TYPE = "ibm_storage_protect"
HOOK_NAME = "IBM Storage Protect"

UI_HIDDEN_FIELDS: list[str] = []

UI_RELABELING: dict[str, str] = {
    "host": "Operations Center Host / URL",
    "schema": "Storage Protect Server Name",
    "login": "Admin ID",
}

UI_PLACEHOLDERS: dict[str, str] = {
    "port": "11090",
    "schema": "SP_EXAMPLE_01",
    "extra": '{"verify_ssl": true, "request_timeout_seconds": 210, "cli_timeout_seconds": 3600}',
}

# Five dedicated non-boolean fields. Security-sensitive fields (``verify_ssl``, ``use_https``,
# ``allow_write``) and dual-meaning ``cli_timeout_seconds`` (null = no limit) intentionally
# stay in Extra JSON so an untouched UI checkbox can never silently disable TLS or HTTPS.
CONN_FIELDS: dict[str, dict[str, Any]] = {
    "transport": {
        "label": "Transport",
        "description": (
            "Connection transport: 'rest' (Operations Center REST API) or 'dsmadmc' (Linux CLI)."
        ),
        "schema": {
            "type": ["string", "null"],
            "enum": ["rest", "dsmadmc", None],
            "default": "rest",
        },
    },
    "server_timezone": {
        "label": "Server Timezone",
        "description": (
            "IANA time zone of the Storage Protect server (e.g. Europe/Berlin). "
            "Required for process/event sensors and all dsmadmc sensors."
        ),
        "schema": {"type": ["string", "null"]},
    },
    "api_version": {
        "label": "REST API Version",
        "description": "Value of the OC-API-Version header (REST transport only).",
        "schema": {"type": ["string", "null"], "default": "1.0"},
    },
    "dsmadmc_path": {
        "label": "dsmadmc Executable",
        "description": "Path to the IBM Storage Protect dsmadmc binary (dsmadmc transport only).",
        "schema": {"type": ["string", "null"], "default": "dsmadmc"},
    },
    "optfile": {
        "label": "Client Options File",
        "description": "Optional path passed to dsmadmc -optfile (dsmadmc transport only).",
        "schema": {"type": ["string", "null"]},
    },
}


def build_conn_fields() -> dict[str, dict[str, Any]]:
    """Return a defensive deep copy of ``conn-fields`` for ``get_provider_info()``."""
    return copy.deepcopy(CONN_FIELDS)


def build_provider_info_ui_field_behaviour() -> dict[str, Any]:
    """Return ``ui-field-behaviour`` formatted for Airflow 3.2+ ``get_provider_info()``."""
    return {
        "hidden-fields": list(UI_HIDDEN_FIELDS),
        "relabeling": dict(UI_RELABELING),
        "placeholders": dict(UI_PLACEHOLDERS),
    }


def build_hook_ui_field_behaviour() -> dict[str, Any]:
    """Return ``get_ui_field_behaviour()`` formatted for Airflow 2.11–3.x hooks."""
    return {
        "hidden_fields": list(UI_HIDDEN_FIELDS),
        "relabeling": dict(UI_RELABELING),
        "placeholders": dict(UI_PLACEHOLDERS),
    }
