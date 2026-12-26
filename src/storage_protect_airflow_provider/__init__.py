# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from typing import Any

from storage_protect_airflow_provider._connection_ui import (
    CONNECTION_TYPE,
    HOOK_NAME,
    build_conn_fields,
    build_provider_info_ui_field_behaviour,
)

__version__ = "0.1.0.dev0"

_INTEGRATION_NAME = "IBM Storage Protect"


def get_provider_info() -> dict[str, Any]:
    """Return provider metadata conforming to Apache Airflow's provider_info schema."""
    return {
        "package-name": "storage-protect-airflow-provider",
        "name": "IBM Storage Protect (TSM)",
        "description": (
            "Independent provider for IBM Storage Protect (formerly IBM Spectrum Protect / "
            "Tivoli Storage Manager) with dual Operations Center REST API and dsmadmc CLI "
            "transports."
        ),
        "versions": [__version__],
        "integrations": [
            {
                "integration-name": _INTEGRATION_NAME,
                "external-doc-url": "https://www.ibm.com/docs/en/storage-protect",
                "tags": ["software"],
            }
        ],
        "connection-types": [
            {
                "connection-type": CONNECTION_TYPE,
                "hook-class-name": (
                    "storage_protect_airflow_provider.hooks.storage_protect.StorageProtectHook"
                ),
                "hook-name": HOOK_NAME,
                "conn-fields": build_conn_fields(),
                "ui-field-behaviour": build_provider_info_ui_field_behaviour(),
            }
        ],
        "hooks": [
            {
                "integration-name": _INTEGRATION_NAME,
                "python-modules": [
                    "storage_protect_airflow_provider.hooks.storage_protect",
                ],
            }
        ],
        "operators": [
            {
                "integration-name": _INTEGRATION_NAME,
                "python-modules": [
                    "storage_protect_airflow_provider.operators.query",
                    "storage_protect_airflow_provider.operators.export",
                    "storage_protect_airflow_provider.operators.coverage_audit",
                ],
            }
        ],
        "sensors": [
            {
                "integration-name": _INTEGRATION_NAME,
                "python-modules": [
                    "storage_protect_airflow_provider.sensors.event",
                    "storage_protect_airflow_provider.sensors.db_backup",
                    "storage_protect_airflow_provider.sensors.process",
                    "storage_protect_airflow_provider.sensors.backup_freshness",
                    "storage_protect_airflow_provider.sensors.node_backup_freshness",
                ],
            }
        ],
        "triggers": [
            {
                "integration-name": _INTEGRATION_NAME,
                "python-modules": [
                    "storage_protect_airflow_provider.triggers.storage_protect",
                ],
            }
        ],
    }
