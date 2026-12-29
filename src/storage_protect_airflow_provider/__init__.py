# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from typing import TYPE_CHECKING, Any

from storage_protect_airflow_provider._connection_ui import (
    CONNECTION_TYPE,
    HOOK_NAME,
    build_conn_fields,
    build_provider_info_ui_field_behaviour,
)

if TYPE_CHECKING:
    from storage_protect_airflow_provider.operators import (
        StorageProtectAdminPrivilegeAuditOperator,
        StorageProtectCapacityReportOperator,
        StorageProtectNodeGovernanceAuditOperator,
        StorageProtectServerHealthOperator,
    )
    from storage_protect_airflow_provider.sensors import (
        StorageProtectActivityLogAlertSensor,
        StorageProtectAdminEventSensor,
        StorageProtectCertificateExpirySensor,
        StorageProtectDamagedDataSensor,
        StorageProtectDbSpaceSensor,
        StorageProtectFileScratchHeadroomSensor,
        StorageProtectRecoveryLogUsageSensor,
        StorageProtectStgpoolDirectorySensor,
        StorageProtectStgpoolUsageSensor,
        StorageProtectVolumeErrorSensor,
    )

__all__ = [
    "__version__",
    "get_provider_info",
    "StorageProtectAdminPrivilegeAuditOperator",
    "StorageProtectActivityLogAlertSensor",
    "StorageProtectAdminEventSensor",
    "StorageProtectDamagedDataSensor",
    "StorageProtectStgpoolDirectorySensor",
    "StorageProtectDbSpaceSensor",
    "StorageProtectFileScratchHeadroomSensor",
    "StorageProtectRecoveryLogUsageSensor",
    "StorageProtectCapacityReportOperator",
    "StorageProtectNodeGovernanceAuditOperator",
    "StorageProtectServerHealthOperator",
    "StorageProtectStgpoolUsageSensor",
    "StorageProtectCertificateExpirySensor",
    "StorageProtectVolumeErrorSensor",
]

__version__ = "0.1.0.dev0"

_INTEGRATION_NAME = "IBM Storage Protect"


def __getattr__(name: str) -> Any:
    """Keep provider discovery and pure checks importable without Airflow."""
    if name in __all__ and name.endswith("Operator"):
        from storage_protect_airflow_provider import operators

        return getattr(operators, name)
    if name in __all__ and name.endswith("Sensor"):
        from storage_protect_airflow_provider import sensors

        return getattr(sensors, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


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
                    "storage_protect_airflow_provider.operators.admin_privilege_audit",
                    "storage_protect_airflow_provider.operators.export",
                    "storage_protect_airflow_provider.operators.coverage_audit",
                    "storage_protect_airflow_provider.operators.capacity_report",
                    "storage_protect_airflow_provider.operators.node_governance_audit",
                    "storage_protect_airflow_provider.operators.server_health",
                ],
            }
        ],
        "sensors": [
            {
                "integration-name": _INTEGRATION_NAME,
                "python-modules": [
                    "storage_protect_airflow_provider.sensors.event",
                    "storage_protect_airflow_provider.sensors.activity_log_alert",
                    "storage_protect_airflow_provider.sensors.admin_event",
                    "storage_protect_airflow_provider.sensors.damaged_data",
                    "storage_protect_airflow_provider.sensors.stgpool_directory",
                    "storage_protect_airflow_provider.sensors.db_space",
                    "storage_protect_airflow_provider.sensors.file_scratch_headroom",
                    "storage_protect_airflow_provider.sensors.recovery_log_usage",
                    "storage_protect_airflow_provider.sensors.db_backup",
                    "storage_protect_airflow_provider.sensors.process",
                    "storage_protect_airflow_provider.sensors.backup_freshness",
                    "storage_protect_airflow_provider.sensors.node_backup_freshness",
                    "storage_protect_airflow_provider.sensors.stgpool_usage",
                    "storage_protect_airflow_provider.sensors.certificate_expiry",
                    "storage_protect_airflow_provider.sensors.volume_error",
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
