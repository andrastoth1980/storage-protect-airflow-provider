# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Example DAG: check last night's backups, then export the activity summary.

It needs two connections of type ``ibm_storage_protect``:

* ``storage_protect_default`` with the ``rest`` transport,
* ``storage_protect_cli`` with the ``dsmadmc`` transport.

Both need ``server_timezone`` in the connection extra. The domain, schedule, node and VM
names are placeholders.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from storage_protect_airflow_provider._compat import DAG, task
from storage_protect_airflow_provider.operators.export import StorageProtectExportOperator
from storage_protect_airflow_provider.operators.query import StorageProtectQueryOperator
from storage_protect_airflow_provider.sensors.backup_freshness import (
    StorageProtectBackupFreshnessSensor,
)
from storage_protect_airflow_provider.sensors.db_backup import StorageProtectDbBackupSensor
from storage_protect_airflow_provider.sensors.event import StorageProtectEventSensor

REST_CONNECTION = "storage_protect_default"
CLI_CONNECTION = "storage_protect_cli"
# Limits the load on the server and the number of parallel logins. Create it with "Include
# Deferred" enabled, otherwise deferred sensors do not count.
POOL = "storage_protect"
# One file per DAG run. Use shared storage if a task on another worker reads the file.
EXPORT_PATH = "/var/lib/airflow/exports/storage_protect_summary_{{ run_id }}.csv"


@task
def flatten(rows: list[list[str]]) -> list[str]:
    """Turn one-column query rows into a flat list: ``[["A"], ["B"]]`` -> ``["A", "B"]``."""
    return [row[0] for row in rows]


with DAG(
    dag_id="example_storage_protect",
    start_date=datetime(2026, 1, 1),
    schedule="0 8 * * *",
    catchup=False,
    default_args={"pool": POOL, "retries": 2, "retry_delay": timedelta(minutes=5)},
    tags=["example", "ibm-storage-protect"],
    doc_md=__doc__,
) as dag:
    # Waits in the triggerer. Deferrable mode works only with the REST transport.
    db_backup = StorageProtectDbBackupSensor(
        task_id="db_backup_is_recent",
        storage_protect_conn_id=REST_CONNECTION,
        max_age_hours=24,
        deferrable=True,
        timeout=2 * 60 * 60,
    )

    # The nodes are read once by an upstream task, so the expected list cannot change while
    # the sensor waits or when it is retried.
    scheduled_nodes = StorageProtectQueryOperator(
        task_id="scheduled_nodes",
        storage_protect_conn_id=REST_CONNECTION,
        query=(
            "SELECT node_name FROM associations "
            "WHERE domain_name='EXAMPLE_DOMAIN' AND schedule_name='DAILY_INCR'"
        ),
        expected_columns=1,
    )

    # Frees the worker between two pokes and works with both transports. deferrable=False
    # keeps this mode even if the Airflow option default_deferrable is on.
    client_backups = StorageProtectEventSensor(
        task_id="client_backups_completed",
        storage_protect_conn_id=REST_CONNECTION,
        domain_name="EXAMPLE_DOMAIN",
        schedule_name="DAILY_INCR",
        node_names=flatten(scheduled_nodes.output),
        # Explicit, because the data interval of a cron schedule is empty in Airflow 3.
        window_start="{{ data_interval_end - macros.timedelta(hours=24) }}",
        window_end="{{ data_interval_end }}",
        deferrable=False,
        mode="reschedule",
        timeout=2 * 60 * 60,
    )

    vm_backup = StorageProtectBackupFreshnessSensor(
        task_id="vm_restore_point_is_recent",
        storage_protect_conn_id=REST_CONNECTION,
        proxy_node="EXAMPLE_DATACENTER",
        vm_name="example-vm-01",
        max_age_hours=26,
        deferrable=True,
        timeout=2 * 60 * 60,
    )

    # Long query and large result: streamed by dsmadmc, without the REST time limit.
    export_summary = StorageProtectExportOperator(
        task_id="export_summary",
        storage_protect_conn_id=CLI_CONNECTION,
        query=(
            "SELECT entity, activity, start_time, end_time, bytes, successful FROM summary "
            "WHERE current_timestamp - 24 hours <= start_time"
        ),
        # dsmadmc prints no header, so the names are needed for the CSV header.
        column_names=["entity", "activity", "start_time", "end_time", "bytes", "successful"],
        output_path=EXPORT_PATH,
    )

    [db_backup, client_backups, vm_backup] >> export_summary
