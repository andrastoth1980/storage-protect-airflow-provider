# storage-protect-airflow-provider

Independent, **read-only** provider for Apache Airflow® that queries and monitors
**IBM Storage Protect** (formerly *IBM Spectrum Protect* and *Tivoli Storage Manager, TSM*).

> **Trademarks and independence:** Apache®, Airflow®, and Apache Airflow® are registered trademarks
> or trademarks of The Apache Software Foundation. IBM®, IBM Spectrum®, and Tivoli® are trademarks
> of International Business Machines Corporation. This is an independent third-party project. It is
> not endorsed by, sponsored by, or affiliated with The Apache Software Foundation or IBM.

> **Alpha release (0.1.0).** Validated in small lab environments with **IBM Storage Protect
> 8.1.27 and 8.2.3** (server, Operations Center and Backup-Archive client, and the 8.2.3 server with
> the 8.1.27 client):
>
> - **Confirmed live:** both transports, TLS verification, the query and export operators (CSV and
>   JSON Lines on backed-up objects), the SQL columns of all sensors, and the full decision paths of
>   the **process**, **database backup** (real full `BACKUP DB`), and **event** (real scheduled
>   client backups, including `resolve_from_associations=True`) sensors.
> - **Checked against recorded responses only:** the storage pool directory, administrative
>   schedule, damaged data and archive log checks. Their decisions were replayed on answers recorded
>   from both versions and both transports, but the sensors have not run against a live server.
> - **Not yet confirmed live:** the success path of the VMware VM freshness sensor (requires vCenter
>   / Data Protection for VMware; covered by tests with synthetic data) and large production servers.
>
> The provider is designed to report an unrecognized server response as an error, not as an empty
> result or a success. Please report any exception to this rule as a bug.

## Components

| Component | Purpose |
| --- | --- |
| `StorageProtectHook` | Runs `SELECT` and `QUERY` commands through the REST API or `dsmadmc` |
| `StorageProtectQueryOperator` | Returns the rows of a short query as XCom |
| `StorageProtectExportOperator` | Streams a large `SELECT` to a CSV or JSON Lines file (`dsmadmc` only) |
| `StorageProtectCoverageAuditOperator` | Audits backup freshness and optional schedule membership for an expected set of nodes (adaptive `IN` batches + optional atomic report). A running or interrupted backup (`START > END`) reports `unknown` (`unfinished_backup`) even when the previous `BACKUP_END` is still fresh |
| `StorageProtectCapacityReportOperator` | Reports `STGPOOLS` and `AUDITOCC` capacity/occupancy with optional `max_pct_utilized` policy (fails on unknown utilization or 0 pools when threshold is set) |
| `StorageProtectServerHealthOperator` | Single read-only health snapshot (`STATUS`, `DB`, `STGPOOLS`, `VOLUMES`, `COLUMNS`-gated `CERTIFICATE_EXPIRE_DATE`). SP 8.1.27 has no such column, so the check fails there with `certificate_unsupported` unless you set `certificate_unsupported="ignore"` or `check_certificate_expiry=False` |
| `StorageProtectNodeGovernanceAuditOperator` | Audits locked nodes (`NODES.LOCKED='YES'`) and nodes without schedule associations in an optional domain |
| `StorageProtectAdminPrivilegeAuditOperator` | Audits `ADMINS` effective privileges (including `"** Included with system privilege **"`) and MFA/lock status without exposing contact details. `fail_on_unexpected_system_admin=True` requires `allowed_system_admins` |
| `StorageProtectProcessSensor` | Waits for a background process and checks its closing message (`ANR0985I` / `ANR0986I`) matched by process ID inside the message text. Tracks completion state only — not skipped file counts (`ANR0230I` / `ANR0812I`) and not data integrity after `AUDIT CONTAINER` |
| `StorageProtectEventSensor` | Waits until a client schedule has completed on every expected node. If a long-running backup skips the next scheduled start inside the window, that `Missed` event fails the sensor |
| `StorageProtectDbBackupSensor` | Waits for a recent database backup (`DB.LAST_BACKUP_DATE` or type-specific `ACTLOG` `full` / `incr` / `snapshot` / `any` with retention proof) |
| `StorageProtectNodeBackupFreshnessSensor` | Waits for recent full-filespace incremental backups on regular OS filesystems of a node |
| `StorageProtectBackupFreshnessSensor` | Waits for a recent restore point of a VMware VM |
| `StorageProtectStgpoolUsageSensor` | Waits until a writable storage pool with positive capacity meets `max_pct_utilized` and `min_free_mb` |
| `StorageProtectCertificateExpirySensor` | Checks `STATUS.CERTIFICATE_EXPIRE_DATE` (`COLUMNS`-gated; returns `UNKNOWN` on SP 8.1.27) |
| `StorageProtectVolumeErrorSensor` | Verifies the requested pool exists and checks `VOLUMES` access, `ERROR_STATE`, and read/write error limits |
| `StorageProtectStgpoolDirectorySensor` | Checks `ACCESS` and free space of every storage pool directory (`STGPOOL_DIRS`), which the totals of the pool hide |
| `StorageProtectDamagedDataSensor` | Fails if the server knows about damaged files (`DAMAGED_FILES`, whole server) or unavailable containers (`CONTAINERS`, one pool) |
| `StorageProtectAdminEventSensor` | Waits for the runs of an administrative schedule and follows the background process of commands without `WAIT=YES` |
| `StorageProtectRecoveryLogUsageSensor` | Waits for sufficient active recovery log space (`LOG`), and with `check_archive_log=True` also for the file system of the archive log |
| `StorageProtectDbSpaceSensor` | Waits until every database filesystem (`DBSPACE`) meets `max_pct_utilized` and `min_free_mb` |
| `StorageProtectActivityLogAlertSensor` | Monitors bounded server-side `ACTLOG` `GROUP BY msgno` alert counts (no `MESSAGE` column; filtered to `ORIGINATOR='SERVER'` to avoid `ANE`/`ANR` number collisions such as `ANE4197I` vs `ANR4197E`). On autumn DST fall-back nights, it intentionally returns `UNKNOWN` for roughly 3 hours around the repeated hour (with a 60-minute lookback) rather than risking a false `SUCCESS` from an inverted or ambiguous local-time window |
| `StorageProtectFileScratchHeadroomSensor` | Waits for free `FILE` storage-pool scratch quota (`scope="scratch_quota_only"`) |
| `StorageProtectSensorTrigger` | Async trigger behind `deferrable=True` of the sensors |

Version 0.1 is read-only: it rejects every command other than `SELECT` and `QUERY` before sending
it. This filter is not a security boundary, so always use an administrator without privilege classes
(see [Operation](#operation)). Failed logins can still lock the administrator.

## Requirements

- Python 3.11 or later
- Apache Airflow 2.11 or 3.x
- `apache-airflow-providers-common-compat` 1.7.0 or later
- For the `dsmadmc` transport: Linux and an installed IBM Storage Protect administrative client
  **8.1.20 or later** (required for `-CREDENTIALSFILE`). The client is not part of this package.

The test suite was run with Airflow 2.11.2 (Python 3.12) and Airflow 3.4.1 (Python 3.13), and GitHub
Actions CI verifies installation against unmodified official Airflow constraint files across
Airflow 2.11.0, 2.11.2, 3.0.6, and 3.4.1 (Python 3.11–3.13). See
[`docs/tested-behavior.md`](https://github.com/andrastoth1980/storage-protect-airflow-provider/blob/main/docs/tested-behavior.md) for the full compatibility and live-lab matrix.

## Installation

Install from PyPI using the official unmodified Airflow constraint file for your Airflow and
Python version:

```bash
AIRFLOW_VERSION=3.4.1
PYTHON_VERSION=3.13
BASE=https://raw.githubusercontent.com/apache/airflow
CONSTRAINTS="$BASE/constraints-$AIRFLOW_VERSION/constraints-$PYTHON_VERSION.txt"

pip install -c "$CONSTRAINTS" "apache-airflow==$AIRFLOW_VERSION" \
  "storage-protect-airflow-provider==0.1.0"
pip check
```

## Choosing a transport

| | `rest` | `dsmadmc` |
| --- | --- | --- |
| Best for | Short queries, sensors | Long queries, large exports |
| Runs on | Any worker, triggerer | Linux worker with the IBM client |
| `deferrable=True` | Yes | No, use `mode="reschedule"` |
| `StorageProtectExportOperator` | No | Yes |
| Default time limit | 210 s | 3600 s |
| Column names in the result | Yes | No, pass `column_names` |
| Values | Typed (numbers, `None`, timestamps as `{"secs": …, "tzo": …}`) | Text, an empty string for a missing value |

**Why 210 seconds?** Operations Center was observed to abort long queries with HTTP 500 after about
240 seconds. The provider stops earlier, with a clear error. A longer limit does not help; use
`dsmadmc` for such queries.

**HTTP 500 with an empty body:** Operations Center gives no reason for invalid SQL or a missing
privilege, only an empty HTTP 500 response. The provider lists the possible causes; run the command
with `dsmadmc` to see the real message. A deferred sensor treats it as a transient error and repeats
the query up to five times before it fails.

**HTTP 401:** every 401 is final and is not retried, because repeated failed logins can lock the
administrator. Operations Center 8.1.27 also answers 401 (`NETWORK_PROBLEM`) if it cannot connect to
the Storage Protect server, for example because of wrong TLS settings. If the password is correct,
check that connection.

**How `dsmadmc` gets the password:** in a temporary file for the option `-CREDENTIALSFILE`, with mode
`0600` in a directory with mode `0700`, in `/dev/shm` if possible. The file is deleted after the
command, and files left behind by a killed worker are removed later. The password is never a
command-line argument. This method **does not work for administrators with multifactor
authentication (MFA)**.

**Command rules:** commands must be a single line. With `dsmadmc` they are limited to 1500
characters, and `>` must have no space next to it (`a>=b`, not `a >= b`), because the client would
redirect its output to a file, even inside quotes.

## Connection

Connection type: `ibm_storage_protect`. The default connection ID is `storage_protect_default`.
Three non-boolean fields (`transport`, `server_timezone`, `api_version`) are exposed as dedicated
Connection UI form fields in Airflow 2.11–3.4 (via WTForms on Airflow 2.11–3.1 and declarative
`conn-fields` on Airflow 3.2+). Security-sensitive options (`verify_ssl`, `use_https`, `allow_write`)
and `cli_timeout_seconds` stay in Extra JSON so an untouched UI checkbox can never disable TLS or
HTTPS. `dsmadmc_path` and `optfile` are also available only in Extra JSON, because they decide which
program runs on the worker and with which options. `allow_write` is
validated as a strict JSON boolean and is currently **reserved for future write support** — the
provider stays strictly read-only even if `allow_write` is set to `true`.

| Field | Meaning |
| --- | --- |
| Host | Operations Center host name or `https://` URL (`rest` only) |
| Port | Operations Center port, default `11090` (`rest` only) |
| Login | Administrator name |
| Password | Administrator password, required for both transports |
| Schema | Server name, if `server_name` is not set in the extra |

| Extra field | Default | Meaning |
| --- | --- | --- |
| `transport` | `"rest"` | `"rest"` or `"dsmadmc"` |
| `server_name` | – | Required. `rest`: server name in Operations Center. `dsmadmc`: server stanza (`-se`) in `dsm.sys` |
| `server_timezone` | – | Time zone of the server, e.g. `"Europe/Berlin"`. Required for the process and event sensors, and for every sensor with `dsmadmc` |
| `verify_ssl` | `true` | `true`, `false`, or the path of a CA bundle file or directory |
| `use_https` | `true` | Only an explicit `false` disables HTTPS and sends the password unencrypted; use it only for local tests |
| `api_version` | `"1.0"` | Value of the `OC-API-Version` header |
| `request_timeout_seconds` | `210` | Limit for a whole REST request |
| `cli_timeout_seconds` | `3600` | Limit for a whole `dsmadmc` run, measured from its start; `null` for no limit |
| `max_response_bytes` | `67108864` (64 MiB) | Largest decompressed REST response, and largest `dsmadmc` output of a query that is not streamed. Does not limit `StorageProtectExportOperator` |
| `dsmadmc_path` | `"dsmadmc"` | `"dsmadmc"` (found through `PATH`), or the absolute path of a file named `dsmadmc`. See [Operation](#operation) for `SP_ALLOWED_DSMADMC_DIRS` |
| `optfile` | – | Client option `-optfile` (absolute path) |
| `errorlogname` | – | Client option `-errorlogname` (absolute path) |
| `dsm_dir`, `dsm_config`, `dsm_log` | – | Environment variables `DSM_DIR`, `DSM_CONFIG`, `DSM_LOG` of the client (absolute paths) |
| `cli_locale` | `"en_US.UTF-8"` | Locale of the client. It must be a UTF-8 locale with English messages and **must be installed on the worker** (`locale -a`) |

Example for `rest` with a private certificate authority:

```json
{
  "transport": "rest",
  "server_name": "SP_EXAMPLE_01",
  "server_timezone": "Europe/Berlin",
  "verify_ssl": "/etc/ssl/certs/example-ca.pem"
}
```

Example for `dsmadmc`:

```json
{
  "transport": "dsmadmc",
  "server_name": "SP_EXAMPLE_01",
  "server_timezone": "Europe/Berlin",
  "dsm_log": "/var/log/airflow/dsm",
  "cli_timeout_seconds": 7200
}
```

A wrong value is an error; for example `"verify_ssl": "ture"` is not treated as true.

## Examples

A complete DAG is in
[`example_rest_and_cli.py`](https://github.com/andrastoth1980/storage-protect-airflow-provider/blob/main/src/storage_protect_airflow_provider/example_dags/example_rest_and_cli.py).

### Export a large table

```python
StorageProtectExportOperator(
    task_id="export_nodes",
    storage_protect_conn_id="storage_protect_cli",
    query="SELECT node_name, domain_name FROM nodes",
    column_names=["node_name", "domain_name"],
    output_path="/var/lib/airflow/exports/nodes.csv",
)
```

The target file is written to a private (`0600`) temporary file and replaced atomically only after
the client has finished successfully. The export always has mode `0600`, even if it replaces a file
with wider permissions. With `preserve_existing_mode=True` it keeps the owner and group read/write
bits (`& 0o660`) of a replaced regular file that belongs to the same user, but not its group. After
an error the previous file is unchanged.

In CSV files, text that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a leading
apostrophe, so that a spreadsheet does not run it as a formula. `dsmadmc` returns only text, so this
includes negative numbers (`'-5`). Set `sanitize_formulas=False` if another program reads the file;
JSON Lines files are never changed.

If the query matches no rows, `empty_file_behavior` decides: `"write_header"` (default),
`"empty"`, or `"skip"`. With `"skip"` an **older file stays in place** and the operator returns
`output_path=None`, so check the return value before using the file (and note that Airflow still
treats the task as `SUCCESS`, which will emit any static `outlets` configured on the task).

### Wait for a client schedule on a fixed list of nodes

`node_names` expects a flat list, but a query returns rows (`[["APP01"], ["APP02"]]`):

```python
@task
def flatten(rows):
    return [row[0] for row in rows]


scheduled_nodes = StorageProtectQueryOperator(
    task_id="scheduled_nodes",
    query=(
        "SELECT node_name FROM associations "
        "WHERE domain_name='EXAMPLE_DOMAIN' AND schedule_name='DAILY_INCR'"
    ),
    expected_columns=1,
)

StorageProtectEventSensor(
    task_id="client_backups_completed",
    domain_name="EXAMPLE_DOMAIN",
    schedule_name="DAILY_INCR",
    node_names=flatten(scheduled_nodes.output),
    window_start="{{ data_interval_end - macros.timedelta(hours=24) }}",
    window_end="{{ data_interval_end }}",
    deferrable=False,  # keep reschedule mode even if default_deferrable is on
    mode="reschedule",
)
```

**By default the sensor accepts `RESULT` values up to 4**, which includes warnings about skipped
files. Set `max_result=0` to accept only a result code of zero.

Without `window_start` and `window_end` the sensor uses the data interval of the DAG run. In Airflow
3 the interval of a cron schedule is empty by default, and the sensor then fails with a configuration
error. If the schedule runs several times in the window, set `min_runs_per_node`; otherwise a missing
run goes unnoticed.

### Wait for a background process

```python
StorageProtectProcessSensor(
    task_id="wait_for_process",
    process_id="{{ params.process_id }}",
    start_time="{{ params.start_time }}",
    process_name="BACKUP DB",
    deferrable=True,
)
```

`start_time` must not be later than the real start of the process, and not more than
`start_tolerance_seconds` (default 300) earlier. A process that disappears without a closing message
within `grace_seconds` (default 60) fails the task as an unknown outcome.

### Wait for an administrative schedule

```python
StorageProtectAdminEventSensor(
    task_id="nightly_db_snapshot",
    schedule_name="NIGHTLY_DB_SNAPSHOT",
    window_start="{{ data_interval_end - macros.timedelta(hours=24) }}",
    window_end="{{ data_interval_end }}",
    deferrable=True,
)
```

For a command without `WAIT=YES`, the server reports `Completed` as soon as the work has started,
even if it fails a minute later. What the sensor does depends on the command of the schedule:

| Command | A `Completed` event means |
| --- | --- |
| with `WAIT=YES` | Success |
| without it (`WAIT=NO` is the default) | The sensor finds the process in `ACTLOG` and waits for its closing message. If it cannot find the process, the outcome is unknown |
| `RUN <script>`, or routed to other servers | Unknown: the real result is not visible |

`accept_started=True` accepts `Completed` in all three cases. It only proves that the command was
started. Only the current command is known, so if the schedule was changed after a run, `WAIT=YES` is
not proven for that run and the outcome is unknown. If the schedule runs several times in the window, set `min_runs`.

### Check storage pool directories and damaged data

```python
StorageProtectStgpoolDirectorySensor(
    task_id="directories_have_space",
    stgpool_name="DIRPOOL",
    min_free_mb=500_000,
)

StorageProtectDamagedDataSensor(task_id="no_known_damage", stgpool_name="DIRPOOL")
```

### Trigger downstream DAGs with Airflow Assets (Airflow 3) / Datasets (Airflow 2.11)

Standard static `outlets` work out of the box on all sensors, including `deferrable=True` (the
outlet event is emitted only when the sensor finishes successfully, never while `DEFERRED`,
`FAILED`, or `SKIPPED`):

```python
from airflow.sdk import Asset  # Airflow 2.11: from airflow.datasets import Dataset

StorageProtectDbBackupSensor(
    task_id="wait_for_db_backup",
    max_age_hours=24,
    deferrable=True,
    outlets=[Asset("x-storage-protect://sp01/db-backup")],
)
```

## How the sensors decide

| Situation | Result |
| --- | --- |
| Positive proof (closing message, completed events, recent backup) | Success |
| Not decided yet, backup too old | Keep waiting until `timeout` |
| Failed or missed event, process ended with a failure | Task fails, no retry |
| Outcome cannot be determined | Task fails, no retry |
| Wrong password or TLS setup reported by the client, any HTTP 401 | Task fails, no retry |
| Unrecognized response, network error, server error | Error; Airflow retries the task if `retries` is set |

The server can report an event as `Failed` although the operation is still running after its startup
window. The VM sensor finds a restore point, but it cannot prove that the VM can be restored.

## Operation

- **Use a separate administrator without any privilege class.** The command filter of the provider is
  a safety net. The permissions on the server are the real protection.
- **Create an Airflow pool for each Storage Protect server** and include deferred tasks:

  ```bash
  airflow pools set storage_protect 2 "Storage Protect server 1" --include-deferred
  ```

  A pool limits the load, because the server may continue a query after the client has given up. It
  also limits parallel logins: ten tasks with the same wrong password are ten failed attempts and can
  lock the administrator.
- **Connection test:** the *Test* button needs `test_connection = Enabled` in the `[core]` section of
  the Airflow configuration. It runs `QUERY STATUS` once, on the web or API server, so with `dsmadmc`
  the client must be installed there. **Enable it only if you trust everyone who can edit
  connections:** `dsmadmc_path` selects the program that is started. The same applies to the workers.
- **Home directory (`dsmadmc`):** the worker needs a permanent, writable `HOME`, where the client
  stores the certificate of the server. `DSM_LOG` must be writable, too.
- **Private certificate authority (`rest`):** Python 3.13 and later check certificates more strictly.
  A CA or server certificate without the usual key identifier extensions can be rejected even if it
  is in the bundle.

## Known limitations

- **Killed workers:** `dsmadmc` runs in its own process group. If the worker is killed with `SIGKILL`,
  the client can continue until it finishes.
- **`resolve_from_associations=True`** reads the node list once per task attempt. It is rejected in
  synchronous `reschedule` mode, where Airflow keeps no state between two pokes. After a retry the
  list is read again, so a node that was removed from the schedule meanwhile is no longer expected.
  Pass `node_names` from an upstream task if this matters.
- **`soft_fail=True` and `never_fail=True`:** Airflow marks failed checks, including authentication
  errors and failed backups, as `skipped`. The provider writes a warning to the log.
- **Restart of the triggerer:** the time limit of a deferred sensor stays the same, but the counter of
  transient errors starts again. So does the grace period of a process, unless the process was
  already missing before the sensor was deferred.
- **`default_deferrable = True`** in the Airflow configuration is ignored with the `dsmadmc`
  transport; the sensor then runs in its synchronous mode and logs a warning.
- **`grace_seconds` without `deferrable=True`** occupies the worker for up to that time, also in
  `reschedule` mode.
- **Database backups (`StorageProtectDbBackupSensor`):** by default (`backup_type="full"`,
  `use_actlog=False`), the sensor queries `DB.LAST_BACKUP_DATE`, which IBM Storage Protect updates
  on both **full** and **incremental** database backups (not `DBSNAPSHOT`). Set `use_actlog=True`
  (or `backup_type="incr" | "snapshot" | "any"`) for strict type-specific `ACTLOG` verification
  (`ANR4550I`/`ANR4551I`/`ANR4558I`) with retention coverage checking (requires `server_timezone`).
  VM names with spaces or special characters are not supported.
- **Storage pool directories:** `ACCESS` is a setting of the server, not a write test. A file system
  that became read-only in Linux still shows `READWRITE`. An unmounted one shows a total size of 0,
  which the sensor reports as a failure. Directories on the same file system report the same free
  space, so the sensor compares each directory by itself and never adds the values.
- **Damaged data:** success means "no known damage", not that the data is intact. The server learns
  about damage from `AUDIT CONTAINER` or a failed read, so check `oldest_last_audit_utc` and
  `never_audited_containers` in the details, too. A successful `AUDIT CONTAINER` process does not
  mean that it found no damage. `DAMAGED_FILES` has no pool name, so its count covers the whole
  server. Only `UNAVAILABLE` containers fail the check; `PENDING` (waiting for deletion) and
  read-only containers are only counted. The exact SQL text of these two states has not been
  observed live; any other text is an unknown outcome. The sensor reads one row for each container
  of the pool.
- **Archive log:** the values cover the whole file system, including files of other programs.
- **Invalid UTF-8 in `dsmadmc` output:** invalid byte sequences are replaced with the Unicode
  replacement character (`U+FFFD`) and a warning is logged instead of aborting the whole export, so
  legacy non-UTF-8 file names do not fail a bulk table export. Original raw bytes of those invalid
  sequences cannot be recovered from the exported text.
- **Values that contain a tab or a line break are not supported with `dsmadmc`.** Under `-tab`,
  `dsmadmc` wraps tab-containing values in double quotes without escaping inner quotes, so set
  `column_names` or `expected_columns` to catch column splits as an error. `dsmadmc` replaces a line
  break inside a value with a space. The provider cannot detect this, and the original value is
  lost. Use `rest` if values may contain tabs or line breaks.
- **One-column queries with `dsmadmc`:** an empty line can be a `NULL` value or client output. If the
  result starts or ends with an empty line, or with a line that looks like client output, the query
  fails instead of losing rows. Select a second column, e.g. `SELECT node_name, contact FROM nodes`.

## Development

```bash
pip install --no-deps -e .
pip install pytest pytest-asyncio
pytest
ruff check src tests && ruff format --check src tests
mypy src
```

Tests of the `dsmadmc` transport run only on Linux, and tests of the hook, operators and sensors need
Airflow. AI-assisted coding tools were used during development; all code and tests were reviewed and
verified by the maintainer. See [CONTRIBUTING.md](https://github.com/andrastoth1980/storage-protect-airflow-provider/blob/main/CONTRIBUTING.md) and [SECURITY.md](https://github.com/andrastoth1980/storage-protect-airflow-provider/blob/main/SECURITY.md).

## License

[Apache License 2.0](https://github.com/andrastoth1980/storage-protect-airflow-provider/blob/main/LICENSE)
