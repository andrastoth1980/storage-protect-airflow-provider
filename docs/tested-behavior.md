# Tested Behavior & Compatibility Matrix

This document summarizes the live protocol behavior observed against **IBM Storage Protect 8.1.27**
and **8.2.3** lab environments (Operations Center REST API and Linux `dsmadmc` Backup-Archive
client), alongside the Apache Airflow / Python compatibility matrix verified in CI.

All values in `tests/fixtures/sp_8_1_27/` and `tests/fixtures/sp_8_2_3/` are anonymized recordings
preserving exact wire structure, HTTP statuses, `dsmadmc` return codes, tab separators, and `NULL`
representations.

---

## 1. Feature Verification Matrix

Legend: **Live-tested** (verified against real IBM Storage Protect 8.1.27 & 8.2.3 lab servers) ·
**Replayed** (decisions checked on responses recorded from both lab servers; the sensor itself has not
run against a live server) ·
**Synthetic-only** (covered by unit tests, not yet confirmed against real vCenter / hardware) ·
**Unsupported** (intentionally out of scope in v0.1).

| Component / Capability | `rest` (OC API) | `dsmadmc` (Linux CLI) | Status |
| --- | --- | --- | --- |
| `StorageProtectHook.test_connection()` (`QUERY STATUS`) | 8.1.27 & 8.2.3 | 8.1.27 & 8.2.3 (incl. 8.1.27 CLI → 8.2.3 server) | Live-tested |
| TLS with private CA bundle (`verify_ssl=<ca.pem>`) | Sync + Async | `dsmcert -add` | Live-tested |
| `StorageProtectQueryOperator` (`rows` / `dicts`) | 8.1.27 & 8.2.3 | 8.1.27 & 8.2.3 | Live-tested |
| `StorageProtectExportOperator` (atomic CSV / JSONL; `0600` for new files, preserves `rwx` bits when replacing an existing regular file) | Unsupported | 8.1.27 & 8.2.3 | Live-tested |
| `StorageProtectProcessSensor` (`PROCESSES` + `ACTLOG` `984/985/986`) | Sync + Deferrable | Sync (`reschedule`) | Live-tested |
| `StorageProtectDbBackupSensor` (`DB.LAST_BACKUP_DATE`: updated by both `FULL` and `INCREMENTAL`, not `DBSNAPSHOT`) | Sync + Deferrable | Sync (`reschedule`) | Live-tested |
| `StorageProtectEventSensor` (`EVENTS` + `resolve_from_associations`) | Sync + Deferrable | Sync (`reschedule`) | Live-tested |
| `StorageProtectBackupFreshnessSensor` (VMware `\FULL\` SQL columns) | SQL columns live | SQL columns live | Success path: Synthetic-only |
| `StorageProtectNodeBackupFreshnessSensor` & `StorageProtectCoverageAuditOperator` | 8.2.3 live | 8.2.3 live | Live-tested (8.2.3) |
| `StorageProtectCapacityReportOperator` (`STGPOOLS` + `AUDITOCC`) | 8.1.27 & 8.2.3 | 8.1.27 & 8.2.3 | Live-tested |
| `StorageProtectStgpoolUsageSensor` (`STGPOOLS`) | 8.1.27 & 8.2.3 | 8.1.27 & 8.2.3 | Live-tested |
| `StorageProtectServerHealthOperator` (`COLUMNS`-gated cert check) | 8.1.27 & 8.2.3 | 8.1.27 & 8.2.3 | Live-tested |
| `StorageProtectCertificateExpirySensor` (`COLUMNS`-gated) | 8.1.27 (`UNKNOWN`) & 8.2.3 | 8.1.27 (`UNKNOWN`) & 8.2.3 | Live-tested |
| `StorageProtectNodeGovernanceAuditOperator` (`NODES` + `ASSOCIATIONS`) | 8.1.27 & 8.2.3 | 8.1.27 & 8.2.3 | Live-tested |
| `StorageProtectVolumeErrorSensor` (`STGPOOLS` + `VOLUMES`) | 8.1.27 & 8.2.3 | 8.1.27 & 8.2.3 | Live-tested |
| `StorageProtectRecoveryLogUsageSensor` (`LOG`) | 8.1.27 & 8.2.3 | 8.1.27 & 8.2.3 | Live-tested |
| `StorageProtectRecoveryLogUsageSensor(check_archive_log=True)` (`LOG.ARCHLOG_*`) | 8.1.27 & 8.2.3 | 8.1.27 & 8.2.3 | Replayed |
| `StorageProtectStgpoolDirectorySensor` (`STGPOOL_DIRS`) | 8.1.27 & 8.2.3 | 8.1.27 & 8.2.3 | Replayed |
| `StorageProtectAdminEventSensor` (`ADMIN_SCHEDULES` + `EVENTS` + `ACTLOG`) | 8.1.27 & 8.2.3 | 8.1.27 & 8.2.3 | Replayed |
| `StorageProtectDamagedDataSensor` (`DAMAGED_FILES` + `CONTAINERS`) | 8.1.27 & 8.2.3 | 8.1.27 & 8.2.3 | Replayed; pool type (`STGPOOLS.STG_TYPE`), `PENDING` and read-only: Synthetic-only |
| `StorageProtectDbSpaceSensor` (`DBSPACE`) | 8.1.27 & 8.2.3 | 8.1.27 & 8.2.3 | Live-tested |
| `StorageProtectAdminPrivilegeAuditOperator` (`ADMINS`) | 8.1.27 & 8.2.3 | 8.1.27 & 8.2.3 | Live-tested |
| `StorageProtectActivityLogAlertSensor` (`ACTLOG GROUP BY msgno`) | 8.1.27 & 8.2.3 | 8.1.27 & 8.2.3 | Live-tested |
| `StorageProtectFileScratchHeadroomSensor` (`STGPOOLS` + `DEVCLASSES`) | 8.1.27 & 8.2.3 | 8.1.27 & 8.2.3 | Live-tested |
| Static Airflow 3 `Asset` / Airflow 2.11 `Dataset` `outlets=[...]` | Sync + Deferrable | Sync | Unit-tested |
| Write / admin operations (`BACKUP DB`, etc.) | Rejected in v0.1 | Rejected in v0.1 | Unsupported (v0.3 roadmap) |
| Windows / AIX `dsmadmc`, SSH transport, MFA admin accounts | N/A | Unsupported | Unsupported |

---

## 2. Apache Airflow & Python Matrix

The provider declares `apache-airflow-providers-common-compat>=1.7.0` and installs against
**unmodified official Apache Airflow constraint files**. On `common-compat < 1.23.0`, `_compat.py`
moves connection lookup and `extra_dejson` decoding off the event loop via `asyncio.to_thread` and
provides explicit Airflow 2.11 / 3.x import fallbacks.

| Apache Airflow | Python | Official `common-compat` pin | Verification |
| --- | --- | --- | --- |
| `2.11.0` | `3.11` | `1.7.0` | GitHub Actions CI (unmodified constraints) |
| `2.11.2` | `3.12` | `1.14.0` | GitHub Actions CI + Linux VM + wheel clean install |
| `3.0.6` | `3.12` | `1.7.3` | GitHub Actions CI (unmodified constraints) |
| `3.4.1` | `3.11`, `3.13` | `1.23.1` | GitHub Actions CI + Linux VM + wheel clean install |

---

## 3. Observed IBM Storage Protect Wire Behavior (8.1.27 vs 8.2.3)

### 3.1. Schema parity across 8 core monitoring tables

Comparing `COLUMNS` across `NODES`, `FILESPACES`, `ASSOCIATIONS`, `ACTLOG`, `VOLHISTORY`,
`STATUS`, `STGPOOLS`, and `AUDITOCC` (340 columns on 8.2.3 vs 339 columns on 8.1.27):

- **Only difference:** `STATUS.CERTIFICATE_EXPIRE_DATE` (`TIMESTAMP`) exists in 8.2.3 and not in
  8.1.27.
- All other 339 columns, including `STATUS.ACTLOGRETENTION` (`INTEGER`, default `30`), are
  identical across 8.1.27 and 8.2.3.
- `LEFT OUTER JOIN` (`nodes` → `filespaces`) and `WHERE node_name IN (...)` execute cleanly on
  both versions over both transports.

### 3.2. Operations Center REST API quirks

- **Raw unescaped tabs in JSON strings:** both OC 8.1.27 and 8.2.3 can emit literal `\t` inside
  JSON string values. The parser therefore uses `json.loads(..., strict=False)` while still
  rejecting duplicate keys and control characters in logged excerpts.
- **Empty result:** returns HTTP `200` with `[[]]`.
- **Invalid SQL or insufficient privilege:** returns HTTP `500` with an empty (0-byte) body.
- **Long queries:** OC aborts queries around 240 s with HTTP `500`; default `request_timeout_seconds`
  is `210`. Use `dsmadmc` for long queries.
- **HTTP `401` (`NETWORK_PROBLEM`):** OC 8.1.27 also returns HTTP `401` when OC cannot reach the
  Storage Protect server (for example due to a TLS mismatch). Every HTTP `401` is treated as
  terminal and is never retried to avoid locking administrator accounts.
- **Timestamp value shapes vary by table:** `DB.LAST_BACKUP_DATE`, `ACTLOG.DATE_TIME`, and
  `SUMMARY.START_TIME` return structured objects `{"type": 0, "secs": ..., "tzo": ...}`, whereas
  `VOLHISTORY.DATE_TIME` returns a plain string `"YYYY-MM-DD HH:MM:SS.ffffff"`.

### 3.3. `dsmadmc` CLI quirks (`-tab -dataonly=yes -credentialsfile=...`)

- **No matching rows:** `RC=11` with `ANR2034E` on `stdout`.
- **Single-column `NULL`:** returns `RC=0` with a single newline (`b"\n"`). The provider rejects
  leading/trailing empty or banner-like lines on one-column `SELECT` queries with
  `StorageProtectProtocolError` rather than silently dropping rows. Select a second non-null column
  (as `StorageProtectDbBackupSensor` does: `SELECT database_name, last_backup_date FROM db`).
- **Redirection (`>`):** `dsmadmc` treats `>` surrounded by spaces as output redirection even
  inside SQL quotes (`version > 7` writes to a file named `7`). All generated queries use `<=`.
- **`-CREDENTIALSFILE`:** supported on IBM BA client **8.1.20+**, two lines (`admin\npassword`),
  works with or without a trailing newline, created with mode `0600` inside a `0700` directory.
- **Invalid UTF-8 bytes:** decoded with `errors="replace"` (`U+FFFD`) and a logged warning rather
  than failing a bulk export; raw non-UTF-8 bytes cannot be reconstructed from the exported file.
- **Embedded line breaks and tabs:** under `-tab`, `dsmadmc` replaces embedded line breaks with
  spaces and quotes tab-containing values without escaping inner quotes. Use `rest` if values may
  contain tabs or line breaks.

### 3.4. Database backup & `FILESPACES` semantics verified live (relevant for v0.2 planning)

- **`DB.LAST_BACKUP_DATE` updates on BOTH `FULL` and `INCREMENTAL` database backups**, and does
  **not** update on `DBSNAPSHOT`.
- **`SUMMARY.ACTIVITY` reports `DBSNAPSHOT` as `FULL_DBBACKUP`** (observed live on 8.2.3: both a
  full backup and a snapshot backup recorded `ACTIVITY='FULL_DBBACKUP'`, while incremental recorded
  `INCR_DBBACKUP`).
- **`ACTLOG` cleanly distinguishes all three completion events:** `ANR4550I` (full), `ANR4551I`
  (incremental), and `ANR4558I` (snapshot), all with `ORIGINATOR='SERVER'` and `SERVERNAME=null`
  for local server messages.
- **`VOLHISTORY.DATE_TIME`** records volume creation time (observed ~30 s earlier than `ACTLOG`
  completion), not backup completion.
- **`FILESPACES` edge cases observed live:**
  - The server database filespace (`/TSMDB1`, `FILESPACE_TYPE='API:DB2/LINUXX8664'`, `FILESPACE_ID=888`)
    appears in `FILESPACES` with `NODE_NAME=null` and `BACKUP_START=null`, `BACKUP_END=null`.
  - Subdirectory-scoped incremental client backups leave `FILESPACES.BACKUP_START` and
    `BACKUP_END` as `NULL`; IBM Storage Protect updates those timestamps only on full-filespace
    incremental backups.

### 3.5. Administrative schedules, storage pool directories and damaged data

Both versions and both transports behaved the same.

- **`WAIT=NO` hides failures:** the event of a scheduled `BACKUP DB ... WAIT=NO` became `Completed`
  with `RESULT=0` about one second after the start, although the process ended with `FAILURE`. With
  `WAIT=YES` the same failure gave `Failed` with `RESULT=4`.
- **Administrative events** are in `EVENTS` with `DOMAIN_NAME` and `NODE_NAME` set to `NULL`. The
  command is in `ADMIN_SCHEDULES.COMMAND`.
- **Link between a schedule and its process:** `ANR2750I Starting scheduled command <name> (...)` and
  `ANR0984I Process <n> ...` end with the same `(SESSION: <n>)`. Process and session numbers start
  again after a server restart, so the time must match, too.
- **A pool hides the state of its directories:** `STGPOOLS` still showed `READWRITE` and 0 %
  utilization while one of two directories was read-only, unavailable or full.
- **`STGPOOL_DIRS.ACCESS` is a setting:** it stayed `READWRITE` after the file system was remounted
  read-only in Linux. An unmounted file system had `TOTAL_SPACE_MB=0`.
- **Damage is only visible after `AUDIT CONTAINER`:** an overwritten container stayed `AVAILABLE`, but
  its file appeared in `DAMAGED_FILES`. A container whose file was missing became `UNAVAILABLE`. The
  audit process itself ended with `SUCCESS` in both cases.
- **`SELECT COUNT(*) FROM damaged_files`** returns an explicit `0` without damage. `QUERY DAMAGED
  <pool> TYPE=STATUS` showed new damage one to two minutes late, so the provider does not use it.
- **`STGPOOLS.POOLTYPE` was `NULL`** for every pool. `STG_TYPE` was `DEVCLASS` for classic pools; IBM
  documents `DIRECTORY` and `CLOUD` for container pools.
