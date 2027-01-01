# Changelog

All notable changes to `storage-protect-airflow-provider` are documented in this file.

## [0.1.0] - 2027-01-01

Initial public release of the independent, read-only Apache Airflow provider for
IBM Storage Protect (formerly IBM Spectrum Protect / TSM).

### Added
- **Hook & Transports:** `StorageProtectHook` with Operations Center REST API
  (sync/async, TLS verification) and Linux `dsmadmc` CLI transports, plus
  `StorageProtectSensorTrigger` for deferrable sensors.
- **Operators (7):** `StorageProtectQueryOperator`, `StorageProtectExportOperator`,
  `StorageProtectCoverageAuditOperator`, `StorageProtectCapacityReportOperator`,
  `StorageProtectServerHealthOperator`, `StorageProtectNodeGovernanceAuditOperator`,
  `StorageProtectAdminPrivilegeAuditOperator`.
- **Sensors (15):** `StorageProtectProcessSensor`, `StorageProtectEventSensor`,
  `StorageProtectDbBackupSensor`, `StorageProtectNodeBackupFreshnessSensor`,
  `StorageProtectBackupFreshnessSensor`, `StorageProtectStgpoolUsageSensor`,
  `StorageProtectCertificateExpirySensor`, `StorageProtectVolumeErrorSensor`,
  `StorageProtectStgpoolDirectorySensor`, `StorageProtectDamagedDataSensor`,
  `StorageProtectAdminEventSensor`, `StorageProtectRecoveryLogUsageSensor`,
  `StorageProtectDbSpaceSensor`, `StorageProtectActivityLogAlertSensor`,
  `StorageProtectFileScratchHeadroomSensor`.
- **Safety & Compatibility:** Client-side command guard (`SELECT`/`QUERY` only),
  `COLUMNS` probing for version-dependent columns, re-confirmation of empty results
  in selected checks, and Airflow Connection UI fields. CI covers Airflow 2.11.0,
  2.11.2, 3.0.6 and 3.4.1 with selected Python 3.11–3.13 combinations.

### Security
- The command guard is not a security boundary. Use a dedicated Storage Protect
  administrator without privilege classes.
- TLS verification is on by default. `dsmadmc` passwords are passed through a
  temporary `0600` credentials file, never as a command-line argument.

### Known limitations
- `deferrable=True` requires the `rest` transport; `StorageProtectExportOperator`
  requires `dsmadmc`.
- `dsmadmc` is supported on Linux only and does not work with MFA administrators.
- `StorageProtectCertificateExpirySensor` cannot determine the expiry date on
  SP 8.1.27, so the task fails with an unknown outcome.
- The storage pool directory, administrative schedule, damaged data and archive log
  checks were only replayed on recorded responses. The success path of the VMware
  sensor was tested with synthetic data only.
- Not validated on large production servers.

[0.1.0]: https://github.com/andrastoth1980/storage-protect-airflow-provider/releases/tag/v0.1.0
