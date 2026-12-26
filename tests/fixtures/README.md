# Test fixtures

- `synthetic_*` files are **synthetic**: written by hand with invented names to cover edge cases
  and error shapes. `synthetic_rest_401_network_problem.json` has the structure that Operations
  Center 8.1.27 was observed to return when it could not connect to the server.
- `recorded_823_*` files are **anonymized recordings** captured from a live IBM Storage Protect
  8.2.3 lab server (Operations Center 8.2.3 REST API and Backup-Archive client 8.2.3 `dsmadmc`).
  Server, node, and schedule names are replaced with generic identifiers (`SP_SRV_01`, `NODE01`,
  `NODE02`, `DAILY_INCR`) while preserving byte-level structure (including unescaped tabs inside
  REST JSON strings, `TSMDB1\t\n` for NULL `DB.LAST_BACKUP_DATE`, populated `DB.LAST_BACKUP_DATE`
  after a full DB backup, and `Completed` `EVENTS` rows from scheduled client backups).
- `sp_8_1_27/` and `sp_8_2_3/` directories contain versioned **anonymized recordings** (paired
  `rest/*.json` + `dsmadmc/*.stdout.txt` + `manifest.json`) captured from live IBM Storage Protect
  8.1.27 and 8.2.3 lab servers covering `NODES`, `FILESPACES`, `ASSOCIATIONS`, `DB`, `ACTLOG`
  (`ANR4550I`/`ANR4551I`/`ANR4558I`), `STATUS.ACTLOGRETENTION`, `VOLHISTORY`, and `STGPOOLS`.
