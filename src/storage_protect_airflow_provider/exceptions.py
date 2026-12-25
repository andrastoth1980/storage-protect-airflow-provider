# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations


class StorageProtectError(Exception):
    """Base exception for IBM Storage Protect provider errors."""


class StorageProtectConfigError(StorageProtectError):
    """Raised when connection or operator configuration is invalid."""


class StorageProtectAuthError(StorageProtectError):
    """Raised on HTTP 401 or permanent authentication/TLS failures (e.g. ANS1592E).

    Callers MUST NOT retry automatically, because repeated failures can lock the
    Storage Protect admin account.
    """


class StorageProtectTimeoutError(StorageProtectError):
    """Raised when a REST or CLI call exceeds its configured timeout."""


class StorageProtectProtocolError(StorageProtectError):
    """Raised when a server response cannot be interpreted safely.

    Covers HTML pages, unknown JSON, inconsistent row widths, duplicate column names
    and a ``SELECT`` that exits with RC=0 but returns no rows. An unrecognized response
    must never be reported as an empty result.
    """


class StorageProtectUncertainStateError(StorageProtectError):
    """Raised when a write command times out or disconnects before completion.

    Callers must NOT retry blindly; inspect PROCESSES/ACTLOG or read back target
    state before re-issuing the command.
    """


class StorageProtectCommandError(StorageProtectError):
    """Raised when a server command returns an error exit code or ANR/ANS failure."""

    def __init__(
        self,
        message: str,
        *,
        return_code: int | None = None,
        anr_codes: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message)
        self.return_code = return_code
        self.anr_codes = anr_codes
