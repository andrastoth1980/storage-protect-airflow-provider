# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Local ``dsmadmc`` transport for long-running queries and large exports (read-only)."""

from __future__ import annotations

import os
from collections import deque
from collections.abc import Generator, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from storage_protect_airflow_provider.exceptions import (
    StorageProtectCommandError,
    StorageProtectConfigError,
    StorageProtectProtocolError,
)
from storage_protect_airflow_provider.hooks.transports._credentials import credentials_file
from storage_protect_airflow_provider.hooks.transports._process import (
    DEFAULT_MAX_LINE_BYTES,
    ClientProcess,
)
from storage_protect_airflow_provider.parsers.cli_parser import (
    ambiguous_edge_error,
    is_frame_line,
    is_message_line,
    is_select,
    parse_cli_output,
    parse_row,
)
from storage_protect_airflow_provider.result import CommandResult
from storage_protect_airflow_provider.validation import (
    validate_absolute_path,
    validate_byte_limit,
    validate_command,
    validate_identifier,
    validate_timeout,
)

DEFAULT_CLI_TIMEOUT_SECONDS = 3600.0
DEFAULT_CLI_LOCALE = "en_US.UTF-8"
DEFAULT_CLI_MAX_BYTES = 64 * 1024 * 1024

CLIENT_NAME = "dsmadmc"
# Set by the deployment, not by the connection: directories a custom dsmadmc_path may use.
ALLOWED_CLIENT_DIRS_ENV = "SP_ALLOWED_DSMADMC_DIRS"
# The worker environment holds secrets (AIRFLOW__*, AIRFLOW_CONN_*), so only these are passed on.
_INHERITED_ENV_NAMES = frozenset(
    {"PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "DSM_DIR", "DSM_CONFIG", "DSM_LOG"}
)

# Lines withheld while streaming: only the exit code tells whether they are data or errors.
_HELD_BACK_LINES = 50
_MAX_EARLY_MESSAGES = 100


def _validate_credential(value: str | None, label: str) -> str:
    if not value:
        raise StorageProtectConfigError(f"The {label} is required for the dsmadmc transport.")
    if any(character in value for character in "\r\n\x00"):
        raise StorageProtectConfigError(f"The {label} must not contain line breaks or NUL.")
    return value


def _validate_client_path(path: str) -> str:
    """Accept ``dsmadmc`` from the worker's PATH, or an absolute path to a file of that name."""
    if path == CLIENT_NAME:
        return path
    validate_absolute_path(path, "dsmadmc_path")
    if os.path.basename(path) != CLIENT_NAME:
        raise StorageProtectConfigError(
            f"dsmadmc_path must point to a file named {CLIENT_NAME!r}: {path!r}."
        )
    allowed = os.environ.get(ALLOWED_CLIENT_DIRS_ENV)
    if allowed is not None:
        directories = {
            os.path.realpath(validate_absolute_path(entry, ALLOWED_CLIENT_DIRS_ENV))
            for entry in allowed.split(os.pathsep)
            if entry
        }
        resolved_parent = os.path.realpath(os.path.dirname(path))
        resolved_target_parent = os.path.dirname(os.path.realpath(path))
        if resolved_parent not in directories or resolved_target_parent not in directories:
            raise StorageProtectConfigError(
                f"dsmadmc_path {path!r} is not in a directory listed in {ALLOWED_CLIENT_DIRS_ENV}."
            )
    return path


def _validate_optional_path(path: str | None, label: str) -> str | None:
    if path is None:
        return None
    return validate_absolute_path(path, label)


class DsmadmcCliTransport:
    """Execute read-only commands with a local ``dsmadmc`` client.

    The password is passed in a private temporary file (``-CREDENTIALSFILE``), never as an
    argument. This does not work for administrators with multifactor authentication.
    """

    def __init__(
        self,
        *,
        server_name: str,
        admin_id: str | None,
        password: str | None,
        dsmadmc_path: str = "dsmadmc",
        optfile: str | None = None,
        dsm_dir: str | None = None,
        dsm_config: str | None = None,
        dsm_log: str | None = None,
        errorlogname: str | None = None,
        locale: str = DEFAULT_CLI_LOCALE,
        timeout_seconds: float | None = DEFAULT_CLI_TIMEOUT_SECONDS,
        max_bytes: int = DEFAULT_CLI_MAX_BYTES,
        max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
    ) -> None:
        self.server_name = validate_identifier(server_name, "server_name")
        self.admin_id = _validate_credential(admin_id, "admin ID")
        self._password = _validate_credential(password, "password")
        if "UTF-8" not in locale.upper().replace("UTF8", "UTF-8"):
            raise StorageProtectConfigError(f"The client locale must be UTF-8, not {locale!r}.")
        self.dsmadmc_path = _validate_client_path(dsmadmc_path)
        self.optfile = _validate_optional_path(optfile, "optfile")
        self.dsm_dir = _validate_optional_path(dsm_dir, "dsm_dir")
        self.dsm_config = _validate_optional_path(dsm_config, "dsm_config")
        self.dsm_log = _validate_optional_path(dsm_log, "dsm_log")
        self.errorlogname = _validate_optional_path(errorlogname, "errorlogname")
        self.locale = locale
        if timeout_seconds is not None:
            timeout_seconds = validate_timeout(timeout_seconds, "timeout_seconds")
        self.timeout_seconds = timeout_seconds
        self.max_bytes = validate_byte_limit(max_bytes, "max_bytes")
        self.max_line_bytes = validate_byte_limit(max_line_bytes, "max_line_bytes")

    def _build_args(self, command: str, credentials_path: Path) -> list[str]:
        args = [
            self.dsmadmc_path,
            f"-se={self.server_name}",
            f"-credentialsfile={credentials_path}",
        ]
        if self.optfile:
            args.append(f"-optfile={self.optfile}")
        if self.errorlogname:
            args.append(f"-errorlogname={self.errorlogname}")
        return [*args, "-tab", "-dataonly=yes", command]

    def _build_env(self) -> dict[str, str]:
        env = {
            name: value
            for name, value in os.environ.items()
            if name in _INHERITED_ENV_NAMES
        }
        # The client stores the server certificate below HOME.
        env.setdefault("HOME", str(Path.home()))
        env["LC_ALL"] = env["LANG"] = self.locale
        for name, value in (
            ("DSM_DIR", self.dsm_dir),
            ("DSM_CONFIG", self.dsm_config),
            ("DSM_LOG", self.dsm_log),
        ):
            if value:
                env[name] = value
        return env

    @contextmanager
    def _run(self, command: str) -> Iterator[ClientProcess]:
        with (
            credentials_file(self.admin_id, self._password) as path,
            ClientProcess(
                self._build_args(command, path),
                self._build_env(),
                self.timeout_seconds,
                self.max_line_bytes,
            ) as process,
        ):
            yield process

    def execute(self, command: str, *, expected_columns: int | None = None) -> CommandResult:
        """Execute a ``SELECT`` or ``QUERY`` command.

        ``QUERY`` output is not split into columns: every line is a single-cell row.
        """
        validate_command(command, transport="dsmadmc")
        with self._run(command) as process:
            stdout = "".join(f"{line}\n" for line in process.lines(self.max_bytes))
            return_code, stderr = process.finish()
        return parse_cli_output(
            stdout, stderr, return_code, command=command, expected_columns=expected_columns
        )

    def stream_rows(
        self, query: str, *, expected_columns: int | None = None
    ) -> Generator[list[Any], None, None]:
        """Yield rows of a ``SELECT`` while the client is still running.

        Rows are final only if the generator finishes without an exception. Closing the
        generator early stops the client.
        """
        validate_command(query, transport="dsmadmc")
        if not is_select(query):
            raise StorageProtectConfigError("Only SELECT statements can be streamed.")
        return self._stream(query, expected_columns)

    def _stream(self, query: str, expected_columns: int | None) -> Generator[list[Any], None, None]:
        held_back: deque[str] = deque()
        # Possible messages among the lines already yielded; they count if the client fails.
        early_messages: list[str] = []
        width_error: StorageProtectProtocolError | None = None
        row_count = 0
        in_banner = True
        # First line left out as a possible banner; in a one-column result it may be a value.
        skipped: list[str] = []
        with self._run(query) as process:
            for line in process.lines():
                if in_banner and is_frame_line(line.removesuffix("\r")):
                    skipped = skipped or [line]
                    continue
                in_banner = False
                held_back.append(line)
                if len(held_back) <= _HELD_BACK_LINES:
                    continue
                line = held_back.popleft().removesuffix("\r")
                if is_message_line(line) and len(early_messages) < _MAX_EARLY_MESSAGES:
                    early_messages.append(line)
                if width_error is not None:
                    continue
                try:
                    row = parse_row(line, row_count, expected_columns)
                except StorageProtectProtocolError as exc:
                    if not early_messages and not any(map(is_message_line, held_back)):
                        raise
                    # Probably an error text: its meaning depends on the exit code.
                    width_error = exc
                    continue
                if skipped and len(row) == 1:
                    # Reported at the end, because an authentication error is more important.
                    width_error = ambiguous_edge_error()
                    continue
                expected_columns = len(row)
                row_count += 1
                yield row
            return_code, stderr = process.finish()

        if return_code == 0 and width_error is not None:
            raise width_error
        if return_code != 0:
            lines = [*early_messages, *held_back]
        else:
            lines = [*held_back] if row_count else [*skipped, *held_back]
        rest = parse_cli_output(
            "".join(f"{line}\n" for line in lines),
            stderr,
            return_code,
            command=query,
            expected_columns=expected_columns,
            is_continuation=row_count > 0,
        )
        if return_code != 0 and (row_count or width_error is not None):
            raise StorageProtectCommandError(
                f"dsmadmc: exit code {return_code} after {row_count} rows.",
                return_code=return_code,
                anr_codes=tuple(message.code for message in rest.diagnostics),
            )
        yield from rest.rows
