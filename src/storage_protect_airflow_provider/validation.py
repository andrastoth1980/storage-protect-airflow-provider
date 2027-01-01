# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Central validation of commands, identifiers and boolean options (v0.1: read-only)."""

from __future__ import annotations

import math
import os
import re
from collections.abc import Sequence
from typing import Any, Literal

from storage_protect_airflow_provider.exceptions import StorageProtectConfigError
from storage_protect_airflow_provider.result import find_duplicate_column

# Longer dsmadmc commands fail with ANS8028E.
MAX_CLI_COMMAND_LENGTH = 1500

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_READ_ONLY_RE = re.compile(r"\s*(?:select|query|q)\s+\S", re.IGNORECASE)
_IDENTIFIER_RE = re.compile(r"[A-Za-z0-9_.\-+&]+")
_SPACED_REDIRECTION_RE = re.compile(r"(?:^|\s)>|>(?:\s|$)")

_TRUE_STRINGS = frozenset({"true", "1", "yes"})
_FALSE_STRINGS = frozenset({"false", "0", "no"})


def parse_strict_bool(value: Any, *, default: bool = False) -> bool:
    """Parse a boolean option; ``None`` means ``default``, anything unclear is an error."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, int | str):
        normalized = str(value).strip().lower()
        if normalized in _TRUE_STRINGS:
            return True
        if normalized in _FALSE_STRINGS:
            return False
    raise StorageProtectConfigError(
        f"Invalid boolean value {value!r}; use true/false, yes/no or 1/0."
    )


def validate_identifier(value: str, label: str) -> str:
    """Return ``value`` unchanged if it is safe to embed in a command."""
    if not isinstance(value, str) or not _IDENTIFIER_RE.fullmatch(value):
        raise StorageProtectConfigError(f"Invalid {label} identifier: {value!r}.")
    return value


def validate_timeout(value: Any, label: str) -> float:
    """Return a positive, finite number of seconds."""
    try:
        seconds = float(value)
    except (TypeError, ValueError) as exc:
        raise StorageProtectConfigError(f"{label} is not a number: {value!r}.") from exc
    if isinstance(value, bool) or not math.isfinite(seconds) or seconds <= 0:
        raise StorageProtectConfigError(f"{label} must be a positive number: {value!r}.")
    return seconds


def validate_byte_limit(value: Any, label: str) -> int:
    """Return a positive whole number of bytes."""
    try:
        limit = int(value) if isinstance(value, int | str) else 0
    except ValueError:
        limit = 0
    if isinstance(value, bool) or limit <= 0:
        raise StorageProtectConfigError(f"{label} must be a positive whole number: {value!r}.")
    return limit


def validate_absolute_path(value: str, label: str) -> str:
    """Return ``value`` unchanged if it is an absolute path without control characters."""
    if not isinstance(value, str) or _CONTROL_CHAR_RE.search(value):
        raise StorageProtectConfigError(f"{label} must be text without control characters.")
    if not os.path.isabs(value):
        raise StorageProtectConfigError(f"{label} must be an absolute path: {value!r}.")
    return value


def resolve_expected_columns(
    column_names: Sequence[str] | None, expected_columns: int | None
) -> int | None:
    """Check user-supplied column names and derive the expected row width from them."""
    if expected_columns is not None and expected_columns < 1:
        raise StorageProtectConfigError("expected_columns must be at least 1.")
    if column_names is None:
        return expected_columns
    if isinstance(column_names, str) or not column_names:
        raise StorageProtectConfigError("column_names must be a non-empty list of names.")
    duplicate = find_duplicate_column(column_names)
    if duplicate is not None:
        raise StorageProtectConfigError(f"column_names contains {duplicate!r} twice.")
    if expected_columns is not None and expected_columns != len(column_names):
        raise StorageProtectConfigError(
            f"expected_columns is {expected_columns}, but column_names has "
            f"{len(column_names)} items."
        )
    return len(column_names)


def validate_command(command: str, *, transport: Literal["rest", "dsmadmc"]) -> None:
    """Reject commands that are not read-only or not safe for the given transport.

    Redirection is a feature of the administrative client, so ``>`` and ``|`` are only
    checked for ``dsmadmc``. Quoting does not help there: the client also redirects on a
    spaced ``>`` inside an SQL literal.
    """
    if transport not in ("rest", "dsmadmc"):
        raise StorageProtectConfigError(f"Unsupported transport: {transport!r}.")
    if not command.strip():
        raise StorageProtectConfigError("Storage Protect command must not be empty.")
    if _CONTROL_CHAR_RE.search(command):
        raise StorageProtectConfigError(
            "Control characters (including newlines) are not allowed in commands."
        )
    if not _READ_ONLY_RE.match(command):
        raise StorageProtectConfigError("Only SELECT and QUERY commands are allowed.")
    if transport == "rest":
        return
    if len(command) > MAX_CLI_COMMAND_LENGTH:
        raise StorageProtectConfigError(
            f"dsmadmc command length ({len(command)}) exceeds {MAX_CLI_COMMAND_LENGTH} "
            "characters (ANS8028E). Use the REST transport or split the query."
        )
    if ">>" in command or _SPACED_REDIRECTION_RE.search(command):
        raise StorageProtectConfigError(
            "Output redirection is not allowed in dsmadmc commands; write comparisons "
            "without spaces around '>' (e.g. 'a>=b')."
        )
    if "|" in command.replace("||", ""):
        raise StorageProtectConfigError(
            "A single '|' is not allowed in dsmadmc commands (SQL '||' is)."
        )
