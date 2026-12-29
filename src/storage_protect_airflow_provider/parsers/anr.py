# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Parsers for IBM Storage Protect ANR/ANS diagnostic messages."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from storage_protect_airflow_provider.exceptions import (
    StorageProtectAuthError,
    StorageProtectCommandError,
    StorageProtectError,
    StorageProtectTimeoutError,
)

# The second lookbehind accepts a code that follows an escaped line break in raw JSON text.
_ANR_PATTERN = re.compile(
    r"(?:(?<![A-Za-z0-9_])|(?<=\\[nrt]))((?:ANR|ANS|ANE)\d{4}[IWEKSD])(?![A-Za-z0-9_])"
)
# Process numbers may be printed with thousands separators.
_PROCESS_NUMBER = r"(\d{1,3}(?:[,.]\d{3})+|\d+)"
_PROCESS_ID_PATTERN = re.compile(
    rf"\bANR0984I\b.*?\bprocess\s+{_PROCESS_NUMBER}\b",
    re.IGNORECASE,
)
_PROCESS_COMPLETION_PATTERN = re.compile(
    rf"^\s*(ANR098[56]I)\s+process\s+{_PROCESS_NUMBER}\s+for\s+(.+?)\s+running\s+in\b(.*)$",
    re.IGNORECASE | re.DOTALL,
)
_COMPLETION_STATE_PATTERN = re.compile(
    r"\bcompletion\s+state(?:\s+of)?\s+([A-Za-z]+)\b", re.IGNORECASE
)

# Codes that represent "no matching rows / no active process / no jobs" rather than a failure.
NO_MATCH_CODES: frozenset[str] = frozenset({"ANR2034E", "ANR0944E", "ANR0213E", "ANS1302E"})

# Codes indicating authentication, authorization, or TLS strict-mode failure (do NOT retry).
AUTH_FAILURE_CODES: frozenset[str] = frozenset({"ANS1592E", "ANS1051I", "ANR2035E"})

# Codes without an error suffix that still mean the output is missing or incomplete:
# database diagnostics and sessions/transactions terminated by the server.
_FAILURE_CODES_WITHOUT_ERROR_SUFFIX: frozenset[str] = frozenset(
    {"ANR0162W", "ANR0480W", "ANR0481W", "ANR0482W", "ANR0530W", "ANR0538I"}
)


# Failures that can disappear by themselves: terminated sessions, lack of resources.
_TRANSIENT_CODES: frozenset[str] = frozenset(
    {"ANR0480W", "ANR0481W", "ANR0482W", "ANR0530W", "ANR0538I", "ANR2033E", "ANS1017E"}
)
_TRANSIENT_HTTP_STATUSES: frozenset[int] = frozenset({408, 429})


@dataclass(frozen=True)
class AnrMessage:
    """Structured representation of an ANR/ANS/ANE message code."""

    code: str
    severity: str
    text: str


@dataclass(frozen=True)
class ProcessCompletion:
    """Closing message of a background process (``ANR0985I`` or ``ANR0986I``)."""

    code: str
    process_id: int
    process_name: str
    state: str | None


def _parse_process_number(text: str) -> int:
    return int(text.replace(",", "").replace(".", ""))


def extract_anr_messages(output: str) -> list[AnrMessage]:
    """Extract all ANR*/ANS*/ANE* messages with severity derived from the suffix."""
    messages: list[AnrMessage] = []
    for line in output.splitlines():
        matches = list(_ANR_PATTERN.finditer(line))
        for index, match in enumerate(matches):
            code = match.group(1)
            end = matches[index + 1].start() if index + 1 < len(matches) else len(line)
            severity = {
                "I": "info",
                "W": "warning",
                "E": "error",
                "K": "severe",
                "S": "severe",
                "D": "debug",
            }[code[-1]]
            text = line[match.end() : end].strip()
            messages.append(AnrMessage(code=code, severity=severity, text=text))
    return messages


def extract_process_id(output: str) -> int | None:
    """Extract the background process ID from an ANR0984I message, if present."""
    match = _PROCESS_ID_PATTERN.search(output)
    if not match:
        return None
    return _parse_process_number(match.group(1))


def parse_process_completion(message: str) -> ProcessCompletion | None:
    """Parse an ``ANR0985I``/``ANR0986I`` message; return None for anything else.

    ``state`` is None unless the text contains exactly one distinct completion state.
    """
    match = _PROCESS_COMPLETION_PATTERN.match(message)
    if not match:
        return None
    states = {state.upper() for state in _COMPLETION_STATE_PATTERN.findall(match.group(4))}
    return ProcessCompletion(
        code=match.group(1).upper(),
        process_id=_parse_process_number(match.group(2)),
        process_name=match.group(3).strip(),
        state=states.pop() if len(states) == 1 else None,
    )


def is_no_match_codes(codes: Iterable[str]) -> bool:
    """Return True if the message codes only indicate an empty result set."""
    code_set = set(codes)
    if not code_set:
        return False
    return code_set.issubset(NO_MATCH_CODES)


def has_auth_failure(codes: Iterable[str]) -> bool:
    """Return True if any code indicates a non-retryable auth/TLS/permission failure."""
    return bool(set(codes) & AUTH_FAILURE_CODES)


def is_failure_code(code: str) -> bool:
    """Return True if a diagnostic code means the command failed.

    "No match" codes are not failures, although they carry an ``E`` suffix.
    """
    if code in NO_MATCH_CODES:
        return False
    return (
        code[-1] in "ESKD"
        or code in AUTH_FAILURE_CODES
        or code in _FAILURE_CODES_WITHOUT_ERROR_SUFFIX
    )


def is_transient_error(error: StorageProtectError) -> bool:
    """Return True if repeating the same read-only query later can succeed."""
    if isinstance(error, StorageProtectTimeoutError):
        return True
    if isinstance(error, StorageProtectCommandError):
        failures = [code for code in error.anr_codes if is_failure_code(code)]
        if failures:
            return all(code in _TRANSIENT_CODES for code in failures)
        status = error.return_code or 0
        return status in _TRANSIENT_HTTP_STATUSES or status >= 500
    # The base class itself is only used for network errors.
    return type(error) is StorageProtectError


def raise_for_failure_codes(
    messages: Iterable[AnrMessage], *, source: str, detail: str, return_code: int
) -> None:
    """Apply the first two rows of the decision table to envelope diagnostics.

    ``detail`` must already be redacted.
    """
    codes = tuple(message.code for message in messages)
    if has_auth_failure(codes):
        raise StorageProtectAuthError(
            f"{source}: authentication or TLS failure, do not retry: {detail}"
        )
    if any(is_failure_code(code) for code in codes):
        raise StorageProtectCommandError(
            f"{source}: command failed: {detail}", return_code=return_code, anr_codes=codes
        )
