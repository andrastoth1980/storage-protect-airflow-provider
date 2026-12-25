# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Interpret ``dsmadmc -tab -dataonly=yes`` output (decision table T1, data rule T2)."""

from __future__ import annotations

import re
from typing import Any

from storage_protect_airflow_provider.exceptions import (
    StorageProtectCommandError,
    StorageProtectProtocolError,
)
from storage_protect_airflow_provider.parsers.anr import (
    NO_MATCH_CODES,
    AnrMessage,
    extract_anr_messages,
    extract_process_id,
    raise_for_failure_codes,
)
from storage_protect_airflow_provider.parsers.redact import redacted_excerpt
from storage_protect_airflow_provider.result import CommandResult, strip_cell

_SOURCE = "dsmadmc"

# Lines printed by the client itself. They are only removed at the two edges of the output.
_FRAME_LINE_RE = re.compile(
    r"IBM (?:Storage Protect|Spectrum Protect|Tivoli Storage Manager)"
    r"|Command Line Administrative Interface - Version .*"
    r"|\(c\) Copyright .*"
    r"|Session established with server .*"
    r"|\s+Server Version \d.*"
    r"|\s+Server date/time: .*"
    r"|ANS8000I Server command: .*"
    r"|ANS8001I Return code -?\d+\."
    r"|ANS8002I Highest return code was -?\d+\."
)
_LEADING_CODE_RE = re.compile(r"\s*(?:ANR|ANS|ANE)\d{4}[IWEKSD]\b")
# The client echoes the command, whose SQL literals may contain message codes.
_COMMAND_ECHO_RE = re.compile(r"\s*ANS8000I Server command:")
_SELECT_RE = re.compile(r"\s*select\b", re.IGNORECASE)


def _split_lines(text: str) -> list[str]:
    """Split on line feeds only; ``str.splitlines`` would also split inside values."""
    lines = [line.removesuffix("\r") for line in text.split("\n")]
    return lines[:-1] if lines[-1] == "" else lines


def is_frame_line(line: str) -> bool:
    """Return True for lines printed by the client itself."""
    if "\t" in line:
        return False
    return line == "" or _FRAME_LINE_RE.fullmatch(line) is not None


def is_message_line(line: str) -> bool:
    """Return True for a line that starts with a message code (data only if RC is 0)."""
    return _LEADING_CODE_RE.match(line) is not None


def _strip_frame(lines: list[str], *, leading: bool) -> list[str]:
    start, end = 0, len(lines)
    while leading and start < end and is_frame_line(lines[start]):
        start += 1
    while end > start and is_frame_line(lines[end - 1]):
        end -= 1
    return lines[start:end]


def _has_one_column(lines: list[str], expected_columns: int | None) -> bool:
    if expected_columns is not None:
        return expected_columns == 1
    return not any("\t" in line for line in lines)


def ambiguous_edge_error() -> StorageProtectProtocolError:
    """Build the error for a one-column result that starts or ends with a frame-like line."""
    return StorageProtectProtocolError(
        f"{_SOURCE}: the one-column result starts or ends with an empty line or a line that looks "
        "like client output. It may be a value (an empty line is a NULL), so rows could be lost. "
        "Select a second column, e.g. the primary key."
    )


def _split_failed_output(stdout: str) -> tuple[list[AnrMessage], bool]:
    """Return the diagnostics of a failed command and whether data rows were printed.

    A line without a code is a wrapped continuation only while the message before it has
    no closing period; otherwise it counts as data, so the output is not "empty".
    """
    diagnostics: list[AnrMessage] = []
    has_data = False
    message_is_open = False
    for line in _split_lines(stdout):
        if _COMMAND_ECHO_RE.match(line):
            message_is_open = False
            continue
        if is_message_line(line):
            diagnostics.extend(extract_anr_messages(line))
        elif not message_is_open and not is_frame_line(line):
            has_data = True
        has_data = has_data or "\t" in line
        if line.strip():
            message_is_open = (
                message_is_open or is_message_line(line)
            ) and not line.rstrip().endswith(".")
    return diagnostics, has_data


def is_select(command: str) -> bool:
    """Return True for ``SELECT`` statements, whose output has a column structure."""
    return _SELECT_RE.match(command) is not None


def parse_row(line: str, index: int, expected_columns: int | None) -> list[Any]:
    """Split one ``-tab`` line and check its width."""
    row = [strip_cell(cell) for cell in line.split("\t")]
    if expected_columns is not None and len(row) != expected_columns:
        raise StorageProtectProtocolError(
            f"{_SOURCE}: row {index} has {len(row)} columns, expected {expected_columns} "
            "(a value may contain a tab or a line break)."
        )
    return row


def _parse_rows(lines: list[str], expected_columns: int | None) -> list[list[Any]]:
    rows: list[list[Any]] = []
    for index, line in enumerate(lines):
        rows.append(parse_row(line, index, expected_columns))
        expected_columns = len(rows[0])
    return rows


def parse_cli_output(
    stdout: str,
    stderr: str,
    return_code: int,
    *,
    command: str,
    expected_columns: int | None = None,
    is_continuation: bool = False,
) -> CommandResult:
    """Turn the output of a finished ``dsmadmc`` process into a ``CommandResult``.

    Pass ``expected_columns`` whenever the query is known: without it only the
    consistency of the rows can be checked. ``QUERY`` output is not split into columns;
    every line becomes a single-cell row. ``is_continuation`` means that ``stdout`` is only
    the end of the output, so its first lines cannot be a client banner.
    """
    diagnostics = [
        message
        for line in _split_lines(stderr)
        if not _COMMAND_ECHO_RE.match(line)
        for message in extract_anr_messages(line)
    ]
    has_data = False
    if return_code != 0:
        stdout_diagnostics, has_data = _split_failed_output(stdout)
        diagnostics = stdout_diagnostics + diagnostics

    detail = redacted_excerpt("; ".join(f"{m.code} {m.text}" for m in diagnostics))
    raise_for_failure_codes(
        diagnostics,
        source=f"{_SOURCE} (RC={return_code})",
        detail=detail,
        return_code=return_code,
    )

    lines: list[str] = []
    edge_was_removed = False
    if return_code == 0:
        all_lines = _split_lines(stdout)
        lines = _strip_frame(all_lines, leading=not is_continuation)
        edge_was_removed = len(lines) != len(all_lines)
    process_id = extract_process_id("\n".join(f"{m.code} {m.text}" for m in diagnostics))
    no_match = any(m.code in NO_MATCH_CODES for m in diagnostics)

    # A negative exit code means that a signal killed the client.
    if no_match and not has_data and not lines and return_code >= 0:
        return CommandResult(
            columns=(),
            rows=[],
            diagnostics=tuple(diagnostics),
            return_code=return_code,
            process_id=process_id,
        )
    if return_code != 0:
        raise StorageProtectCommandError(
            f"{_SOURCE}: exit code {return_code}: "
            f"{detail or redacted_excerpt(stderr) or 'no diagnostic message'}",
            return_code=return_code,
            anr_codes=tuple(m.code for m in diagnostics),
        )
    # With two or more columns every row contains a tab, so nothing can be confused.
    if edge_was_removed and is_select(command) and _has_one_column(lines, expected_columns):
        raise ambiguous_edge_error()
    if not lines and not is_continuation:
        raise StorageProtectProtocolError(
            f"{_SOURCE}: exit code 0 without any output; cannot tell whether it is empty."
        )

    if is_select(command):
        rows = _parse_rows(lines, expected_columns)
    else:
        rows = [[strip_cell(line)] for line in lines]
    return CommandResult(
        columns=(),
        rows=rows,
        diagnostics=tuple(diagnostics),
        return_code=return_code,
        process_id=process_id,
    )
