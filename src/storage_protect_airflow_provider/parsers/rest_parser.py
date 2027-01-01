# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Interpret Operations Center REST responses (decision table T1).

Response shapes are validated against Operations Center 8.1.27 and 8.2.3; anything
unrecognized is reported as an error, never as an empty result.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from storage_protect_airflow_provider.exceptions import (
    StorageProtectAuthError,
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
from storage_protect_airflow_provider.result import (
    CommandResult,
    find_duplicate_column,
    strip_cell,
)

_SOURCE = "Operations Center REST API"

# Lowercase on purpose: SQL columns (e.g. ACTLOG "MESSAGE") arrive in uppercase.
_ENVELOPE_KEYS = frozenset(
    {"message", "messages", "msg", "error", "errors", "detail", "details", "status", "code"}
)
_ERROR_KEYS = frozenset({"error", "errors"})
# The only statuses at which a "no match" message may mean an empty result.
_NO_MATCH_STATUSES = frozenset({200, 500})
_LEADING_CODE_RE = re.compile(r"\s*(?:ANR|ANS|ANE)\d{4}[IWEKSD]\b")
_EXCERPT_INPUT_CHARS = 16 * 1024


def _excerpt(text: str) -> str:
    """Cut the text before the redaction, whose patterns are slow on a large error response."""
    return redacted_excerpt(text[:_EXCERPT_INPUT_CHARS])


@dataclass
class _Envelope:
    """Everything found in a JSON payload, with data rows kept apart from messages."""

    tables: list[dict[str, Any]] = field(default_factory=list)
    messages: list[str] = field(default_factory=list)
    # Text at unrecognized places: may prove a failure, but never an empty result.
    unknown: list[str] = field(default_factory=list)
    has_unknown_object: bool = False
    has_error_field: bool = False


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build a JSON object; ``json`` would silently keep only the last duplicate."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise StorageProtectProtocolError(f"{_SOURCE}: duplicate key in a JSON object.")
    return result


def _is_table(node: dict[str, Any]) -> bool:
    for key in ("items", "rows"):
        rows = node.get(key)
        if isinstance(rows, list) and all(isinstance(row, dict | list) for row in rows):
            return True
    return False


def _strings(node: Any) -> Iterator[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for value in node.values():
            yield from _strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from _strings(value)


def _has_error_field(node: Any) -> bool:
    """Return True for a non-empty ``error``/``errors`` field at any depth."""
    if isinstance(node, dict):
        return any(
            (key in _ERROR_KEYS and bool(value)) or _has_error_field(value)
            for key, value in node.items()
        )
    return isinstance(node, list) and any(map(_has_error_field, node))


def _scan(node: Any, found: _Envelope) -> None:
    if isinstance(node, str):
        if _LEADING_CODE_RE.match(node):
            found.messages.append(node)
        else:
            found.unknown.append(node)
            found.has_unknown_object = True
    elif isinstance(node, list):
        for value in node:
            _scan(value, found)
    elif isinstance(node, dict):
        is_table = _is_table(node)
        if is_table:
            found.tables.append(node)
        for key, value in node.items():
            if key in ("hdr", "items", "rows"):
                # Codes in here may be data, even if the table is malformed.
                found.has_unknown_object = found.has_unknown_object or not is_table
                continue
            # Only outside of tables; a column may be called "error".
            found.has_error_field = found.has_error_field or _has_error_field({key: value})
            if key in _ENVELOPE_KEYS:
                found.messages.extend(_strings(value))
            else:
                found.unknown.extend(_strings(value))
                found.has_unknown_object = found.has_unknown_object or not is_table
    elif node is not None:
        found.has_unknown_object = True


def _unwrap_cell(value: Any) -> Any:
    """Reduce a composite REST cell to a plain value.

    Timestamps (``{"secs", "tzo"}``) stay as they are; ``time_window`` decodes them.
    """
    if isinstance(value, list):
        return [_unwrap_cell(part) for part in value]
    if not isinstance(value, dict):
        return strip_cell(value)
    if "val" in value:
        return _unwrap_cell(value["val"])
    if "def" in value:
        return _unwrap_cell(value["def"])
    if value.get("type") in (1, "1") and "date" in value:
        return _unwrap_cell(value["date"])
    if value.get("type") in (2, "2") and "time" in value:
        return _unwrap_cell(value["time"])
    if "secs" in value:
        return value
    raise StorageProtectProtocolError(
        f"{_SOURCE}: unknown cell structure with keys {sorted(map(str, value))}."
    )


def _parse_header(header: Any) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return column names and column IDs (empty for plain string headers)."""
    if not isinstance(header, list) or not header:
        raise StorageProtectProtocolError(f"{_SOURCE}: missing or empty table header.")
    if all(isinstance(column, str) for column in header):
        return tuple(column.strip() for column in header), ()
    names: list[str] = []
    ids: list[str] = []
    for column in header:
        if not isinstance(column, dict) or not ("id" in column or "def" in column):
            raise StorageProtectProtocolError(f"{_SOURCE}: unknown table header format.")
        names.append(str(column.get("def", column.get("id"))).strip())
        if "id" in column:
            ids.append(str(column["id"]))
    if ids and (len(ids) != len(names) or len(set(ids)) != len(ids)):
        raise StorageProtectProtocolError(f"{_SOURCE}: missing or duplicate column IDs.")
    return tuple(names), tuple(ids)


def _parse_table(table: dict[str, Any]) -> tuple[tuple[str, ...], list[list[Any]]]:
    if "items" in table and "rows" in table:
        raise StorageProtectProtocolError(f"{_SOURCE}: table has both 'items' and 'rows'.")
    raw_rows: list[Any] = table["items"] if "items" in table else table["rows"]

    names: tuple[str, ...]
    ids: tuple[str, ...]
    if "hdr" in table:
        names, ids = _parse_header(table["hdr"])
    elif raw_rows and isinstance(raw_rows[0], dict) and raw_rows[0]:
        names, ids = tuple(raw_rows[0]), ()
    else:
        raise StorageProtectProtocolError(f"{_SOURCE}: table without header.")

    # QUERY headers have unique IDs, so repeated titles lose nothing there.
    if not ids and find_duplicate_column(names) is not None:
        raise StorageProtectProtocolError(
            f"{_SOURCE}: duplicate column name; use column aliases in the query."
        )

    rows: list[list[Any]] = []
    for index, raw_row in enumerate(raw_rows):
        if isinstance(raw_row, list):
            if len(raw_row) != len(names):
                raise StorageProtectProtocolError(
                    f"{_SOURCE}: row {index} has {len(raw_row)} cells, expected {len(names)}."
                )
            rows.append([_unwrap_cell(value) for value in raw_row])
            continue
        row = {str(key).strip(): value for key, value in raw_row.items()}
        # Rows are keyed by column ID (QUERY) or by column name (SELECT).
        keys = next((k for k in (ids, names) if k and set(k) == set(row)), None)
        if keys is None or len(row) != len(raw_row):
            raise StorageProtectProtocolError(
                f"{_SOURCE}: the keys of row {index} do not match the table header."
            )
        if find_duplicate_column(keys) is not None:
            raise StorageProtectProtocolError(
                f"{_SOURCE}: duplicate column name; use column aliases in the query."
            )
        rows.append([_unwrap_cell(row[key]) for key in keys])
    return names, rows


def _merge_tables(tables: list[dict[str, Any]]) -> tuple[tuple[str, ...], list[list[Any]]]:
    columns, rows = _parse_table(tables[0])
    for table in tables[1:]:
        other_columns, other_rows = _parse_table(table)
        if other_columns != columns:
            raise StorageProtectProtocolError(
                f"{_SOURCE}: response contains several tables with different headers."
            )
        rows.extend(other_rows)
    return columns, rows


def _is_recognized_empty(payload: Any) -> bool:
    """Return True for ``[[]]`` (at least one level of nesting, no content)."""
    return (
        isinstance(payload, list)
        and bool(payload)
        and all(part == [] or _is_recognized_empty(part) for part in payload)
    )


def _messages_from_text(body: str) -> tuple[list[AnrMessage], bool]:
    """Return codes of a non-JSON body and whether they may prove an empty result."""
    text = body.strip()
    if text.startswith(("[", "{")):
        # Truncated JSON: codes in it may belong to data rows.
        return [], False
    return extract_anr_messages(text), _LEADING_CODE_RE.match(text) is not None


def raise_for_http_status(status_code: int) -> None:
    """Raise for any status that is not a success, without interpreting the body."""
    if status_code == 401:
        # Operations Center 8.1.27 also answers 401 if its connection to the server fails.
        raise StorageProtectAuthError(
            f"{_SOURCE}: HTTP 401: wrong credentials, or Operations Center cannot reach the "
            "Storage Protect server. Not retried, because repeated failures can lock the "
            "administrator."
        )
    if status_code >= 400:
        raise StorageProtectCommandError(f"{_SOURCE}: HTTP {status_code}.", return_code=status_code)
    if not 200 <= status_code < 300:
        raise StorageProtectProtocolError(f"{_SOURCE}: unexpected HTTP {status_code}.")


def parse_rest_response(status_code: int, body: str) -> CommandResult:
    """Turn an HTTP response into a ``CommandResult`` or a ``StorageProtect*`` error."""
    body = body.lstrip("\ufeff")
    if status_code == 401:
        raise_for_http_status(status_code)

    found = _Envelope()
    payload: Any = None
    try:
        # Operations Center emits literal unescaped tabs (0x09) inside JSON string values.
        payload = json.loads(body, strict=False, object_pairs_hook=_reject_duplicate_keys)
        is_json = True
        _scan(payload, found)
    except (ValueError, RecursionError):
        is_json = False

    if is_json:
        messages = [m for text in found.messages for m in extract_anr_messages(text)]
        unknown = [m for text in found.unknown for m in extract_anr_messages(text)]
        may_be_empty = not found.has_unknown_object
    else:
        messages, may_be_empty = _messages_from_text(body)
        unknown = []

    diagnostics = tuple(messages + unknown)
    detail = _excerpt("; ".join(f"{m.code} {m.text}" for m in diagnostics))
    raise_for_failure_codes(
        diagnostics,
        source=f"{_SOURCE} (HTTP {status_code})",
        detail=detail,
        return_code=status_code,
    )

    is_success = 200 <= status_code < 300
    return_code = 0 if is_success else status_code
    process_id = extract_process_id("\n".join(f"{m.code} {m.text}" for m in diagnostics))
    has_rows = any(table.get("items") or table.get("rows") for table in found.tables)

    if (
        status_code in _NO_MATCH_STATUSES
        and any(m.code in NO_MATCH_CODES for m in messages)
        and may_be_empty
        and not has_rows
        and not found.has_error_field
    ):
        return CommandResult(
            columns=(),
            rows=[],
            diagnostics=diagnostics,
            return_code=return_code,
            process_id=process_id,
        )

    if status_code >= 400:
        # Show the whole body only if it cannot hold data rows.
        if found.tables or (detail and found.has_unknown_object):
            excerpt = detail
        else:
            excerpt = _excerpt(body)
        if status_code == 500 and not body.strip():
            excerpt = (
                "empty response. Possible causes: invalid SQL, missing privilege or a server "
                "error. Run the command with dsmadmc to see the reason."
            )
        raise StorageProtectCommandError(
            f"{_SOURCE}: HTTP {status_code}: {excerpt}",
            return_code=status_code,
            anr_codes=tuple(m.code for m in diagnostics),
        )

    if found.has_error_field:
        reason = detail or _excerpt("; ".join(found.messages + found.unknown))
        raise StorageProtectCommandError(
            f"{_SOURCE}: HTTP {status_code} with an error field: {reason}",
            return_code=status_code,
            anr_codes=tuple(m.code for m in diagnostics),
        )

    if is_success and is_json:
        columns: tuple[str, ...] = ()
        rows: list[list[Any]] = []
        if found.tables and not found.has_unknown_object:
            columns, rows = _merge_tables(found.tables)
        elif not _is_recognized_empty(payload):
            raise StorageProtectProtocolError(f"{_SOURCE}: unrecognized JSON structure.")
        return CommandResult(
            columns=columns,
            rows=rows,
            diagnostics=diagnostics,
            return_code=return_code,
            process_id=process_id,
        )

    raise StorageProtectProtocolError(
        f"{_SOURCE}: HTTP {status_code} response is not a JSON table "
        "(login page, proxy or truncated response?)."
    )
