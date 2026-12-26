# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Secret redaction for loggable text."""

from __future__ import annotations

import re
from collections.abc import Iterable

# Quoted parts may contain spaces or escaped quotes; an unterminated quote masks to end of text.
# Unquoted values stop before whitespace, quotes, commas or semicolons.
_VALUE = r"(?:\"(?:\\.|[^\"\\])*\"?|'(?:\\.|[^'\\])*'?|[^\s\"',;])+"

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Allows ``password=``, ``db_password=``, ``admin_password=``, while ignoring ``bypassword=``.
    re.compile(rf"(?i)((?<![A-Za-z0-9])passw(?:ord)?[\"']?\s*[:=]\s*)({_VALUE})"),
    # Abbreviated dsmadmc flags: -pa=, -pas=, -pass=, -passw=, -passwo=, -passwor=, -password=.
    re.compile(rf"(?i)((?<![A-Za-z0-9_])-pa(?:s(?:s(?:w(?:o(?:r(?:d)?)?)?)?)?)?\s*=\s*)({_VALUE})"),
    # Standalone ``pa=`` key-value occurrences (does not match ``spa=``).
    re.compile(rf"(?i)((?<![A-Za-z0-9_-])pa\s*=\s*)({_VALUE})"),
    re.compile(
        r"(?i)((?<![A-Za-z0-9_])authorization[\"']?\s*[:=]\s*[\"']?(?:basic|bearer)\s+)([^\s,;\"']+)"
    ),
)


# Also covers the C1 range and the Unicode line separators.
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")


def _collect_spans(text: str, known_secrets: Iterable[str]) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for pattern in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            start, end = match.span(2)
            if start < end:
                spans.append((start, end))
    for secret in known_secrets:
        if not secret:
            continue
        pos = text.find(secret)
        while pos != -1:
            spans.append((pos, pos + len(secret)))
            pos = text.find(secret, pos + 1)
    if not spans:
        return []
    spans.sort()
    merged: list[tuple[int, int]] = [spans[0]]
    for start, end in spans[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    return merged


def redact_secrets(text: str, *, known_secrets: Iterable[str] = ()) -> str:
    """Redact passwords, known secret literals and authorization tokens from loggable text.

    All regex matches and literal secret occurrences are located against the original text,
    merged, and replaced in a single pass so overlapping or prefix secrets cannot leak parts
    of a longer value or corrupt surrounding keys.
    """
    spans = _collect_spans(text, known_secrets)
    if not spans:
        return text
    out: list[str] = []
    cursor = 0
    for start, end in spans:
        out.append(text[cursor:start])
        out.append("***REDACTED***")
        cursor = end
    out.append(text[cursor:])
    return "".join(out)


def redacted_excerpt(text: str, limit: int = 500, *, known_secrets: Iterable[str] = ()) -> str:
    """Return a redacted, single-line, length-limited excerpt for error messages.

    Control characters become spaces, so a server response cannot forge log lines or send
    terminal escape sequences. Redaction always runs before truncation.
    """
    sanitized = _CONTROL_CHARS_RE.sub(
        " ", redact_secrets(text, known_secrets=known_secrets)
    ).strip()
    return sanitized if len(sanitized) <= limit else f"{sanitized[:limit]}..."
