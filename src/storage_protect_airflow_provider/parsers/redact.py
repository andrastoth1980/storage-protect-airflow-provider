# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Secret redaction for loggable text."""

from __future__ import annotations

import re

# Quoted parts may contain spaces; an unterminated quote is masked to the end of the text.
_VALUE = r"(?:\"[^\"]*\"?|'[^']*'?|[^\s\"'])+"

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(rf"(?i)(passw(?:ord)?[\"']?\s*[:=]\s*)({_VALUE})"),
    re.compile(rf"(?i)((?<![A-Za-z0-9_])-?pa(?:ssword)?\s*=\s*)({_VALUE})"),
    re.compile(r"(?i)(authorization[\"']?\s*[:=]\s*[\"']?(?:basic|bearer)\s+)([^\s,;\"']+)"),
)


# Also covers the C1 range and the Unicode line separators.
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")


def redact_secrets(text: str) -> str:
    """Redact passwords and authorization tokens from loggable text."""
    sanitized = text
    for pattern in _SECRET_PATTERNS:
        sanitized = pattern.sub(r"\1***REDACTED***", sanitized)
    return sanitized


def redacted_excerpt(text: str, limit: int = 500) -> str:
    """Return a redacted, single-line, length-limited excerpt for error messages.

    Control characters become spaces, so a server response cannot forge log lines or send
    terminal escape sequences.
    """
    sanitized = _CONTROL_CHARS_RE.sub(" ", redact_secrets(text)).strip()
    return sanitized if len(sanitized) <= limit else f"{sanitized[:limit]}..."
