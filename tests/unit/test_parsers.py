# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import pytest

from storage_protect_airflow_provider.parsers.anr import (
    extract_anr_messages,
    extract_process_id,
    has_auth_failure,
    is_failure_code,
    is_no_match_codes,
    parse_process_completion,
)
from storage_protect_airflow_provider.parsers.output import redact_secrets


def test_extract_anr_messages_and_process_id() -> None:
    sample = (
        "ANR0984I Process 42 started for BACKUP DB in the background.\n"
        "ANR2034E SELECT: No match found using this criteria.\n"
        "ANR1234W Sample warning message.\n"
    )
    messages = extract_anr_messages(sample)
    assert [(m.code, m.severity) for m in messages] == [
        ("ANR0984I", "info"),
        ("ANR2034E", "error"),
        ("ANR1234W", "warning"),
    ]
    assert extract_process_id(sample) == 42


def test_extract_process_id_returns_none_when_missing() -> None:
    assert extract_process_id("ANR2000E Command failed.") is None


def test_redact_secrets_masks_credentials() -> None:
    raw = (
        "register node APP01 passw=SuperSecret123 "
        "-pa=AnotherSecret Authorization: Bearer tok_abc123"
    )
    masked = redact_secrets(raw)
    assert "SuperSecret123" not in masked
    assert "AnotherSecret" not in masked
    assert "tok_abc123" not in masked
    assert masked.count("***REDACTED***") == 3


def test_anr_no_match_and_auth_classification() -> None:
    assert is_no_match_codes(["ANR2034E"]) is True
    assert is_no_match_codes(["ANR0944E"]) is True
    assert is_no_match_codes(["ANR2034E", "ANR2000E"]) is False
    assert has_auth_failure(["ANS8023E", "ANS1592E"]) is True
    assert has_auth_failure(["ANS8023E"]) is False


def test_extract_all_codes_of_one_line() -> None:
    line = r'{"m":"ANR2034E none.\nANR9999D trace ANS1592E tls","x":"XANR2000E ANR2000EX"}'
    messages = extract_anr_messages(line)
    assert [(m.code, m.severity) for m in messages] == [
        ("ANR2034E", "error"),
        ("ANR9999D", "debug"),
        ("ANS1592E", "error"),
    ]
    assert messages[1].text == "trace"


def test_process_id_with_thousands_separator() -> None:
    assert extract_process_id("ANR0984I Process 1,234 for BACKUP DB started.") == 1234


def test_failure_codes() -> None:
    for code in ("ANR2000E", "ANR9999D", "ANR0480W", "ANS1051I"):
        assert is_failure_code(code)
    for code in ("ANR2034E", "ANR1234W", "ANR0984I"):
        assert not is_failure_code(code)


def test_process_completion() -> None:
    done = parse_process_completion(
        "ANR0985I Process 28 for BACKUP DB running in the BACKGROUND completed with "
        "completion state SUCCESS at 10:00:00."
    )
    assert done is not None
    assert (done.process_id, done.process_name, done.state) == (28, "BACKUP DB", "SUCCESS")

    totals = parse_process_completion(
        "ANR0986I Process 1,028 for MIGRATION running in the BACKGROUND processed 10 items "
        "for a total of 1,024 bytes with a completion state of FAILURE at 10:00:00."
    )
    assert totals is not None
    assert (totals.code, totals.process_id, totals.state) == ("ANR0986I", 1028, "FAILURE")

    damaged = parse_process_completion(
        "ANR0985I Process 28 for X running in the BACKGROUND completion state SUCCESS2 at x."
    )
    assert damaged is not None
    assert damaged.state is None

    assert parse_process_completion("ANR2017I issued command: ANR0985I Process 28") is None


@pytest.mark.parametrize(
    "text",
    [
        "pa=Secret1",
        "-pa='Secret1 with space'",
        'passw="Secret1 with space"',
        'password = "Secret1',
        "{'Authorization': 'Basic Secret1='}",
        "authorization: bearer Secret1",
        '{"password": "Secret1", "user": "x"}',
    ],
)
def test_redaction_variants(text: str) -> None:
    masked = redact_secrets(text)
    assert "Secret1" not in masked
    assert "with space" not in masked


def test_redaction_keeps_unrelated_text() -> None:
    assert redact_secrets("select spa=1 from t") == "select spa=1 from t"
