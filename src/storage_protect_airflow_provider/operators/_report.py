# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Private, atomic JSONL and CSV reports shared by audit operators."""

from __future__ import annotations

import contextlib
import csv
import json
import os
import uuid
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any, Literal

from storage_protect_airflow_provider.exceptions import StorageProtectConfigError


def validate_report_format(output_format: str) -> None:
    if output_format not in ("jsonl", "csv"):
        raise StorageProtectConfigError("output_format must be 'jsonl' or 'csv'.")


def write_report_atomic(
    path_str: str,
    output_format: Literal["jsonl", "csv"],
    report_rows: Iterable[dict[str, Any]],
    columns: Sequence[str],
) -> None:
    target = Path(path_str)
    if target.is_dir():
        raise StorageProtectConfigError(f"output_path is a directory: {target}.")
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(f"{target.name}.tmp.{uuid.uuid4().hex}")
    created = False
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        created = True
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            raw_file = os.fdopen(fd, "w", encoding="utf-8", newline="")
        except BaseException:
            os.close(fd)
            raise
        with raw_file as file:
            if output_format == "jsonl":
                for row in report_rows:
                    file.write(json.dumps(row, ensure_ascii=False) + "\n")
            else:
                writer = csv.DictWriter(file, fieldnames=list(columns))
                writer.writeheader()
                writer.writerows(report_rows)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, target)
    except BaseException:
        if created:
            with contextlib.suppress(OSError):
                temporary.unlink(missing_ok=True)
        raise
