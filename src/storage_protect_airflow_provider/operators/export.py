# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Streaming export operator for large IBM Storage Protect tables."""

from __future__ import annotations

import csv
import json
import os
import stat
import uuid
from collections.abc import Iterable, Sequence
from contextlib import closing
from pathlib import Path
from typing import IO, Any, Literal

from storage_protect_airflow_provider._compat import (
    BaseOperator,
    fail_without_retry_on_auth_error,
)
from storage_protect_airflow_provider.exceptions import StorageProtectConfigError
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.operators._report import sanitize_csv_cell
from storage_protect_airflow_provider.validation import resolve_expected_columns


class StorageProtectExportOperator(BaseOperator):
    """Stream the rows of a ``SELECT`` to a file on the worker with ``dsmadmc``.

    The target file is replaced atomically and only after the client exited successfully;
    after any error the previous file is still intact.

    :param query: a single-line ``SELECT`` (templated).
    :param output_path: target file on the worker (templated).
    :param transport: only ``"dsmadmc"`` is supported (templated).
    :param output_format: ``"csv"`` (RFC 4180, CRLF line ends) or ``"jsonl"``.
    :param column_names: names of the selected columns. Required for the CSV header, because
        the client prints none. With ``"jsonl"`` rows become objects instead of arrays.
    :param include_header: write a CSV header; not used for ``"jsonl"``.
    :param empty_file_behavior: what to do if the query matches no rows: ``"write_header"``
        writes only the header (an empty file if there is none), ``"empty"`` writes an empty
        file, ``"skip"`` writes nothing, leaves an existing file as it is and returns
        ``output_path=None``.
    :param expected_columns: number of selected columns; defaults to the length of
        ``column_names``.
    :param sanitize_formulas: in CSV, put an apostrophe before text that a spreadsheet would
        run as a formula (``=``, ``+``, ``-``, ``@``, tab or carriage return first). The client
        prints numbers as text, so negative numbers get one too.
    :param preserve_existing_mode: the file gets mode ``0600`` unless this is True and the
        replaced file belongs to the current user; then its owner and group read/write bits
        are kept (``& 0o660``). The group itself is not kept.
    """

    template_fields: Sequence[str] = ("query", "output_path", "transport")
    ui_color = "#0043ce"

    def __init__(
        self,
        *,
        query: str,
        output_path: str,
        storage_protect_conn_id: str = StorageProtectHook.default_conn_name,
        transport: str = "dsmadmc",
        output_format: Literal["csv", "jsonl"] = "csv",
        column_names: Sequence[str] | None = None,
        include_header: bool = True,
        empty_file_behavior: Literal["write_header", "empty", "skip"] = "write_header",
        expected_columns: int | None = None,
        sanitize_formulas: bool = True,
        preserve_existing_mode: bool = False,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.query = query
        self.output_path = output_path
        self.storage_protect_conn_id = storage_protect_conn_id
        self.transport = transport
        self.output_format = output_format
        self.column_names = column_names
        self.include_header = include_header
        self.empty_file_behavior = empty_file_behavior
        self.expected_columns = expected_columns
        self.sanitize_formulas = sanitize_formulas
        self.preserve_existing_mode = preserve_existing_mode

    def _validate(self) -> int | None:
        if self.transport != "dsmadmc":
            raise StorageProtectConfigError("The export supports only the 'dsmadmc' transport.")
        if self.output_format not in ("csv", "jsonl"):
            raise StorageProtectConfigError("output_format must be 'csv' or 'jsonl'.")
        if self.empty_file_behavior not in ("write_header", "empty", "skip"):
            raise StorageProtectConfigError(
                "empty_file_behavior must be 'write_header', 'empty' or 'skip'."
            )
        expected_columns = resolve_expected_columns(self.column_names, self.expected_columns)
        if self.output_format == "csv" and self.include_header and not self.column_names:
            raise StorageProtectConfigError(
                "The CSV header needs column_names; set them or use include_header=False."
            )
        return expected_columns

    def _write_rows(self, file: IO[str], rows: Iterable[list[Any]]) -> int:
        """Write all rows, preceded by the header if there is one; return the row count."""
        names = list(self.column_names) if self.column_names else None
        writer = csv.writer(file) if self.output_format == "csv" else None
        header = names if writer is not None and self.include_header else None

        def write_row(row: list[Any]) -> None:
            if writer is not None:
                writer.writerow(map(sanitize_csv_cell, row) if self.sanitize_formulas else row)
                return
            record = row if names is None else dict(zip(names, row, strict=True))
            file.write(json.dumps(record, ensure_ascii=False) + "\n")

        row_count = 0
        for row in rows:
            if row_count == 0 and header is not None:
                write_row(header)
            write_row(row)
            row_count += 1
        if row_count == 0 and header is not None and self.empty_file_behavior == "write_header":
            write_row(header)
        return row_count

    def _remove(self, temporary: Path) -> None:
        """Remove the temporary file without hiding the error that led here."""
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            self.log.warning("Could not remove the temporary file %s.", temporary)

    def _open_private_temp(self, temporary: Path) -> IO[str]:
        """Create the temporary export file exclusively with mode ``0600``."""
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            return os.fdopen(fd, "w", encoding="utf-8", newline="")
        except BaseException:
            os.close(fd)
            raise

    @staticmethod
    def _preservable_mode(target: Path) -> int | None:
        """Return the owner/group read/write bits of an own regular file, or None otherwise."""
        try:
            st = os.lstat(target)
        except FileNotFoundError:
            return None
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != os.geteuid()
            or st.st_gid != os.getegid()
        ):
            return None
        return st.st_mode & 0o660

    def execute(self, context: Any) -> dict[str, Any]:  # noqa: ARG002
        """Export the query and return ``output_path``, ``row_count`` and ``format``."""
        expected_columns = self._validate()
        target = Path(self.output_path)
        if target.is_dir():
            raise StorageProtectConfigError(f"output_path is a directory: {target}.")
        hook = StorageProtectHook(
            storage_protect_conn_id=self.storage_protect_conn_id,
            transport_override=self.transport,
        )
        with fail_without_retry_on_auth_error():
            rows = hook.stream_rows(self.query.strip(), expected_columns=expected_columns)

        target.parent.mkdir(parents=True, exist_ok=True)
        # Same directory, because os.replace is atomic only within one file system.
        temporary = target.with_name(f"{target.name}.tmp.{uuid.uuid4().hex}")
        output_path: str | None = str(target)
        created = False
        try:
            with fail_without_retry_on_auth_error(), closing(rows):
                raw_file = self._open_private_temp(temporary)
                created = True
                with raw_file as file:
                    row_count = self._write_rows(file, rows)
                    file.flush()
                    if self.preserve_existing_mode and hasattr(os, "geteuid"):
                        existing_mode = self._preservable_mode(target)
                        if existing_mode is not None:
                            os.fchmod(file.fileno(), existing_mode)
                    os.fsync(file.fileno())
            if row_count == 0 and self.empty_file_behavior == "skip":
                output_path = None
                self._remove(temporary)
            else:
                os.replace(temporary, target)
        except BaseException:
            if created:
                self._remove(temporary)
            raise

        self.log.info("Exported %d rows to %s.", row_count, output_path)
        return {"output_path": output_path, "row_count": row_count, "format": self.output_format}
