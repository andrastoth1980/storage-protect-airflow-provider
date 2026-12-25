# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import pytest

from storage_protect_airflow_provider.exceptions import (
    StorageProtectConfigError,
    StorageProtectProtocolError,
)
from storage_protect_airflow_provider.result import CommandResult, strip_cell


def test_is_empty_is_computed_and_cannot_be_set() -> None:
    assert CommandResult(columns=(), rows=[]).is_empty
    assert not CommandResult(columns=(), rows=[["x"]]).is_empty
    with pytest.raises(TypeError):
        CommandResult(columns=(), rows=[], is_empty=False)  # type: ignore[call-arg]


def test_as_dicts_uses_header_or_given_names() -> None:
    assert CommandResult(("A", "B"), [[1, 2]]).as_dicts() == [{"A": 1, "B": 2}]
    assert CommandResult((), [[1, 2]]).as_dicts(["X", "Y"]) == [{"X": 1, "Y": 2}]


@pytest.mark.parametrize("names", [None, [], "AB"])
def test_as_dicts_requires_usable_names(names: list[str] | str | None) -> None:
    with pytest.raises(StorageProtectConfigError):
        CommandResult((), [[1, 2]]).as_dicts(names)


@pytest.mark.parametrize(
    ("columns", "rows"),
    [(("NAME", "name"), []), (("A", "B"), [[1]]), (("A",), [[1], [1, 2]])],
)
def test_as_dicts_rejects_duplicates_and_width_mismatch(
    columns: tuple[str, ...], rows: list[list[object]]
) -> None:
    with pytest.raises(StorageProtectProtocolError):
        CommandResult(columns, rows).as_dicts()


def test_strip_cell_only_removes_trailing_spaces() -> None:
    assert [strip_cell(v) for v in (" a  ", "a\t", "   ", 4, None)] == [" a", "a\t", "", 4, None]
