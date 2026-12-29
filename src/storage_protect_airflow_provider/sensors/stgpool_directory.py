# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Storage pool directory sensor."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from storage_protect_airflow_provider.checks import StgpoolDirectoryCheck
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.sensors._base import StorageProtectBaseSensor


class StorageProtectStgpoolDirectorySensor(StorageProtectBaseSensor):
    """Wait until every directory of a directory-container pool has enough free space.

    The pool itself can look healthy while one of its directories is read-only, unavailable
    or full. An unusable directory fails the task without retries. ``ACCESS`` is a setting of
    the server: a file system that became read-only in the operating system still shows
    ``READWRITE``.

    :param stgpool_name: storage pool (templated); all directories of the server if omitted.
    :param max_pct_utilized: highest accepted utilization of the space behind a directory.
    :param min_free_mb: lowest accepted free space of a directory.
    :param require_readwrite: set to False to accept ``READONLY`` directories. At least one
        directory of each pool must still be writable.
    """

    template_fields: Sequence[str] = (
        "stgpool_name",
        "transport",
    )

    def __init__(
        self,
        *,
        stgpool_name: str | None = None,
        max_pct_utilized: float = 85.0,
        min_free_mb: float | None = None,
        require_readwrite: bool = True,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.stgpool_name = stgpool_name
        self.max_pct_utilized = max_pct_utilized
        self.min_free_mb = min_free_mb
        self.require_readwrite = require_readwrite

    def _build_check(self, hook: StorageProtectHook, context: Any) -> StgpoolDirectoryCheck:
        return StgpoolDirectoryCheck(
            stgpool_name=self.stgpool_name,
            max_pct_utilized=self.max_pct_utilized,
            min_free_mb=self.min_free_mb,
            require_readwrite=self.require_readwrite,
        )
