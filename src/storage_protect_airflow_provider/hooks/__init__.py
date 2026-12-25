# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook

__all__ = ["StorageProtectHook"]


def __getattr__(name: str) -> Any:
    if name == "StorageProtectHook":
        from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook

        return StorageProtectHook
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
