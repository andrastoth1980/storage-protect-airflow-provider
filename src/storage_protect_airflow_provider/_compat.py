# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Compatibility imports for Apache Airflow 2.11+ and 3.x.

Supports ``apache-airflow-providers-common-compat>=1.7.0`` so the provider installs cleanly
with unmodified official Airflow constraints files across Airflow 2.11 through 3.4+:

* On ``common-compat >= 1.23.0`` the upstream ``sdk`` and ``connection`` helpers are used.
* On ``1.8.0 <= common-compat < 1.23.0`` upstream ``sdk`` is used, while async connection
  helpers fall back to ``asyncio.to_thread`` so the triggerer event loop is never blocked.
* On ``1.7.x`` (before ``common.compat.sdk`` existed) explicit Airflow 3 / Airflow 2.11
  imports are used instead of a broad ``except ImportError``.
"""

from __future__ import annotations

import asyncio
import importlib.metadata
import importlib.util
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from airflow.triggers.base import BaseTrigger, TriggerEvent

from storage_protect_airflow_provider.exceptions import (
    StorageProtectAuthError,
    StorageProtectUncertainStateError,
)


def _parse_version_key(version_str: str) -> tuple[int, int, int, int]:
    """Return ``(major, minor, patch, is_final)`` so pre-releases sort below finals."""
    raw = version_str.strip()
    parts: list[int] = []
    is_final = 1
    for piece in raw.split("."):
        digits = ""
        rest = ""
        for idx, ch in enumerate(piece):
            if ch.isdigit():
                digits += ch
            else:
                rest = piece[idx:]
                break
        if digits:
            parts.append(int(digits))
        if rest and not rest.lower().startswith(("post", "+")):
            is_final = 0
        if len(parts) == 3:
            break
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2], is_final)


def _parse_version_tuple(version_str: str) -> tuple[int, int, int]:
    major, minor, patch, _ = _parse_version_key(version_str)
    return (major, minor, patch)


def _is_version_at_least(version_str: str, minimum: str) -> bool:
    return _parse_version_key(version_str) >= _parse_version_key(minimum)


def _common_compat_at_least(minimum: str) -> bool:
    try:
        raw = importlib.metadata.version("apache-airflow-providers-common-compat")
    except importlib.metadata.PackageNotFoundError:
        return False
    return _is_version_at_least(raw, minimum)


_HAS_COMMON_COMPAT_SDK = importlib.util.find_spec("airflow.providers.common.compat.sdk") is not None
_HAS_UPSTREAM_ASYNC_CONN = (
    _common_compat_at_least("1.23.0")
    and importlib.util.find_spec("airflow.providers.common.compat.connection") is not None
)

if _HAS_COMMON_COMPAT_SDK:
    from airflow.providers.common.compat.sdk import (
        DAG,
        AirflowFailException,
        AirflowSensorTimeout,
        AirflowSkipException,
        BaseHook,
        BaseOperator,
        BaseSensorOperator,
        Connection,
        PokeReturnValue,
        TaskDeferred,
        conf,
        task,
    )
elif importlib.util.find_spec("airflow.sdk") is not None:
    import airflow.sdk as _airflow_sdk
    from airflow.configuration import conf
    from airflow.exceptions import (
        AirflowFailException,
        AirflowSensorTimeout,
        AirflowSkipException,
        TaskDeferred,
    )
    from airflow.sdk import (
        DAG,
        BaseOperator,
        BaseSensorOperator,
        PokeReturnValue,
        task,
    )

    if hasattr(_airflow_sdk, "BaseHook"):
        BaseHook = _airflow_sdk.BaseHook
    else:
        from airflow.hooks.base import BaseHook
    if hasattr(_airflow_sdk, "Connection"):
        Connection = _airflow_sdk.Connection
    else:
        from airflow.models.connection import Connection
else:
    from airflow.configuration import conf
    from airflow.decorators import task
    from airflow.exceptions import (
        AirflowFailException,
        AirflowSensorTimeout,
        AirflowSkipException,
        TaskDeferred,
    )
    from airflow.hooks.base import BaseHook
    from airflow.models.baseoperator import BaseOperator
    from airflow.models.connection import Connection
    from airflow.models.dag import DAG
    from airflow.sensors.base import BaseSensorOperator, PokeReturnValue

if _HAS_UPSTREAM_ASYNC_CONN:
    from airflow.providers.common.compat.connection import (
        get_async_connection,
        get_async_extra_dejson,
    )
else:

    async def get_async_connection(conn_id: str, *, hook: Any = None) -> Any:
        """Resolve an Airflow connection off the triggerer event loop."""
        if hook is not None and hasattr(hook, "get_connection"):
            return await asyncio.to_thread(hook.get_connection, conn_id)
        return await asyncio.to_thread(BaseHook.get_connection, conn_id)

    async def get_async_extra_dejson(connection: Any) -> dict[str, Any]:
        """Read ``connection.extra_dejson`` off the triggerer event loop."""
        extra: dict[str, Any] = await asyncio.to_thread(lambda: connection.extra_dejson)
        return extra


__all__ = [
    "DAG",
    "AirflowFailException",
    "AirflowSensorTimeout",
    "AirflowSkipException",
    "BaseHook",
    "BaseOperator",
    "BaseSensorOperator",
    "BaseTrigger",
    "Connection",
    "PokeReturnValue",
    "TaskDeferred",
    "TriggerEvent",
    "conf",
    "fail_without_retry_on_auth_error",
    "get_async_connection",
    "get_async_extra_dejson",
    "task",
]


@contextmanager
def fail_without_retry_on_auth_error() -> Iterator[None]:
    """Turn terminal non-retryable domain errors into ``AirflowFailException``.

    Repeated attempts with a wrong password can lock the administrator, and retrying
    after an uncertain state can duplicate side effects.
    """
    try:
        yield
    except (StorageProtectAuthError, StorageProtectUncertainStateError) as exc:
        raise AirflowFailException(str(exc)) from exc
