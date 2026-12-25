# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Compatibility imports backed by ``apache-airflow-providers-common-compat``."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from airflow.providers.common.compat.connection import (
    get_async_connection,
    get_async_extra_dejson,
)
from airflow.providers.common.compat.sdk import (
    DAG,
    AirflowFailException,
    AirflowSensorTimeout,
    AirflowSkipException,
    BaseHook,
    BaseOperator,
    BaseSensorOperator,
    PokeReturnValue,
    conf,
)
from airflow.triggers.base import BaseTrigger, TriggerEvent

from storage_protect_airflow_provider.exceptions import StorageProtectAuthError

__all__ = [
    "DAG",
    "AirflowFailException",
    "AirflowSensorTimeout",
    "AirflowSkipException",
    "BaseHook",
    "BaseOperator",
    "BaseSensorOperator",
    "BaseTrigger",
    "PokeReturnValue",
    "TriggerEvent",
    "conf",
    "fail_without_retry_on_auth_error",
    "get_async_connection",
    "get_async_extra_dejson",
]


@contextmanager
def fail_without_retry_on_auth_error() -> Iterator[None]:
    """Turn authentication errors into a failure that Airflow does not retry.

    Repeated attempts with a wrong password can lock the administrator.
    """
    try:
        yield
    except StorageProtectAuthError as exc:
        raise AirflowFailException(str(exc)) from exc
