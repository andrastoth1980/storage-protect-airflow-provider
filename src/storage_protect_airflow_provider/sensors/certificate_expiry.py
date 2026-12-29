# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Certificate Expiry sensor."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from storage_protect_airflow_provider.checks import CertificateExpiryCheck
from storage_protect_airflow_provider.hooks.storage_protect import StorageProtectHook
from storage_protect_airflow_provider.sensors._base import StorageProtectBaseSensor


class StorageProtectCertificateExpirySensor(StorageProtectBaseSensor):
    """Require a certificate with at least the specified remaining lifetime.

    Servers without STATUS.CERTIFICATE_EXPIRE_DATE return UNKNOWN after a COLUMNS check.
    An absent or unreadable timestamp in a successful response also yields UNKNOWN.
    """

    template_fields: Sequence[str] = ("transport",)

    def __init__(
        self,
        *,
        min_days_remaining: float = 30.0,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.min_days_remaining = min_days_remaining

    def _build_check(self, hook: StorageProtectHook, context: Any) -> CertificateExpiryCheck:
        return CertificateExpiryCheck(
            min_days_remaining=self.min_days_remaining,
            server_timezone=hook.get_server_timezone(),
        )
