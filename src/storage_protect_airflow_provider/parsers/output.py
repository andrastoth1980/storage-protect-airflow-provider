# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Backward-compatible import location of ``redact_secrets``."""

from __future__ import annotations

from storage_protect_airflow_provider.parsers.redact import redact_secrets

__all__ = ["redact_secrets"]
