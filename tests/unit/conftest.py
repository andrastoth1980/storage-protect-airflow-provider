# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from storage_protect_airflow_provider.hooks.transports import _credentials


class FakeClient:
    """Installed fake ``dsmadmc`` with an isolated credentials directory."""

    def __init__(self, path: Path, log: Path, credentials_base: Path) -> None:
        self.path = str(path)
        self.credentials_base = credentials_base
        self._log = log

    @property
    def was_started(self) -> bool:
        return self._log.exists()

    @property
    def call(self) -> dict[str, Any]:
        call: dict[str, Any] = json.loads(self._log.read_text(encoding="utf-8"))
        return call


@pytest.fixture
def fake_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Callable[[str], FakeClient]:
    if sys.platform == "win32":
        pytest.skip("The dsmadmc transport is supported on Linux only.")
    base = tmp_path / "shm"
    base.mkdir()
    script = tmp_path / "dsmadmc"
    source = (Path(__file__).parent / "fake_dsmadmc.py").read_text(encoding="utf-8")
    script.write_text(f"#!{sys.executable} -Xutf8\n{source}", encoding="utf-8")
    script.chmod(0o755)
    log = tmp_path / "call.json"
    monkeypatch.setattr(_credentials, "_base_directory", lambda: base)

    def select(case: str) -> FakeClient:
        # A file, because the transport does not pass unknown environment variables on.
        config = {"case": case, "log": str(log)}
        (tmp_path / "fake_dsmadmc.json").write_text(json.dumps(config), encoding="utf-8")
        return FakeClient(script, log, base)

    return select
