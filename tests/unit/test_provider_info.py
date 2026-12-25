# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import importlib
import json
from pathlib import Path

from storage_protect_airflow_provider import get_provider_info


def test_provider_info_has_required_schema_structure() -> None:
    info = get_provider_info()
    assert info["package-name"] == "storage-protect-airflow-provider"
    assert isinstance(info["versions"], list) and len(info["versions"]) >= 1
    assert isinstance(info["integrations"], list) and len(info["integrations"]) >= 1

    for section in ("hooks", "operators", "sensors", "triggers"):
        entries = info[section]
        assert isinstance(entries, list) and len(entries) >= 1
        for entry in entries:
            assert isinstance(entry, dict)
            assert isinstance(entry["integration-name"], str)
            assert isinstance(entry["python-modules"], list)
            assert all(isinstance(mod, str) for mod in entry["python-modules"])


def test_provider_info_validates_against_installed_airflow_schema() -> None:
    """Validate against Airflow's bundled provider_info.schema.json when Airflow is installed."""
    try:
        import airflow
        import jsonschema
    except ImportError:
        return

    airflow_root = Path(airflow.__file__).resolve().parent
    schema_path = airflow_root / "provider_info.schema.json"
    if not schema_path.exists():
        return

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    jsonschema.validate(instance=get_provider_info(), schema=schema)


def test_provider_modules_are_importable_when_airflow_installed() -> None:
    try:
        import airflow  # noqa: F401
    except ImportError:
        return

    info = get_provider_info()
    for section in ("hooks", "operators", "sensors", "triggers"):
        for entry in info[section]:
            for mod_name in entry["python-modules"]:
                importlib.import_module(mod_name)
