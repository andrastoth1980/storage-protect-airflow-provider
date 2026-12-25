# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest

pytest.importorskip("airflow.providers.common.compat.sdk", reason="Airflow is not installed")

from airflow.providers.common.compat.sdk import Connection  # noqa: E402

from storage_protect_airflow_provider.exceptions import (  # noqa: E402
    StorageProtectAuthError,
    StorageProtectConfigError,
)
from storage_protect_airflow_provider.hooks.storage_protect import (  # noqa: E402
    StorageProtectHook,
)
from storage_protect_airflow_provider.hooks.transports.cli import (  # noqa: E402
    DsmadmcCliTransport,
)
from storage_protect_airflow_provider.hooks.transports.rest import (  # noqa: E402
    OperationsCenterRestTransport,
)

MakeHook = Callable[..., StorageProtectHook]


@pytest.fixture
def make_hook(monkeypatch: pytest.MonkeyPatch) -> MakeHook:
    def make(extra: Any = None, *, override: str | None = None, **fields: Any) -> Any:
        options: dict[str, Any] = {
            "conn_id": "sp",
            "conn_type": "ibm_storage_protect",
            "host": "https://oc.example.test",
            "port": 11090,
            "login": "reader",
            "password": "Synthetic#1",
            "extra": json.dumps({"server_name": "SP_TEST_01", **(extra or {})}),
            **fields,
        }
        connection = Connection(**options)
        monkeypatch.setattr(
            StorageProtectHook, "get_connection", classmethod(lambda cls, conn_id: connection)
        )
        return StorageProtectHook("sp", transport_override=override)

    return make


def test_rest_transport_from_connection(make_hook: MakeHook) -> None:
    transport = make_hook({"request_timeout_seconds": "30"}).get_transport()
    assert isinstance(transport, OperationsCenterRestTransport)
    assert transport.base_url == "https://oc.example.test:11090"
    assert transport.verify_ssl is True
    assert transport.timeout_seconds == 30


@pytest.mark.parametrize(
    ("value", "expected"),
    [("false", False), (False, False), ("true", True), ("/etc/ssl/oc.pem", "/etc/ssl/oc.pem")],
)
def test_verify_ssl(make_hook: MakeHook, value: Any, expected: bool | str) -> None:
    transport = make_hook({"verify_ssl": value}).get_transport()
    assert isinstance(transport, OperationsCenterRestTransport)
    assert transport.verify_ssl == expected


def test_use_https_text_false(make_hook: MakeHook) -> None:
    transport = make_hook({"use_https": "false"}, host="oc.example.test").get_transport()
    assert isinstance(transport, OperationsCenterRestTransport)
    assert transport.base_url == "http://oc.example.test:11090"


@pytest.mark.parametrize("extra", [{}, {"use_https": None}])
@pytest.mark.parametrize("host", ["oc.example.test", "https://oc.example.test"])
def test_https_is_the_default(make_hook: MakeHook, extra: dict[str, Any], host: str) -> None:
    transport = make_hook(extra, host=host).get_transport()
    assert isinstance(transport, OperationsCenterRestTransport)
    assert transport.base_url == "https://oc.example.test:11090"


def test_cli_transport_from_connection(make_hook: MakeHook) -> None:
    extra = {
        "transport": "dsmadmc",
        "dsm_config": "/x/dsm.opt",
        "dsm_log": "/x/log",
        "errorlogname": "/x/error.log",
        "cli_timeout_seconds": None,
    }
    transport = make_hook(extra).get_transport()
    assert isinstance(transport, DsmadmcCliTransport)
    assert (transport.admin_id, transport._password) == ("reader", "Synthetic#1")
    assert (transport.dsm_config, transport.dsm_log) == ("/x/dsm.opt", "/x/log")
    assert transport.errorlogname == "/x/error.log"
    assert transport.timeout_seconds is None


@pytest.mark.parametrize(
    ("extra", "fields"),
    [
        ({"transport": "dsmadmc_ssh"}, {}),
        ({"transport": False}, {}),
        ({"use_https": True}, {"host": "http://oc.example.test"}),
        ({"use_https": False}, {"host": "https://oc.example.test"}),
        ({"use_https": ""}, {}),
        ({"verify_ssl": "ture"}, {}),
        ({"use_https": "maybe"}, {}),
        ({"request_timeout_seconds": None}, {}),
        ({"transport": "dsmadmc"}, {"password": None}),
        ({"transport": "dsmadmc", "cli_timeout_seconds": "long"}, {}),
        ({"transport": "dsmadmc", "dsm_dir": 5}, {}),
        ({}, {"password": None}),
        ({"server_name": ""}, {}),
    ],
)
def test_invalid_connection(
    make_hook: MakeHook, extra: dict[str, Any], fields: dict[str, Any]
) -> None:
    with pytest.raises(StorageProtectConfigError):
        make_hook(extra, **fields).get_transport()


def test_server_timezone(make_hook: MakeHook) -> None:
    assert make_hook().get_server_timezone() is None
    zone = "Europe/Budapest"
    assert make_hook({"server_timezone": zone}).get_server_timezone() == zone
    with pytest.raises(StorageProtectConfigError):
        make_hook({"server_timezone": "Mars/Base"}).get_server_timezone()


@pytest.mark.parametrize("transport", ["rest", "dsmadmc"])
def test_write_commands_are_rejected(make_hook: MakeHook, transport: str) -> None:
    with pytest.raises(StorageProtectConfigError):
        make_hook(override=transport).execute("delete filespace APP01 1")


def test_streaming_requires_the_client(make_hook: MakeHook) -> None:
    with pytest.raises(StorageProtectConfigError):
        make_hook(override="rest").stream_rows("select a from t")


def test_connection_test_success(make_hook: MakeHook, fake_client: Callable[[str], Any]) -> None:
    client = fake_client("rows")
    hook = make_hook({"transport": "dsmadmc", "dsmadmc_path": client.path})
    assert hook.test_connection()[0] is True
    assert client.call["args"][-1] == "QUERY STATUS"


def test_connection_test_failure_is_redacted_and_not_retried(
    make_hook: MakeHook, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = []

    def execute(self: Any, command: str, *, expected_columns: int | None = None) -> Any:
        calls.append(command)
        raise StorageProtectAuthError("rejected passw=TopSecret")

    monkeypatch.setattr(OperationsCenterRestTransport, "execute", execute)
    success, message = make_hook().test_connection()
    assert success is False
    assert "TopSecret" not in message
    assert calls == ["QUERY STATUS"]
    assert make_hook(password=None).test_connection()[0] is False
