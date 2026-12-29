# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
import traceback
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import httpx
import pytest

from storage_protect_airflow_provider.exceptions import (
    StorageProtectAuthError,
    StorageProtectCommandError,
    StorageProtectConfigError,
    StorageProtectError,
    StorageProtectProtocolError,
    StorageProtectTimeoutError,
)
from storage_protect_airflow_provider.hooks.transports.rest import (
    DEFAULT_REST_TIMEOUT_SECONDS,
    OperationsCenterRestTransport,
    build_base_url,
)

TABLE = [[{"hdr": ["NODE_NAME"], "items": [{"NODE_NAME": "APP01"}]}]]
SELECT = "SELECT NODE_NAME FROM NODES"


def _transport(
    handler: Callable[[httpx.Request], httpx.Response] | None = None, **kwargs: Any
) -> OperationsCenterRestTransport:
    options: dict[str, Any] = {
        "base_url": "https://oc.example.test:11090",
        "username": "reader",
        "password": "Synthetic#1",
        "server_name": "SP_TEST_01",
        **kwargs,
    }
    if handler is not None:
        options["client_transport"] = httpx.MockTransport(handler)
    return OperationsCenterRestTransport(**options)


def test_default_timeout_is_below_four_minutes() -> None:
    assert DEFAULT_REST_TIMEOUT_SECONDS < 240.0


def test_request_and_result() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        assert str(request.url) == (
            "https://oc.example.test:11090/oc/api/cli/issueCommand/SP_TEST_01"
        )
        assert request.headers["Host"] == "oc.example.test:11090"
        assert request.headers["OC-API-Version"] == "1.0"
        assert request.headers["Authorization"].startswith("Basic ")
        assert request.content == SELECT.encode()
        return httpx.Response(200, json=TABLE)

    result = _transport(handler).execute(SELECT, expected_columns=1)
    assert (result.columns, result.rows) == (("NODE_NAME",), [["APP01"]])


def test_async_and_running_event_loop() -> None:
    transport = _transport(lambda request: httpx.Response(200, json=TABLE))

    async def run() -> None:
        assert (await transport.aexecute(SELECT)).rows == [["APP01"]]
        assert transport.execute(SELECT).rows == [["APP01"]]

    asyncio.run(run())


def test_unexpected_number_of_columns() -> None:
    transport = _transport(lambda request: httpx.Response(200, json=TABLE))
    with pytest.raises(StorageProtectProtocolError):
        transport.execute(SELECT, expected_columns=2)


@pytest.mark.parametrize("command", ["delete filespace APP01 1", "halt", "select 1\nhalt", ""])
def test_unsafe_commands_send_no_request(command: str) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=TABLE)

    transport = _transport(handler)
    with pytest.raises(StorageProtectConfigError):
        transport.execute(command)
    with pytest.raises(StorageProtectConfigError):
        asyncio.run(transport.aexecute(command))
    assert requests == []


@pytest.mark.parametrize(
    ("response", "error"),
    [
        (httpx.Response(401, text="Unauthorized"), StorageProtectAuthError),
        (httpx.Response(500, text="failure passw=TopSecret"), StorageProtectCommandError),
        (httpx.Response(200, json={"message": "ANR2000E Unknown"}), StorageProtectCommandError),
        (httpx.Response(200, text="<html>Sign in</html>"), StorageProtectProtocolError),
        (
            httpx.Response(302, headers={"Location": "https://other.example.test/"}),
            StorageProtectProtocolError,
        ),
    ],
)
def test_error_response_is_requested_exactly_once(
    response: httpx.Response, error: type[StorageProtectError]
) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return response

    with pytest.raises(error) as exc_info:
        _transport(handler).execute(SELECT)
    assert len(requests) == 1
    assert "TopSecret" not in str(exc_info.value)


@pytest.mark.parametrize(
    ("response", "count"),
    [
        (httpx.Response(200, json=[[]]), 0),
        (httpx.Response(500, text="ANR2034E SELECT: No match found."), 0),
    ],
)
def test_recognized_empty(response: httpx.Response, count: int) -> None:
    result = _transport(lambda request: response).execute(SELECT, expected_columns=1)
    assert len(result.rows) == count


@pytest.mark.parametrize(
    ("raised", "expected"),
    [
        (httpx.ReadTimeout("x"), StorageProtectTimeoutError),
        (httpx.ConnectTimeout("x"), StorageProtectTimeoutError),
        (httpx.ConnectError("x passw=TopSecret"), StorageProtectError),
        (httpx.RemoteProtocolError("x"), StorageProtectError),
        (httpx.DecodingError("x"), StorageProtectError),
        (httpx.InvalidURL("x"), StorageProtectError),
    ],
)
def test_httpx_errors_are_wrapped(raised: Exception, expected: type[Exception]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise raised

    with pytest.raises(expected) as exc_info:
        _transport(handler).execute(SELECT)
    assert type(exc_info.value) is expected
    assert "TopSecret" not in "".join(traceback.format_exception(exc_info.value))


@contextmanager
def _server(respond: Callable[[socket.socket], None]) -> Iterator[tuple[int, list[bytes]]]:
    """Local TCP server that answers each connection with ``respond``."""
    requests: list[bytes] = []
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(10)

        def serve() -> None:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            with connection:
                requests.append(connection.recv(65536))
                try:
                    respond(connection)
                except OSError:
                    return

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        yield listener.getsockname()[1], requests
        thread.join(timeout=10)


@pytest.mark.parametrize("in_headers", [False, True])
def test_slowly_dripping_response_hits_the_overall_deadline(in_headers: bool) -> None:
    def respond(connection: socket.socket) -> None:
        if in_headers:
            connection.sendall(b"HTTP/1.1 200 OK\r\nX-Slow: ")
        else:
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
        for _ in range(100):
            connection.sendall(b"x")
            time.sleep(0.1)

    with _server(respond) as (port, _):
        transport = _transport(base_url=f"http://127.0.0.1:{port}", timeout_seconds=0.5)
        started = time.monotonic()
        with pytest.raises(StorageProtectTimeoutError):
            transport.execute(SELECT)
        assert time.monotonic() - started < 3


def test_unauthorized_with_broken_body_is_an_authentication_error() -> None:
    def respond(connection: socket.socket) -> None:
        connection.sendall(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 100\r\n\r\nshort")

    with (
        _server(respond) as (port, _),
        pytest.raises(StorageProtectAuthError),
    ):
        _transport(base_url=f"http://127.0.0.1:{port}").execute(SELECT)


def test_dropped_connection_and_real_host_header() -> None:
    with _server(lambda connection: None) as (port, requests):
        with pytest.raises(StorageProtectError) as exc_info:
            _transport(base_url=f"http://127.0.0.1:{port}").execute(SELECT)
        assert type(exc_info.value) is StorageProtectError
    assert f"host: 127.0.0.1:{port}".encode() in requests[0].lower()


@pytest.mark.parametrize(
    ("host", "port", "expected"),
    [
        ("oc.example.test", None, "https://oc.example.test:11090"),
        ("oc.example.test", 9443, "https://oc.example.test:9443"),
        ("https://oc.example.test", 11090, "https://oc.example.test:11090"),
        ("https://oc.example.test/", None, "https://oc.example.test:11090"),
        ("https://oc.example.test:9443", None, "https://oc.example.test:9443"),
        ("https://oc.example.test:9443", 9443, "https://oc.example.test:9443"),
        ("oc.example.test:9443", None, "https://oc.example.test:9443"),
        ("https://oc.example.test/prefix/", 11090, "https://oc.example.test:11090/prefix"),
        ("2001:db8::1", 11090, "https://[2001:db8::1]:11090"),
        ("https://[2001:db8::1]", 11090, "https://[2001:db8::1]:11090"),
    ],
)
def test_base_url(host: str, port: int | None, expected: str) -> None:
    assert build_base_url(host, port) == expected


@pytest.mark.parametrize(
    ("host", "port"),
    [
        ("", None),
        ("https://oc.example.test:9443", 11090),
        ("ftp://oc.example.test", None),
        ("https://reader:Synthetic1@oc.example.test", None),
        ("https://oc.example.test/?a=1", None),
        ("oc.example.test:port", None),
        ("https://oc.example.test:0", None),
        ("oc.example.test", 70000),
    ],
)
def test_invalid_base_url(host: str, port: int | None) -> None:
    with pytest.raises(StorageProtectConfigError) as exc_info:
        build_base_url(host, port)
    assert "Synthetic1" not in str(exc_info.value)


@pytest.mark.parametrize(
    "options",
    [
        {"username": ""},
        {"password": ""},
        {"server_name": ""},
        {"server_name": "../x"},
        {"timeout_seconds": -1},
        {"api_version": "1.\u00e1"},
        {"timeout_seconds": float("nan")},
    ],
)
def test_invalid_configuration(options: dict[str, Any]) -> None:
    with pytest.raises(StorageProtectConfigError):
        _transport(**options)


def test_scheme_must_agree_with_use_https() -> None:
    assert build_base_url("oc.test", use_https=False) == "http://oc.test:11090"
    assert build_base_url("http://oc.test", use_https=False) == "http://oc.test:11090"
    for host, use_https in (
        ("http://oc.test", None),
        ("http://oc.test", True),
        ("https://oc.test", False),
    ):
        with pytest.raises(StorageProtectConfigError):
            build_base_url(host, use_https=use_https)


def test_missing_ca_bundle() -> None:
    with pytest.raises(StorageProtectConfigError):
        _transport(verify_ssl="/missing/ca.pem").execute(SELECT)


def test_discover_endpoints() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/oc/api/help"
        return httpx.Response(200, text=json.dumps({"endpoints": []}))

    assert _transport(handler).discover_endpoints() == {"endpoints": []}
    with pytest.raises(StorageProtectAuthError):
        _transport(lambda request: httpx.Response(401)).discover_endpoints()
    with pytest.raises(StorageProtectProtocolError):
        _transport(lambda request: httpx.Response(200, text="<html>")).discover_endpoints()
