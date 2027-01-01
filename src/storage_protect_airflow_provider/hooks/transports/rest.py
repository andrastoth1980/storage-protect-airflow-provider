# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Operations Center REST API transport (sync + async, read-only).

The default timeout of 210 seconds is below the ~4 minutes after which Operations Center
was observed to abort long queries with HTTP 500.
"""

from __future__ import annotations

import asyncio
import json
import re
import ssl
from collections.abc import Coroutine
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import quote, urlsplit

import httpx

from storage_protect_airflow_provider.exceptions import (
    StorageProtectConfigError,
    StorageProtectError,
    StorageProtectProtocolError,
    StorageProtectTimeoutError,
)
from storage_protect_airflow_provider.parsers.redact import redacted_excerpt
from storage_protect_airflow_provider.parsers.rest_parser import (
    parse_rest_response,
    raise_for_http_status,
)
from storage_protect_airflow_provider.result import CommandResult
from storage_protect_airflow_provider.validation import (
    validate_byte_limit,
    validate_command,
    validate_identifier,
    validate_timeout,
)

DEFAULT_REST_TIMEOUT_SECONDS = 210.0
DEFAULT_REST_PORT = 11090
DEFAULT_MAX_RESPONSE_BYTES = 64 * 1024 * 1024


class _RestResponse(NamedTuple):
    """A completely read response; the body is decompressed but not decoded to text."""

    status_code: int
    body: bytes
    encoding: str

    def text(self) -> str:
        try:
            return self.body.decode(self.encoding, errors="replace")
        except (LookupError, UnicodeError) as exc:
            raise StorageProtectProtocolError(
                f"Operations Center response has an unusable charset {self.encoding!r}."
            ) from exc


def build_base_url(host: str, port: int | None = None, *, use_https: bool | None = None) -> str:
    """Combine the connection's host and port, whether or not the host is a full URL.

    HTTPS is used unless the host or ``use_https`` says otherwise; both must agree.
    """
    host = host.strip()
    if not host:
        raise StorageProtectConfigError("The Operations Center host is required.")
    if "://" not in host:
        if host.count(":") > 1 and not host.startswith("["):
            host = f"[{host}]"  # bare IPv6 address
        host = f"{'http' if use_https is False else 'https'}://{host}"
    try:
        url = urlsplit(host)
        url_port = url.port
    except ValueError as exc:
        raise StorageProtectConfigError("The Operations Center host is not valid.") from exc
    if url.scheme not in ("http", "https") or not url.hostname:
        raise StorageProtectConfigError("The Operations Center host must be an HTTP(S) address.")
    if url.username is not None or url.password is not None or url.query or url.fragment:
        raise StorageProtectConfigError(
            "The Operations Center host must not contain credentials, a query or a fragment."
        )
    if use_https is not None and use_https != (url.scheme == "https"):
        raise StorageProtectConfigError("use_https contradicts the scheme of the host.")
    if url.scheme == "http" and use_https is not False:
        raise StorageProtectConfigError(
            "Unencrypted http:// requires explicit use_https=false in connection extra."
        )
    for number in (url_port, port):
        if number is not None and not 1 <= number <= 65535:
            raise StorageProtectConfigError(f"Invalid port: {number}.")
    if url_port and port and url_port != port:
        raise StorageProtectConfigError(
            f"The host contains port {url_port}, but the connection port is {port}."
        )
    name = f"[{url.hostname}]" if ":" in url.hostname else url.hostname
    path = url.path.rstrip("/")
    return f"{url.scheme}://{name}:{url_port or port or DEFAULT_REST_PORT}{path}"


def _run_sync(coroutine: Coroutine[Any, Any, _RestResponse]) -> _RestResponse:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coroutine)
    # The calling thread already runs an event loop, so use another thread.
    with ThreadPoolExecutor(max_workers=1) as executor:
        return executor.submit(asyncio.run, coroutine).result()


class OperationsCenterRestTransport:
    """Execute read-only commands through the Operations Center REST API."""

    def __init__(
        self,
        base_url: str,
        *,
        username: str,
        password: str,
        server_name: str,
        api_version: str = "1.0",
        verify_ssl: bool | str = True,
        timeout_seconds: float = DEFAULT_REST_TIMEOUT_SECONDS,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        client_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not base_url:
            raise StorageProtectConfigError("Operations Center base_url is required.")
        if not username or not password:
            raise StorageProtectConfigError("Login and password are required for the REST API.")
        self.base_url = base_url.rstrip("/")
        self.username = username
        self.password = password
        self.server_name = validate_identifier(server_name, "server_name")
        if not re.fullmatch(r"[0-9A-Za-z.]+", api_version):
            raise StorageProtectConfigError(f"Invalid api_version: {api_version!r}.")
        self.api_version = api_version
        self.verify_ssl = verify_ssl
        self.timeout_seconds = validate_timeout(timeout_seconds, "timeout_seconds")
        self.max_response_bytes = validate_byte_limit(max_response_bytes, "max_response_bytes")
        self._client_transport = client_transport
        self._ssl_context: ssl.SSLContext | None = None

    def _build_ssl_context(self) -> ssl.SSLContext:
        if isinstance(self.verify_ssl, bool):
            return httpx.create_ssl_context(verify=self.verify_ssl)
        bundle = Path(self.verify_ssl)
        try:
            if bundle.is_dir():
                return ssl.create_default_context(capath=str(bundle))
            return ssl.create_default_context(cafile=str(bundle))
        except (OSError, ValueError) as exc:
            raise StorageProtectConfigError(
                f"verify_ssl: cannot load the CA bundle {self.verify_ssl!r}."
            ) from exc

    async def _read_body(self, response: httpx.Response) -> bytes:
        """Read the body, counting decompressed bytes so that compression cannot hide the size."""
        body = bytearray()
        async for chunk in response.aiter_bytes():
            if len(body) + len(chunk) > self.max_response_bytes:
                raise StorageProtectProtocolError(
                    f"The Operations Center response (HTTP {response.status_code}) is larger than "
                    f"{self.max_response_bytes} bytes. Narrow the query, raise max_response_bytes "
                    "or use StorageProtectExportOperator with the dsmadmc transport."
                )
            body += chunk
        return bytes(body)

    async def _request(self, method: str, path: str, content: str | None) -> _RestResponse:
        """Send exactly one request within one overall deadline, without redirects."""
        if self._ssl_context is None:
            # Reading the CA certificates would block the event loop of the triggerer.
            self._ssl_context = await asyncio.to_thread(self._build_ssl_context)
        headers = {"OC-API-Version": self.api_version, "Accept": "application/json"}
        if content is not None:
            headers["Content-Type"] = "text/plain"
        try:
            # httpx timeouts only limit the gaps between network operations.
            async with (
                asyncio.timeout(self.timeout_seconds),
                httpx.AsyncClient(
                    verify=self._ssl_context,
                    timeout=self.timeout_seconds,
                    transport=self._client_transport,
                    follow_redirects=False,
                ) as client,
                client.stream(
                    method,
                    f"{self.base_url}{path}",
                    auth=httpx.BasicAuth(self.username, self.password),
                    headers=headers,
                    content=content,
                ) as response,
            ):
                if response.status_code == 401:
                    # Must stay an authentication error even if reading the body fails.
                    raise_for_http_status(response.status_code)
                body = await self._read_body(response)
                return _RestResponse(response.status_code, body, response.encoding or "utf-8")
        except (TimeoutError, httpx.TimeoutException) as exc:
            raise StorageProtectTimeoutError(
                f"Operations Center REST API request exceeded {self.timeout_seconds:g} s. The "
                "server may still be running it. Split the query or use the dsmadmc transport."
            ) from exc
        except (httpx.HTTPError, httpx.InvalidURL, httpx.StreamError) as exc:
            raise StorageProtectError(
                f"Operations Center REST API request failed ({type(exc).__name__}): "
                f"{redacted_excerpt(str(exc), known_secrets=(self.password,))}"
            ) from None  # the original text is not redacted

    def _command_path(self) -> str:
        return f"/oc/api/cli/issueCommand/{quote(self.server_name, safe='')}"

    @staticmethod
    def _build_result(response: _RestResponse, expected_columns: int | None) -> CommandResult:
        result = parse_rest_response(response.status_code, response.text())
        if expected_columns is not None and result.columns:
            actual = len(result.columns)
            if actual != expected_columns:
                raise StorageProtectProtocolError(
                    f"Operations Center returned {actual} columns, expected {expected_columns}."
                )
        return result

    def execute(self, command: str, *, expected_columns: int | None = None) -> CommandResult:
        """Execute a ``SELECT`` or ``QUERY`` command."""
        validate_command(command, transport="rest")
        response = _run_sync(self._request("POST", self._command_path(), command))
        return self._build_result(response, expected_columns)

    async def aexecute(self, command: str, *, expected_columns: int | None = None) -> CommandResult:
        """Execute a ``SELECT`` or ``QUERY`` command without blocking the event loop."""
        validate_command(command, transport="rest")
        response = await self._request("POST", self._command_path(), command)
        # Parsing a large response would block the event loop of the triggerer.
        return await asyncio.to_thread(self._build_result, response, expected_columns)

    def discover_endpoints(self) -> Any:
        """Return the endpoint description from ``GET /oc/api/help``."""
        response = _run_sync(self._request("GET", "/oc/api/help", None))
        raise_for_http_status(response.status_code)
        try:
            return json.loads(response.text())
        except ValueError as exc:
            raise StorageProtectProtocolError("/oc/api/help did not return JSON.") from exc
