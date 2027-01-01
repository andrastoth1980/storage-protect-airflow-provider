# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Airflow hook for IBM Storage Protect (TSM), read-only in v0.1."""

from __future__ import annotations

from collections.abc import Generator
from typing import Any

from storage_protect_airflow_provider._compat import (
    BaseHook,
    get_async_connection,
    get_async_extra_dejson,
)
from storage_protect_airflow_provider._connection_ui import (
    CONN_FIELDS,
    CONNECTION_TYPE,
    HOOK_NAME,
    build_hook_ui_field_behaviour,
)
from storage_protect_airflow_provider.exceptions import StorageProtectConfigError
from storage_protect_airflow_provider.hooks.transports.base import (
    StorageProtectTransport,
    StreamingTransport,
)
from storage_protect_airflow_provider.hooks.transports.cli import (
    DEFAULT_CLI_LOCALE,
    DEFAULT_CLI_MAX_BYTES,
    DEFAULT_CLI_TIMEOUT_SECONDS,
    DsmadmcCliTransport,
)
from storage_protect_airflow_provider.hooks.transports.rest import (
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_REST_TIMEOUT_SECONDS,
    OperationsCenterRestTransport,
    build_base_url,
)
from storage_protect_airflow_provider.parsers.redact import redacted_excerpt
from storage_protect_airflow_provider.result import CommandResult
from storage_protect_airflow_provider.time_window import get_server_zone
from storage_protect_airflow_provider.validation import (
    parse_strict_bool,
    validate_byte_limit,
    validate_timeout,
)


def _parse_verify_ssl(value: Any) -> bool | str:
    """Return a boolean, or the path of a CA bundle."""
    if value is None or value == "":
        return True
    if isinstance(value, str) and ("/" in value or "\\" in value or value.endswith(".pem")):
        return value
    return parse_strict_bool(value, default=True)


def _extra_value(extra: dict[str, Any], key: str, *, case_insensitive: bool = False) -> Any:
    """Read ``key`` or Airflow's UI-prefixed ``extra__ibm_storage_protect__<key>``."""
    prefixed = f"extra__{CONNECTION_TYPE}__{key}"
    has_plain = key in extra and extra[key] not in (None, "")
    has_prefixed = prefixed in extra and extra[prefixed] not in (None, "")
    if has_plain and has_prefixed:
        plain_val, pref_val = extra[key], extra[prefixed]
        same = (
            plain_val.strip().lower() == pref_val.strip().lower()
            if case_insensitive and isinstance(plain_val, str) and isinstance(pref_val, str)
            else plain_val == pref_val
        )
        if not same:
            raise StorageProtectConfigError(
                f"Conflicting connection extra values for {key!r} and {prefixed!r}."
            )
    if has_plain:
        return extra[key]
    if has_prefixed:
        return extra[prefixed]
    if key in extra:
        return extra[key]
    return extra.get(prefixed)


def _optional_text(
    extra: dict[str, Any], key: str, *, case_insensitive: bool = False
) -> str | None:
    value = _extra_value(extra, key, case_insensitive=case_insensitive)
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise StorageProtectConfigError(f"Connection extra {key!r} must be text.")
    return value


class StorageProtectHook(BaseHook):
    """Run read-only commands through the REST API or the ``dsmadmc`` client.

    The connection extra ``transport`` selects ``"rest"`` (default) or ``"dsmadmc"``. Use
    ``"dsmadmc"`` for queries that run longer than the ~4-minute limit of Operations Center.
    """

    conn_name_attr = "storage_protect_conn_id"
    default_conn_name = "storage_protect_default"
    conn_type = CONNECTION_TYPE
    hook_name = HOOK_NAME

    def __init__(
        self,
        storage_protect_conn_id: str = default_conn_name,
        *,
        transport_override: str | None = None,
    ) -> None:
        super().__init__()
        self.storage_protect_conn_id = storage_protect_conn_id
        self.transport_override = transport_override
        self._connection: Any = None
        self._extra: dict[str, Any] | None = None
        self._transport: StorageProtectTransport | None = None

    def _get_connection(self) -> Any:
        if self._connection is None:
            self._connection = self.get_connection(self.storage_protect_conn_id)
        return self._connection

    @staticmethod
    def _validate_extra(extra: Any) -> dict[str, Any]:
        if extra is None:
            return {}
        if not isinstance(extra, dict):
            raise StorageProtectConfigError("The connection extra must be a JSON object.")
        if (
            "allow_write" in extra
            and extra["allow_write"] is not None
            and not isinstance(extra["allow_write"], bool)
        ):
            raise StorageProtectConfigError(
                "Connection extra 'allow_write' must be a JSON boolean (true or false)."
            )
        return extra

    def _get_extra(self) -> dict[str, Any]:
        if self._extra is None:
            self._extra = self._validate_extra(self._get_connection().extra_dejson)
        return self._extra

    async def get_async_transport(self) -> OperationsCenterRestTransport:
        """Return the REST transport without blocking the event loop."""
        if self._connection is None:
            connection = await get_async_connection(self.storage_protect_conn_id, hook=self)
            self._extra = self._validate_extra(await get_async_extra_dejson(connection))
            self._connection = connection
        transport = self.get_transport()
        if not isinstance(transport, OperationsCenterRestTransport):
            raise StorageProtectConfigError("Only the 'rest' transport can run asynchronously.")
        return transport

    def get_transport_name(self) -> str:
        """Return ``"rest"`` or ``"dsmadmc"``, as selected by the override or the connection."""
        name = (
            (
                self.transport_override
                or _optional_text(self._get_extra(), "transport", case_insensitive=True)
                or "rest"
            )
            .strip()
            .lower()
        )
        if name not in ("rest", "dsmadmc"):
            raise StorageProtectConfigError(
                f"Unsupported transport {name!r}; choose 'rest' or 'dsmadmc'."
            )
        return name

    def get_transport(self) -> StorageProtectTransport:
        """Build and cache the transport described by the connection."""
        if self._transport is None:
            if self.get_transport_name() == "rest":
                self._transport = self._build_rest_transport(self._get_extra())
            else:
                self._transport = self._build_cli_transport(self._get_extra())
        return self._transport

    def _server_name(self, extra: dict[str, Any]) -> str:
        return _optional_text(extra, "server_name") or self._get_connection().schema or ""

    def _build_rest_transport(self, extra: dict[str, Any]) -> OperationsCenterRestTransport:
        conn = self._get_connection()
        use_https = extra.get("use_https")
        return OperationsCenterRestTransport(
            base_url=build_base_url(
                conn.host or "",
                conn.port,
                # null means "not set": only an explicit false sends the password in clear.
                use_https=None if use_https is None else parse_strict_bool(use_https),
            ),
            username=conn.login or "",
            password=conn.password or "",
            server_name=self._server_name(extra),
            api_version=_optional_text(extra, "api_version") or "1.0",
            verify_ssl=_parse_verify_ssl(extra.get("verify_ssl")),
            timeout_seconds=validate_timeout(
                extra.get("request_timeout_seconds", DEFAULT_REST_TIMEOUT_SECONDS),
                "request_timeout_seconds",
            ),
            max_response_bytes=validate_byte_limit(
                extra.get("max_response_bytes", DEFAULT_MAX_RESPONSE_BYTES), "max_response_bytes"
            ),
        )

    def _build_cli_transport(self, extra: dict[str, Any]) -> DsmadmcCliTransport:
        conn = self._get_connection()
        timeout = extra.get("cli_timeout_seconds", DEFAULT_CLI_TIMEOUT_SECONDS)
        if timeout == "":
            timeout = DEFAULT_CLI_TIMEOUT_SECONDS
        return DsmadmcCliTransport(
            server_name=self._server_name(extra),
            admin_id=conn.login,
            password=conn.password,
            dsmadmc_path=_optional_text(extra, "dsmadmc_path") or "dsmadmc",
            optfile=_optional_text(extra, "optfile"),
            dsm_dir=_optional_text(extra, "dsm_dir"),
            dsm_config=_optional_text(extra, "dsm_config"),
            dsm_log=_optional_text(extra, "dsm_log"),
            errorlogname=_optional_text(extra, "errorlogname"),
            locale=_optional_text(extra, "cli_locale") or DEFAULT_CLI_LOCALE,
            timeout_seconds=(
                None if timeout is None else validate_timeout(timeout, "cli_timeout_seconds")
            ),
            max_bytes=validate_byte_limit(
                extra.get("max_response_bytes", DEFAULT_CLI_MAX_BYTES), "max_response_bytes"
            ),
        )

    def get_server_timezone(self) -> str | None:
        """Return the validated ``server_timezone`` option, or None if it is not set."""
        name = _optional_text(self._get_extra(), "server_timezone")
        if name is not None:
            get_server_zone(name)
        return name

    def execute(self, command: str, *, expected_columns: int | None = None) -> CommandResult:
        """Run a ``SELECT`` or ``QUERY``; the transport rejects any other command."""
        return self.get_transport().execute(command, expected_columns=expected_columns)

    def stream_rows(
        self, query: str, *, expected_columns: int | None = None
    ) -> Generator[list[Any], None, None]:
        """Stream the rows of a ``SELECT`` (only with the ``dsmadmc`` transport)."""
        transport = self.get_transport()
        if not isinstance(transport, StreamingTransport):
            raise StorageProtectConfigError("Streaming requires the 'dsmadmc' transport.")
        return transport.stream_rows(query, expected_columns=expected_columns)

    def get_conn(self) -> StorageProtectTransport:
        """Return the active transport instance."""
        return self.get_transport()

    def test_connection(self) -> tuple[bool, str]:
        """Run ``QUERY STATUS`` once, without retries."""
        try:
            self.execute("QUERY STATUS")
        except Exception as exc:
            known: tuple[str, ...] = ()
            if self._connection is not None and getattr(self._connection, "password", None):
                known = (str(self._connection.password),)
            return False, f"{type(exc).__name__}: {redacted_excerpt(str(exc), known_secrets=known)}"
        return True, "Connection successful (QUERY STATUS)."

    @classmethod
    def get_connection_form_widgets(cls) -> dict[str, Any]:
        """Return Airflow 2.11–3.1 connection UI form widgets (optional WTForms dependency).

        Airflow 3.2+ reads the equivalent declarative ``conn-fields`` metadata directly from
        ``get_provider_info()`` without requiring Flask-AppBuilder or WTForms.
        """
        try:
            from flask_appbuilder.fieldwidgets import BS3TextFieldWidget
            from wtforms import StringField
            from wtforms.validators import AnyOf, Optional
        except ImportError:
            return {}

        widgets: dict[str, Any] = {}
        for field_name, spec in CONN_FIELDS.items():
            schema = spec["schema"]
            validators: list[Any] = [Optional()]
            if "enum" in schema:
                allowed = [v for v in schema["enum"] if v is not None]
                validators.append(AnyOf(allowed))
            field_kwargs: dict[str, Any] = {
                "widget": BS3TextFieldWidget(),
                "description": spec.get("description", ""),
                "validators": validators,
            }
            if "default" in schema:
                field_kwargs["default"] = schema["default"]
            widgets[field_name] = StringField(spec["label"], **field_kwargs)
        return widgets

    @classmethod
    def get_ui_field_behaviour(cls) -> dict[str, Any]:
        """Customize Airflow Connection UI field labels."""
        return build_hook_ui_field_behaviour()
