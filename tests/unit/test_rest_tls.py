# Copyright 2026 storage-protect-airflow-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""REST transport over real TLS with a temporary, synthetic certificate authority."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import ssl
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("cryptography", reason="cryptography is needed to create certificates")

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from storage_protect_airflow_provider.exceptions import StorageProtectError  # noqa: E402
from storage_protect_airflow_provider.hooks.transports.rest import (  # noqa: E402
    OperationsCenterRestTransport,
    build_base_url,
)

SELECT = "SELECT NODE_NAME FROM NODES"
TABLE = json.dumps([[{"hdr": ["NODE_NAME"], "items": [{"NODE_NAME": "APP01"}]}]]).encode()
LOCALHOST = x509.IPAddress(ipaddress.ip_address("127.0.0.1"))


class Authority:
    """Temporary certificate authority that exists only during the test session."""

    def __init__(self, directory: Path, name: str) -> None:
        self._directory = directory
        self._key = ec.generate_private_key(ec.SECP256R1())
        self._subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Synthetic {name}")])
        certificate = self._build(self._subject, self._key, is_ca=True, names=None)
        self.ca_path = directory / f"{name}.pem"
        self.ca_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))

    def _build(
        self,
        subject: x509.Name,
        key: ec.EllipticCurvePrivateKey,
        *,
        is_ca: bool,
        names: list[x509.GeneralName] | None,
    ) -> x509.Certificate:
        now = datetime.now(UTC)
        usage = dict.fromkeys(
            (
                "content_commitment",
                "key_encipherment",
                "data_encipherment",
                "key_agreement",
                "encipher_only",
                "decipher_only",
            ),
            False,
        )
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self._subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(hours=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(digital_signature=True, key_cert_sign=is_ca, crl_sign=is_ca, **usage),
                critical=True,
            )
            # Python 3.13 and later reject certificates without the two key identifiers.
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self._key.public_key()),
                critical=False,
            )
        )
        if names is not None:
            builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
        return builder.sign(self._key, hashes.SHA256())

    def issue(self, file_name: str, names: list[x509.GeneralName]) -> Path:
        """Create a server certificate and return the file with certificate and key."""
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic server")])
        certificate = self._build(subject, key, is_ca=False, names=names)
        path = self._directory / file_name
        path.write_bytes(
            certificate.public_bytes(serialization.Encoding.PEM)
            + key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        return path


class QuietServer(HTTPServer):
    """HTTP server that does not print the expected handshake failures."""

    def handle_error(self, request: Any, client_address: Any) -> None:
        return


@contextmanager
def _serve(certificate: Path) -> Iterator[tuple[int, list[dict[str, str]]]]:
    requests: list[dict[str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers["Content-Length"]))
            requests.append(
                {"path": self.path, "host": self.headers["Host"], "body": body.decode()}
            )
            self.send_response(200)
            self.send_header("Content-Length", str(len(TABLE)))
            self.end_headers()
            self.wfile.write(TABLE)

        def log_message(self, format: str, *args: Any) -> None:
            return

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate)
    server = QuietServer(("127.0.0.1", 0), Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    try:
        yield server.server_address[1], requests
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


@pytest.fixture(scope="module")
def authority(tmp_path_factory: pytest.TempPathFactory) -> Authority:
    return Authority(tmp_path_factory.mktemp("ca"), "trusted-ca")


def _transport(port: int, verify_ssl: bool | str) -> OperationsCenterRestTransport:
    return OperationsCenterRestTransport(
        build_base_url("https://127.0.0.1", port),
        username="reader",
        password="Synthetic#1",
        server_name="SP_TEST_01",
        verify_ssl=verify_ssl,
        timeout_seconds=10,
    )


def test_private_ca_is_accepted(authority: Authority, monkeypatch: pytest.MonkeyPatch) -> None:
    loaded_in: list[threading.Thread] = []
    original = OperationsCenterRestTransport._build_ssl_context

    def build(self: OperationsCenterRestTransport) -> ssl.SSLContext:
        loaded_in.append(threading.current_thread())
        return original(self)

    monkeypatch.setattr(OperationsCenterRestTransport, "_build_ssl_context", build)
    with _serve(authority.issue("server.pem", [LOCALHOST])) as (port, requests):
        transport = _transport(port, str(authority.ca_path))
        assert transport.execute(SELECT).rows == [["APP01"]]
        assert asyncio.run(transport.aexecute(SELECT)).rows == [["APP01"]]
    # The port must survive in the URL and in the Host header.
    expected = {
        "path": "/oc/api/cli/issueCommand/SP_TEST_01",
        "host": f"127.0.0.1:{port}",
        "body": SELECT,
    }
    assert requests == [expected, expected]
    # Loaded once, and not in the thread of the event loop.
    assert len(loaded_in) == 1
    assert loaded_in[0] is not threading.current_thread()


def test_empty_ca_directory_trusts_nobody(authority: Authority, tmp_path: Path) -> None:
    with (
        _serve(authority.issue("directory.pem", [LOCALHOST])) as (port, requests),
        pytest.raises(StorageProtectError),
    ):
        _transport(port, str(tmp_path)).execute(SELECT)
    assert requests == []


@pytest.mark.parametrize("case", ["system_ca", "other_ca", "wrong_name"])
def test_untrusted_server_receives_no_credentials(
    authority: Authority, tmp_path: Path, case: str
) -> None:
    names: list[x509.GeneralName] = [LOCALHOST]
    verify: bool | str = str(authority.ca_path)
    if case == "system_ca":
        verify = True
    elif case == "other_ca":
        verify = str(Authority(tmp_path, "other-ca").ca_path)
    else:
        names = [x509.DNSName("oc.example.test")]
    with _serve(authority.issue(f"{case}.pem", names)) as (port, requests):
        transport = _transport(port, verify)
        with pytest.raises(StorageProtectError) as exc_info:
            transport.execute(SELECT)
        with pytest.raises(StorageProtectError):
            asyncio.run(transport.aexecute(SELECT))
    assert type(exc_info.value) is StorageProtectError
    assert "CERTIFICATE_VERIFY_FAILED" in str(exc_info.value)
    assert requests == []


def test_verification_can_only_be_disabled_explicitly(authority: Authority) -> None:
    with _serve(authority.issue("disabled.pem", [LOCALHOST])) as (port, _):
        assert _transport(port, False).execute(SELECT).rows == [["APP01"]]
