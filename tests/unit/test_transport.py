"""Unit tests for GYB 2.0 HTTP/TLS transport, mTLS, and discovery helpers."""

from __future__ import annotations

import json
import socket
import ssl
import sys
import threading
from io import BytesIO
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import googleapiclient.discovery
import googleapiclient.errors
import modern_httplib2
import pytest

from gyb import __version__
from gyb.api.transport import (
    DEFAULT_DECODE_LIMIT_SAFE_BYTES,
    DEFAULT_TLS_PROBE_HOST,
    DEFAULT_TLS_PROBE_MTLS_HOST,
    MTLS_CERT_ENV,
    MTLS_KEY_ENV,
    GybHttp,
    ThreadSafeAuthorizedHttp,
    apply_mtls_to_service,
    build_google_service,
    build_user_agent,
    create_http,
    detect_ssl_library,
    is_http2_enabled,
    is_mtls_enabled,
    probe_tls_connection,
    rewrite_url_for_mtls,
)
from gyb.config.constants import TlsVersion
from gyb.exceptions import ApiError, TransportError


def test_modern_httplib2_auto_activated() -> None:
    assert "httplib2" in sys.modules
    assert sys.modules["httplib2"].Http is modern_httplib2.Http


def test_detect_ssl_library() -> None:
    assert detect_ssl_library("BoringSSL 0.0.0") == "BoringSSL"
    assert detect_ssl_library("OpenSSL 3.3.1 4 Jun 2024") == "OpenSSL"
    assert detect_ssl_library("LibreSSL 3.9.2") == "LibreSSL"
    assert detect_ssl_library("CustomTLS 1.0") == "CustomTLS"
    assert detect_ssl_library("") == "Unknown"


def test_build_user_agent_contains_expected_metadata() -> None:
    ua = build_user_agent()
    assert f"Got Your Back {__version__}" in ua
    assert "Python " in ua
    assert ssl.OPENSSL_VERSION in ua
    assert "modern-httplib2 " in ua


def test_create_http_configures_tls_http2_and_ca_bundle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(MTLS_CERT_ENV, raising=False)
    monkeypatch.delenv(MTLS_KEY_ENV, raising=False)

    ca_file = tmp_path / "custom-ca.pem"
    ca_file.write_text("dummy", encoding="utf-8")

    http = create_http(
        timeout=120.0,
        tls_min_version=TlsVersion.TLSv1_2,
        tls_max_version=TlsVersion.TLSv1_3,
        ca_file=ca_file,
        enable_http2=False,
        tls_groups="X25519:P-256",
        pool_maxsize=32,
    )

    assert isinstance(http, GybHttp)
    assert isinstance(http, modern_httplib2.Http)
    http_any: Any = http
    assert http_any.timeout == 120.0
    assert http_any.ca_certs == str(ca_file)
    assert http_any.tls_minimum_version == "TLSv1_2"
    assert http_any.tls_maximum_version == "TLSv1_3"
    assert http_any.enable_http2 is False
    assert http_any.auto_downgrade_http2 is True
    assert http_any.tls_groups == "X25519:P-256"
    assert http_any.pool_maxsize == 32
    assert http_any.limit_kwargs.get("safe_limit") == DEFAULT_DECODE_LIMIT_SAFE_BYTES
    assert 308 not in http_any.redirect_codes
    assert is_mtls_enabled() is False


def test_gyb_http_injects_user_agent_without_mutating_caller_headers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def fake_super_request(
        self: Any,
        uri: str,
        method: str = "GET",
        body: Any = None,
        headers: dict[str, str] | None = None,
        redirections: int = 5,
        connection_type: Any = None,
    ) -> tuple[dict[str, str], bytes]:
        captured["uri"] = uri
        captured["method"] = method
        captured["headers"] = headers
        return ({"status": "200"}, b"ok")

    monkeypatch.setattr(modern_httplib2.Http, "request", fake_super_request)

    http = GybHttp(user_agent="GYB-Test-UA/2.0")
    caller_headers = {"Accept": "application/json"}
    resp, body = http.request("https://gmail.googleapis.com/test", headers=caller_headers)

    assert resp == {"status": "200"}
    assert body == b"ok"
    assert caller_headers == {"Accept": "application/json"}
    assert captured["headers"] == {
        "Accept": "application/json",
        "User-Agent": "GYB-Test-UA/2.0",
    }

    # Explicit caller User-Agent (case-insensitive) is preserved
    custom_headers = {"user-agent": "Custom/1.0"}
    http.request("https://gmail.googleapis.com/test", headers=custom_headers)
    assert captured["headers"] == {"user-agent": "Custom/1.0"}


def test_mtls_configuration_and_url_rewriting(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cert = tmp_path / "client.crt"
    key = tmp_path / "client.key"
    cert.write_text("cert", encoding="utf-8")
    key.write_text("key", encoding="utf-8")

    monkeypatch.setenv(MTLS_CERT_ENV, str(cert))
    monkeypatch.setenv(MTLS_KEY_ENV, str(key))
    assert is_mtls_enabled() is True

    http_any: Any = create_http()
    # modern_httplib2 stores added certificates on http.certificates
    certs: list[Any] = http_any.certificates.credentials
    assert len(certs) == 1
    assert certs[0][1] == str(key)
    assert certs[0][2] == str(cert)

    assert (
        rewrite_url_for_mtls("https://gmail.googleapis.com/gmail/v1/")
        == "https://gmail.mtls.googleapis.com/gmail/v1/"
    )
    # Idempotent if already mtls
    assert (
        rewrite_url_for_mtls("https://gmail.mtls.googleapis.com/gmail/v1/")
        == "https://gmail.mtls.googleapis.com/gmail/v1/"
    )
    # oauth2 discovery root is excluded from mTLS rewriting
    assert (
        rewrite_url_for_mtls("https://www.googleapis.com/oauth2/v2/", api_name="oauth2")
        == "https://www.googleapis.com/oauth2/v2/"
    )


def test_probe_tls_connection_success_and_mtls_host(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ca_file = tmp_path / "ca.pem"
    ca_file.write_text("ca", encoding="utf-8")

    class FakeTlsSocket:
        def __enter__(self) -> FakeTlsSocket:
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def version(self) -> str:
            return "TLSv1.3"

        def cipher(self) -> tuple[str, str, int]:
            return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

    class FakeRawSocket:
        def __enter__(self) -> FakeRawSocket:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    fake_ctx = MagicMock()
    fake_ctx.wrap_socket.return_value = FakeTlsSocket()

    def _fake_ssl_ctx(cafile: str | None = None) -> MagicMock:
        return fake_ctx

    monkeypatch.setattr(ssl, "create_default_context", _fake_ssl_ctx)

    connected_hosts: list[tuple[str, int]] = []

    def fake_create_conn(addr: tuple[str, int], timeout: float = 5.0) -> FakeRawSocket:
        connected_hosts.append(addr)
        return FakeRawSocket()

    monkeypatch.setattr(socket, "create_connection", fake_create_conn)
    monkeypatch.delenv(MTLS_CERT_ENV, raising=False)
    monkeypatch.delenv(MTLS_KEY_ENV, raising=False)

    result = probe_tls_connection(ca_file=ca_file)
    assert result.host == DEFAULT_TLS_PROBE_HOST
    assert result.tls_version == "TLSv1.3"
    assert result.cipher_name == "TLS_AES_256_GCM_SHA384"
    assert result.cipher_bits == 256
    assert result.mtls_enabled is False
    assert connected_hosts == [(DEFAULT_TLS_PROBE_HOST, 443)]

    # Under mTLS, targets gmail.mtls.googleapis.com and loads client cert chain
    monkeypatch.setenv(MTLS_CERT_ENV, "/tmp/c.pem")
    monkeypatch.setenv(MTLS_KEY_ENV, "/tmp/k.pem")
    mtls_result = probe_tls_connection(ca_file=ca_file, tls_max_version=TlsVersion.TLSv1_3)
    assert mtls_result.host == DEFAULT_TLS_PROBE_MTLS_HOST
    assert mtls_result.mtls_enabled is True
    fake_ctx.load_cert_chain.assert_called_once_with(certfile="/tmp/c.pem", keyfile="/tmp/k.pem")


def test_probe_tls_connection_raises_transport_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ca_file = tmp_path / "ca.pem"
    ca_file.write_text("ca", encoding="utf-8")

    def _fake_ssl_ctx(cafile: str | None = None) -> MagicMock:
        return MagicMock()

    monkeypatch.setattr(ssl, "create_default_context", _fake_ssl_ctx)

    def fail_connect(addr: tuple[str, int], timeout: float = 5.0) -> Any:
        raise OSError("connection refused")

    monkeypatch.setattr(socket, "create_connection", fail_connect)
    with pytest.raises(TransportError, match="TLS probe"):
        probe_tls_connection(host="127.0.0.1", port=443, ca_file=ca_file)


def test_build_google_service_discovery_and_offline_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(MTLS_CERT_ENV, raising=False)
    monkeypatch.delenv(MTLS_KEY_ENV, raising=False)

    build_calls: list[dict[str, Any]] = []
    fake_service = MagicMock()

    def fake_build(api: str, ver: str, **kwargs: Any) -> Any:
        build_calls.append({"api": api, "ver": ver, **kwargs})
        return fake_service

    monkeypatch.setattr(googleapiclient.discovery, "build", fake_build)

    http = MagicMock()
    svc = build_google_service("gmail", "v1", http=http, config_dir=tmp_path)
    assert svc is fake_service
    assert build_calls[0]["discoveryServiceUrl"] == googleapiclient.discovery.V2_DISCOVERY_URI

    build_google_service("drive", "v2", http=http, config_dir=tmp_path)
    assert build_calls[1]["discoveryServiceUrl"] is None

    # Offline fallback when online discovery fails
    local_doc = tmp_path / "gmail-v1.json"
    local_doc.write_text(json.dumps({"name": "gmail", "version": "v1"}), encoding="utf-8")

    def fail_build(api: str, ver: str, **kwargs: Any) -> Any:
        raise googleapiclient.errors.UnknownApiNameOrVersion("offline")

    offline_service = MagicMock()

    def _fake_from_doc(doc: str, **kw: Any) -> MagicMock:
        return offline_service

    monkeypatch.setattr(googleapiclient.discovery, "build", fail_build)
    monkeypatch.setattr(googleapiclient.discovery, "build_from_document", _fake_from_doc)

    fallback_svc = build_google_service("gmail", "v1", http=http, config_dir=tmp_path)
    assert fallback_svc is offline_service

    # Without local doc, raises ApiError
    with pytest.raises(ApiError, match="Failed to discover"):
        build_google_service("groupsmigration", "v1", http=http, config_dir=tmp_path)


def test_apply_mtls_to_service_rewrites_urls_and_excludes_oauth2(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(MTLS_CERT_ENV, "/tmp/cert.pem")
    monkeypatch.setenv(MTLS_KEY_ENV, "/tmp/key.pem")

    class FakeService:
        def __init__(self, root: str, base: str, mtls_root: str | None = None) -> None:
            self._rootDesc: dict[str, Any] = {"rootUrl": root, "baseUrl": base}
            if mtls_root is not None:
                self._rootDesc["mtlsRootUrl"] = mtls_root
            self._baseUrl = base
            self._resourceDesc: dict[str, Any] = {}
            self._schema: dict[str, Any] = {}
            self.rebuilt = False

        def _add_basic_methods(self, *args: Any) -> None:
            self.rebuilt = True

    gmail_svc: Any = FakeService(
        "https://gmail.googleapis.com/",
        "https://gmail.googleapis.com/gmail/v1/",
    )
    apply_mtls_to_service(gmail_svc, api_name="gmail")
    assert gmail_svc._rootDesc["rootUrl"] == "https://gmail.mtls.googleapis.com/"
    assert gmail_svc._baseUrl == "https://gmail.mtls.googleapis.com/gmail/v1/"
    assert gmail_svc.rebuilt is True

    oauth_svc: Any = FakeService(
        "https://www.googleapis.com/",
        "https://www.googleapis.com/oauth2/v2/",
    )
    apply_mtls_to_service(oauth_svc, api_name="oauth2")
    assert oauth_svc._baseUrl == "https://www.googleapis.com/oauth2/v2/"


def test_create_http_honors_proxy_and_tls_groups_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(MTLS_CERT_ENV, raising=False)
    monkeypatch.delenv(MTLS_KEY_ENV, raising=False)
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.internal.example:8443")
    monkeypatch.setenv("NO_PROXY", "localhost,127.0.0.1,.corp.local")
    monkeypatch.setenv("MODERN_HTTPLIB2_TLS_GROUPS", "X25519:P-256")

    http_any: Any = create_http(enable_http2=False)
    assert http_any.enable_http2 is False
    assert callable(http_any.proxy_info)

    proxy_info: Any = http_any.proxy_info("https")
    assert proxy_info is not None
    assert proxy_info.proxy_host == "proxy.internal.example"
    assert proxy_info.proxy_port == 8443
    assert proxy_info.applies_to("gmail.googleapis.com") is True
    assert proxy_info.applies_to("localhost") is False
    assert proxy_info.applies_to("api.corp.local") is False
    assert http_any.tls_groups is None


def test_is_http2_enabled_respects_env_and_http_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MODERN_HTTPLIB2_ENABLE_HTTP2", raising=False)
    monkeypatch.delenv("HTTPLIB2_ENABLE_HTTP2", raising=False)

    h2_http = create_http(enable_http2=True)
    assert is_http2_enabled(h2_http) is True

    h1_http = create_http(enable_http2=False)
    assert is_http2_enabled(h1_http) is False

    monkeypatch.setenv("MODERN_HTTPLIB2_ENABLE_HTTP2", "0")
    assert is_http2_enabled(h2_http) is False
    env_disabled_http: Any = create_http(enable_http2=True)
    assert env_disabled_http.enable_http2 is False


def test_thread_safe_authorized_http_coalesces_concurrent_401_refreshes() -> None:
    barrier = threading.Barrier(8, timeout=5.0)
    refresh_calls = 0

    class FakeCreds:
        def __init__(self) -> None:
            self.token = "expired-token"

        def before_request(
            self,
            _req: Any,
            _method: str,
            _uri: str,
            headers: dict[str, str],
        ) -> None:
            headers["authorization"] = f"Bearer {self.token}"

        def refresh(self, _req: Any) -> None:
            nonlocal refresh_calls
            refresh_calls += 1
            self.token = "fresh-token"

    class FakeHttp:
        def request(
            self,
            uri: str,
            *,
            method: str = "GET",
            body: Any = None,
            headers: dict[str, str] | None = None,
            redirections: int = 5,
            connection_type: Any = None,
        ) -> tuple[modern_httplib2.Response, bytes]:
            _ = (uri, method, redirections, connection_type)
            auth_hdr = (headers or {}).get("authorization", "")
            if auth_hdr == "Bearer expired-token":
                barrier.wait()
                return (modern_httplib2.Response({"status": "401"}), b"unauth")
            payload = body.read() if hasattr(body, "read") else b"ok"
            return (modern_httplib2.Response({"status": "200"}), payload)

    creds = FakeCreds()
    authed = ThreadSafeAuthorizedHttp(creds, http=FakeHttp())

    outcomes: list[tuple[int, bytes]] = []
    out_lock = threading.Lock()

    def _worker() -> None:
        stream_body = BytesIO(b"stream-payload")
        resp, data = authed.request(
            "https://gmail.googleapis.com/test", method="POST", body=stream_body
        )
        with out_lock:
            outcomes.append((resp.status, data))

    threads = [threading.Thread(target=_worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5.0)

    assert len(outcomes) == 8
    assert all(status == 200 and data == b"stream-payload" for status, data in outcomes)
    # All 8 streams hit 401 simultaneously, yet credentials.refresh() ran EXACTLY ONCE!
    assert refresh_calls == 1


def test_gyb_http_evicts_pooled_connections_on_transport_error_preserving_certs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Regression (#583): WiFi/socket drops evict dead pooled connections without wiping mTLS certs
    http = GybHttp()
    http_any: Any = http

    closed: list[str] = []

    class _DummyConn:
        def __init__(self, label: str) -> None:
            self._label = label

        def close(self) -> None:
            closed.append(self._label)

    http_any.connections = {"https:gmail.googleapis.com": _DummyConn("c1")}
    http_any.add_certificate("client.key", "client.pem", "")

    def _boom(*_a: Any, **_kw: Any) -> Any:
        raise ConnectionResetError("Connection reset by peer")

    monkeypatch.setattr(modern_httplib2.Http, "request", _boom)

    with pytest.raises(ConnectionResetError):
        http.request("https://gmail.googleapis.com/gmail/v1/users/me/messages")

    assert closed == ["c1"]
    assert http_any.connections == {}
    # mTLS certificate registry stays intact for subsequent retry on fresh socket
    assert len(http_any.certificates.credentials) == 1
