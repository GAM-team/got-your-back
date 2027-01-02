"""Tests for immediate-flush debug logging, stall watchdog, and ``gyb diagnose``."""

from __future__ import annotations

import logging
import platform
import socket
import ssl
import threading
import time
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from click.testing import CliRunner
from google.oauth2.credentials import Credentials

import gyb.actions.diagnose as diagnose_mod
from gyb.actions.diagnose import (
    DiagnoseOptions,
    ProbeStepResult,
    _pkg_ver,  # pyright: ignore[reportPrivateUsage]
    _probe_tcp_connect,  # pyright: ignore[reportPrivateUsage]
    _run_bounded_http_probe,  # pyright: ignore[reportPrivateUsage]
    _scrub_proxy_url,  # pyright: ignore[reportPrivateUsage]
    run_diagnose,
)
from gyb.api.concurrency import StreamItem, execute_streams
from gyb.api.gmail import GmailClient
from gyb.api.transport import (
    TlsProbeResult,
    _format_x509_dn,  # pyright: ignore[reportPrivateUsage]
    _sanitize_uri_for_log,  # pyright: ignore[reportPrivateUsage]
    create_http,
    scoped_ip_family,
)
from gyb.auth.scopes import SCOPE_EMAIL, SCOPE_GMAIL_READONLY
from gyb.auth.store import save_token
from gyb.cli.main import cli
from gyb.config.settings import GlobalOptions
from gyb.diagnostics import (
    detect_windows_network_drivers,
    format_diagnostic_dump,
    format_live_thread_stacks,
    inspect_active_http_clients,
    inspect_http_client,
)
from gyb.exceptions import ConfigError, TransportError
from gyb.logging_config import configure_logging
from tests.integration.mock_google_server import MockGoogleServer


def test_flushing_file_handler_writes_immediately_and_bridges_httpcore(
    tmp_path: Path,
) -> None:
    """Ensure --log-file is never 0 bytes mid-run even before handler close (#592)."""
    log_path = tmp_path / "live-hang.log"
    configure_logging(debug=False, log_file=log_path)
    try:
        gyb_log = logging.getLogger("gyb.api.transport")
        gyb_log.debug(
            "HTTP #1 -> GET https://gmail.googleapis.com/test "
            "Authorization: Bearer ya29.secret_tok Proxy-Authorization: Basic c2VjcmV0 "
            "Cookie: SID=abc123 code_verifier=pkce_secret_xyz "
            "raw_refresh=1//09abcdef1234567890secret client_sec=GOCSPX-mysecret999 "
            "jwt=eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlMTIz "
            "proxy=http://puser:ppass@proxy.local:8080"
        )
        hc_log = logging.getLogger("httpcore.http2")
        hc_log.debug(
            "receive_response_headers.complete return_value=(200, "
            "[(b'set-cookie', b'SID=cookie_secret_val; HttpOnly'), "
            "(b'authorization', b'Custom secret_hdr_val')]) token=tok_hidden"
        )

        # Without closing or manually flushing handlers, bytes MUST already be on disk!
        assert log_path.stat().st_size > 0
        content = log_path.read_text(encoding="utf-8")
        assert "HTTP #1 -> GET" in content
        assert "receive_response_headers.complete" in content
        assert "[MainThread]" in content
        for secret in (
            "ya29.secret_tok",
            "c2VjcmV0",
            "abc123",
            "pkce_secret_xyz",
            "1//09abcdef1234567890secret",
            "GOCSPX-mysecret999",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            "puser",
            "ppass",
            "cookie_secret_val",
            "secret_hdr_val",
            "tok_hidden",
        ):
            assert secret not in content
    finally:
        configure_logging(debug=False, log_file=None)


def test_detect_windows_network_drivers(tmp_path: Path) -> None:
    drivers = tmp_path / "drivers"
    drivers.mkdir()
    (drivers / "mwac.sys").write_bytes(b"MZ")
    (drivers / "wdnisdrv.sys").write_bytes(b"MZ")
    (drivers / "unrelated.sys").write_bytes(b"MZ")

    found = detect_windows_network_drivers(drivers_dir=drivers)
    names = [name for name, _ in found]
    assert "mwac.sys" in names
    assert "wdnisdrv.sys" in names
    assert "unrelated.sys" not in names
    assert any("Malwarebytes" in desc for _, desc in found)


def test_diagnostics_thread_stacks_http_inspector_and_stall_watchdog(
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "stall.log"
    configure_logging(debug=False, log_file=log_path)
    try:
        http = create_http(enable_http2=True)
        pool_lines = inspect_http_client(http)
        assert any("enable_http2=True" in ln for ln in pool_lines)

        stacks = format_live_thread_stacks()
        assert "MainThread" in stacks

        stall_events: list[tuple[float, int, str]] = []
        release = threading.Event()

        def _slow_worker(item: StreamItem[str, str]) -> str:
            if item.payload == "slow":
                release.wait(timeout=0.35)
            return f"done:{item.payload}"

        items = [
            StreamItem(item_id="msg-1", payload="slow", metadata="m1", estimated_bytes=512),
            StreamItem(item_id="msg-2", payload="slow", metadata="m2", estimated_bytes=512),
        ]
        res = execute_streams(
            items,
            _slow_worker,
            max_streams=2,
            enable_http2=True,
            stall_timeout_seconds=0.05,
            on_stall=lambda dur, count, dump: stall_events.append((dur, count, dump)),
        )
        assert res.succeeded_count == 2
        assert len(stall_events) >= 1
        stalled_dur, in_flight_cnt, dump_text = stall_events[0]
        assert stalled_dur >= 0.05
        assert in_flight_cnt >= 1
        assert "GYB DIAGNOSTIC SNAPSHOT" in dump_text
        assert "msg-1" in dump_text
        assert "gyb-h2" in dump_text

        # Stall snapshot was also flushed immediately to --log-file
        log_text = log_path.read_text(encoding="utf-8")
        assert "GYB DIAGNOSTIC SNAPSHOT" in log_text
        assert "Concurrent stream batch stalled" in log_text
    finally:
        configure_logging(debug=False, log_file=None)


def test_format_diagnostic_dump_redacts_secrets() -> None:
    dump = format_diagnostic_dump(
        "Manual check Bearer ya29.topsecret999",
        extra_lines=["refresh_token=1//supersecret"],
    )
    assert "ya29.topsecret999" not in dump
    assert "1//supersecret" not in dump
    assert "[REDACTED]" in dump


def test_gyb_diagnose_cli_passes_against_mock_server_and_writes_report(
    cli_runner: CliRunner,
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    email = "diag@example.com"
    with MockGoogleServer(userinfo_email=email) as server:
        server.patch_discovery(monkeypatch)
        server.add_message(
            b"From: a@example.com\r\nTo: diag@example.com\r\nSubject: Diag\r\n\r\nHello\r\n",
            msg_id="1900000000000001",
        )
        creds_ctor: Any = Credentials
        creds = creds_ctor(
            token="mock-secret-access-token-abc",
            refresh_token="mock-secret-refresh-token-xyz",
            token_uri=f"{server.base_url}/token",
            client_id="cid.apps.googleusercontent.com",
            client_secret="mock-secret-client-sec-123",
            scopes=[SCOPE_EMAIL, SCOPE_GMAIL_READONLY],
            expiry=(datetime.now(UTC) + timedelta(hours=1)).replace(tzinfo=None),
        )
        save_token(isolated_env, email, creds)

        out_file = tmp_path / "gyb-diag.txt"
        res = cli_runner.invoke(
            cli,
            [
                "diagnose",
                "-e",
                email,
                "--streams",
                "4",
                "--timeout",
                "5",
                "--ipv4",
                "-o",
                str(out_file),
                "--no-update-check",
            ],
        )
        assert res.exit_code == 0, res.output
        assert "ALL DIAGNOSTIC CHECKS PASSED" in res.output
        assert out_file.is_file()
        report_text = out_file.read_text(encoding="utf-8")
        assert "[1] Runtime & Configuration" in report_text
        assert "ip=ipv4" in report_text
        assert "--ipv4 specified" in report_text
        assert "[5] HTTP/1.1 vs HTTP/2 Multiplexing Probes" in report_text
        assert "[6] Authenticated Read-Only Gmail API Probe" in report_text
        assert "concurrent_raw_fetched=1/1" in report_text
        for secret in (
            "mock-secret-access-token-abc",
            "mock-secret-refresh-token-xyz",
            "mock-secret-client-sec-123",
        ):
            assert secret not in report_text


def test_ipv4_and_ipv6_flags_are_mutually_exclusive(cli_runner: CliRunner) -> None:
    res = cli_runner.invoke(cli, ["diagnose", "--ipv4", "--ipv6", "--no-update-check"])
    assert res.exit_code == 3
    assert "Cannot combine --ipv4 and --ipv6" in res.output


def test_run_diagnose_captures_live_stacks_when_probe_stalls(tmp_path: Path) -> None:
    """Verify gyb diagnose never hangs forever when a middlebox/socket stalls."""
    stop_ev = threading.Event()
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(32)
    srv_sock.settimeout(0.2)
    port = int(srv_sock.getsockname()[1])
    held_conns: list[socket.socket] = []

    def _blackhole_loop() -> None:
        while not stop_ev.is_set():
            try:
                conn, _ = srv_sock.accept()
                held_conns.append(conn)
            except TimeoutError:
                continue
            except OSError:
                break

    t = threading.Thread(target=_blackhole_loop, daemon=True)
    t.start()
    try:
        opts = GlobalOptions(config_dir=tmp_path / "cfg", quiet=True, no_update_check=True)
        t0 = time.monotonic()
        rep = run_diagnose(
            opts,
            DiagnoseOptions(
                streams=4,
                timeout=0.5,
                probe_url=f"http://127.0.0.1:{port}/blackhole",
            ),
        )
        elapsed = time.monotonic() - t0
        assert elapsed < 5.0
        assert rep.all_passed is False
        assert "STALLED / TIMED OUT" in rep.report_text
        assert "Live Thread Stacks:" in rep.report_text
        assert "HTTP Pool State:" in rep.report_text
    finally:
        stop_ev.set()
        for c in held_conns:
            c.close()
        srv_sock.close()
        t.join(timeout=2.0)


def test_uri_sanitizer_x509_dn_proxy_scrubber_and_nested_ip_family() -> None:
    assert (
        _sanitize_uri_for_log("https://gmail.googleapis.com/v1/me/messages?q=-is%3Achat&max=5")
        == "https://gmail.googleapis.com/v1/me/messages?q=-is%3Achat&max=5"
    )
    sanitized_q = _sanitize_uri_for_log(
        "https://gmail.googleapis.com/v1/me/messages?q=secret+ssn&access_token=ya29.tok"
    )
    assert "secret" not in sanitized_q
    assert "ya29.tok" not in sanitized_q
    assert "REDACTED_QUERY" in sanitized_q

    assert _format_x509_dn("not-a-tuple") is None
    dn_str = _format_x509_dn(
        (
            (("organizationName", "Corp TLS Proxy"),),
            (("commonName", "Proxy Root CA"),),
        )
    )
    assert dn_str == "O=Corp TLS Proxy, CN=Proxy Root CA"

    assert _scrub_proxy_url("http://alice:hunter2@proxy.corp:8080/p") == (
        "http://[REDACTED]@proxy.corp:8080/p"
    )
    assert _pkg_ver("definitely-missing-pkg-xyz", "gyb") != "unknown"
    assert _pkg_ver("definitely-missing-pkg-xyz", "definitely_missing_mod_xyz") == "unknown"

    orig_gai = socket.getaddrinfo
    with scoped_ip_family(ipv4=True):
        assert socket.getaddrinfo is not orig_gai
        with scoped_ip_family(ipv6=True):
            assert socket.getaddrinfo is not orig_gai
        assert socket.getaddrinfo is not orig_gai
    assert socket.getaddrinfo is orig_gai


def test_inspect_http_client_introspects_h2_pool_locks_and_streams() -> None:
    rlock = threading.RLock()
    sock_pair = socket.socketpair()
    try:
        connecting_hc = SimpleNamespace(_connection=None, _request_lock=rlock)
        active_inner = SimpleNamespace(
            _network_stream=SimpleNamespace(_sock=sock_pair[0], _ssl_lock=threading.Lock()),
            _state=1,
            _request_count=12,
            _active_streams=4,
            _max_streams=100,
            _read_lock=threading.Lock(),
            _write_lock=rlock,
            _state_lock=threading.Lock(),
            _init_lock=threading.Lock(),
            _connection_error=False,
            _connection_terminated=None,
            _raw_recv_buf=b"abcd",
            _events={1: ["headers", "data"], 3: ["headers"]},
            _h2_state=SimpleNamespace(outbound_flow_control_window=65535),
        )
        active_hc = SimpleNamespace(_connection=active_inner)
        fake_conn = SimpleNamespace(
            enable_http2=True,
            _http2_established=True,
            httpcore_pool=SimpleNamespace(
                _connections=[connecting_hc, active_hc],
                _requests=["r1"],
            ),
        )
        fake_http = SimpleNamespace(
            enable_http2=True,
            timeout=30.0,
            pool_maxsize=16,
            _http2_verified_hosts={"gmail.googleapis.com:443"},
            _http2_downgraded_hosts=set(),
            connections={"https:gmail.googleapis.com:443": fake_conn},
        )
        with rlock:
            out_lines = inspect_http_client(fake_http)
        joined = "\n".join(out_lines)
        assert "connecting (request_lock_held=True)" in joined
        assert "active_streams=4/100" in joined
        assert "raw_recv_buf=4" in joined
        assert "h2_out_win=65535" in joined
        assert "stream_events={1: 2, 3: 1} (total_streams=2)" in joined
        assert inspect_active_http_clients()
    finally:
        sock_pair[0].close()
        sock_pair[1].close()


def test_run_diagnose_https_tls_interception_windows_wfp_and_auth_skip(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    with pytest.raises(ConfigError):
        run_diagnose(GlobalOptions(config_dir=tmp_path), DiagnoseOptions(streams=0))
    with pytest.raises(ConfigError):
        run_diagnose(GlobalOptions(config_dir=tmp_path), DiagnoseOptions(timeout=-1.0))

    monkeypatch.setenv("HTTPS_PROXY", "http://corpuser:corppass@proxy.example.com:8443")
    monkeypatch.setattr(
        urllib.request,
        "getproxies",
        lambda: {"https": "http://sysuser:syspass@proxy.example.com:8443"},
    )
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    monkeypatch.setattr(
        diagnose_mod,
        "detect_windows_network_drivers",
        lambda: [("mwac.sys", "Malwarebytes Web Protection (WFP callout)")],
    )

    def _fake_tcp(
        _h: str,
        _p: int,
        fam: socket.AddressFamily,
        _t: float,
    ) -> tuple[str | None, float | None, str | None]:
        if fam == socket.AF_INET:
            return ("203.0.113.10", 4.2, None)
        return (None, None, "network unreachable")

    monkeypatch.setattr(diagnose_mod, "_probe_tcp_connect", _fake_tcp)

    tls_calls = 0

    def _fake_tls_probe(**kwargs: Any) -> TlsProbeResult:
        nonlocal tls_calls
        tls_calls += 1
        if tls_calls == 3:
            raise TransportError("TLS 1.2 disabled by policy")
        return TlsProbeResult(
            host=str(kwargs.get("host", "gmail.googleapis.com")),
            port=443,
            tls_version="TLSv1.3",
            cipher_name="TLS_AES_256_GCM_SHA384",
            cipher_bits=256,
            mtls_enabled=False,
            alpn_protocol="h2",
            peer_address="203.0.113.10",
            address_family="IPv4",
            cert_subject="CN=gmail.googleapis.com",
            cert_issuer="O=Corp SSL Inspection Appliance, CN=Corp Root",
        )

    monkeypatch.setattr(diagnose_mod, "probe_tls_connection", _fake_tls_probe)

    def _fake_http_probe(name: str, **_kwargs: Any) -> ProbeStepResult:
        if "concurrent" in name:
            return ProbeStepResult(name, "FAIL", "STALLED", 1000.0)
        return ProbeStepResult(name, "PASS", "2/2 ok via HTTP/2", 12.0)

    monkeypatch.setattr(diagnose_mod, "_run_bounded_http_probe", _fake_http_probe)

    ca_pem = tmp_path / "custom-ca.pem"
    ca_pem.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")

    lines_emitted: list[str] = []
    opts = GlobalOptions(
        email="unauthed@example.com",
        config_dir=tmp_path / "empty-cfg",
        ca_file=ca_pem,
        no_update_check=True,
    )
    rep = run_diagnose(
        opts,
        DiagnoseOptions(
            streams=8,
            timeout=2.0,
            probe_url="https://gmail.googleapis.com/$discovery/rest?version=v1",
        ),
        output_fn=lines_emitted.append,
    )

    assert rep.all_passed is False
    text = rep.report_text
    assert "corpuser" not in text
    assert "corppass" not in text
    assert "sysuser" not in text
    assert "syspass" not in text
    assert "mwac.sys (Malwarebytes Web Protection" in text
    assert "WARNING: Certificate issuer is NOT Google Trust Services" in text
    assert "TLS 1.2 disabled by policy" in text
    assert "SKIP —" in text
    assert "Suggested Isolation Steps:" in text
    assert "--batch-size 1" in text
    assert "gyb diagnose --ipv4" in text

    # Also exercise --ipv6 reachability branch cleanly
    rep_v6 = run_diagnose(
        GlobalOptions(config_dir=tmp_path / "empty-cfg", ipv6=True, quiet=True),
        DiagnoseOptions(
            streams=2,
            timeout=1.0,
            probe_url="https://gmail.googleapis.com/$discovery/rest?version=v1",
        ),
    )
    assert "IPv4 (AF_INET):      SKIP — --ipv6 specified" in rep_v6.report_text


def test_diagnose_error_paths_and_cli_exit_code(
    cli_runner: CliRunner,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    # 1. _probe_tcp_connect error branches: closed local port + DNS OSError + empty getaddrinfo
    closed_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    closed_sock.bind(("127.0.0.1", 0))
    closed_port = int(closed_sock.getsockname()[1])
    closed_sock.close()

    ip_res, ms_res, err_res = _probe_tcp_connect("127.0.0.1", closed_port, socket.AF_INET, 0.5)
    assert ip_res == "127.0.0.1"
    assert ms_res is None
    assert err_res is not None

    def _empty_gai(*_a: Any, **_kw: Any) -> list[Any]:
        return []

    monkeypatch.setattr(socket, "getaddrinfo", _empty_gai)
    assert _probe_tcp_connect("empty.invalid", 443, socket.AF_INET, 0.5) == (
        None,
        None,
        "no records",
    )

    def _raise_gai(*_a: Any, **_kw: Any) -> list[Any]:
        raise socket.gaierror("DNS failed")

    monkeypatch.setattr(socket, "getaddrinfo", _raise_gai)
    assert _probe_tcp_connect("fail.invalid", 443, socket.AF_INET, 0.5)[0] is None
    monkeypatch.undo()

    # 2. _run_bounded_http_probe non-2xx HTTP status and stream_id handling
    def _bad_req(*_a: Any, **_kw: Any) -> tuple[Any, bytes]:
        return (SimpleNamespace(status=503, http_version="HTTP/2"), b"")

    fake_bad_http: Any = SimpleNamespace(
        request=_bad_req,
        close=lambda: None,
    )
    bad_step = _run_bounded_http_probe(
        "HTTP 503 test",
        http=fake_bad_http,
        url="https://gmail.googleapis.com/test?foo=1",
        total_requests=1,
        max_streams=1,
        enable_http2=True,
        timeout=2.0,
    )
    assert bad_step.status == "FAIL"
    assert "HTTP 503" in bad_step.summary

    def _ok_h2_req(*_a: Any, **_kw: Any) -> tuple[Any, bytes]:
        return (SimpleNamespace(status=200, http_version="HTTP/2", stream_id=3), b"ok")

    fake_ok_h2_http: Any = SimpleNamespace(
        request=_ok_h2_req,
        close=lambda: None,
    )
    ok_step = _run_bounded_http_probe(
        "HTTP/2 stream_id test",
        http=fake_ok_h2_http,
        url="https://gmail.googleapis.com/test?foo=1",
        total_requests=2,
        max_streams=2,
        enable_http2=True,
        timeout=2.0,
    )
    assert ok_step.status == "PASS"
    assert "h2_streams=1" in ok_step.summary

    # 3. CLI non-zero exit code (4) on failure + OS proxy note + empty Windows WFP list
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("https_proxy", raising=False)
    monkeypatch.setattr(
        urllib.request,
        "getproxies",
        lambda: {"https": "http://127.0.0.1:8888"},
    )
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    monkeypatch.setattr(diagnose_mod, "detect_windows_network_drivers", list)
    monkeypatch.setattr(
        diagnose_mod,
        "_resolve_default_probe_url",
        lambda: f"http://127.0.0.1:{closed_port}/unreachable",
    )

    res = cli_runner.invoke(
        cli,
        [
            "diagnose",
            "--ipv4",
            "--streams",
            "2",
            "--timeout",
            "0.5",
            "--config-dir",
            str(tmp_path / "cfg"),
            "--no-update-check",
        ],
    )
    assert res.exit_code == 4
    assert "OS system HTTPS proxy is active" in res.output
    assert "no known 3rd-party WFP callout drivers detected" in res.output

    # 4. Windows default SYSTEMROOT driver lookup + SSLSocket descriptor
    monkeypatch.setenv("SYSTEMROOT", str(tmp_path / "fakewin"))
    assert detect_windows_network_drivers(drivers_dir=None) == []

    class _FakeSslSock(ssl.SSLSocket):
        def __init__(self) -> None:
            pass

        @property
        def family(self) -> socket.AddressFamily:
            return socket.AF_INET6

        def fileno(self) -> int:
            return 99

        def getsockname(self) -> tuple[str, int]:
            return ("::1", 55555)

        def getpeername(self) -> tuple[str, int]:
            return ("::1", 443)

        def gettimeout(self) -> float:
            return 5.0

        def version(self) -> str:
            return "TLSv1.3"

        def cipher(self) -> tuple[str, str, int]:
            return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

        def selected_alpn_protocol(self) -> str:
            return "h2"

    ssl_inner = SimpleNamespace(
        _network_stream=SimpleNamespace(_sock=_FakeSslSock(), _ssl_lock=None),
        _state=1,
        _request_count=1,
        _active_streams=1,
        _max_streams=100,
    )
    ssl_http = SimpleNamespace(
        enable_http2=True,
        timeout=5.0,
        pool_maxsize=4,
        connections={
            "https:g:443": SimpleNamespace(
                enable_http2=True,
                _http2_established=True,
                httpcore_pool=SimpleNamespace(
                    _connections=[SimpleNamespace(_connection=ssl_inner)],
                    _requests=[],
                ),
            )
        },
    )
    ssl_desc = "\n".join(inspect_http_client(ssl_http))
    assert "family=IPv6" in ssl_desc
    assert "tls=TLSv1.3" in ssl_desc
    assert "cipher=TLS_AES_256_GCM_SHA384" in ssl_desc
    assert "alpn='h2'" in ssl_desc

    # 5. Authenticated Gmail probe stall & error branches in run_diagnose
    def _fake_resolve_creds(*_a: Any, **_kw: Any) -> object:
        return object()

    monkeypatch.setattr(diagnose_mod, "resolve_credentials", _fake_resolve_creds)

    class _SlowGmail:
        def list_labels(self) -> list[Any]:
            time.sleep(0.35)
            return []

    def _make_slow_gmail(_cls: Any, *_a: Any, **_kw: Any) -> Any:
        return _SlowGmail()

    def _fast_ok_probe(name: str, **_kw: Any) -> ProbeStepResult:
        return ProbeStepResult(name, "PASS", "ok", 1.0)

    monkeypatch.setattr(GmailClient, "from_credentials", classmethod(_make_slow_gmail))
    monkeypatch.setattr(diagnose_mod, "_run_bounded_http_probe", _fast_ok_probe)
    stalled_gm = run_diagnose(
        GlobalOptions(email="u@example.com", config_dir=tmp_path / "cfg", quiet=True),
        DiagnoseOptions(streams=2, timeout=0.05, probe_url=f"http://127.0.0.1:{closed_port}/p"),
    )
    assert stalled_gm.all_passed is False
    assert "Stalled probe: Authenticated Gmail raw stream probe" in stalled_gm.report_text

    class _ErrGmail:
        def list_labels(self) -> list[Any]:
            raise TransportError("Gmail stream reset")

    def _make_err_gmail(_cls: Any, *_a: Any, **_kw: Any) -> Any:
        return _ErrGmail()

    monkeypatch.setattr(GmailClient, "from_credentials", classmethod(_make_err_gmail))
    err_gm = run_diagnose(
        GlobalOptions(email="u@example.com", config_dir=tmp_path / "cfg", quiet=True),
        DiagnoseOptions(streams=2, timeout=1.0, probe_url=f"http://127.0.0.1:{closed_port}/p"),
    )
    assert err_gm.all_passed is False
    assert "Gmail stream reset" in err_gm.report_text
