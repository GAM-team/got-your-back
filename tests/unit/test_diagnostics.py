"""Tests for immediate-flush debug logging, stall watchdog, and ``gyb diagnose``."""

from __future__ import annotations

import logging
import socket
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from google.oauth2.credentials import Credentials

from gyb.actions.diagnose import DiagnoseOptions, run_diagnose
from gyb.api.concurrency import StreamItem, execute_streams
from gyb.api.transport import create_http
from gyb.auth.scopes import SCOPE_EMAIL, SCOPE_GMAIL_READONLY
from gyb.auth.store import save_token
from gyb.cli.main import cli
from gyb.config.settings import GlobalOptions
from gyb.diagnostics import (
    detect_windows_network_drivers,
    format_diagnostic_dump,
    format_live_thread_stacks,
    inspect_http_client,
)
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
