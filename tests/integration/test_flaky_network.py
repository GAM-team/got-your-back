"""Integration tests simulating unstable WiFi / dropped TCP sockets (#583)."""

from __future__ import annotations

import json
import random
import socket
import struct
import threading
from pathlib import Path
from typing import Any

import pytest

from gyb.api.rate_limit import AdaptiveRateLimiter, execute_with_retry
from gyb.api.transport import GybHttp
from gyb.exceptions import TransportError


class _FlakyTcpServer:
    """Local TCP/HTTP server that abruptly resets the first ``drop_count`` connections."""

    def __init__(self, *, drop_count: int) -> None:
        self.drop_count = drop_count
        self.accepted = 0
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.port = int(self._sock.getsockname()[1])
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=3.0)
        self._sock.close()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _addr = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            self.accepted += 1
            try:
                conn.settimeout(1.0)
                _ = conn.recv(4096)
                if self.accepted <= self.drop_count:
                    # Force TCP RST / abrupt close simulating mid-stream WiFi/router drop
                    conn.setsockopt(
                        socket.SOL_SOCKET,
                        socket.SO_LINGER,
                        struct.pack("ii", 1, 0),
                    )
                    conn.close()
                    continue

                body = json.dumps({"ok": True, "attempt": self.accepted}).encode()
                response = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    + f"Content-Length: {len(body)}\r\n".encode()
                    + b"Connection: close\r\n\r\n"
                    + body
                )
                conn.sendall(response)
            except OSError:
                pass
            finally:
                conn.close()


def test_gyb_http_and_retry_recover_from_midstream_tcp_resets(
    capsys: pytest.CaptureFixture[str],
) -> None:
    server = _FlakyTcpServer(drop_count=2)
    server.start()
    try:
        http = GybHttp(timeout=5.0, enable_http2=False)
        sleeps: list[float] = []
        now = [0.0]

        def _clock() -> float:
            return now[0]

        def _sleep(sec: float) -> None:
            sleeps.append(sec)
            now[0] += sec

        limiter = AdaptiveRateLimiter(
            clock=_clock,
            sleeper=_sleep,
            rng=random.Random(1),
        )

        def _fetch() -> dict[str, Any]:
            resp, content = http.request(f"http://127.0.0.1:{server.port}/test", method="GET")
            assert int(resp.status) == 200
            parsed: dict[str, Any] = json.loads(content.decode())
            return parsed

        result = execute_with_retry(_fetch, limiter=limiter, max_retries=5)
        assert result["ok"] is True
        assert result["attempt"] == 3
        assert len(sleeps) >= 1

        stderr_text = capsys.readouterr().err
        assert "Network interruption" in stderr_text
        assert "Network connection recovered; resuming." in stderr_text
    finally:
        server.stop()


def test_persistent_tcp_resets_fail_transparently_with_actionable_diagnosis(
    tmp_path: Path,
) -> None:
    _ = tmp_path
    server = _FlakyTcpServer(drop_count=99)
    server.start()
    try:
        http = GybHttp(timeout=5.0, enable_http2=False)
        limiter = AdaptiveRateLimiter(
            clock=lambda: 0.0,
            sleeper=lambda _s: None,
            rng=random.Random(2),
        )

        def _fetch() -> bytes:
            _, content = http.request(f"http://127.0.0.1:{server.port}/always-drop", method="GET")
            return content

        with pytest.raises(TransportError) as exc_info:
            execute_with_retry(_fetch, limiter=limiter, max_retries=2)
        msg = str(exc_info.value)
        assert "3 attempts" in msg
        assert "re-run GYB to resume" in msg
    finally:
        server.stop()


def test_token_renewal_recovers_from_midrun_tcp_reset(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """End-to-end verification for #588 item 3: TCP reset while GybAuthRequest
    renews an access token inside ThreadSafeAuthorizedHttp is retried cleanly.
    """
    from google.oauth2.credentials import Credentials

    from gyb.api.transport import ThreadSafeAuthorizedHttp

    server = _FlakyTcpServer(drop_count=3)
    server.start()
    try:
        http = GybHttp(timeout=5.0, enable_http2=False)
        creds_ctor: Any = Credentials
        creds: Any = creds_ctor(
            token=None,
            refresh_token="refresh-tok",
            token_uri=f"http://127.0.0.1:{server.port}/token",
            client_id="cid",
            client_secret="csec",
        )
        # Teach _FlakyTcpServer's JSON response to satisfy google-auth's access_token check
        authed = ThreadSafeAuthorizedHttp(creds, http=http)
        sleeps: list[float] = []
        now = [0.0]
        limiter = AdaptiveRateLimiter(
            clock=lambda: now[0],
            sleeper=lambda s: (sleeps.append(s), now.__setitem__(0, now[0] + s))[0],  # type: ignore[func-returns-value]
            rng=random.Random(7),
        )

        # Custom refresh calling GybAuthRequest against the flaky TCP server
        def _refresh_via_auth_req(_req: Any) -> None:
            authed_any: Any = authed
            resp = authed_any._request(
                url=f"http://127.0.0.1:{server.port}/token",
                method="POST",
                body=b"grant_type=refresh_token",
                timeout=2.0,
            )
            assert int(resp.status) == 200
            creds.token = "renewed-token"

        creds.refresh = _refresh_via_auth_req

        def _api_call() -> dict[str, Any]:
            resp, content = authed.request(f"http://127.0.0.1:{server.port}/api", method="GET")
            assert int(resp.status) == 200
            parsed: dict[str, Any] = json.loads(content.decode())
            return parsed

        out = execute_with_retry(_api_call, limiter=limiter, max_retries=5)
        assert out["ok"] is True
        assert creds.token == "renewed-token"
        assert len(sleeps) >= 1
        err_out = capsys.readouterr().err
        assert "TransportError" in err_out
        assert "Network connection recovered; resuming." in err_out
    finally:
        server.stop()
