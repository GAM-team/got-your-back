"""Unit tests for the non-blocking startup update check."""

from __future__ import annotations

import io
import json
import ssl
import sys
import time
from pathlib import Path

import pytest

from gyb.config.constants import UPDATE_CHECK_INTERVAL_SECONDS, UPDATE_CHECK_TIMEOUT_SECONDS
from gyb.update_check import (
    LAST_CHECK_FILENAME,
    NO_UPDATE_CHECK_FILENAME,
    check_for_update,
    is_newer_version,
    parse_version,
    should_skip_update_check,
)


class TestVersionParsing:
    """Verify semantic version tuple parsing and comparison."""

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("2.0.0", (2, 0, 0)),
            ("v2.0.1", (2, 0, 1)),
            ("V1.98", (1, 98, 0)),
            ("1.100", (1, 100, 0)),
            ("2.1.0-beta.1", (2, 1, 0)),
            ("not-a-version", None),
            ("", None),
        ],
    )
    def test_parse_version(self, raw: str, expected: tuple[int, ...] | None) -> None:
        assert parse_version(raw) == expected

    def test_is_newer_version_avoids_string_comparison_bugs(self) -> None:
        assert is_newer_version("1.100", "1.98") is True
        assert is_newer_version("v2.0.1", "2.0.0") is True
        assert is_newer_version("2.0.0", "v2.0") is False
        assert is_newer_version("1.98", "2.0.0") is False
        assert is_newer_version("invalid", "2.0.0") is False


class TestSkipConditions:
    """Verify every skip condition short-circuits before any HTTP call."""

    def test_skip_flags_and_env(self, isolated_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        assert should_skip_update_check(config_dir=isolated_env) is False
        assert should_skip_update_check(config_dir=isolated_env, no_update_check=True) is True
        assert should_skip_update_check(config_dir=isolated_env, quiet=True) is True

        monkeypatch.setenv("GYB_NO_UPDATE_CHECK", "1")
        assert should_skip_update_check(config_dir=isolated_env) is True
        monkeypatch.setenv("GYB_NO_UPDATE_CHECK", "true")
        assert should_skip_update_check(config_dir=isolated_env) is True
        monkeypatch.setenv("GYB_NO_UPDATE_CHECK", "0")
        assert should_skip_update_check(config_dir=isolated_env) is False

    def test_skip_noupdatecheck_sentinel_files(
        self, isolated_env: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sentinel = isolated_env / NO_UPDATE_CHECK_FILENAME
        sentinel.write_text("", encoding="utf-8")
        assert should_skip_update_check(config_dir=isolated_env) is True
        sentinel.unlink()

        exe_dir = tmp_path / "frozen-exe"
        exe_dir.mkdir()
        (exe_dir / NO_UPDATE_CHECK_FILENAME).write_text("", encoding="utf-8")
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        monkeypatch.setattr(sys, "executable", str(exe_dir / "gyb"))
        assert should_skip_update_check(config_dir=isolated_env) is True

    def test_skip_interval_lastcheck(self, isolated_env: Path) -> None:
        now = 1_800_000_000.0
        last_check = isolated_env / LAST_CHECK_FILENAME
        last_check.write_text(f"{now - 3600:.0f}\n", encoding="utf-8")
        assert should_skip_update_check(config_dir=isolated_env, now=now) is True

        last_check.write_text(f"{now - UPDATE_CHECK_INTERVAL_SECONDS - 1:.0f}\n", encoding="utf-8")
        assert should_skip_update_check(config_dir=isolated_env, now=now) is False

        last_check.write_text("corrupt-timestamp\n", encoding="utf-8")
        assert should_skip_update_check(config_dir=isolated_env, now=now) is False


class TestCheckForUpdate:
    """Verify non-blocking HTTP behavior, notice formatting, and error swallowing."""

    def test_reports_newer_version_without_sleeping(
        self, isolated_env: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _forbid_sleep(_seconds: float) -> None:
            raise AssertionError("check_for_update must never call time.sleep()")

        monkeypatch.setattr(time, "sleep", _forbid_sleep)

        seen_calls: list[tuple[str, float]] = []

        def fake_fetcher(url: str, timeout: float) -> bytes:
            seen_calls.append((url, timeout))
            return json.dumps(
                {
                    "tag_name": "v2.1.0",
                    "html_url": "https://github.com/GAM-team/got-your-back/releases/tag/v2.1.0",
                }
            ).encode("utf-8")

        stderr = io.StringIO()
        now = 1_800_000_000.0
        result = check_for_update(
            current_version="2.0.0",
            config_dir=isolated_env,
            fetcher=fake_fetcher,
            stderr=stderr,
            now=now,
        )

        assert result == "v2.1.0"
        assert len(seen_calls) == 1
        assert seen_calls[0][1] == UPDATE_CHECK_TIMEOUT_SECONDS
        assert "v2.1.0" in stderr.getvalue()
        assert "2.0.0" in stderr.getvalue()
        assert (isolated_env / LAST_CHECK_FILENAME).read_text(encoding="utf-8").strip() == str(
            int(now)
        )

        # Second invocation within 7 days must skip without calling fetcher again
        stderr2 = io.StringIO()
        result2 = check_for_update(
            current_version="2.0.0",
            config_dir=isolated_env,
            fetcher=fake_fetcher,
            stderr=stderr2,
            now=now + 60.0,
        )
        assert result2 is None
        assert len(seen_calls) == 1
        assert stderr2.getvalue() == ""

    def test_up_to_date_stays_silent(self, isolated_env: Path) -> None:
        def fake_fetcher(_url: str, _timeout: float) -> bytes:
            return json.dumps({"tag_name": "v2.0.0"}).encode("utf-8")

        stderr = io.StringIO()
        result = check_for_update(
            current_version="2.0.0",
            config_dir=isolated_env,
            fetcher=fake_fetcher,
            stderr=stderr,
            now=1_800_000_000.0,
        )
        assert result is None
        assert stderr.getvalue() == ""
        assert (isolated_env / LAST_CHECK_FILENAME).is_file()

    @pytest.mark.parametrize(
        "exc",
        [
            TimeoutError("timed out"),
            ssl.SSLError("cert verify failed"),
            OSError("network unreachable"),
        ],
    )
    def test_swallows_network_and_ssl_errors(self, isolated_env: Path, exc: Exception) -> None:
        def failing_fetcher(_url: str, _timeout: float) -> bytes:
            raise exc

        stderr_silent = io.StringIO()
        assert (
            check_for_update(
                current_version="2.0.0",
                config_dir=isolated_env,
                fetcher=failing_fetcher,
                stderr=stderr_silent,
                debug=False,
            )
            is None
        )
        assert stderr_silent.getvalue() == ""

        stderr_debug = io.StringIO()
        assert (
            check_for_update(
                current_version="2.0.0",
                config_dir=isolated_env,
                fetcher=failing_fetcher,
                stderr=stderr_debug,
                debug=True,
            )
            is None
        )
        assert "[debug]" in stderr_debug.getvalue()

    def test_handles_malformed_json_payload(self, isolated_env: Path) -> None:
        stderr = io.StringIO()
        assert (
            check_for_update(
                current_version="2.0.0",
                config_dir=isolated_env,
                fetcher=lambda _u, _t: b"not json",
                stderr=stderr,
            )
            is None
        )
        assert (
            check_for_update(
                current_version="2.0.0",
                config_dir=isolated_env,
                fetcher=lambda _u, _t: b"[]",
                stderr=stderr,
            )
            is None
        )
        assert stderr.getvalue() == ""

    def test_prerelease_comparison_no_mkdir_on_missing_config_dir_and_ca_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from gyb.update_check import default_http_fetcher

        # 1. Prerelease SemVer handling (#580)
        assert is_newer_version("v2.0.1-rc1", "2.0.0") is False
        assert is_newer_version("2.0.0", "2.0.0-beta.1") is True
        assert is_newer_version("2.0.0-beta.1", "2.0.0") is False
        assert is_newer_version("v2.0.1-rc.2", "2.0.1-rc.1") is True

        # 2. Never creates a missing config_dir just to write lastcheck.txt (#580)
        missing_dir = tmp_path / "typo-config-dir"
        assert not missing_dir.exists()
        res = check_for_update(
            current_version="2.0.0",
            config_dir=missing_dir,
            fetcher=lambda _u, _t: json.dumps({"tag_name": "v2.0.0"}).encode(),
            stderr=io.StringIO(),
            now=1_800_000_000.0,
        )
        assert res is None
        assert not missing_dir.exists()

        # 3. default_http_fetcher forwards explicit ca_file to resolve_ca_bundle
        seen_ca: list[Path | None] = []
        custom_ca = tmp_path / "corp-ca.pem"
        custom_ca.write_text("dummy", encoding="utf-8")

        def _spy_resolve(explicit: Path | None = None) -> Path | None:
            seen_ca.append(explicit)
            return None

        class _FakeResp:
            def __enter__(self) -> _FakeResp:
                return self

            def __exit__(self, *_a: object) -> None:
                return None

            def read(self) -> bytes:
                return b"{}"

        def _fake_urlopen(*_a: object, **_kw: object) -> _FakeResp:
            return _FakeResp()

        monkeypatch.setattr("gyb.update_check.resolve_ca_bundle", _spy_resolve)
        monkeypatch.setattr("gyb.update_check.urllib.request.urlopen", _fake_urlopen)
        assert default_http_fetcher("https://example.com", 2.0, ca_file=custom_ca) == b"{}"
        assert seen_ca == [custom_ca]

    def test_structured_debug_logging_to_log_file_with_secret_redaction(
        self, tmp_path: Path
    ) -> None:
        import logging

        from gyb.logging_config import configure_logging

        log_path = tmp_path / "logs" / "gyb-debug.log"
        logger = configure_logging(debug=False, log_file=log_path)
        try:
            rate_logger = logging.getLogger("gyb.api.rate_limit")
            rate_logger.debug(
                "HTTP 429 retry Authorization: Bearer ya29.supersecret123 client_secret=shh_val"
            )
            for handler in logger.handlers:
                handler.flush()
        finally:
            configure_logging(debug=False, log_file=None)

        text = log_path.read_text(encoding="utf-8")
        assert "HTTP 429 retry" in text
        assert "ya29.supersecret123" not in text
        assert "shh_val" not in text
        assert "[REDACTED]" in text
