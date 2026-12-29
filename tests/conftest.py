"""Shared pytest fixtures for GYB 2.0 unit tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner


@pytest.fixture(autouse=True)
def _suppress_default_html_reports(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent unrelated tests from writing gyb-report-*.html files into the repo CWD.

    Tests that exercise default HTML report generation explicitly unset ``GYB_NO_REPORT``
    (and ``chdir`` to ``tmp_path``) or pass ``--report-file`` / ``--report-location``.
    """
    monkeypatch.setenv("GYB_NO_REPORT", "1")


@pytest.fixture
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Isolate GYB config and auth environment variables to a temporary directory."""
    config_dir = tmp_path / "gyb-config"
    config_dir.mkdir()
    for var in (
        "GYB_CONFIG_DIR",
        "GYB_EMAIL",
        "GYB_SERVICE_ACCOUNT_EMAIL",
        "GYB_NO_UPDATE_CHECK",
        "SSL_CERT_FILE",
        "STATICX_PROG_PATH",
        "XDG_CONFIG_HOME",
        "APPDATA",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("GYB_CONFIG_DIR", str(config_dir))
    return config_dir


@pytest.fixture
def cli_runner() -> CliRunner:
    """Return a Click CLI test runner."""
    return CliRunner()
