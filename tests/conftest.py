"""Shared pytest fixtures for GYB 2.0 unit tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner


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
