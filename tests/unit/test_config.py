"""Unit tests for gyb.exceptions and gyb.config.*."""

from __future__ import annotations

import dataclasses
import os
import stat
import sys
from pathlib import Path

import pytest

from gyb.config import (
    CONFIG_FILENAME,
    EXTRA_ARGS_FILENAME,
    MIN_GMAIL_QUOTA_PER_MINUTE,
    RESERVED_LABELS,
    SYSTEM_LABELS,
    AuthMode,
    GlobalOptions,
    LabelType,
    ProjectConfig,
    TlsVersion,
    default_backup_folder,
    get_executable_dir,
    is_frozen,
    load_extra_api_args,
    load_project_config,
    resolve_ca_bundle,
    resolve_config_dir,
    resolve_explicit_gmail_quota_per_minute,
    save_project_config,
)
from gyb.exceptions import (
    AccountMismatchError,
    ApiError,
    AuthError,
    ConfigError,
    DelegationCheckFailedError,
    GybError,
    MissingClientSecretsError,
    PartialFailureError,
    SchemaVersionError,
    StorageError,
    TokenRefreshError,
    TransportError,
)


class TestExceptions:
    """Verify deterministic exit codes and inheritance hierarchy."""

    @pytest.mark.parametrize(
        ("exc_cls", "expected_code", "expected_base"),
        [
            (GybError, 1, Exception),
            (ConfigError, 3, GybError),
            (AuthError, 9, GybError),
            (MissingClientSecretsError, 14, AuthError),
            (TokenRefreshError, 18, AuthError),
            (DelegationCheckFailedError, 3, AuthError),
            (TransportError, 4, GybError),
            (PartialFailureError, 7, GybError),
            (StorageError, 8, GybError),
            (AccountMismatchError, 5, StorageError),
            (SchemaVersionError, 4, StorageError),
            (ApiError, 1, GybError),
        ],
    )
    def test_exit_codes_and_hierarchy(
        self,
        exc_cls: type[GybError],
        expected_code: int,
        expected_base: type[Exception],
    ) -> None:
        err = exc_cls("boom")
        assert isinstance(err, expected_base)
        assert err.exit_code == expected_code
        assert str(err) == "boom"

    def test_custom_exit_code_and_api_metadata(self) -> None:
        err = ApiError("rate limited", status_code=429, reason="rateLimitExceeded", exit_code=12)
        assert err.exit_code == 12
        assert err.status_code == 429
        assert err.reason == "rateLimitExceeded"


class TestConstants:
    """Verify enums and 1.97-compatible reserved/system label sets."""

    def test_enums(self) -> None:
        assert TlsVersion.TLSv1_2.value == "TLSv1_2"
        assert TlsVersion.TLSv1_3.value == "TLSv1_3"
        assert AuthMode.AUTO.value == "auto"
        assert AuthMode.OAUTH.value == "oauth"
        assert AuthMode.ADC.value == "adc"
        assert LabelType.SYSTEM.value == "system"
        assert LabelType.USER.value == "user"

    def test_label_sets(self) -> None:
        assert len(RESERVED_LABELS) >= 28
        assert {
            "inbox",
            "chat",
            "chats",
            "allmail",
            "muted",
            "archiviert",
            "archivados",
            "snoozed",
            "scheduled",
        } <= RESERVED_LABELS
        assert len(SYSTEM_LABELS) == 13
        assert {"INBOX", "SPAM", "TRASH", "CATEGORY_PERSONAL", "CATEGORY_FORUMS"} <= SYSTEM_LABELS


class TestPaths:
    """Verify OS-native, portable frozen, and explicit path resolution."""

    def test_resolve_config_dir_explicit_wins(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("GYB_CONFIG_DIR", str(tmp_path / "env-dir"))
        explicit = tmp_path / "explicit-dir"
        assert resolve_config_dir(explicit) == explicit

    def test_resolve_config_dir_env_wins_over_default(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        env_dir = tmp_path / "from-env"
        monkeypatch.setenv("GYB_CONFIG_DIR", str(env_dir))
        assert resolve_config_dir() == env_dir

    @pytest.mark.parametrize(
        "marker",
        ["client_secrets.json", "config.toml", "noupdatecheck.txt", "user@example.com.cfg"],
    )
    def test_resolve_config_dir_portable_frozen(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, marker: str
    ) -> None:
        monkeypatch.delenv("GYB_CONFIG_DIR", raising=False)
        monkeypatch.delenv("STATICX_PROG_PATH", raising=False)
        exe_dir = tmp_path / "portable-gyb"
        exe_dir.mkdir()
        (exe_dir / marker).write_text("marker", encoding="utf-8")

        fake_exe = exe_dir / "gyb"
        fake_exe.write_text("", encoding="utf-8")
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        monkeypatch.setattr(sys, "executable", str(fake_exe))

        assert is_frozen() is True
        assert get_executable_dir() == exe_dir.resolve()
        assert resolve_config_dir() == exe_dir.resolve()

    def test_resolve_config_dir_staticx_without_markers_uses_xdg(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("GYB_CONFIG_DIR", raising=False)
        monkeypatch.setattr(sys, "frozen", False, raising=False)
        exe_dir = tmp_path / "staticx-dir"
        exe_dir.mkdir()
        staticx_bin = exe_dir / "gyb"
        staticx_bin.write_text("", encoding="utf-8")
        monkeypatch.setenv("STATICX_PROG_PATH", str(staticx_bin))

        xdg_root = tmp_path / "xdg"
        monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_root))
        monkeypatch.setattr("gyb.config.paths._is_windows", lambda: False)

        assert is_frozen() is True
        assert get_executable_dir() == exe_dir.resolve()
        assert resolve_config_dir() == xdg_root / "gyb"

    def test_resolve_config_dir_posix_home_default(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("GYB_CONFIG_DIR", raising=False)
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        monkeypatch.delenv("STATICX_PROG_PATH", raising=False)
        monkeypatch.setattr(sys, "frozen", False, raising=False)
        monkeypatch.setattr("gyb.config.paths._is_windows", lambda: False)

        def _fake_home() -> Path:
            return tmp_path

        monkeypatch.setattr(Path, "home", staticmethod(_fake_home))

        assert resolve_config_dir() == tmp_path / ".config" / "gyb"

    def test_resolve_config_dir_windows_appdata(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("GYB_CONFIG_DIR", raising=False)
        monkeypatch.delenv("STATICX_PROG_PATH", raising=False)
        monkeypatch.setattr(sys, "frozen", False, raising=False)
        monkeypatch.setattr("gyb.config.paths._is_windows", lambda: True)
        appdata = tmp_path / "AppData" / "Roaming"
        monkeypatch.setenv("APPDATA", str(appdata))
        assert resolve_config_dir() == appdata / "gyb"

        monkeypatch.delenv("APPDATA", raising=False)

        def _fake_home() -> Path:
            return tmp_path

        monkeypatch.setattr(Path, "home", staticmethod(_fake_home))
        assert resolve_config_dir() == tmp_path / "AppData" / "Roaming" / "gyb"

    def test_default_backup_folder(self) -> None:
        assert default_backup_folder("alice@example.com") == Path(
            "GYB-GMail-Backup-alice@example.com"
        )

    def test_resolve_ca_bundle_explicit_and_missing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("SSL_CERT_FILE", raising=False)
        ca = tmp_path / "custom.pem"
        ca.write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")
        assert resolve_ca_bundle(ca) == ca

        with pytest.raises(ConfigError, match="CA bundle file not found"):
            resolve_ca_bundle(tmp_path / "missing.pem")

    def test_resolve_ca_bundle_env_and_repo_default(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        env_ca = tmp_path / "env.pem"
        env_ca.write_text("pem", encoding="utf-8")
        monkeypatch.setenv("SSL_CERT_FILE", str(env_ca))
        assert resolve_ca_bundle() == env_ca

        monkeypatch.delenv("SSL_CERT_FILE", raising=False)
        resolved = resolve_ca_bundle()
        assert resolved is not None
        assert resolved.name == "cacerts.pem"
        assert resolved.is_file()

    def test_resolve_ca_bundle_frozen_meipass(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("SSL_CERT_FILE", raising=False)
        exe_dir = tmp_path / "bin"
        exe_dir.mkdir()
        meipass_dir = tmp_path / "meipass"
        meipass_dir.mkdir()
        bundled = meipass_dir / "cacerts.pem"
        bundled.write_text("pem", encoding="utf-8")

        monkeypatch.setattr(sys, "frozen", True, raising=False)
        monkeypatch.setattr(sys, "executable", str(exe_dir / "gyb"))
        monkeypatch.setattr(sys, "_MEIPASS", str(meipass_dir), raising=False)

        assert resolve_ca_bundle() == bundled


class TestSettings:
    """Verify ProjectConfig, extra-args.txt, and GlobalOptions."""

    def test_project_config_missing_returns_empty(self, tmp_path: Path) -> None:
        cfg = load_project_config(tmp_path)
        assert cfg == ProjectConfig()

    def test_project_config_save_and_load_roundtrip(self, tmp_path: Path) -> None:
        cfg = ProjectConfig(
            project_id="gyb-prod-123",
            service_account_email="gyb@gyb-prod-123.iam.gserviceaccount.com",
            service_account_client_id="109876543210987654321",
        )
        saved_path = save_project_config(tmp_path / "nested", cfg)
        assert saved_path == tmp_path / "nested" / CONFIG_FILENAME
        assert saved_path.is_file()

        if os.name != "nt":
            mode = stat.S_IMODE(saved_path.stat().st_mode)
            assert mode == 0o600

        loaded = load_project_config(tmp_path / "nested")
        assert loaded == cfg

    def test_project_config_flat_toml_and_validation_errors(self, tmp_path: Path) -> None:
        config_path = tmp_path / CONFIG_FILENAME
        config_path.write_text(
            'project_id = "flat-proj"\n'
            'service_account_email = "sa@flat-proj.iam.gserviceaccount.com"\n',
            encoding="utf-8",
        )
        loaded = load_project_config(tmp_path)
        assert loaded.project_id == "flat-proj"
        assert loaded.service_account_email == "sa@flat-proj.iam.gserviceaccount.com"
        assert loaded.service_account_client_id is None

        config_path.write_text("project_id = 12345\n", encoding="utf-8")
        with pytest.raises(ConfigError, match="Expected string"):
            load_project_config(tmp_path)

        config_path.write_text("not = [valid toml\n", encoding="utf-8")
        with pytest.raises(ConfigError, match="Failed to parse"):
            load_project_config(tmp_path)

    def test_load_extra_api_args_case_sensitive(self, tmp_path: Path) -> None:
        assert load_extra_api_args(tmp_path) == {"prettyPrint": False}
        assert load_extra_api_args(tmp_path, debug=True) == {"prettyPrint": True}

        extra_file = tmp_path / EXTRA_ARGS_FILENAME
        extra_file.write_text(
            "[extra-args]\nquotaUser = custom-user\nuserIp = 192.0.2.1\n",
            encoding="utf-8",
        )
        args = load_extra_api_args(tmp_path, debug=False)
        assert args == {
            "prettyPrint": False,
            "quotaUser": "custom-user",
            "userIp": "192.0.2.1",
        }

        extra_file.write_text("not-a-valid-ini-header\n", encoding="utf-8")
        with pytest.raises(ConfigError, match="Failed to parse"):
            load_extra_api_args(tmp_path)

    def test_global_options_immutability_and_tls_validation(self, tmp_path: Path) -> None:
        opts = GlobalOptions(
            email="u@example.com",
            config_dir=tmp_path,
            tls_min_version=TlsVersion.TLSv1_2,
            tls_max_version=TlsVersion.TLSv1_3,
        )
        assert opts.enable_http2 is True
        with pytest.raises(dataclasses.FrozenInstanceError):
            opts.email = "other@example.com"  # type: ignore[misc]

    def test_gmail_quota_per_minute_config_env_cli_precedence_and_validation(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from click.testing import CliRunner

        from gyb.cli.main import cli

        monkeypatch.delenv("GYB_GMAIL_QUOTA_PER_MINUTE_PER_USER", raising=False)
        monkeypatch.delenv("GYB_GMAIL_QUOTA_PER_MINUTE", raising=False)

        # 1. Default -> None (uses GmailClient 6,000 default)
        assert resolve_explicit_gmail_quota_per_minute(GlobalOptions(config_dir=tmp_path)) is None

        # 2. config.toml roundtrip & resolution (writes gmail_quota_per_minute_per_user)
        cfg_unlim = ProjectConfig(project_id="gyb-legacy", gmail_quota_per_minute="unlimited")
        save_project_config(tmp_path, cfg_unlim)
        assert 'gmail_quota_per_minute_per_user = "unlimited"' in (
            tmp_path / CONFIG_FILENAME
        ).read_text(encoding="utf-8")
        loaded_unlim = load_project_config(tmp_path)
        assert loaded_unlim.gmail_quota_per_minute == "unlimited"
        assert (
            resolve_explicit_gmail_quota_per_minute(GlobalOptions(config_dir=tmp_path))
            == "unlimited"
        )

        # Backward-compatible read of legacy key gmail_quota_per_minute
        (tmp_path / CONFIG_FILENAME).write_text(
            '[project]\nproject_id = "gyb-old"\ngmail_quota_per_minute = 12000\n',
            encoding="utf-8",
        )
        assert load_project_config(tmp_path).gmail_quota_per_minute == 12000

        cfg = ProjectConfig(project_id="gyb-custom", gmail_quota_per_minute=20000)
        save_project_config(tmp_path, cfg)
        loaded = load_project_config(tmp_path)
        assert loaded.gmail_quota_per_minute == 20000
        assert resolve_explicit_gmail_quota_per_minute(GlobalOptions(config_dir=tmp_path)) == 20000

        # 3. Env var overrides config.toml (both new and legacy env var names), CLI wins
        monkeypatch.setenv("GYB_GMAIL_QUOTA_PER_MINUTE", "unlimited")
        assert (
            resolve_explicit_gmail_quota_per_minute(GlobalOptions(config_dir=tmp_path))
            == "unlimited"
        )
        monkeypatch.setenv("GYB_GMAIL_QUOTA_PER_MINUTE_PER_USER", "15000")
        assert resolve_explicit_gmail_quota_per_minute(GlobalOptions(config_dir=tmp_path)) == 15000
        assert (
            resolve_explicit_gmail_quota_per_minute(
                GlobalOptions(config_dir=tmp_path, gmail_quota_per_minute=18000)
            )
            == 18000
        )

        # 4. Validation rejects values < MIN_GMAIL_QUOTA_PER_MINUTE or non-int/non-unlimited
        with pytest.raises(ConfigError, match=str(MIN_GMAIL_QUOTA_PER_MINUTE)):
            GlobalOptions(config_dir=tmp_path, gmail_quota_per_minute=10)

        (tmp_path / CONFIG_FILENAME).write_text(
            "[project]\ngmail_quota_per_minute_per_user = true\n",
            encoding="utf-8",
        )
        with pytest.raises(ConfigError, match="unlimited"):
            load_project_config(tmp_path)

        (tmp_path / CONFIG_FILENAME).write_text(
            "[project]\ngmail_quota_per_minute_per_user = 30\n",
            encoding="utf-8",
        )
        with pytest.raises(ConfigError, match=str(MIN_GMAIL_QUOTA_PER_MINUTE)):
            load_project_config(tmp_path)

        # 5. CLI 'auth status' displays configured quota (both 'unlimited' and numeric)
        monkeypatch.delenv("GYB_GMAIL_QUOTA_PER_MINUTE_PER_USER", raising=False)
        monkeypatch.delenv("GYB_GMAIL_QUOTA_PER_MINUTE", raising=False)
        save_project_config(
            tmp_path, ProjectConfig(project_id="gyb-legacy", gmail_quota_per_minute="unlimited")
        )
        runner = CliRunner()
        res = runner.invoke(
            cli,
            ["auth", "status", "--config-dir", str(tmp_path), "--no-update-check"],
        )
        assert res.exit_code == 0, res.output
        assert "unlimited (legacy quota still applies)" in res.output

        res_cli_override = runner.invoke(
            cli,
            [
                "auth",
                "status",
                "--config-dir",
                str(tmp_path),
                "--gmail-quota-per-minute-per-user",
                "9000",
                "--no-update-check",
            ],
        )
        assert res_cli_override.exit_code == 0, res_cli_override.output
        assert "9,000 units/min (configured)" in res_cli_override.output

        with pytest.raises(ConfigError, match="Invalid TLS bounds"):
            GlobalOptions(
                config_dir=tmp_path,
                tls_min_version=TlsVersion.TLSv1_3,
                tls_max_version=TlsVersion.TLSv1_2,
            )

    def test_progress_config_commented_roundtrip_and_validation(self, tmp_path: Path) -> None:
        from gyb.config.settings import DEFAULT_PROGRESS_METRICS, ProgressConfig

        # 1. Default save writes commented [progress] section
        save_project_config(tmp_path, ProjectConfig(project_id="gyb-prog"))
        raw = (tmp_path / CONFIG_FILENAME).read_text(encoding="utf-8")
        assert "[progress]" in raw
        assert "# Available: rate_1s, rate_1m, rate_30m, rate_1h, rate_total, eta, eta_time" in raw
        loaded_default = load_project_config(tmp_path)
        assert loaded_default.progress.metrics == DEFAULT_PROGRESS_METRICS
        assert loaded_default.progress.mode == "auto"
        assert loaded_default.progress.interval_seconds == 0.0

        # 2. Custom [progress] roundtrips cleanly (including empty metrics list)
        custom = ProgressConfig(
            metrics=("rate_1s", "rate_1h", "rate_total", "eta", "eta_time"),
            mode="newline",
            interval_seconds=60.0,
        )
        save_project_config(tmp_path, ProjectConfig(project_id="gyb-prog", progress=custom))
        loaded_custom = load_project_config(tmp_path)
        assert loaded_custom.progress == custom

        empty = ProgressConfig(metrics=(), mode="inline", interval_seconds=0.5)
        save_project_config(tmp_path, ProjectConfig(project_id="gyb-prog", progress=empty))
        assert load_project_config(tmp_path).progress == empty

        # 3. Validation rejects unknown metric, invalid mode, and negative interval
        (tmp_path / CONFIG_FILENAME).write_text(
            '[progress]\nmetrics = ["rate_bogus"]\n', encoding="utf-8"
        )
        with pytest.raises(ConfigError, match="Unknown metric"):
            load_project_config(tmp_path)

        (tmp_path / CONFIG_FILENAME).write_text('[progress]\nmode = "fancy"\n', encoding="utf-8")
        with pytest.raises(ConfigError, match=r"progress\.mode"):
            load_project_config(tmp_path)

        (tmp_path / CONFIG_FILENAME).write_text(
            "[progress]\ninterval_seconds = -5\n", encoding="utf-8"
        )
        with pytest.raises(ConfigError, match="interval_seconds"):
            load_project_config(tmp_path)
