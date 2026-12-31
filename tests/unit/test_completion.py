"""Unit and shell-integration tests for ``gyb completion`` (bash, zsh, fish, powershell)."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from gyb.cli import cli
from gyb.cli.completion_cmd import (
    detect_target_shells,
    install_shell_completions,
    normalize_shell_name,
    uninstall_shell_completions,
)
from gyb.exceptions import ConfigError


class TestCompletionScriptsAndEngine:
    """Verify script emission and live Click completion responses across all 4 shells."""

    @pytest.mark.parametrize(
        ("subcmd", "expected_snippet"),
        [
            ("bash", "_gyb_completion_setup"),
            ("zsh", "#compdef gyb"),
            ("fish", "complete --no-files --command gyb"),
            ("powershell", "Register-ArgumentCompleter -Native -CommandName @('gyb', 'gyb.exe')"),
        ],
    )
    def test_completion_subcommands_emit_scripts(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        subcmd: str,
        expected_snippet: str,
    ) -> None:
        res = cli_runner.invoke(cli, ["completion", subcmd, "--no-update-check"])
        assert res.exit_code == 0, res.output
        assert expected_snippet in res.output

    def test_normalize_shell_name_aliases_and_errors(self) -> None:
        assert normalize_shell_name("pwsh") == "powershell"
        assert normalize_shell_name("PowerShell") == "powershell"
        assert normalize_shell_name("ZSH") == "zsh"
        with pytest.raises(ConfigError, match="Unsupported shell"):
            normalize_shell_name("tcsh")

    @pytest.mark.parametrize(
        ("instruction", "words", "cword", "expected_tokens"),
        [
            ("bash_complete", "gyb rest", "1", ["restore", "restore-group", "restore-mbox"]),
            ("zsh_complete", "gyb rest", "1", ["restore", "restore-group", "restore-mbox"]),
            ("powershell_complete", "gyb rest", "1", ["restore", "restore-group", "restore-mbox"]),
            (
                "zsh_complete",
                "gyb auth login --scopes ",
                "4",
                ["backup", "full", "modify", "restore"],
            ),
            # Resilient parsing: legacy subcommand-only flag before subcommand must not crash <TAB>
            ("zsh_complete", "gyb --folder /tmp rest", "3", ["restore", "restore-mbox"]),
        ],
    )
    def test_dynamic_completion_responses(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        instruction: str,
        words: str,
        cword: str,
        expected_tokens: list[str],
    ) -> None:
        res = cli_runner.invoke(
            cli,
            [],
            env={
                "_GYB_COMPLETE": instruction,
                "COMP_WORDS": words,
                "COMP_CWORD": cword,
            },
        )
        assert res.exit_code == 0, res.output
        for tok in expected_tokens:
            assert tok in res.output

    def test_offline_saved_email_completion(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
    ) -> None:
        cfg_dir = isolated_env / "cfg"
        tokens_dir = cfg_dir / "tokens"
        tokens_dir.mkdir(parents=True)
        (tokens_dir / "admin@pdl.jaylee.us.json").write_text("{}", encoding="utf-8")
        (tokens_dir / "other@example.org.json").write_text("{}", encoding="utf-8")
        (cfg_dir / "legacy@pdl.jaylee.us.cfg").write_text("{}", encoding="utf-8")

        res = cli_runner.invoke(
            cli,
            [],
            env={
                "GYB_CONFIG_DIR": str(cfg_dir),
                "_GYB_COMPLETE": "zsh_complete",
                "COMP_WORDS": "gyb backup --email a",
                "COMP_CWORD": "3",
            },
        )
        assert res.exit_code == 0, res.output
        assert "admin@pdl.jaylee.us" in res.output
        assert "other@example.org" not in res.output

    @pytest.mark.skipif(
        sys.platform == "win32" or shutil.which("bash") is None,
        reason="POSIX bash not installed (Windows bash.exe may be WSL stub)",
    )
    def test_generated_bash_script_sources_cleanly_in_system_bash(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
    ) -> None:
        script = cli_runner.invoke(cli, ["completion", "bash", "--no-update-check"]).output
        proc = subprocess.run(
            ["bash", "-c", script],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert proc.stderr == ""

    @pytest.mark.skipif(shutil.which("zsh") is None, reason="zsh not installed")
    def test_generated_zsh_script_sources_cleanly_without_prior_compinit(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
    ) -> None:
        script = cli_runner.invoke(cli, ["completion", "zsh", "--no-update-check"]).output
        proc = subprocess.run(
            ["zsh", "-f", "-c", script],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr


class TestCompletionInstallAndUninstall:
    """Verify idempotent install and clean uninstall across user and machine scopes."""

    def test_install_and_uninstall_all_user_shells(
        self,
        cli_runner: CliRunner,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        fake_home = tmp_path / "home"
        fake_cfg = tmp_path / "cfg"
        fake_xdg_cfg = fake_home / ".config"
        fake_xdg_data = fake_home / ".local" / "share"
        fake_home.mkdir()
        (fake_home / ".zshrc").write_text("# existing zshrc\nexport FOO=1\n", encoding="utf-8")
        (fake_home / ".bashrc").write_text("# existing bashrc\n", encoding="utf-8")
        (fake_xdg_cfg / "fish").mkdir(parents=True)

        monkeypatch.setenv("HOME", str(fake_home))
        monkeypatch.setenv("USERPROFILE", str(fake_home))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(fake_xdg_cfg))
        monkeypatch.setenv("XDG_DATA_HOME", str(fake_xdg_data))
        monkeypatch.setenv("SHELL", "/bin/zsh")

        shells = detect_target_shells(home=fake_home, platform_name="darwin")
        assert set(shells) == {"zsh", "bash", "fish"}

        # Run CLI install twice across all user shells to verify idempotency (single marker block)
        explicit_shells = ("zsh", "bash", "fish", "pwsh")
        for _ in range(2):
            res_auto = cli_runner.invoke(
                cli,
                [
                    "--config-dir",
                    str(fake_cfg),
                    "--no-update-check",
                    "completion",
                    "install",
                ],
            )
            assert res_auto.exit_code == 0, res_auto.output
            for sh in explicit_shells:
                res_sh = cli_runner.invoke(
                    cli,
                    [
                        "--config-dir",
                        str(fake_cfg),
                        "--no-update-check",
                        "completion",
                        "install",
                        "--shell",
                        sh,
                    ],
                )
                assert res_sh.exit_code == 0, res_sh.output

        zshrc_text = (fake_home / ".zshrc").read_text(encoding="utf-8")
        assert zshrc_text.count("# >>> gyb completion >>>") == 1
        assert "# existing zshrc" in zshrc_text
        assert (fake_cfg / "completions" / "gyb.zsh").is_file()
        assert (fake_cfg / "completions" / "gyb.bash").is_file()
        assert (fake_xdg_data / "bash-completion" / "completions" / "gyb").is_file()
        assert (fake_xdg_cfg / "fish" / "completions" / "gyb.fish").is_file()
        assert (fake_cfg / "completions" / "gyb.ps1").is_file()

        # Uninstall cleans up blocks while preserving user's existing rc lines
        res_un = cli_runner.invoke(
            cli,
            [
                "--config-dir",
                str(fake_cfg),
                "--no-update-check",
                "completion",
                "uninstall",
            ],
        )
        assert res_un.exit_code == 0, res_un.output
        zshrc_after = (fake_home / ".zshrc").read_text(encoding="utf-8")
        assert "# >>> gyb completion >>>" not in zshrc_after
        assert "# existing zshrc" in zshrc_after
        assert not (fake_cfg / "completions" / "gyb.zsh").exists()
        assert not (fake_xdg_cfg / "fish" / "completions" / "gyb.fish").exists()

    def test_machine_scope_preserves_signed_ps1_and_uninstalls_cleanly(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        app_dir = tmp_path / "GYB"
        app_dir.mkdir()
        signed_ps1 = app_dir / "gyb-completion.ps1"
        signed_content = (
            "# pre-signed script\n"
            "# SIG # Begin signature block\n"
            "# FAKECERT\n"
            "# SIG # End signature block\n"
        )
        signed_ps1.write_text(signed_content, encoding="utf-8")

        fake_win = tmp_path / "Windows"
        ps5_dir = fake_win / "System32" / "WindowsPowerShell" / "v1.0"
        ps5_dir.mkdir(parents=True)
        fake_pf = tmp_path / "ProgramFiles"
        ps7_dir = fake_pf / "PowerShell" / "7"
        ps7_dir.mkdir(parents=True)

        monkeypatch.setenv("SYSTEMROOT", str(fake_win))
        monkeypatch.setenv("PROGRAMFILES", str(fake_pf))
        monkeypatch.delenv("GYB_TEST_MACHINE_PROFILE", raising=False)

        installed = install_shell_completions(
            cli,
            scope="machine",
            install_dir=app_dir,
        )
        assert len(installed) == 2
        # Signed file MUST NOT be overwritten
        assert signed_ps1.read_text(encoding="utf-8") == signed_content
        assert (ps5_dir / "profile.ps1").is_file()
        assert (ps7_dir / "profile.ps1").is_file()
        assert "gyb-completion.ps1" in (ps5_dir / "profile.ps1").read_text(encoding="utf-8")

        removed = uninstall_shell_completions(scope="machine")
        assert len(removed) == 2
        # Empty profile.ps1 files created solely by GYB are deleted cleanly
        assert not (ps5_dir / "profile.ps1").exists()
        assert not (ps7_dir / "profile.ps1").exists()
