"""Unit tests for the Click CLI skeleton, shared option merging, and output formatting."""

from __future__ import annotations

import io
import ssl
from collections.abc import Iterator
from pathlib import Path

import click
import pytest
from click.testing import CliRunner

from gyb import __version__
from gyb.cli import (
    ProgressReporter,
    cli,
    common_options,
    format_bytes,
    get_global_options,
)
from gyb.config import AuthMode, GlobalOptions, TlsVersion
from gyb.exceptions import AccountMismatchError, MissingClientSecretsError


@pytest.fixture
def isolated_cli_commands() -> Iterator[None]:
    """Snapshot and restore root CLI commands around tests that register probe commands."""
    original = dict(cli.commands)
    try:
        yield
    finally:
        cli.commands.clear()
        cli.commands.update(original)


class TestRootVersionAndHelp:
    """Verify --version, --short-version, --help, and empty invocation."""

    def test_short_version(self, cli_runner: CliRunner, isolated_env: Path) -> None:
        result = cli_runner.invoke(cli, ["--short-version"])
        assert result.exit_code == 0
        assert result.output.strip() == __version__

    def test_full_version(self, cli_runner: CliRunner, isolated_env: Path) -> None:
        result = cli_runner.invoke(cli, ["--version"])
        assert result.exit_code == 0
        assert f"Got Your Back {__version__}" in result.output
        assert "Python 3." in result.output
        assert ssl.OPENSSL_VERSION in result.output
        assert "google-api-python-client" in result.output
        assert "modern-httplib2" in result.output

    def test_help_and_no_subcommand(self, cli_runner: CliRunner, isolated_env: Path) -> None:
        help_result = cli_runner.invoke(cli, ["--help"])
        assert help_result.exit_code == 0
        assert "Got Your Back (GYB)" in help_result.output
        assert "--email" in help_result.output
        assert "--quiet" in help_result.output

        bare_result = cli_runner.invoke(cli, [])
        assert bare_result.exit_code == 0
        assert "Usage:" in bare_result.output

    def test_command_help_summaries_never_truncate_at_80_columns(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
    ) -> None:
        for argv in (
            ["--help"],
            ["auth", "--help"],
            ["labels", "--help"],
            ["project", "--help"],
            ["completion", "--help"],
        ):
            res = cli_runner.invoke(cli, argv, terminal_width=80)
            assert res.exit_code == 0, res.output
            commands_section = res.output.split("Commands:\n", 1)[1]
            assert "..." not in commands_section, (
                f"Truncated command summary in {' '.join(argv)}:\n{commands_section}"
            )
            assert "sqlite" not in commands_section.lower()

    def test_all_cli_commands_and_options_documented_in_commands_md(self) -> None:
        """Enforce that every CLI subcommand and option stays documented in docs/commands.md."""
        repo_root = Path(__file__).resolve().parents[2]
        doc = (repo_root / "docs" / "commands.md").read_text(encoding="utf-8")
        missing: list[str] = []

        def _walk(cmd: click.Command, path: str) -> None:
            if path and f"`gyb {path}" not in doc and f"`{path}`" not in doc:
                # Allow `gyb completion {bash|zsh|fish|powershell}` grouped header
                leaf = path.split()[-1]
                if not (path.startswith("completion ") and f"{leaf}" in doc):
                    missing.append(f"command: gyb {path}")
            for param in cmd.params:
                if isinstance(param, click.Option):
                    for opt in (*param.opts, *param.secondary_opts):
                        if f"`{opt}`" not in doc and f"`{opt} " not in doc:
                            missing.append(f"option on 'gyb {path or '<root>'}': {opt}")
            if isinstance(cmd, click.Group):
                for name, sub in sorted(cmd.commands.items()):
                    _walk(sub, f"{path} {name}".strip())

        _walk(cli, "")
        assert not missing, (
            "CLI commands/options missing from docs/commands.md "
            "(also remember to sync Command-Reference.md in the GitHub Wiki!):\n  - "
            + "\n  - ".join(missing)
        )

    def test_legacy_198_invocations_fail_with_syntax_guidance(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
    ) -> None:
        # 1. Implicit backup (gyb --email u@d [-s]) must NOT silently exit 0
        res_implicit = cli_runner.invoke(cli, ["--email", "alice@example.com", "-s"])
        assert res_implicit.exit_code == 3
        assert "Missing subcommand" in res_implicit.output
        assert "gyb backup -e alice@example.com -s" in res_implicit.output
        assert "docs/migrating.md" in res_implicit.output

        # 2. Legacy --action flag
        res_action = cli_runner.invoke(cli, ["--email", "alice@example.com", "--action", "restore"])
        assert res_action.exit_code == 3
        assert "replaced '--action <command>' with positional subcommands" in res_action.output
        assert "gyb restore -e <email>" in res_action.output
        assert "docs/migrating.md" in res_action.output

        # 3. Subcommand-only flag placed before subcommand
        res_order = cli_runner.invoke(
            cli, ["--email", "alice@example.com", "--local-folder", "./bak", "backup"]
        )
        assert res_order.exit_code == 3
        assert "Option '--local-folder' must be placed after a subcommand" in res_order.output
        assert "docs/migrating.md" in res_order.output

        # 4. Retired 1.9x commands (direct & via --action)
        for args, expected in (
            (["backup-chat", "-e", "alice@example.com"], "Chats_restored"),
            (["--action", "split-mbox"], "export-mbox --max-size-mb"),
            (["split-mbox", "-f", "./bak"], "restore-mbox"),
        ):
            res_ret = cli_runner.invoke(cli, args)
            assert res_ret.exit_code == 3
            assert expected in res_ret.output
            assert "docs/migrating.md" in res_ret.output


class TestSharedOptionsMerging:
    """Verify global flags work before, after, or split across root and subcommand."""

    def test_flags_before_and_after_subcommand(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        isolated_cli_commands: None,
        tmp_path: Path,
    ) -> None:
        captured: list[GlobalOptions] = []

        @click.command("probe")
        @click.option("-q", "--search", default="", help="Search query")
        @common_options
        @click.pass_obj
        def probe_cmd(opts: GlobalOptions, search: str) -> None:
            captured.append(opts)
            click.echo(f"search={search}")

        cli.add_command(probe_cmd)

        ca_file = tmp_path / "ca.pem"
        ca_file.write_text("pem", encoding="utf-8")
        custom_cfg = tmp_path / "cfg"

        # Case 1: all global flags BEFORE subcommand
        res_before = cli_runner.invoke(
            cli,
            [
                "-e",
                "alice@example.com",
                "-s",
                "--service-account-email",
                "sa@proj.iam.gserviceaccount.com",
                "--use-admin",
                "admin@example.com",
                "--config-dir",
                str(custom_cfg),
                "--tls-min-version",
                "TLSv1_2",
                "--tls-max-version",
                "TLSv1_3",
                "--ca-file",
                str(ca_file),
                "--no-http2",
                "--no-update-check",
                "--debug",
                "--quiet",
                "probe",
                "-q",
                "from:boss",
            ],
        )
        assert res_before.exit_code == 0, res_before.output
        assert "search=from:boss" in res_before.output

        # Case 2: all global flags AFTER subcommand (including --config-folder alias)
        res_after = cli_runner.invoke(
            cli,
            [
                "probe",
                "-q",
                "from:boss",
                "-e",
                "alice@example.com",
                "-s",
                "--service-account-email",
                "sa@proj.iam.gserviceaccount.com",
                "--use-admin",
                "admin@example.com",
                "--config-folder",
                str(custom_cfg),
                "--tls-min-version",
                "TLSv1_2",
                "--tls-max-version",
                "TLSv1_3",
                "--ca-file",
                str(ca_file),
                "--no-http2",
                "--no-update-check",
                "--debug",
                "--quiet",
            ],
        )
        assert res_after.exit_code == 0, res_after.output
        assert len(captured) == 2
        assert captured[0] == captured[1]
        assert captured[0].email == "alice@example.com"
        assert captured[0].auth_mode == AuthMode.ADC
        assert captured[0].service_account_email == "sa@proj.iam.gserviceaccount.com"
        assert captured[0].use_admin == "admin@example.com"
        assert captured[0].config_dir == custom_cfg
        assert captured[0].tls_min_version == TlsVersion.TLSv1_2
        assert captured[0].tls_max_version == TlsVersion.TLSv1_3
        assert captured[0].ca_file == ca_file
        assert captured[0].enable_http2 is False
        assert captured[0].no_update_check is True
        assert captured[0].debug is True
        assert captured[0].quiet is True

    def test_precedence_cli_over_env_and_split_tls_bounds(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        isolated_cli_commands: None,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("GYB_EMAIL", "env@example.com")
        monkeypatch.setenv("GYB_SERVICE_ACCOUNT_EMAIL", "env-sa@proj.iam.gserviceaccount.com")
        captured: list[GlobalOptions] = []

        @click.command("check")
        @common_options
        @click.pass_context
        def check_cmd(ctx: click.Context) -> None:
            captured.append(get_global_options(ctx))

        cli.add_command(check_cmd)

        # Root CLI flag must beat envvar even when subcommand also binds envvar
        res = cli_runner.invoke(
            cli,
            [
                "-e",
                "cli@example.com",
                "--tls-max-version",
                "TLSv1_2",
                "check",
                "--tls-min-version",
                "TLSv1_2",
                "--no-update-check",
            ],
        )
        assert res.exit_code == 0, res.output
        assert captured[0].email == "cli@example.com"
        assert captured[0].service_account_email == "env-sa@proj.iam.gserviceaccount.com"
        assert captured[0].tls_min_version == TlsVersion.TLSv1_2
        assert captured[0].tls_max_version == TlsVersion.TLSv1_2

    def test_conflicting_auth_and_tls_flags_exit_3(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        isolated_cli_commands: None,
    ) -> None:
        @click.command("noop")
        @common_options
        def noop_cmd() -> None:
            pass

        cli.add_command(noop_cmd)

        conflict_auth = cli_runner.invoke(
            cli, ["-s", "noop", "--auth-mode", "oauth", "--no-update-check"]
        )
        assert conflict_auth.exit_code == 3
        assert "ERROR:" in conflict_auth.output

        conflict_tls = cli_runner.invoke(
            cli,
            [
                "noop",
                "--tls-min-version",
                "TLSv1_3",
                "--tls-max-version",
                "TLSv1_2",
                "--no-update-check",
            ],
        )
        assert conflict_tls.exit_code == 3
        assert "ERROR:" in conflict_tls.output

    def test_post_subcommand_no_update_check_prevents_network_call(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        isolated_cli_commands: None,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        calls: list[bool] = []

        def spy_check(**kwargs: object) -> None:
            calls.append(bool(kwargs.get("no_update_check")))

        monkeypatch.setattr("gyb.cli.common.check_for_update", spy_check)

        @click.command("run")
        @common_options
        def run_cmd() -> None:
            click.echo("ok")

        cli.add_command(run_cmd)
        result = cli_runner.invoke(cli, ["run", "--no-update-check"])
        assert result.exit_code == 0
        assert calls == [True]


class TestErrorAndInterruptHandling:
    """Verify GybError exit codes and KeyboardInterrupt handling."""

    @pytest.mark.parametrize(
        ("exc", "expected_code"),
        [
            (AccountMismatchError("wrong account"), 5),
            (MissingClientSecretsError("missing client_secrets.json"), 14),
        ],
    )
    def test_gyb_error_formats_and_exits(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        isolated_cli_commands: None,
        exc: Exception,
        expected_code: int,
    ) -> None:
        @click.command("fail")
        @common_options
        def fail_cmd() -> None:
            raise exc

        cli.add_command(fail_cmd)
        result = cli_runner.invoke(cli, ["fail", "--no-update-check"])
        assert result.exit_code == expected_code
        assert f"ERROR: {exc}" in result.output

    def test_keyboard_interrupt_exits_4(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        isolated_cli_commands: None,
    ) -> None:
        @click.command("interrupt")
        @common_options
        def interrupt_cmd() -> None:
            raise KeyboardInterrupt

        cli.add_command(interrupt_cmd)
        result = cli_runner.invoke(cli, ["interrupt", "--no-update-check"])
        assert result.exit_code == 4


class TestOutputHelpers:
    """Verify format_bytes and ProgressReporter across TTY, debug, and quiet modes."""

    @pytest.mark.parametrize(
        ("num_bytes", "expected"),
        [
            (0, "0 B"),
            (512, "512 B"),
            (1024, "1.00 KB"),
            (1536, "1.50 KB"),
            (1024 * 1024, "1.00 MB"),
            (2 * 1024 * 1024 * 1024, "2.00 GB"),
            (-2048, "-2.00 KB"),
        ],
    )
    def test_format_bytes(self, num_bytes: int, expected: str) -> None:
        assert format_bytes(num_bytes) == expected

    def test_progress_reporter_tty_rewrites_and_pads(self) -> None:
        buf = io.StringIO()
        with ProgressReporter(stream=buf, is_tty=True) as progress:
            progress.update("Backing up 10/100 messages")
            progress.update("Done 100")
        output = buf.getvalue()
        assert output.startswith("\rBacking up 10/100 messages\rDone 100")
        assert output.endswith("\n")

    def test_progress_reporter_debug_and_non_tty_newlines(self) -> None:
        debug_buf = io.StringIO()
        with ProgressReporter(stream=debug_buf, is_tty=True, debug=True) as progress:
            progress.update("step 1")
            progress.finish("complete")
        assert debug_buf.getvalue() == "step 1\ncomplete\n"

        pipe_buf = io.StringIO()
        with ProgressReporter(stream=pipe_buf, is_tty=False) as progress:
            progress.update("line 1")
            progress.update("line 2")
        assert pipe_buf.getvalue() == "line 1\nline 2\n"

    def test_progress_reporter_quiet_suppresses_all_output(self) -> None:
        buf = io.StringIO()
        with ProgressReporter(stream=buf, is_tty=True, quiet=True) as progress:
            progress.update("should not print")
            progress.finish("also silent")
        assert buf.getvalue() == ""
