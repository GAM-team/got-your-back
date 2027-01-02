"""Root Click CLI group, version reporting, error handling, and command registration.

IMPORTANT: When adding, renaming, or changing CLI commands or options anywhere under
``src/gyb/cli/``, you MUST update ``docs/commands.md`` AND sync ``Command-Reference.md``
in the GitHub Wiki.
"""

from __future__ import annotations

import logging
import os
import platform
import ssl
import struct
import sys
import threading
import time
from collections.abc import Sequence
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as pkg_version
from pathlib import Path
from typing import Any

import click

from gyb import __author__, __email__, __version__, __website__
from gyb.api.rate_limit import clear_shutdown, request_shutdown
from gyb.api.transport import (
    DEFAULT_TLS_PROBE_HOST,
    DEFAULT_TLS_PROBE_MTLS_HOST,
    is_mtls_enabled,
    probe_tls_connection,
    resolve_address_family,
)
from gyb.cli.auth_cmd import (
    auth_check_sa_command,
    auth_group,
    auth_revoke_command,
)
from gyb.cli.backup_cmd import backup_command
from gyb.cli.common import (
    common_options,
    get_global_options,
    has_commandline_global_options,
)
from gyb.cli.completion_cmd import completion_group
from gyb.cli.diagnose_cmd import diagnose_command
from gyb.cli.labels_cmd import (
    labels_create_command,
    labels_group,
    labels_list_command,
    labels_purge_command,
)
from gyb.cli.mailbox_cmd import (
    count_command,
    estimate_command,
    purge_command,
    quota_command,
)
from gyb.cli.output import print_error
from gyb.cli.project_cmd import (
    project_create_command,
    project_delete_command,
    project_get_quota_command,
    project_group,
)
from gyb.cli.restore_cmd import (
    restore_command,
    restore_group_command,
    restore_mbox_command,
)
from gyb.cli.storage_cmd import export_mbox_command, reindex_command, upgrade_db_command
from gyb.config.constants import AuthMode
from gyb.config.paths import resolve_config_dir
from gyb.config.settings import GlobalOptions
from gyb.diagnostics import format_diagnostic_dump
from gyb.exceptions import ConfigError, GybError, TransportError

MIGRATION_GUIDE_URL = "https://github.com/GAM-team/got-your-back/blob/main/docs/migrating.md"

_ROOT_VALUE_OPTIONS: frozenset[str] = frozenset(
    {
        "-e",
        "--email",
        "--auth-mode",
        "--service-account-email",
        "--use-admin",
        "--config-dir",
        "--config-folder",
        "--tls-min-version",
        "--tls-max-version",
        "--ca-file",
        "--log-file",
    }
)

_SUBCOMMAND_ONLY_FLAGS: frozenset[str] = frozenset(
    {
        "-f",
        "--folder",
        "--local-folder",
        "-q",
        "--search",
        "--fast-incremental",
        "--memory-limit",
        "--batch-size",
        "--spam-trash",
        "--noresume",
        "--no-resume",
        "--trust-v1-resume",
        "--label-restored",
        "--label-prefix",
        "--strip-labels",
        "--vault",
        "--cleanup",
        "--cleanup-date",
        "--cleanup-from",
        "--extra-reserved-labels",
        "--extra-system-labels",
        "--read-only",
        "--skip-hash-check",
        "--dedupe",
        "--subject-prefix",
        "--report",
        "--no-report",
        "-o",
        "--output",
        "--streams",
        "--timeout",
    }
)

_RETIRED_COMMAND_MESSAGES: dict[str, str] = {
    "backup-chat": (
        "'backup-chat' was removed in GYB 2.0 because legacy Gmail/Hangouts chat backup is "
        "deprecated ('gyb backup' skips CHAT messages by default via '-q \"-is:chat\"'; "
        "existing backups containing CHAT labels still restore to 'Chats_restored').\n"
        f"See docs/migrating.md ({MIGRATION_GUIDE_URL})."
    ),
    "split-mbox": (
        "'split-mbox' was removed in GYB 2.0. 'gyb restore-mbox' streams arbitrarily large MBOX "
        "files natively without splitting, and 'gyb export-mbox --max-size-mb N' can split "
        "exports from a GYB backup.\n"
        f"See docs/migrating.md ({MIGRATION_GUIDE_URL})."
    ),
}


def _safe_pkg_version(name: str) -> str:
    try:
        return pkg_version(name)
    except PackageNotFoundError:
        return "unknown"


def get_version_info(
    divider: str = "\n",
    *,
    config_dir: Path | None = None,
) -> str:
    """Format detailed GYB, Python, TLS, and transport runtime version metadata."""
    bits = struct.calcsize("P") * 8
    impl = platform.python_implementation()
    api_client_ver = _safe_pkg_version("google-api-python-client")
    transport_ver = _safe_pkg_version("modern-httplib2")
    resolved_cfg = config_dir if config_dir is not None else resolve_config_dir()
    parts = (
        f"Got Your Back {__version__}",
        __website__,
        f"{__author__} - {__email__}",
        (
            f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro} "
            f"{bits}-bit ({impl})"
        ),
        f"google-api-python-client {api_client_ver} | modern-httplib2 {transport_ver}",
        f"Platform: {platform.platform()} {platform.machine()}",
        f"ConfigDir: {resolved_cfg}",
        ssl.OPENSSL_VERSION,
    )
    return divider.join(parts)


def format_tls_probe_line(opts: GlobalOptions, *, timeout: float = 3.0) -> str:
    """Execute a live TLS handshake probe to Gmail and format the negotiated cipher line."""
    try:
        probe = probe_tls_connection(
            timeout=timeout,
            tls_min_version=opts.tls_min_version,
            tls_max_version=opts.tls_max_version,
            ca_file=opts.ca_file,
            address_family=resolve_address_family(ipv4=opts.ipv4, ipv6=opts.ipv6),
        )
        tls_ver = probe.tls_version or "unknown"
        cipher = probe.cipher_name or "unknown"
        return f"{probe.host} connects using {tls_ver} {cipher}"
    except TransportError as exc:
        target = DEFAULT_TLS_PROBE_MTLS_HOST if is_mtls_enabled() else DEFAULT_TLS_PROBE_HOST
        return f"{target} TLS probe unavailable ({exc})"


class GybGroup(click.Group):
    """Root Click group with deterministic ``GybError``, 1.9x migration hints, and Ctrl-C."""

    def parse_args(self, ctx: click.Context, args: list[str]) -> list[str]:
        if ctx.resilient_parsing:
            return super().parse_args(ctx, args)
        idx = 0
        while idx < len(args):
            token = args[idx]
            if token == "--":
                break
            if token in self.commands:
                break
            if token in _RETIRED_COMMAND_MESSAGES:
                raise ConfigError(_RETIRED_COMMAND_MESSAGES[token])
            if token == "--action" or token.startswith("--action="):
                if token.startswith("--action="):
                    action_val = token.split("=", 1)[1].strip()
                elif idx + 1 < len(args) and not args[idx + 1].startswith("-"):
                    action_val = args[idx + 1].strip()
                else:
                    action_val = ""
                if action_val in _RETIRED_COMMAND_MESSAGES:
                    raise ConfigError(_RETIRED_COMMAND_MESSAGES[action_val])
                subcmd = action_val or "backup"
                raise ConfigError(
                    "GYB 2.0 replaced '--action <command>' with positional subcommands.\n"
                    f"Use:  gyb {subcmd} -e <email> [OPTIONS]\n"
                    f"See docs/migrating.md ({MIGRATION_GUIDE_URL}) or run 'gyb --help'."
                )
            flag_name = token.split("=", 1)[0]
            if flag_name in _SUBCOMMAND_ONLY_FLAGS:
                raise ConfigError(
                    f"Option '{flag_name}' must be placed after a subcommand in GYB 2.0.\n"
                    f"Example:  gyb backup -e <email> {flag_name} ...\n"
                    f"See docs/migrating.md ({MIGRATION_GUIDE_URL}) or run 'gyb --help'."
                )
            if token in _ROOT_VALUE_OPTIONS:
                idx += 2
                continue
            idx += 1
        return super().parse_args(ctx, args)

    def resolve_command(
        self,
        ctx: click.Context,
        args: list[str],
    ) -> tuple[str | None, click.Command | None, list[str]]:
        if not ctx.resilient_parsing and args and args[0] in _RETIRED_COMMAND_MESSAGES:
            raise ConfigError(_RETIRED_COMMAND_MESSAGES[args[0]])
        return super().resolve_command(ctx, args)

    def main(
        self,
        args: Sequence[str] | None = None,
        prog_name: str | None = None,
        complete_var: str | None = None,
        standalone_mode: bool = True,
        windows_expand_args: bool = True,
        **extra: Any,
    ) -> Any:
        if not standalone_mode:
            return super().main(
                args=args,
                prog_name=prog_name,
                complete_var=complete_var,
                standalone_mode=False,
                windows_expand_args=windows_expand_args,
                **extra,
            )

        clear_shutdown()
        try:
            super().main(
                args=args,
                prog_name=prog_name,
                complete_var=complete_var,
                standalone_mode=False,
                windows_expand_args=windows_expand_args,
                **extra,
            )
        except click.exceptions.Exit as exc:
            sys.exit(exc.exit_code)
        except click.ClickException as exc:
            exc.show()
            sys.exit(exc.exit_code)
        except GybError as exc:
            print_error(str(exc))
            sys.exit(exc.exit_code)
        except (KeyboardInterrupt, click.Abort):
            gyb_log = logging.getLogger("gyb")
            if gyb_log.isEnabledFor(logging.DEBUG):
                gyb_log.debug(
                    "%s",
                    format_diagnostic_dump("KeyboardInterrupt (Ctrl-C) — snapshot at interrupt"),
                )
            request_shutdown()
            sys.stderr.write("\nInterrupted.\n")
            sys.stderr.flush()
            sys.stdout.flush()
            # Give woken HTTP/2 worker threads a brief grace window to exit cleanly
            # without letting threading._shutdown hang on stalled network sockets.
            deadline = time.monotonic() + 1.0
            for thread in threading.enumerate():
                if thread is threading.current_thread() or thread.daemon or not thread.is_alive():
                    continue
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    break
                try:
                    thread.join(timeout=remaining)
                except KeyboardInterrupt:
                    break
            still_alive = any(
                t.is_alive() and not t.daemon and t is not threading.current_thread()
                for t in threading.enumerate()
            )
            if still_alive:
                os._exit(4)
            sys.exit(4)
        sys.exit(0)


@click.group(
    name="gyb",
    cls=GybGroup,
    invoke_without_command=True,
    context_settings={"help_option_names": ["-h", "--help"]},
)
@click.option(
    "--version",
    "show_version",
    is_flag=True,
    default=False,
    help="Print detailed GYB, Python, and TLS version information and exit.",
)
@click.option(
    "--short-version",
    "show_short_version",
    is_flag=True,
    default=False,
    help="Print the GYB version number and exit.",
)
@click.option(
    "--no-probe",
    "no_probe",
    is_flag=True,
    default=False,
    help="Skip the live HTTPS TLS connection probe when running --version.",
)
@common_options
@click.pass_context
def cli(
    ctx: click.Context,
    show_version: bool,
    show_short_version: bool,
    no_probe: bool,
) -> None:
    """Got Your Back (GYB) — Gmail backup, restore, and migration CLI."""
    if show_short_version:
        click.echo(__version__)
        ctx.exit(0)
    if show_version:
        opts = get_global_options(ctx)
        click.echo(get_version_info(config_dir=opts.config_dir))
        if not no_probe:
            click.echo(format_tls_probe_line(opts))
        ctx.exit(0)
    if ctx.invoked_subcommand is None:
        if has_commandline_global_options(ctx):
            opts = get_global_options(ctx)
            email_hint = opts.email if opts.email else "<email>"
            sa_hint = " -s" if opts.auth_mode == AuthMode.ADC else ""
            raise ConfigError(
                "Missing subcommand. GYB 2.0 changed from '--action' / implicit backup to "
                "explicit subcommands.\n"
                f"Correct syntax example:  gyb backup -e {email_hint}{sa_hint}\n"
                f"See docs/migrating.md ({MIGRATION_GUIDE_URL}) or run 'gyb --help'."
            )
        click.echo(ctx.get_help())


def _register_builtin_commands() -> None:
    """Attach built-in GYB 2.0 subcommands and legacy top-level aliases."""
    cli.add_command(backup_command, name="backup")
    cli.add_command(restore_command, name="restore")
    cli.add_command(restore_mbox_command, name="restore-mbox")
    cli.add_command(restore_group_command, name="restore-group")
    cli.add_command(reindex_command, name="reindex")
    cli.add_command(upgrade_db_command, name="upgrade-db")
    cli.add_command(export_mbox_command, name="export-mbox")
    cli.add_command(count_command, name="count")
    cli.add_command(estimate_command, name="estimate")
    cli.add_command(quota_command, name="quota")
    cli.add_command(purge_command, name="purge")
    cli.add_command(labels_group, name="labels")
    cli.add_command(auth_group, name="auth")
    cli.add_command(project_group, name="project")
    cli.add_command(diagnose_command, name="diagnose")
    cli.add_command(completion_group, name="completion")
    # Legacy 1.9x top-level aliases
    cli.add_command(labels_list_command, name="print-labels")
    cli.add_command(labels_create_command, name="create-label")
    cli.add_command(labels_purge_command, name="purge-labels")
    cli.add_command(auth_revoke_command, name="revoke")
    cli.add_command(auth_check_sa_command, name="check-service-account")
    cli.add_command(project_create_command, name="create-project")
    cli.add_command(project_delete_command, name="delete-projects")
    cli.add_command(project_get_quota_command, name="get-quota")


_register_builtin_commands()


def entrypoint(argv: Sequence[str] | None = None) -> None:
    """Console script entrypoint for ``gyb`` and ``python -m gyb``."""
    cli.main(args=list(argv) if argv is not None else None, prog_name="gyb", standalone_mode=True)


__all__ = [
    "GybGroup",
    "cli",
    "entrypoint",
    "format_tls_probe_line",
    "get_version_info",
]
