"""Root Click CLI group, version reporting, error handling, and command registration."""

from __future__ import annotations

import platform
import ssl
import struct
import sys
from collections.abc import Iterable, Sequence
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as pkg_version
from typing import Any

import click

from gyb import __author__, __email__, __version__, __website__
from gyb.cli.backup_cmd import backup_command
from gyb.cli.common import common_options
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
from gyb.cli.restore_cmd import (
    restore_command,
    restore_group_command,
    restore_mbox_command,
)
from gyb.cli.storage_cmd import reindex_command, upgrade_db_command
from gyb.exceptions import GybError


def _safe_pkg_version(name: str) -> str:
    try:
        return pkg_version(name)
    except PackageNotFoundError:
        return "unknown"


def get_version_info(divider: str = "\n") -> str:
    """Format detailed GYB, Python, TLS, and transport runtime version metadata."""
    bits = struct.calcsize("P") * 8
    api_client_ver = _safe_pkg_version("google-api-python-client")
    transport_ver = _safe_pkg_version("modern-httplib2")
    parts = (
        f"Got Your Back {__version__}",
        __website__,
        f"{__author__} - {__email__}",
        (
            f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro} "
            f"{bits}-bit {sys.version_info.releaselevel}"
        ),
        ssl.OPENSSL_VERSION,
        f"google-api-python-client {api_client_ver}",
        f"modern-httplib2 {transport_ver}",
        f"{platform.platform()} {platform.machine()}",
    )
    return divider.join(parts)


def _version_callback(ctx: click.Context, _param: click.Parameter, value: bool) -> None:
    if not value or ctx.resilient_parsing:
        return
    click.echo(get_version_info())
    ctx.exit(0)


def _short_version_callback(ctx: click.Context, _param: click.Parameter, value: bool) -> None:
    if not value or ctx.resilient_parsing:
        return
    click.echo(__version__)
    ctx.exit(0)


class GybGroup(click.Group):
    """Root Click group with deterministic ``GybError`` and ``KeyboardInterrupt`` handling."""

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
            sys.stderr.write("\nInterrupted.\n")
            sys.stderr.flush()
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
    is_flag=True,
    is_eager=True,
    expose_value=False,
    callback=_version_callback,
    help="Print detailed GYB, Python, and TLS version information and exit.",
)
@click.option(
    "--short-version",
    is_flag=True,
    is_eager=True,
    expose_value=False,
    callback=_short_version_callback,
    help="Print the GYB version number and exit.",
)
@common_options
@click.pass_context
def cli(ctx: click.Context) -> None:
    """Got Your Back (GYB) — Gmail backup, restore, and migration CLI."""
    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())


def register_command(command: click.Command, *, name: str | None = None) -> None:
    """Register a subcommand (or subgroup) on the root ``gyb`` CLI."""
    cli.add_command(command, name=name)


def register_commands(commands: Iterable[click.Command]) -> None:
    """Register multiple subcommands on the root ``gyb`` CLI."""
    for command in commands:
        cli.add_command(command)


def _register_builtin_commands() -> None:
    """Attach built-in GYB 2.0 subcommands and legacy top-level aliases."""
    cli.add_command(backup_command, name="backup")
    cli.add_command(restore_command, name="restore")
    cli.add_command(restore_mbox_command, name="restore-mbox")
    cli.add_command(restore_group_command, name="restore-group")
    cli.add_command(reindex_command, name="reindex")
    cli.add_command(upgrade_db_command, name="upgrade-db")
    cli.add_command(count_command, name="count")
    cli.add_command(estimate_command, name="estimate")
    cli.add_command(quota_command, name="quota")
    cli.add_command(purge_command, name="purge")
    cli.add_command(labels_group, name="labels")
    # Legacy 1.9x top-level aliases
    cli.add_command(labels_list_command, name="print-labels")
    cli.add_command(labels_create_command, name="create-label")
    cli.add_command(labels_purge_command, name="purge-labels")


_register_builtin_commands()


def entrypoint(argv: Sequence[str] | None = None) -> None:
    """Console script entrypoint for ``gyb`` and ``python -m gyb``."""
    cli.main(args=list(argv) if argv is not None else None, prog_name="gyb", standalone_mode=True)


__all__ = [
    "GybGroup",
    "cli",
    "entrypoint",
    "get_version_info",
    "register_command",
    "register_commands",
]
