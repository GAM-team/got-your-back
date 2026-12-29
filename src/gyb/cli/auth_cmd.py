"""Click CLI subgroup ``gyb auth {login,revoke,check-service-account,status}`` and aliases."""

from __future__ import annotations

import click

from gyb.actions.check_sa import (
    AuthLoginOptions,
    run_auth_login,
    run_auth_revoke,
    run_auth_status,
    run_check_service_account,
)
from gyb.auth.scopes import SCOPE_PRESETS
from gyb.cli.common import common_options, get_global_options


@click.group(
    "auth",
    help="Manage 3-legged OAuth tokens, ADC status, and Domain-Wide Delegation checks.",
    context_settings={"help_option_names": ["-h", "--help"]},
)
@common_options
def auth_group() -> None:
    """Authenticate and inspect GYB credentials."""


@click.command("login", help="Authenticate a Gmail account via 3-legged OAuth 2.0 (S256 PKCE).")
@click.option(
    "--scopes",
    "scopes_preset",
    type=click.Choice(sorted(SCOPE_PRESETS), case_sensitive=False),
    default="modify",
    show_default=True,
    help="OAuth scope preset to request.",
)
@click.option(
    "--groups/--no-groups",
    "include_groups",
    default=False,
    show_default=True,
    help="Include Google Groups Migration API scope (apps.groups.migration).",
)
@click.option(
    "--quota/--no-quota",
    "include_quota",
    default=True,
    show_default=True,
    help="Include Drive AppData scope (drive.appdata) for quota checks.",
)
@click.option(
    "--force",
    "force",
    is_flag=True,
    default=False,
    help="Re-authenticate even if a valid stored token already exists.",
)
@common_options
@click.pass_context
def auth_login_command(
    ctx: click.Context,
    scopes_preset: str,
    include_groups: bool,
    include_quota: bool,
    force: bool,
) -> None:
    """Run S256 PKCE 3LO OAuth login and save token JSON."""
    opts = get_global_options(ctx)
    run_auth_login(
        opts,
        AuthLoginOptions(
            headless=opts.headless,
            scopes_preset=scopes_preset.lower(),
            include_groups=include_groups,
            include_quota=include_quota,
            force=force,
        ),
    )


@click.command("revoke", help="Revoke a stored 3LO OAuth token and remove local token files.")
@common_options
@click.pass_context
def auth_revoke_command(ctx: click.Context) -> None:
    """Revoke stored 3LO OAuth token and remove local token & legacy .cfg files."""
    opts = get_global_options(ctx)
    run_auth_revoke(opts)


@click.command(
    "check-service-account",
    help="Verify Google Workspace Domain-Wide Delegation for --email via ADC.",
)
@click.option(
    "--readonly",
    "readonly",
    is_flag=True,
    default=False,
    help="Verify least-privilege read-only DwD scopes (gmail.readonly + email + drive.appdata).",
)
@common_options
@click.pass_context
def auth_check_sa_command(ctx: click.Context, readonly: bool) -> None:
    """Test ADC Domain-Wide Delegation across all required GYB scopes."""
    opts = get_global_options(ctx)
    run_check_service_account(opts, readonly=readonly)


@click.command(
    "status",
    help="Display active config directory, 3LO token state, ADC mode, and legacy file status.",
)
@common_options
@click.pass_context
def auth_status_command(ctx: click.Context) -> None:
    """Print authentication and credential configuration diagnostics."""
    opts = get_global_options(ctx)
    run_auth_status(opts)


auth_group.add_command(auth_login_command, name="login")
auth_group.add_command(auth_revoke_command, name="revoke")
auth_group.add_command(auth_check_sa_command, name="check-service-account")
auth_group.add_command(auth_status_command, name="status")


__all__ = [
    "auth_check_sa_command",
    "auth_group",
    "auth_login_command",
    "auth_revoke_command",
    "auth_status_command",
]
