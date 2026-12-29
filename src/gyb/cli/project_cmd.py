"""Click CLI subgroup ``gyb project {create,delete}`` and legacy top-level aliases."""

from __future__ import annotations

import click

from gyb.actions.project import (
    ProjectCreateOptions,
    ProjectDeleteOptions,
    run_project_create,
    run_project_delete,
)
from gyb.cli.common import common_options, get_global_options
from gyb.exceptions import ApiError, PartialFailureError


@click.group(
    "project",
    help="Create or delete GCP projects configured for GYB (with keyless service accounts).",
    context_settings={"help_option_names": ["-h", "--help"]},
)
@common_options
def project_group() -> None:
    """Bootstrap and manage GYB Google Cloud projects."""


@click.command(
    "create",
    help="Create a GCP project, enable required APIs, and configure a keyless service account.",
)
@click.option(
    "--force",
    "force",
    is_flag=True,
    default=False,
    help="Overwrite an existing client_secrets.json file.",
)
@click.option(
    "--headless",
    "headless",
    is_flag=True,
    default=False,
    help="Disable browser launch during bootstrap OAuth and prompt for redirect URL / code.",
)
@common_options
@click.pass_context
def project_create_command(
    ctx: click.Context,
    force: bool,
    headless: bool,
) -> None:
    """Create a GYB GCP project with keyless ADC service account configuration."""
    opts = get_global_options(ctx)
    run_project_create(
        opts,
        ProjectCreateOptions(force=force, headless=headless),
    )


@click.command(
    "delete",
    help="Delete one or more GYB GCP projects via Cloud Resource Manager.",
)
@click.option(
    "--filter",
    "-q",
    "--search",
    "project_filter",
    type=str,
    default="current",
    show_default=True,
    help=(
        "Projects to delete: 'current', 'gyb' (id:gyb-project-*), 'all', or a specific project ID."
    ),
)
@click.option(
    "-y",
    "--yes",
    "yes",
    is_flag=True,
    default=False,
    help="Skip interactive confirmation prompt before deleting projects.",
)
@click.option(
    "--headless",
    "headless",
    is_flag=True,
    default=False,
    help="Disable browser launch during bootstrap OAuth and prompt for redirect URL / code.",
)
@common_options
@click.pass_context
def project_delete_command(
    ctx: click.Context,
    project_filter: str,
    yes: bool,
    headless: bool,
) -> None:
    """Delete matching GYB GCP projects."""
    opts = get_global_options(ctx)
    report = run_project_delete(
        opts,
        ProjectDeleteOptions(
            project_filter=project_filter,
            yes=yes,
            headless=headless,
        ),
    )
    if report.failed_project_ids:
        failed_list = ", ".join(report.failed_project_ids)
        if report.deleted_project_ids:
            raise PartialFailureError(
                f"Failed to delete {len(report.failed_project_ids)} of "
                f"{len(report.matched_project_ids)} GCP project(s): {failed_list}"
            )
        raise ApiError(f"Failed to delete GCP project(s): {failed_list}")


project_group.add_command(project_create_command, name="create")
project_group.add_command(project_delete_command, name="delete")


__all__ = [
    "project_create_command",
    "project_delete_command",
    "project_group",
]
