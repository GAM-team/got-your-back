"""Click CLI subgroup ``gyb project {create,delete,get-quota}`` and top-level aliases.

IMPORTANT: Any CLI command/option changes here MUST be updated in ``docs/commands.md``
AND synced to ``Command-Reference.md`` in the GitHub Wiki.
"""

from __future__ import annotations

import click

from gyb.actions.project import (
    ProjectCreateOptions,
    ProjectDeleteOptions,
    ProjectGetQuotaOptions,
    run_project_create,
    run_project_delete,
    run_project_get_quota,
)
from gyb.cli.common import common_options, get_global_options
from gyb.exceptions import ApiError, PartialFailureError


@click.group(
    "project",
    help="Create, delete, or inspect Google Cloud projects.",
    context_settings={"help_option_names": ["-h", "--help"]},
)
@common_options
def project_group() -> None:
    """Bootstrap and manage GYB Google Cloud projects."""


@click.command(
    "create",
    help="Create and configure a Google Cloud project.",
)
@click.option(
    "--project-id",
    "project_id",
    type=str,
    default=None,
    help="Reuse and configure an existing GCP project ID instead of creating a new project.",
)
@click.option(
    "--force",
    "force",
    is_flag=True,
    default=False,
    help="Overwrite an existing client_secrets.json file.",
)
@common_options
@click.pass_context
def project_create_command(
    ctx: click.Context,
    project_id: str | None,
    force: bool,
) -> None:
    """Create or configure a GYB GCP project with keyless ADC service account setup."""
    opts = get_global_options(ctx)
    run_project_create(
        opts,
        ProjectCreateOptions(force=force, headless=opts.headless, project_id=project_id),
    )


@click.command(
    "delete",
    help="Delete one or more GYB Google Cloud projects.",
)
@click.option(
    "--filter",
    "-q",
    "--search",
    "project_filter",
    type=str,
    default="current",
    show_default=True,
    help=("Projects to delete: 'current', 'gyb' (id:gyb-*), 'all', or a specific project ID."),
)
@click.option(
    "-y",
    "--yes",
    "yes",
    is_flag=True,
    default=False,
    help="Skip interactive confirmation prompt before deleting projects.",
)
@common_options
@click.pass_context
def project_delete_command(
    ctx: click.Context,
    project_filter: str,
    yes: bool,
) -> None:
    """Delete matching GYB GCP projects."""
    opts = get_global_options(ctx)
    report = run_project_delete(
        opts,
        ProjectDeleteOptions(
            project_filter=project_filter,
            yes=yes,
            headless=opts.headless,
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


@click.command(
    "get-quota",
    help="Detect Gmail API project quota via Cloud Quotas API.",
)
@click.option(
    "--project-id",
    "project_id",
    type=str,
    default=None,
    help="GCP project ID to inspect (defaults to active project in config).",
)
@click.option(
    "--no-save",
    "no_save",
    is_flag=True,
    default=False,
    help="Print detected quota values without updating config.toml.",
)
@common_options
@click.pass_context
def project_get_quota_command(
    ctx: click.Context,
    project_id: str | None,
    no_save: bool,
) -> None:
    """Query Gmail API quotas via Cloud Quotas API v1 using an online-only token."""
    opts = get_global_options(ctx)
    run_project_get_quota(
        opts,
        ProjectGetQuotaOptions(
            project_id=project_id,
            save=not no_save,
            headless=opts.headless,
        ),
    )


project_group.add_command(project_create_command, name="create")
project_group.add_command(project_delete_command, name="delete")
project_group.add_command(project_get_quota_command, name="get-quota")


__all__ = [
    "project_create_command",
    "project_delete_command",
    "project_get_quota_command",
    "project_group",
]
