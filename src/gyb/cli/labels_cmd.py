"""Click CLI subgroup ``gyb labels {list,create,purge}`` and legacy top-level aliases.

IMPORTANT: Any CLI command/option changes here MUST be updated in ``docs/commands.md``
AND synced to ``Command-Reference.md`` in the GitHub Wiki.
"""

from __future__ import annotations

import click

from gyb.actions.labels import (
    LabelsPurgeOptions,
    run_labels_create,
    run_labels_list,
    run_labels_purge,
)
from gyb.cli.common import common_options, get_global_options


@click.group(
    "labels",
    help="List, create, or delete Gmail labels.",
    context_settings={"help_option_names": ["-h", "--help"]},
)
@common_options
def labels_group() -> None:
    """Manage Gmail mailbox labels."""


@click.command("list", help="List Gmail system and user labels.")
@click.option(
    "--json",
    "as_json",
    is_flag=True,
    default=False,
    help="Output labels as a JSON array.",
)
@common_options
@click.pass_context
def labels_list_command(ctx: click.Context, as_json: bool) -> None:
    """List sorted system labels followed by sorted user labels."""
    opts = get_global_options(ctx)
    run_labels_list(opts, as_json=as_json)


@click.command("create", help="Create one or more Gmail user labels.")
@click.argument("labels", nargs=-1, type=str)
@click.option(
    "--label",
    "--label-restored",
    "extra_labels",
    type=str,
    multiple=True,
    help="Label name to create (repeatable; alias for positional LABELS).",
)
@common_options
@click.pass_context
def labels_create_command(
    ctx: click.Context,
    labels: tuple[str, ...],
    extra_labels: tuple[str, ...],
) -> None:
    """Create user labels idempotently, creating missing parent labels automatically."""
    opts = get_global_options(ctx)
    run_labels_create(opts, (*labels, *extra_labels))


@click.command("purge", help="Delete Gmail user labels matching a pattern.")
@click.option(
    "--pattern",
    "-q",
    "--search",
    "pattern",
    type=str,
    default=".*",
    show_default=True,
    help="Regular expression matched against user label names.",
)
@click.option(
    "--dry-run",
    "dry_run",
    is_flag=True,
    default=False,
    help="Show matching user labels without deleting them.",
)
@click.option(
    "-y",
    "--yes",
    "yes",
    is_flag=True,
    default=False,
    help="Skip interactive confirmation prompt before deleting labels.",
)
@common_options
@click.pass_context
def labels_purge_command(
    ctx: click.Context,
    pattern: str,
    dry_run: bool,
    yes: bool,
) -> None:
    """Delete matching Gmail user labels (system labels are never deleted)."""
    opts = get_global_options(ctx)
    run_labels_purge(
        opts,
        LabelsPurgeOptions(pattern=pattern, dry_run=dry_run, yes=yes),
    )


labels_group.add_command(labels_list_command, name="list")
labels_group.add_command(labels_create_command, name="create")
labels_group.add_command(labels_purge_command, name="purge")


__all__ = [
    "labels_create_command",
    "labels_group",
    "labels_list_command",
    "labels_purge_command",
]
