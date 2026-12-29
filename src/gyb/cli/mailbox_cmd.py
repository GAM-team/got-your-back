"""Click CLI subcommands for ``count``, ``estimate``, ``quota``, and ``purge``."""

from __future__ import annotations

from pathlib import Path

import click

from gyb.actions.inspect_mailbox import (
    DEFAULT_ESTIMATE_MAX_STREAMS,
    CountOptions,
    EstimateOptions,
    run_count,
    run_estimate,
    run_quota,
)
from gyb.actions.purge import PurgeOptions, run_purge
from gyb.api.concurrency import MAX_CONCURRENT_STREAMS
from gyb.cli.common import ExpandedPath, common_options, get_global_options
from gyb.exceptions import PartialFailureError


@click.command("count", help="Count matching Gmail messages and print '<email>,<count>'.")
@click.option(
    "-q",
    "--search",
    "search",
    type=str,
    default="-is:chat",
    show_default=True,
    help="Gmail search query selecting messages to count.",
)
@click.option(
    "--spam-trash",
    "spam_trash",
    is_flag=True,
    default=False,
    help="Include messages from SPAM and TRASH.",
)
@common_options
@click.pass_context
def count_command(
    ctx: click.Context,
    search: str,
    spam_trash: bool,
) -> None:
    """Count messages matching a Gmail query."""
    opts = get_global_options(ctx)
    run_count(opts, CountOptions(search=search, spam_trash=spam_trash))


@click.command(
    "estimate",
    help="Estimate total byte size of matching messages not yet backed up locally.",
)
@click.option(
    "-f",
    "--folder",
    "--local-folder",
    "folder",
    type=ExpandedPath(file_okay=False),
    default=None,
    help="Existing backup directory to inspect read-only (default: GYB-GMail-Backup-<email>).",
)
@click.option(
    "-q",
    "--search",
    "search",
    type=str,
    default="-is:chat",
    show_default=True,
    help="Gmail search query selecting messages to estimate.",
)
@click.option(
    "--spam-trash",
    "spam_trash",
    is_flag=True,
    default=False,
    help="Include messages from SPAM and TRASH.",
)
@click.option(
    "--max-streams",
    "--batch-size",
    "max_streams",
    type=click.IntRange(1, MAX_CONCURRENT_STREAMS),
    default=DEFAULT_ESTIMATE_MAX_STREAMS,
    show_default=True,
    help="Maximum concurrent HTTP/2 metadata streams (1-1000; sequential 1 under --no-http2).",
)
@click.option(
    "--read-only",
    "read_only",
    is_flag=True,
    default=False,
    help="Inspect existing backup database strictly read-only (always enforced for estimate).",
)
@common_options
@click.pass_context
def estimate_command(
    ctx: click.Context,
    folder: Path | None,
    search: str,
    spam_trash: bool,
    max_streams: int,
    read_only: bool,
) -> None:
    """Estimate download size for messages not yet present in the local backup folder."""
    opts = get_global_options(ctx)
    report = run_estimate(
        opts,
        EstimateOptions(
            folder=folder,
            search=search,
            spam_trash=spam_trash,
            max_streams=max_streams,
            read_only=read_only,
        ),
    )
    if report.failed:
        raise PartialFailureError(
            f"Estimate completed with {report.failed} failed message lookup(s)."
        )


@click.command("quota", help="Display Google account storage quota and per-service usage.")
@common_options
@click.pass_context
def quota_command(ctx: click.Context) -> None:
    """Display Google storage quota via the Drive API."""
    opts = get_global_options(ctx)
    run_quota(opts)


@click.command(
    "purge",
    help="Permanently delete matching Gmail messages (always includes Spam & Trash).",
)
@click.option(
    "-q",
    "--search",
    "search",
    type=str,
    default="-is:chat",
    show_default=True,
    help="Gmail search query selecting messages to permanently delete.",
)
@click.option(
    "--batch-size",
    "batch_size",
    type=click.IntRange(1, 1000),
    default=1000,
    show_default=True,
    help="Number of message IDs per batchDelete API call (1-1000).",
)
@click.option(
    "--dry-run",
    "dry_run",
    is_flag=True,
    default=False,
    help="Count matching messages without deleting them.",
)
@click.option(
    "-y",
    "--yes",
    "yes",
    is_flag=True,
    default=False,
    help="Confirm permanent deletion without prompting (required in non-interactive scripts).",
)
@common_options
@click.pass_context
def purge_command(
    ctx: click.Context,
    search: str,
    batch_size: int,
    dry_run: bool,
    yes: bool,
) -> None:
    """Permanently delete matching Gmail messages via messages.batchDelete."""
    opts = get_global_options(ctx)
    run_purge(
        opts,
        PurgeOptions(search=search, batch_size=batch_size, dry_run=dry_run, yes=yes),
    )


__all__ = [
    "count_command",
    "estimate_command",
    "purge_command",
    "quota_command",
]
