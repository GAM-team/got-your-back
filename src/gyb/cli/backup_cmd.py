"""Click CLI subcommand for ``gyb backup``."""

from __future__ import annotations

from pathlib import Path

import click

from gyb.actions.backup import DEFAULT_BACKUP_MAX_STREAMS, BackupOptions, run_backup
from gyb.api.concurrency import MAX_CONCURRENT_STREAMS
from gyb.cli.common import ExpandedPath, common_options, get_global_options, report_options
from gyb.exceptions import PartialFailureError
from gyb.reporting import resolve_report_options


@click.command("backup", help="Incrementally back up Gmail messages and refresh labels.")
@click.option(
    "-f",
    "--folder",
    "--local-folder",
    "folder",
    type=ExpandedPath(file_okay=False),
    default=None,
    help="Local backup directory (default: GYB-GMail-Backup-<email>).",
)
@click.option(
    "-q",
    "--search",
    "search",
    type=str,
    default="-is:chat",
    show_default=True,
    help="Gmail search query selecting messages to back up.",
)
@click.option(
    "--spam-trash",
    "spam_trash",
    is_flag=True,
    default=False,
    help="Include messages from SPAM and TRASH.",
)
@click.option(
    "--fast-incremental",
    "fast_incremental",
    is_flag=True,
    default=False,
    help="Skip refreshing labels on already-backed-up messages.",
)
@click.option(
    "--max-streams",
    "--batch-size",
    "max_streams",
    type=click.IntRange(1, MAX_CONCURRENT_STREAMS),
    default=DEFAULT_BACKUP_MAX_STREAMS,
    show_default=True,
    help="Maximum concurrent HTTP/2 streams (1-1000; sequential 1 under --no-http2).",
)
@click.option(
    "--memory-limit",
    "memory_limit_mb",
    type=click.IntRange(min=0),
    default=0,
    show_default=True,
    help="Memory cap in MB for in-flight raw message streams (0 = 8 MiB safety cap).",
)
@report_options
@common_options
@click.pass_context
def backup_command(
    ctx: click.Context,
    folder: Path | None,
    search: str,
    spam_trash: bool,
    fast_incremental: bool,
    max_streams: int,
    memory_limit_mb: int,
    report_file: Path | None,
    report_location: Path | None,
    no_report: bool,
) -> None:
    """Incrementally back up a Gmail mailbox to a local SQLite + .eml folder."""
    opts = get_global_options(ctx)
    rep_opts = resolve_report_options(
        report_file=report_file,
        report_location=report_location,
        no_report=no_report,
    )
    report = run_backup(
        opts,
        BackupOptions(
            folder=folder,
            search=search,
            spam_trash=spam_trash,
            fast_incremental=fast_incremental,
            max_streams=max_streams,
            memory_limit_mb=memory_limit_mb,
            report=rep_opts,
        ),
    )
    if report.failed_backup or report.failed_refresh:
        raise PartialFailureError(
            f"Backup completed with errors ({report.failed_backup} backup failure(s), "
            f"{report.failed_refresh} label refresh failure(s))."
        )


__all__ = ["backup_command"]
