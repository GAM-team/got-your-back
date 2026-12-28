"""Click CLI subcommand for ``gyb backup``."""

from __future__ import annotations

from pathlib import Path

import click

from gyb.actions.backup import DEFAULT_BACKUP_MAX_STREAMS, BackupOptions, run_backup
from gyb.api.concurrency import MAX_CONCURRENT_STREAMS
from gyb.cli.common import common_options, get_global_options


@click.command("backup", help="Incrementally back up Gmail messages and refresh labels.")
@click.option(
    "-f",
    "--folder",
    "--local-folder",
    "folder",
    type=click.Path(file_okay=False, path_type=Path),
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
) -> None:
    """Incrementally back up a Gmail mailbox to a local SQLite + .eml folder."""
    opts = get_global_options(ctx)
    run_backup(
        opts,
        BackupOptions(
            folder=folder,
            search=search,
            spam_trash=spam_trash,
            fast_incremental=fast_incremental,
            max_streams=max_streams,
            memory_limit_mb=memory_limit_mb,
        ),
    )


__all__ = ["backup_command"]
