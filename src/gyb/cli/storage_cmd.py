"""Click CLI subcommands for local storage maintenance (``gyb reindex``, ``gyb upgrade-db``).

IMPORTANT: Any CLI command/option changes here MUST be updated in ``docs/commands.md``
AND synced to ``Command-Reference.md`` in the GitHub Wiki.
"""

from __future__ import annotations

from pathlib import Path

import click

from gyb.cli.common import ExpandedPath, common_options, get_global_options, report_options
from gyb.exceptions import PartialFailureError
from gyb.reporting import resolve_report_options


@click.command(
    "reindex",
    short_help="Verify and rebuild the local backup index.",
    help="Verify .eml files in a local GYB backup folder and rebuild missing index metadata.",
)
@click.option(
    "-f",
    "--folder",
    "--local-folder",
    "folder",
    type=ExpandedPath(file_okay=False),
    default=None,
    help="Local GYB backup directory (default: GYB-GMail-Backup-<email> if --email is set).",
)
@click.option(
    "--verify-hashes",
    "verify_hashes",
    is_flag=True,
    default=False,
    help="Recompute SHA-256 hashes of existing .eml files and report mismatches.",
)
@click.option(
    "--prune-missing",
    "prune_missing",
    is_flag=True,
    default=False,
    help="Remove database rows whose .eml file no longer exists on disk.",
)
@common_options
@click.pass_context
def reindex_command(
    ctx: click.Context,
    folder: Path | None,
    verify_hashes: bool,
    prune_missing: bool,
) -> None:
    """Reconcile .eml files on disk with msg-db.sqlite."""
    from gyb.actions.maintenance import ReindexOptions, run_reindex

    opts = get_global_options(ctx)
    report = run_reindex(
        opts,
        ReindexOptions(
            folder=folder,
            verify_hashes=verify_hashes,
            prune_missing=prune_missing,
        ),
    )
    if report.corrupt_hashes:
        raise PartialFailureError(
            f"Reindex detected {len(report.corrupt_hashes)} SHA-256 hash mismatch(es)."
        )


@click.command(
    "upgrade-db",
    short_help="Upgrade a GYB 1.x backup database to GYB 2.",
    help="Inspect and upgrade a GYB 1.x backup folder database to the GYB 2 format.",
)
@click.option(
    "-f",
    "--folder",
    "--local-folder",
    "folder",
    type=ExpandedPath(file_okay=False),
    default=None,
    help="Local GYB backup directory (default: GYB-GMail-Backup-<email> if --email is set).",
)
@click.option(
    "--dry-run",
    "dry_run",
    is_flag=True,
    default=False,
    help="Inspect schema and integrity without modifying the database.",
)
@click.option(
    "--keep-backup/--no-keep-backup",
    "keep_backup",
    default=True,
    show_default=True,
    help="Keep the verified msg-db.sqlite.v1.bak snapshot after upgrading.",
)
@common_options
@click.pass_context
def upgrade_db_command(
    ctx: click.Context,
    folder: Path | None,
    dry_run: bool,
    keep_backup: bool,
) -> None:
    """Explicitly inspect or upgrade a 1.9x GYB SQLite backup database to v200."""
    from gyb.actions.maintenance import UpgradeDbOptions, run_upgrade_db

    opts = get_global_options(ctx)
    run_upgrade_db(
        opts,
        UpgradeDbOptions(
            folder=folder,
            dry_run=dry_run,
            keep_backup=keep_backup,
        ),
    )


@click.command(
    "export-mbox",
    short_help="Export a local GYB backup to MBOX format.",
    help=(
        "Export messages from a local GYB backup folder to MBOX format.\n\n"
        "Note: Only use MBOX when required by another tool; large MBOX files can "
        "cause memory or storage issues in mail clients."
    ),
)
@click.option(
    "-f",
    "--folder",
    "--local-folder",
    "folder",
    type=ExpandedPath(file_okay=False),
    default=None,
    help="Source GYB backup directory (opened strictly read-only).",
)
@click.option(
    "-o",
    "--output",
    "output",
    type=ExpandedPath(dir_okay=False),
    required=True,
    help="Destination .mbox file path (or base path when --max-size-mb splits files).",
)
@click.option(
    "--label",
    "labels",
    type=str,
    multiple=True,
    help="Export only messages carrying this label (repeatable; matches any listed label).",
)
@click.option(
    "--after",
    "after",
    type=str,
    default=None,
    help="Export only messages dated on or after YYYY-MM-DD (UTC).",
)
@click.option(
    "--before",
    "before",
    type=str,
    default=None,
    help="Export only messages dated on or before YYYY-MM-DD (UTC).",
)
@click.option(
    "--max-size-mb",
    "max_size_mb",
    type=click.IntRange(min=0),
    default=0,
    show_default=True,
    help="Split output into numbered parts capped at this size in MiB (0 = single file).",
)
@click.option(
    "--overwrite",
    "--force",
    "overwrite",
    is_flag=True,
    default=False,
    help="Overwrite existing output .mbox file(s).",
)
@click.option(
    "--skip-hash-check",
    "skip_hash_check",
    is_flag=True,
    default=False,
    help="Skip SHA-256 checksum verification of .eml files during export.",
)
@report_options
@common_options
@click.pass_context
def export_mbox_command(
    ctx: click.Context,
    folder: Path | None,
    output: Path,
    labels: tuple[str, ...],
    after: str | None,
    before: str | None,
    max_size_mb: int,
    overwrite: bool,
    skip_hash_check: bool,
    report: str | None,
    no_report: bool,
) -> None:
    """Export a local GYB backup read-only to Takeout-compatible MBOX format."""
    from gyb.actions.export_mbox import ExportMboxOptions, run_export_mbox

    opts = get_global_options(ctx)
    rep_opts = resolve_report_options(
        report=report,
        no_report=no_report,
        quiet=opts.quiet,
    )
    export_report = run_export_mbox(
        opts,
        ExportMboxOptions(
            folder=folder,
            output=output,
            labels=labels,
            after=after,
            before=before,
            max_size_mb=max_size_mb,
            overwrite=overwrite,
            skip_hash_check=skip_hash_check,
            report=rep_opts,
        ),
    )
    if export_report.skipped_missing_files or export_report.skipped_corrupt_files:
        raise PartialFailureError(
            f"MBOX export completed with "
            f"{export_report.skipped_missing_files + export_report.skipped_corrupt_files} "
            "missing/corrupt/unreadable file(s)."
        )


__all__ = [
    "export_mbox_command",
    "reindex_command",
    "upgrade_db_command",
]
