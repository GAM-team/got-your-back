"""Click CLI subcommands for local storage maintenance (``gyb reindex``, ``gyb upgrade-db``)."""

from __future__ import annotations

from pathlib import Path

import click

from gyb.cli.common import common_options, get_global_options
from gyb.exceptions import PartialFailureError


@click.command(
    "reindex",
    help="Reconcile .eml files on disk with msg-db.sqlite and populate missing metadata.",
)
@click.option(
    "-f",
    "--folder",
    "--local-folder",
    "folder",
    type=click.Path(file_okay=False, path_type=Path),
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
    help="Inspect and explicitly upgrade a GYB 1.9x msg-db.sqlite database to v200.",
)
@click.option(
    "-f",
    "--folder",
    "--local-folder",
    "folder",
    type=click.Path(file_okay=False, path_type=Path),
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


__all__ = [
    "reindex_command",
    "upgrade_db_command",
]
