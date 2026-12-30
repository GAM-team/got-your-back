"""Local backup storage maintenance actions (``gyb reindex`` and ``gyb upgrade-db``)."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import click

from gyb.actions import default_backup_folder
from gyb.cli.output import print_error
from gyb.config.settings import GlobalOptions
from gyb.exceptions import ConfigError, StorageError
from gyb.storage.base import ReindexReport
from gyb.storage.lock import ProcessFileLock
from gyb.storage.migrations import (
    SCHEMA_VERSION,
    detect_schema_state,
    fetch_deduplicated_legacy_messages,
    initialize_v200_schema,
    migrate_v1_to_v200,
    sqlite_ro_uri,
)
from gyb.storage.sqlite_repo import DB_FILENAME, SqliteBackupRepository


@dataclass(slots=True, frozen=True)
class ReindexOptions:
    """Options controlling ``gyb reindex``."""

    folder: Path | None = None
    verify_hashes: bool = False
    prune_missing: bool = False


@dataclass(slots=True, frozen=True)
class UpgradeDbOptions:
    """Options controlling ``gyb upgrade-db``."""

    folder: Path | None = None
    dry_run: bool = False
    keep_backup: bool = True


@dataclass(slots=True, frozen=True)
class UpgradeDbReport:
    """Summary returned by ``run_upgrade_db``."""

    folder: Path
    db_path: Path
    current_schema: str
    target_schema: str
    dry_run: bool
    migrated: bool
    backup_path: Path | None
    messages_count: int
    labels_count: int
    message_labels_count: int


def _noop_emit(_msg: str) -> None:
    return None


def _resolve_storage_folder(
    opts: GlobalOptions,
    folder: Path | None,
    *,
    command_name: str,
) -> Path:
    if folder is not None:
        return folder.expanduser()
    if opts.email is not None and opts.email.strip():
        return default_backup_folder(opts.email.strip())
    raise ConfigError(
        f"Missing required option '--folder' (-f) or '--email' (-e) for '{command_name}'."
    )


def run_reindex(
    opts: GlobalOptions,
    reindex_opts: ReindexOptions,
    *,
    output_fn: Callable[[str], None] = click.echo,
) -> ReindexReport:
    """Reconcile ``.eml`` files on disk with ``msg-db.sqlite`` metadata."""
    folder = _resolve_storage_folder(opts, reindex_opts.folder, command_name="reindex")
    if not folder.exists() or not folder.is_dir():
        raise ConfigError(f"Backup folder does not exist: {folder}")

    emit: Callable[[str], None] = output_fn if not opts.quiet else _noop_emit

    with SqliteBackupRepository(
        folder,
        account_email=opts.email,
        network_storage=opts.network_storage,
    ) as repo:
        if repo.migration_report is not None and repo.migration_report.migrated:
            emit(
                f"Upgraded backup database from {repo.migration_report.previous_version} "
                f"to v{repo.migration_report.new_version} "
                f"(backup saved at {repo.migration_report.backup_path})."
            )

        report = repo.reindex(
            verify_hashes=reindex_opts.verify_hashes,
            prune_missing=reindex_opts.prune_missing,
        )

    emit(f"Reindex complete for {folder}:")
    emit(f"  Total messages in database: {report.total_db_messages}")
    emit(f"  Updated metadata rows: {report.updated_metadata}")
    emit(f"  Indexed untracked .eml files: {report.indexed_untracked_files}")
    if report.missing_files:
        emit(f"  Missing .eml files: {len(report.missing_files)}")
        for rel_path in report.missing_files:
            emit(f"    - {rel_path}")
    if report.removed_missing:
        emit(f"  Pruned missing database rows: {report.removed_missing}")
    if report.corrupt_hashes:
        emit(f"  SHA-256 hash mismatches: {len(report.corrupt_hashes)}")
        for rel_path in report.corrupt_hashes:
            emit(f"    - {rel_path}")
            print_error(f"SHA-256 hash mismatch for {rel_path}")

    return report


def _inspect_legacy_counts(conn: sqlite3.Connection) -> tuple[int, int, int, int]:
    tables = {
        str(row[0])
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    }
    cols = {str(row[1]) for row in conn.execute("PRAGMA table_info(messages)").fetchall()}
    deduped_rows, dup_count = fetch_deduplicated_legacy_messages(
        conn,
        has_uids="uids" in tables,
        has_msgid="rfc822_msgid" in cols,
    )
    msg_count = len(deduped_rows)
    if "labels" not in tables or not deduped_rows:
        return msg_count, 0, 0, dup_count

    winning_ids = [row.message_num for row in deduped_rows]
    distinct_labels_set: set[str] = set()
    pair_count = 0
    for start in range(0, len(winning_ids), 500):
        chunk = winning_ids[start : start + 500]
        placeholders = ",".join("?" for _ in chunk)
        rows = conn.execute(
            f"""
            SELECT DISTINCT message_num, label
            FROM labels
            WHERE label IS NOT NULL
              AND message_num IN ({placeholders})
            """,
            chunk,
        ).fetchall()
        pair_count += len(rows)
        for _mid, lbl in rows:
            distinct_labels_set.add(str(lbl))
    return msg_count, len(distinct_labels_set), pair_count, dup_count


def _inspect_v200_counts(conn: sqlite3.Connection) -> tuple[int, int, int]:
    msg_count = int(conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0])
    labels_count = int(conn.execute("SELECT COUNT(*) FROM labels").fetchone()[0])
    pairs_count = int(conn.execute("SELECT COUNT(*) FROM message_labels").fetchone()[0])
    return msg_count, labels_count, pairs_count


def run_upgrade_db(
    opts: GlobalOptions,
    upgrade_opts: UpgradeDbOptions,
    *,
    output_fn: Callable[[str], None] = click.echo,
) -> UpgradeDbReport:
    """Inspect and explicitly upgrade a GYB 1.9x ``msg-db.sqlite`` database to v200."""
    folder = _resolve_storage_folder(opts, upgrade_opts.folder, command_name="upgrade-db")
    if not folder.exists() or not folder.is_dir():
        raise ConfigError(f"Backup folder does not exist: {folder}")

    db_path = folder / DB_FILENAME
    if not db_path.is_file():
        raise ConfigError(f"Backup database not found: {db_path}")

    emit: Callable[[str], None] = output_fn if not opts.quiet else _noop_emit
    target_schema = f"2.0 v{SCHEMA_VERSION}"

    ro_conn = sqlite3.connect(sqlite_ro_uri(db_path), uri=True)
    try:
        state = detect_schema_state(ro_conn)
        if state.kind == "v200":
            msg_count, labels_count, pairs_count = _inspect_v200_counts(ro_conn)
            emit(
                f"Database {db_path} is already at schema {target_schema} "
                f"({msg_count} messages, {labels_count} labels)."
            )
            return UpgradeDbReport(
                folder=folder,
                db_path=db_path,
                current_schema=target_schema,
                target_schema=target_schema,
                dry_run=upgrade_opts.dry_run,
                migrated=False,
                backup_path=None,
                messages_count=msg_count,
                labels_count=labels_count,
                message_labels_count=pairs_count,
            )

        if state.kind == "empty":
            if upgrade_opts.dry_run:
                emit(
                    f"[dry-run] Database {db_path} is empty and would be initialized "
                    f"to {target_schema}."
                )
                return UpgradeDbReport(
                    folder=folder,
                    db_path=db_path,
                    current_schema="empty",
                    target_schema=target_schema,
                    dry_run=True,
                    migrated=False,
                    backup_path=None,
                    messages_count=0,
                    labels_count=0,
                    message_labels_count=0,
                )
        else:
            assert state.legacy_db_version is not None
            current_schema = f"1.9x v{state.legacy_db_version}"
            msg_count, labels_count, pairs_count, dup_count = _inspect_legacy_counts(ro_conn)
            if upgrade_opts.dry_run:
                check_row = ro_conn.execute("PRAGMA quick_check").fetchone()
                if check_row is None or str(check_row[0]).lower() != "ok":
                    raise StorageError(
                        f"Database failed PRAGMA quick_check during dry-run: {check_row!r}"
                    )
                backup_mode = "keep .v1.bak" if upgrade_opts.keep_backup else "discard .v1.bak"
                dup_note = (
                    f", {dup_count} duplicate filename row(s) to collapse" if dup_count else ""
                )
                emit(
                    f"[dry-run] Database {db_path} uses legacy schema {current_schema} "
                    f"({msg_count} messages, {labels_count} distinct labels, "
                    f"{pairs_count} label assignments{dup_note})."
                )
                emit(
                    f"[dry-run] Integrity check passed. Ready to upgrade to {target_schema} "
                    f"({backup_mode})."
                )
                return UpgradeDbReport(
                    folder=folder,
                    db_path=db_path,
                    current_schema=current_schema,
                    target_schema=target_schema,
                    dry_run=True,
                    migrated=False,
                    backup_path=None,
                    messages_count=msg_count,
                    labels_count=labels_count,
                    message_labels_count=pairs_count,
                )
    finally:
        ro_conn.close()

    with ProcessFileLock(db_path, description=f"backup folder '{folder}'"):
        if state.kind == "empty":
            init_conn = sqlite3.connect(db_path)
            try:
                initialize_v200_schema(
                    init_conn,
                    account_email=opts.email,
                    network_storage=opts.network_storage,
                )
            finally:
                init_conn.close()
            emit(f"Initialized empty database {db_path} to schema {target_schema}.")
            return UpgradeDbReport(
                folder=folder,
                db_path=db_path,
                current_schema="empty",
                target_schema=target_schema,
                dry_run=False,
                migrated=False,
                backup_path=None,
                messages_count=0,
                labels_count=0,
                message_labels_count=0,
            )

        assert state.legacy_db_version is not None
        current_schema = f"1.9x v{state.legacy_db_version}"
        mig = migrate_v1_to_v200(
            db_path,
            keep_backup=upgrade_opts.keep_backup,
            network_storage=opts.network_storage,
        )

    emit(f"Upgraded database {db_path} from {current_schema} to {target_schema}:")
    emit(f"  Messages migrated: {mig.messages_migrated}")
    if mig.duplicates_deduplicated:
        emit(f"  Duplicate legacy rows collapsed: {mig.duplicates_deduplicated}")
    emit(f"  Distinct labels migrated: {mig.labels_migrated}")
    emit(f"  Message-label assignments migrated: {mig.message_labels_migrated}")
    if mig.backup_path is not None:
        emit(f"  Backup snapshot saved at: {mig.backup_path}")
    else:
        emit("  Backup snapshot removed (--no-keep-backup).")

    return UpgradeDbReport(
        folder=folder,
        db_path=db_path,
        current_schema=current_schema,
        target_schema=target_schema,
        dry_run=False,
        migrated=mig.migrated,
        backup_path=mig.backup_path,
        messages_count=mig.messages_migrated,
        labels_count=mig.labels_migrated,
        message_labels_count=mig.message_labels_migrated,
    )


__all__ = [
    "ReindexOptions",
    "UpgradeDbOptions",
    "UpgradeDbReport",
    "run_reindex",
    "run_upgrade_db",
]
