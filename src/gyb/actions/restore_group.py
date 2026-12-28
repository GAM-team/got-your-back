"""Google Workspace Group archive restore action (``gyb restore-group``)."""

from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, TextIO

import click

from gyb.actions import (
    create_action_http,
    default_backup_folder,
    require_email,
    resolve_credentials,
)
from gyb.actions.restore import (
    DEFAULT_RESTORE_CLEANUP_FROM,
    default_cleanup_date,
    mbox_resume_keys,
)
from gyb.api.groups import GroupsMigrationClient
from gyb.api.rate_limit import AdaptiveRateLimiter
from gyb.auth.scopes import scopes_for_command
from gyb.cli.output import ProgressReporter, format_bytes
from gyb.config.settings import GlobalOptions
from gyb.exceptions import ApiError, ConfigError, PayloadTooLargeError
from gyb.storage.mbox import MboxReader, iter_mbox_or_eml_files
from gyb.storage.mime import clean_message_headers
from gyb.storage.resume import RestoreResumeStore, resolve_resume_db_path
from gyb.storage.sqlite_repo import DB_FILENAME, SqliteBackupRepository


@dataclass(slots=True, frozen=True)
class RestoreGroupOptions:
    """Options controlling ``gyb restore-group``."""

    folder: Path | None = None
    no_resume: bool = False
    cleanup: bool = False
    cleanup_date: str | None = None
    cleanup_from: str = DEFAULT_RESTORE_CLEANUP_FROM
    read_only: bool = False


@dataclass(slots=True, frozen=True)
class RestoreGroupReport:
    """Summary metrics returned by ``run_restore_group``."""

    group_email: str
    actor_email: str
    folder: Path
    source_format: Literal["sqlite", "mbox"]
    total_examined: int
    skipped_already_restored: int
    restored: int
    skipped_missing_files: int
    skipped_oversized: int
    skipped_errors: int
    migrated_from_v1: bool = False
    backup_snapshot_path: Path | None = None


def _noop_emit(_msg: str) -> None:
    return None


def _print_warning(message: str, *, quiet: bool, stream: TextIO | None = None) -> None:
    if quiet:
        return
    target = sys.stderr if stream is None else stream
    target.write(f"WARNING: {message}\n")
    target.flush()


def build_groups_client(
    opts: GlobalOptions,
    *,
    group_email: str,
    actor_email: str,
    limiter: AdaptiveRateLimiter | None = None,
) -> GroupsMigrationClient:
    """Resolve ``apps.groups.migration`` credentials for ``actor_email`` and build a client."""
    http = create_action_http(opts)
    scopes = scopes_for_command("restore-group")
    creds = resolve_credentials(
        opts,
        scopes,
        target_email=group_email,
        actor_email=actor_email,
        http=http,
    )
    return GroupsMigrationClient.from_credentials(
        creds,
        http=http,
        limiter=limiter,
        config_dir=opts.config_dir,
        debug=opts.debug,
    )


def _upload_single_group_message(
    client: GroupsMigrationClient,
    resume_store: RestoreResumeStore,
    *,
    group_email: str,
    item_key: str,
    raw_bytes: bytes,
    max_bytes: int,
    quiet: bool,
) -> Literal["restored", "oversized", "error"]:
    if len(raw_bytes) > max_bytes:
        _print_warning(
            f"Message {item_key} ({format_bytes(len(raw_bytes))}) exceeds Groups Migration "
            f"limit of {format_bytes(max_bytes)}; skipping.",
            quiet=quiet,
        )
        return "oversized"

    try:
        client.insert_message(group_email, raw_bytes, soft_errors=False)
    except PayloadTooLargeError:
        _print_warning(
            f"Message {item_key} ({format_bytes(len(raw_bytes))}) exceeds Groups Migration "
            f"limit of {format_bytes(max_bytes)}; skipping.",
            quiet=quiet,
        )
        return "oversized"
    except ApiError as exc:
        if exc.status_code == 413:
            _print_warning(
                f"Message {item_key} rejected as oversized ({exc}); skipping.",
                quiet=quiet,
            )
            return "oversized"
        if exc.status_code == 400:
            _print_warning(
                f"Skipping group message {item_key} after API error: {exc}",
                quiet=quiet,
            )
            return "error"
        raise

    resume_store.mark_restored(item_key)
    return "restored"


def run_restore_group(
    opts: GlobalOptions,
    group_opts: RestoreGroupOptions,
    *,
    groups_client: GroupsMigrationClient | None = None,
    progress: ProgressReporter | None = None,
    output_fn: Callable[[str], None] = click.echo,
) -> RestoreGroupReport:
    """Restore messages from a GYB SQLite backup or mbox/eml folder into a Workspace Group."""
    group_email = require_email(opts, command_name="restore-group")
    actor_email = (
        opts.use_admin.strip()
        if opts.use_admin is not None and opts.use_admin.strip()
        else group_email
    )
    folder = (
        group_opts.folder if group_opts.folder is not None else default_backup_folder(group_email)
    )
    if not folder.exists():
        raise ConfigError(f"Local folder does not exist: {folder}")

    client = (
        groups_client
        if groups_client is not None
        else build_groups_client(opts, group_email=group_email, actor_email=actor_email)
    )
    prog = (
        progress if progress is not None else ProgressReporter(debug=opts.debug, quiet=opts.quiet)
    )
    emit: Callable[[str], None] = output_fn if not opts.quiet else _noop_emit
    effective_cleanup_date = (
        group_opts.cleanup_date if group_opts.cleanup_date else default_cleanup_date()
    )
    max_bytes = client.get_max_message_bytes()

    is_sqlite_source = folder.is_dir() and (folder / DB_FILENAME).is_file()
    resume_root = folder if folder.is_dir() else folder.parent
    resume_path = resolve_resume_db_path(
        resume_root,
        group_email,
        read_only_source=group_opts.read_only,
        config_dir=opts.config_dir,
    )

    total_examined = 0
    skipped_already_restored = 0
    restored = 0
    skipped_missing_files = 0
    skipped_oversized = 0
    skipped_errors = 0
    migrated = False
    snapshot_path: Path | None = None

    if is_sqlite_source:
        with (
            SqliteBackupRepository(folder, read_only=group_opts.read_only) as repo,
            RestoreResumeStore(resume_path) as resume_store,
        ):
            migrated = bool(repo.migration_report and repo.migration_report.migrated)
            snapshot_path = repo.migration_report.backup_path if repo.migration_report else None
            if migrated and repo.migration_report is not None:
                emit(
                    f"Upgraded backup database from {repo.migration_report.previous_version} "
                    f"to v{repo.migration_report.new_version} "
                    f"(backup saved at {snapshot_path})."
                )

            if group_opts.no_resume:
                resume_store.reset()

            completed = resume_store.completed_keys()
            total_db = repo.count_messages()

            for msg in repo.iter_messages_for_restore():
                total_examined += 1
                item_key = str(msg.id)
                if item_key in completed:
                    skipped_already_restored += 1
                    continue

                eml_path = folder / msg.rel_path
                if not eml_path.is_file():
                    skipped_missing_files += 1
                    _print_warning(
                        f"file {eml_path} does not exist for message {msg.id}; skipping.",
                        quiet=opts.quiet,
                    )
                    continue

                raw_bytes = repo.read_raw_message(msg)
                if group_opts.cleanup:
                    raw_bytes = clean_message_headers(
                        raw_bytes,
                        cleanup_from=group_opts.cleanup_from,
                        cleanup_date=effective_cleanup_date,
                    )

                outcome = _upload_single_group_message(
                    client,
                    resume_store,
                    group_email=group_email,
                    item_key=item_key,
                    raw_bytes=raw_bytes,
                    max_bytes=max_bytes,
                    quiet=opts.quiet,
                )
                if outcome == "restored":
                    restored += 1
                elif outcome == "oversized":
                    skipped_oversized += 1
                else:
                    skipped_errors += 1

                prog.update(f"restored {restored} of {total_db} messages to {group_email}")

            prog.finish(f"Restored {restored} message(s) to group {group_email}.")

        return RestoreGroupReport(
            group_email=group_email,
            actor_email=actor_email,
            folder=folder,
            source_format="sqlite",
            total_examined=total_examined,
            skipped_already_restored=skipped_already_restored,
            restored=restored,
            skipped_missing_files=skipped_missing_files,
            skipped_oversized=skipped_oversized,
            skipped_errors=skipped_errors,
            migrated_from_v1=migrated,
            backup_snapshot_path=snapshot_path,
        )

    # Mbox / EML source
    mbox_files = list(iter_mbox_or_eml_files(folder))
    with RestoreResumeStore(resume_path) as resume_store:
        if group_opts.no_resume:
            resume_store.reset()
        completed = resume_store.completed_keys()

        for mbox_file in mbox_files:
            emit(f"Restoring to group {group_email} from {mbox_file}")
            with MboxReader(mbox_file) as reader:
                idx = 1
                while True:
                    rel_key, legacy_keys = mbox_resume_keys(folder, mbox_file, idx)
                    already_done = rel_key in completed or any(
                        lk in completed for lk in legacy_keys
                    )
                    if already_done:
                        try:
                            reader.skip()
                        except StopIteration:
                            break
                        total_examined += 1
                        skipped_already_restored += 1
                        idx += 1
                        continue

                    try:
                        mbox_msg = next(reader)
                    except StopIteration:
                        break

                    total_examined += 1
                    raw_bytes = mbox_msg.raw_bytes
                    if group_opts.cleanup:
                        raw_bytes = clean_message_headers(
                            raw_bytes,
                            cleanup_from=group_opts.cleanup_from,
                            cleanup_date=effective_cleanup_date,
                        )

                    outcome = _upload_single_group_message(
                        client,
                        resume_store,
                        group_email=group_email,
                        item_key=rel_key,
                        raw_bytes=raw_bytes,
                        max_bytes=max_bytes,
                        quiet=opts.quiet,
                    )
                    if outcome == "restored":
                        restored += 1
                    elif outcome == "oversized":
                        skipped_oversized += 1
                    else:
                        skipped_errors += 1

                    pct = int(reader.progress_fraction * 100)
                    prog.update(f"restored {restored} message(s) from {mbox_file.name} ({pct}%)")
                    idx += 1

        prog.finish(f"Restored {restored} message(s) to group {group_email}.")

    return RestoreGroupReport(
        group_email=group_email,
        actor_email=actor_email,
        folder=folder,
        source_format="mbox",
        total_examined=total_examined,
        skipped_already_restored=skipped_already_restored,
        restored=restored,
        skipped_missing_files=0,
        skipped_oversized=skipped_oversized,
        skipped_errors=skipped_errors,
    )


__all__ = [
    "RestoreGroupOptions",
    "RestoreGroupReport",
    "build_groups_client",
    "run_restore_group",
]
