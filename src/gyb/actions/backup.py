"""Incremental Gmail backup and label-refresh action (`gyb backup`)."""

from __future__ import annotations

import base64
import datetime as dt
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import click

from gyb.actions import build_gmail_client, default_backup_folder, reject_use_admin, require_email
from gyb.api.concurrency import DEFAULT_MAX_INFLIGHT_BYTES, MAX_CONCURRENT_STREAMS, StreamItem
from gyb.api.gmail import GmailClient
from gyb.cli.output import (
    ProgressReporter,
    RateTracker,
    create_progress_reporter,
    format_bytes,
    load_progress_config,
    print_error,
)
from gyb.config.constants import SYSTEM_LABELS, LabelType
from gyb.config.settings import GlobalOptions
from gyb.exceptions import ApiError, ConfigError
from gyb.reporting import (
    MessageFailure,
    ReportOptions,
    ReportStat,
    RunReportData,
    diagnose_failure,
    resolve_report_options,
    write_html_report,
)
from gyb.storage.base import NewBackupMessage
from gyb.storage.migrations import DEFAULT_FALLBACK_TIMESTAMP_MS
from gyb.storage.sqlite_repo import SqliteBackupRepository

CHAT_LABEL_NAMES: frozenset[str] = frozenset({"CHAT", "CHATS"})
DEFAULT_BACKUP_MAX_STREAMS = 16


@dataclass(slots=True, frozen=True)
class BackupOptions:
    """Options controlling an incremental ``gyb backup`` run."""

    folder: Path | None = None
    search: str = "-is:chat"
    spam_trash: bool = False
    fast_incremental: bool = False
    max_streams: int = DEFAULT_BACKUP_MAX_STREAMS
    memory_limit_mb: int = 0
    report: ReportOptions | None = None

    def __post_init__(self) -> None:
        if not (1 <= self.max_streams <= MAX_CONCURRENT_STREAMS):
            raise ConfigError(
                f"--batch-size must be between 1 and {MAX_CONCURRENT_STREAMS}, "
                f"got {self.max_streams}."
            )


@dataclass(slots=True, frozen=True)
class BackupReport:
    """Summary metrics produced by ``run_backup``."""

    email: str
    folder: Path
    examined: int
    already_backed_up: int
    needed_backup: int
    backed_up: int
    skipped_chat: int
    failed_backup: int
    refreshed: int
    failed_refresh: int
    migrated_from_v1: bool = False
    backup_snapshot_path: Path | None = None
    bytes_backed_up: int = 0
    failures: tuple[MessageFailure, ...] = ()
    report_path: Path | None = None


def _resolve_label_pairs(
    raw_label_ids: object,
    label_map: Mapping[str, tuple[str, LabelType]],
) -> list[tuple[str, LabelType]]:
    """Map Gmail label IDs to ``(name, LabelType)`` pairs using the cached label map."""
    if not isinstance(raw_label_ids, list):
        return []
    resolved: list[tuple[str, LabelType]] = []
    seen: set[str] = set()
    for entry in cast(list[object], raw_label_ids):
        if not isinstance(entry, str) or not entry:
            continue
        mapped = label_map.get(entry)
        if mapped is not None:
            name, ltype = mapped
        else:
            name = entry
            ltype = LabelType.SYSTEM if entry in SYSTEM_LABELS else LabelType.USER
        if name not in seen:
            seen.add(name)
            resolved.append((name, ltype))
    return resolved


def _is_chat_message(
    raw_label_ids: object,
    resolved_labels: Sequence[tuple[str, LabelType]],
) -> bool:
    """Return True if a message carries a ``CHAT`` or ``CHATS`` Gmail label."""
    if isinstance(raw_label_ids, list):
        for entry in cast(list[object], raw_label_ids):
            if isinstance(entry, str) and entry.upper() in CHAT_LABEL_NAMES:
                return True
    return any(name.upper() in CHAT_LABEL_NAMES for name, _ in resolved_labels)


def _decode_raw_b64(raw_b64: str) -> bytes:
    """Decode a Gmail API base64url ``raw`` message string into RFC 822 bytes."""
    padded = raw_b64 + "=" * (-len(raw_b64) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _parse_internal_date_ms(value: object) -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.lstrip("-").isdigit():
            return int(stripped)
    return DEFAULT_FALLBACK_TIMESTAMP_MS


def _noop_emit(_msg: str) -> None:
    return None


def run_backup(
    opts: GlobalOptions,
    backup_opts: BackupOptions,
    *,
    gmail: GmailClient | None = None,
    progress: ProgressReporter | None = None,
    output_fn: Callable[[str], None] = click.echo,
) -> BackupReport:
    """Execute an incremental Gmail backup and optional label refresh."""
    started_at = dt.datetime.now(dt.UTC).astimezone()
    reject_use_admin(opts, command_name="backup")
    email = require_email(opts, command_name="backup")
    folder = (
        backup_opts.folder.expanduser()
        if backup_opts.folder is not None
        else default_backup_folder(email)
    )
    report_opts = (
        backup_opts.report
        if backup_opts.report is not None
        else resolve_report_options(quiet=opts.quiet)
    )
    failures: list[MessageFailure] = []
    bytes_backed_up = 0
    client = (
        gmail
        if gmail is not None
        else build_gmail_client(
            opts,
            command_name="backup",
            target_email=email,
            max_streams=backup_opts.max_streams,
        )
    )
    prog_cfg = load_progress_config(opts)
    prog = (
        progress
        if progress is not None
        else create_progress_reporter(opts, progress_config=prog_cfg)
    )
    emit: Callable[[str], None] = output_fn if not opts.quiet else _noop_emit

    folder.mkdir(parents=True, exist_ok=True)
    with SqliteBackupRepository(
        folder,
        account_email=email,
        network_storage=opts.network_storage,
    ) as repo:
        repo.validate_account_for_write(email)

        migrated = bool(repo.migration_report and repo.migration_report.migrated)
        snapshot_path = repo.migration_report.backup_path if repo.migration_report else None
        if migrated and repo.migration_report is not None:
            emit(
                f"Upgraded backup database from {repo.migration_report.previous_version} "
                f"to v{repo.migration_report.new_version} "
                f"(backup saved at {snapshot_path})."
            )

        # 1. Cache mailbox label map once
        label_map: dict[str, tuple[str, LabelType]] = {
            lbl.id: (lbl.name, lbl.label_type) for lbl in client.list_labels()
        }

        # 2. List matching message IDs
        all_ids = client.list_message_ids(
            query=backup_opts.search,
            include_spam_trash=backup_opts.spam_trash,
            max_results=500,
            on_page=lambda total: prog.update(f"Got {total} Message IDs"),
        )
        prog.finish()

        # 3. Partition into new/missing-on-disk vs already-backed-up
        existing_ids = repo.existing_gmail_ids(all_ids)
        to_backup = [mid for mid in all_ids if mid not in existing_ids]
        to_refresh = [mid for mid in all_ids if mid in existing_ids]

        examined = len(all_ids)
        already_backed_up = len(to_refresh)
        needed_backup = len(to_backup)

        emit(f"GYB needs to examine {examined} messages")
        emit(f"GYB already has a backup of {already_backed_up} messages")
        emit(f"GYB needs to backup {needed_backup} messages")

        # 4. Optional pre-flight size estimation when --memory-limit > 0
        estimated_sizes: dict[str, int] | None = None
        max_inflight_bytes = DEFAULT_MAX_INFLIGHT_BYTES
        if backup_opts.memory_limit_mb > 0 and to_backup:
            max_inflight_bytes = backup_opts.memory_limit_mb * 1024 * 1024
            size_map: dict[str, int] = {}

            def _record_size(item: StreamItem[str, str], resp: dict[str, Any]) -> None:
                raw_size = resp.get("sizeEstimate")
                if isinstance(raw_size, int):
                    size_map[item.metadata] = raw_size
                elif isinstance(raw_size, str) and raw_size.isdigit():
                    size_map[item.metadata] = int(raw_size)

            client.get_messages_minimal(
                to_backup,
                fields="id,sizeEstimate",
                max_streams=min(MAX_CONCURRENT_STREAMS, max(backup_opts.max_streams, 25)),
                collect_results=False,
                on_success=_record_size,
            )
            estimated_sizes = size_map

        # 5. Stream raw messages over HTTP/2 and commit bounded batches on main thread
        backed_up = 0
        skipped_chat = 0
        failed_backup = 0
        processed_backup = 0
        backup_rate = RateTracker(config=prog_cfg)
        commit_count_cap = max(10, min(backup_opts.max_streams, 100))
        pending_store: list[NewBackupMessage] = []
        pending_store_bytes = 0

        def _flush_pending_store() -> None:
            nonlocal backed_up, pending_store_bytes
            if pending_store:
                backed_up += repo.store_messages(pending_store)
                pending_store.clear()
                pending_store_bytes = 0

        def _on_raw_success(item: StreamItem[str, str], resp: dict[str, Any]) -> None:
            nonlocal skipped_chat, failed_backup, processed_backup
            nonlocal pending_store_bytes, bytes_backed_up
            processed_backup += 1
            msg_id = str(resp.get("id") or item.metadata)
            raw_label_ids = resp.get("labelIds")
            resolved_labels = _resolve_label_pairs(raw_label_ids, label_map)
            if _is_chat_message(raw_label_ids, resolved_labels):
                skipped_chat += 1
                rate_str = backup_rate.record(remaining=needed_backup - processed_backup)
                prog.update(f"backed up {processed_backup} of {needed_backup} messages{rate_str}")
                return

            raw_b64 = resp.get("raw")
            if not isinstance(raw_b64, str) or not raw_b64:
                failed_backup += 1
                err_msg = "Gmail API returned an empty raw payload."
                failures.append(
                    MessageFailure(
                        category="decode_error",
                        location=f"Gmail message ID: {msg_id}",
                        error_response=err_msg,
                        likely_cause=diagnose_failure(
                            category="decode_error",
                            error_message=err_msg,
                        ),
                    )
                )
                print_error(f"Message {msg_id} returned empty raw payload; skipped.")
                rate_str = backup_rate.record(remaining=needed_backup - processed_backup)
                prog.update(f"backed up {processed_backup} of {needed_backup} messages{rate_str}")
                return

            try:
                raw_bytes = _decode_raw_b64(raw_b64)
            except Exception as exc:
                failed_backup += 1
                err_msg = f"Failed to base64url-decode raw payload: {exc}"
                failures.append(
                    MessageFailure(
                        category="decode_error",
                        location=f"Gmail message ID: {msg_id}",
                        error_response=err_msg,
                        likely_cause=diagnose_failure(
                            category="decode_error",
                            error_message=err_msg,
                        ),
                    )
                )
                print_error(f"Failed to decode raw payload for {msg_id}: {exc}")
                rate_str = backup_rate.record(remaining=needed_backup - processed_backup)
                prog.update(f"backed up {processed_backup} of {needed_backup} messages{rate_str}")
                return

            thread_id_raw = resp.get("threadId")
            thread_id = (
                thread_id_raw.strip()
                if isinstance(thread_id_raw, str) and thread_id_raw.strip()
                else None
            )
            internal_date_ms = _parse_internal_date_ms(resp.get("internalDate"))

            pending_store.append(
                NewBackupMessage(
                    gmail_id=msg_id,
                    thread_id=thread_id,
                    internal_date_ms=internal_date_ms,
                    raw_bytes=raw_bytes,
                    labels=resolved_labels,
                    is_chat=False,
                )
            )
            bytes_backed_up += len(raw_bytes)
            pending_store_bytes += len(raw_bytes)
            if len(pending_store) >= commit_count_cap or pending_store_bytes >= max_inflight_bytes:
                _flush_pending_store()
            rate_str = backup_rate.record(remaining=needed_backup - processed_backup)
            prog.update(f"backed up {processed_backup} of {needed_backup} messages{rate_str}")

        def _on_raw_error(item: StreamItem[str, str], err: ApiError) -> None:
            nonlocal failed_backup, processed_backup
            processed_backup += 1
            failed_backup += 1
            failures.append(
                MessageFailure(
                    category="backup_download",
                    location=f"Gmail message ID: {item.metadata}",
                    error_response=str(err),
                    likely_cause=diagnose_failure(
                        category="backup_download",
                        status_code=err.status_code,
                        reason=err.reason,
                        error_message=str(err),
                    ),
                    status_code=err.status_code,
                    reason=err.reason,
                )
            )
            print_error(f"Failed to back up message {item.metadata}: {err}")
            rate_str = backup_rate.record(remaining=needed_backup - processed_backup)
            prog.update(f"backed up {processed_backup} of {needed_backup} messages{rate_str}")

        if to_backup:
            try:
                client.get_messages_raw(
                    to_backup,
                    max_streams=backup_opts.max_streams,
                    max_inflight_bytes=max_inflight_bytes,
                    estimated_sizes=estimated_sizes,
                    collect_results=False,
                    on_success=_on_raw_success,
                    on_permanent_error=_on_raw_error,
                )
            finally:
                _flush_pending_store()
            prog.finish()

        # 6. Refresh labels on existing backed-up messages unless --fast-incremental
        if backup_opts.fast_incremental:
            to_refresh = []

        refresh_total = len(to_refresh)
        emit(f"GYB needs to refresh {refresh_total} messages")

        refreshed = 0
        failed_refresh = 0
        processed_refresh = 0
        refresh_rate = RateTracker(config=prog_cfg)

        def _on_refresh_success(item: StreamItem[str, str], resp: dict[str, Any]) -> None:
            nonlocal refreshed, processed_refresh
            processed_refresh += 1
            msg_id = str(resp.get("id") or item.metadata)
            resolved_labels = _resolve_label_pairs(resp.get("labelIds"), label_map)
            if repo.refresh_message_labels(msg_id, resolved_labels):
                refreshed += 1
            rate_str = refresh_rate.record(remaining=refresh_total - processed_refresh)
            prog.update(f"refreshed {processed_refresh} of {refresh_total} messages{rate_str}")

        def _on_refresh_error(item: StreamItem[str, str], err: ApiError) -> None:
            nonlocal failed_refresh, processed_refresh
            processed_refresh += 1
            failed_refresh += 1
            failures.append(
                MessageFailure(
                    category="label_refresh",
                    location=f"Gmail message ID: {item.metadata}",
                    error_response=str(err),
                    likely_cause=diagnose_failure(
                        category="label_refresh",
                        status_code=err.status_code,
                        reason=err.reason,
                        error_message=str(err),
                    ),
                    status_code=err.status_code,
                    reason=err.reason,
                )
            )
            print_error(f"Failed to refresh labels for {item.metadata}: {err}")
            rate_str = refresh_rate.record(remaining=refresh_total - processed_refresh)
            prog.update(f"refreshed {processed_refresh} of {refresh_total} messages{rate_str}")

        if to_refresh:
            client.get_messages_minimal(
                to_refresh,
                fields="id,labelIds",
                max_streams=backup_opts.max_streams,
                collect_results=False,
                on_success=_on_refresh_success,
                on_permanent_error=_on_refresh_error,
            )
            prog.finish()

    summary_parts = [
        f"backed up {backed_up} new",
        f"refreshed {refreshed} label(s)",
        f"{already_backed_up} already backed up",
    ]
    if skipped_chat:
        summary_parts.append(f"{skipped_chat} chat skipped")
    if failed_backup:
        summary_parts.append(f"{failed_backup} backup failure(s)")
    if failed_refresh:
        summary_parts.append(f"{failed_refresh} refresh failure(s)")
    emit(f"Backup summary for {email}: {', '.join(summary_parts)}.")

    finished_at = dt.datetime.now(dt.UTC).astimezone()
    total_failures = failed_backup + failed_refresh
    report_stats = [
        ReportStat("Messages Examined", f"{examined:,}"),
        ReportStat("Newly Backed Up", f"{backed_up:,}", tone="ok" if backed_up else "neutral"),
        ReportStat("Already Backed Up", f"{already_backed_up:,}"),
        ReportStat("Labels Refreshed", f"{refreshed:,}"),
        ReportStat("Data Downloaded", format_bytes(bytes_backed_up)),
        ReportStat(
            "Permanent Failures",
            f"{total_failures:,}",
            tone="error" if total_failures else "ok",
        ),
    ]
    if skipped_chat:
        report_stats.append(ReportStat("Chat Messages Skipped", f"{skipped_chat:,}"))

    report_notes: list[str] = []
    if migrated and snapshot_path is not None:
        report_notes.append(
            f"Upgraded legacy SQLite database to v200 (snapshot preserved at {snapshot_path})."
        )
    if backup_opts.fast_incremental:
        report_notes.append("Ran with --fast-incremental (label refresh skipped).")

    report_path: Path | None = None
    try:
        report_path = write_html_report(
            RunReportData(
                action="backup",
                title=f"GYB Backup Report — {email}",
                target_email=email,
                folder=folder,
                started_at=started_at,
                finished_at=finished_at,
                stats=tuple(report_stats),
                metadata=(
                    ("Search Query", backup_opts.search),
                    ("Include Spam & Trash", "Yes" if backup_opts.spam_trash else "No"),
                    ("Fast Incremental", "Yes" if backup_opts.fast_incremental else "No"),
                    ("Batch Size", str(backup_opts.max_streams)),
                ),
                failures=tuple(failures),
                notes=tuple(report_notes),
                exit_code=7 if total_failures else 0,
            ),
            report_opts,
        )
    except OSError as exc:
        print_error(f"Failed to write HTML report: {exc}")

    if report_path is not None:
        emit(f"HTML report written to: {report_path}")

    return BackupReport(
        email=email,
        folder=folder,
        examined=examined,
        already_backed_up=already_backed_up,
        needed_backup=needed_backup,
        backed_up=backed_up,
        skipped_chat=skipped_chat,
        failed_backup=failed_backup,
        refreshed=refreshed,
        failed_refresh=failed_refresh,
        migrated_from_v1=migrated,
        backup_snapshot_path=snapshot_path,
        bytes_backed_up=bytes_backed_up,
        failures=tuple(failures),
        report_path=report_path,
    )


__all__ = [
    "CHAT_LABEL_NAMES",
    "DEFAULT_BACKUP_MAX_STREAMS",
    "BackupOptions",
    "BackupReport",
    "run_backup",
]
