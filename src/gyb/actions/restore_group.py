"""Google Workspace Group archive restore action (``gyb restore-group``)."""

from __future__ import annotations

import datetime as dt
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import click

from gyb.actions import (
    create_action_http,
    default_backup_folder,
    require_email,
    resolve_credentials,
)
from gyb.api.concurrency import is_fatal_api_error
from gyb.api.groups import GroupsMigrationClient
from gyb.api.rate_limit import AdaptiveRateLimiter
from gyb.auth.scopes import scopes_for_command
from gyb.cli.output import (
    ProgressReporter,
    RateTracker,
    create_progress_reporter,
    load_progress_config,
    print_error,
)
from gyb.config.settings import GlobalOptions
from gyb.exceptions import (
    ApiError,
    ConfigError,
    IntegrityError,
    PayloadTooLargeError,
    StorageError,
)
from gyb.formatting import format_bytes
from gyb.reporting import (
    MessageFailure,
    ReportOptions,
    ReportStat,
    RunReportData,
    diagnose_failure,
    extract_message_summary_headers,
    format_failure_cli_detail,
    resolve_report_options,
    write_html_report,
)
from gyb.storage.mbox import MboxReader, iter_mbox_or_eml_files
from gyb.storage.mime import (
    DEFAULT_RESTORE_CLEANUP_FROM,
    add_subject_prefix,
    clean_message_headers,
    default_cleanup_date,
)
from gyb.storage.resume import RestoreResumeStore, mbox_resume_keys, resolve_resume_db_path
from gyb.storage.sqlite_repo import DB_FILENAME, SqliteBackupRepository


@dataclass(slots=True, frozen=True)
class RestoreGroupOptions:
    """Options controlling ``gyb restore-group``."""

    folder: Path | None = None
    no_resume: bool = False
    trust_v1_resume: bool = False
    cleanup: bool = False
    cleanup_date: str | None = None
    cleanup_from: str = DEFAULT_RESTORE_CLEANUP_FROM
    subject_prefix: str | None = None
    read_only: bool = False
    skip_hash_check: bool = False
    report: ReportOptions | None = None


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
    bytes_restored: int = 0
    failures: tuple[MessageFailure, ...] = ()
    report_path: Path | None = None


def _noop_emit(_msg: str) -> None:
    return None


def _emit_group_legacy_resume_notice(
    resume_store: RestoreResumeStore,
    *,
    quiet: bool,
    emit: Callable[[str], None],
) -> str | None:
    if not resume_store.had_legacy_v1_records:
        return None
    count = resume_store.legacy_v1_count
    bak_note = f" (backup saved at {resume_store.backup_path})" if resume_store.backup_path else ""
    if resume_store.imported_legacy_v1:
        msg = (
            f"Imported {count} legacy 1.9x resume entry/entries from "
            f"{resume_store.db_path.name} (--trust-v1-resume){bak_note}."
        )
        emit(msg)
        return msg

    warn_msg = (
        f"WARNING: Ignoring {count} legacy 1.9x entry/entries in {resume_store.db_path.name}"
        f"{bak_note} because GYB 1.9x could mark failed uploads as restored. Pass "
        "--trust-v1-resume to skip messages recorded by GYB 1.9x."
    )
    if not quiet:
        sys.stderr.write(f"{warn_msg}\n")
        sys.stderr.flush()
    return warn_msg


def _format_group_restore_summary(
    group_email: str,
    *,
    restored: int,
    skipped_already_restored: int,
    skipped_missing_files: int,
    skipped_oversized: int,
    skipped_errors: int,
) -> str:
    details: list[str] = []
    if skipped_already_restored:
        if restored == 0:
            details.append(
                f"{skipped_already_restored} already restored — pass --no-resume to re-import"
            )
        else:
            details.append(f"{skipped_already_restored} already restored")
    if skipped_missing_files:
        details.append(f"{skipped_missing_files} missing file(s)")
    if skipped_oversized:
        details.append(f"{skipped_oversized} oversized")
    if skipped_errors:
        details.append(f"{skipped_errors} failed/skipped")
    if details:
        return f"Restored {restored} message(s) to group {group_email} ({', '.join(details)})."
    return f"Restored {restored} message(s) to group {group_email}."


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
    location: str,
    raw_bytes: bytes,
    max_bytes: int,
) -> tuple[Literal["restored", "oversized", "error"], MessageFailure | None]:
    def _build_failure(
        category: str,
        error_response: str,
        *,
        status_code: int | None = None,
        reason: str | None = None,
    ) -> MessageFailure:
        msg_id, subject, sender, date_hdr = extract_message_summary_headers(raw_bytes)
        return MessageFailure(
            category=category,
            location=location,
            error_response=error_response,
            likely_cause=diagnose_failure(
                category="group_upload" if category == "oversized" else category,
                status_code=status_code,
                reason=reason,
                error_message=error_response,
                size_bytes=len(raw_bytes),
                max_bytes=max_bytes,
            ),
            status_code=status_code,
            reason=reason,
            message_id=msg_id,
            subject=subject,
            sender=sender,
            date=date_hdr,
            size_bytes=len(raw_bytes),
        )

    if len(raw_bytes) > max_bytes:
        err_msg = (
            f"Message ({format_bytes(len(raw_bytes))}) exceeds Groups Migration "
            f"limit of {format_bytes(max_bytes)}; skipping."
        )
        failure = _build_failure("oversized", err_msg, status_code=413, reason="payloadTooLarge")
        print_error(format_failure_cli_detail(failure))
        return ("oversized", failure)

    try:
        resp = client.insert_message(group_email, raw_bytes)
    except PayloadTooLargeError as exc:
        err_msg = (
            f"Message ({format_bytes(len(raw_bytes))}) exceeds Groups Migration "
            f"limit of {format_bytes(max_bytes)}; skipping."
        )
        failure = _build_failure(
            "oversized",
            err_msg,
            status_code=exc.status_code,
            reason=exc.reason,
        )
        print_error(format_failure_cli_detail(failure))
        return ("oversized", failure)
    except ApiError as exc:
        if is_fatal_api_error(exc):
            if location not in str(exc):
                raise ApiError(
                    f"{exc} (while processing {location})",
                    status_code=exc.status_code,
                    reason=exc.reason,
                    exit_code=exc.exit_code,
                ) from exc
            raise
        if exc.status_code == 413:
            err_msg = f"Message rejected as oversized ({exc}); skipping."
            failure = _build_failure(
                "oversized",
                err_msg,
                status_code=exc.status_code,
                reason=exc.reason,
            )
            print_error(format_failure_cli_detail(failure))
            return ("oversized", failure)
        err_msg = f"Skipping group message after API error: {exc}"
        failure = _build_failure(
            "group_upload",
            err_msg,
            status_code=exc.status_code,
            reason=exc.reason,
        )
        print_error(format_failure_cli_detail(failure))
        return ("error", failure)

    response_code = str(resp.get("responseCode", "")).strip().upper()
    if response_code != "SUCCESS":
        err_msg = (
            f"Groups Migration API returned non-SUCCESS responseCode "
            f"({response_code or 'missing'}): {resp!r}"
        )
        failure = _build_failure("group_upload", err_msg, reason=response_code or "nonSuccess")
        print_error(format_failure_cli_detail(failure))
        return ("error", failure)

    resume_store.mark_restored(item_key)
    return ("restored", None)


def _write_group_html_report(
    *,
    group_email: str,
    actor_email: str,
    folder: Path,
    source_format: Literal["sqlite", "mbox"],
    group_opts: RestoreGroupOptions,
    report_opts: ReportOptions,
    started_at: dt.datetime,
    total_examined: int,
    restored: int,
    skipped_already_restored: int,
    skipped_missing_files: int,
    skipped_oversized: int,
    skipped_errors: int,
    bytes_restored: int,
    max_bytes: int,
    failures: Sequence[MessageFailure],
    migrated: bool = False,
    snapshot_path: Path | None = None,
    extra_notes: Sequence[str] = (),
) -> Path | None:
    finished_at = dt.datetime.now(dt.UTC).astimezone()
    total_failures = skipped_errors + skipped_missing_files + skipped_oversized
    stats = [
        ReportStat("Messages Examined", f"{total_examined:,}"),
        ReportStat("Newly Restored", f"{restored:,}", tone="ok" if restored else "neutral"),
        ReportStat("Already Restored (Resumed)", f"{skipped_already_restored:,}"),
        ReportStat("Data Uploaded", format_bytes(bytes_restored)),
        ReportStat(
            "Oversized (> Limit)",
            f"{skipped_oversized:,}",
            tone="warn" if skipped_oversized else "neutral",
        ),
        ReportStat(
            "Permanent Failures / Skipped",
            f"{total_failures:,}",
            tone="error" if total_failures else "ok",
        ),
    ]
    if skipped_missing_files:
        stats.append(ReportStat("Missing .eml Files", f"{skipped_missing_files:,}", tone="error"))

    notes: list[str] = []
    if migrated and snapshot_path is not None:
        notes.append(
            f"Upgraded legacy SQLite database to v200 (snapshot preserved at {snapshot_path})."
        )
    notes.extend(extra_notes)

    try:
        return write_html_report(
            RunReportData(
                action="restore-group",
                title=f"GYB Group Restore Report — {group_email}",
                target_email=group_email,
                folder=folder,
                started_at=started_at,
                finished_at=finished_at,
                stats=tuple(stats),
                metadata=(
                    ("Authenticated Admin / Actor", actor_email),
                    ("Source Format", source_format),
                    ("Max Message Size Limit", f"{format_bytes(max_bytes)} ({max_bytes:,} bytes)"),
                    ("Read-Only Source", "Yes" if group_opts.read_only else "No"),
                    ("Resume Enabled", "No (--no-resume)" if group_opts.no_resume else "Yes"),
                    ("Header Cleanup", "Yes (--cleanup)" if group_opts.cleanup else "No"),
                    ("Subject Prefix", group_opts.subject_prefix or "None"),
                ),
                failures=tuple(failures),
                notes=tuple(notes),
                exit_code=7 if total_failures else 0,
            ),
            report_opts,
        )
    except OSError as exc:
        print_error(f"Failed to write HTML report: {exc}")
        return None


def run_restore_group(
    opts: GlobalOptions,
    group_opts: RestoreGroupOptions,
    *,
    groups_client: GroupsMigrationClient | None = None,
    progress: ProgressReporter | None = None,
    output_fn: Callable[[str], None] = click.echo,
) -> RestoreGroupReport:
    """Restore messages from a GYB SQLite backup or mbox/eml folder into a Workspace Group."""
    started_at = dt.datetime.now(dt.UTC).astimezone()
    group_email = require_email(opts, command_name="restore-group")
    if group_opts.no_resume and group_opts.trust_v1_resume:
        raise ConfigError("Cannot combine --no-resume with --trust-v1-resume.")
    if opts.use_admin is None or not opts.use_admin.strip():
        raise ConfigError(
            "'gyb restore-group' requires --use-admin <admin@yourdomain.com> "
            "(a Google Workspace Super Administrator account; Google Groups cannot "
            "sign in directly)."
        )
    actor_email = opts.use_admin.strip()
    folder = (
        group_opts.folder.expanduser()
        if group_opts.folder is not None
        else default_backup_folder(group_email)
    )
    if not folder.exists():
        raise ConfigError(f"Local folder does not exist: {folder}")
    report_opts = (
        group_opts.report
        if group_opts.report is not None
        else resolve_report_options(quiet=opts.quiet)
    )

    client = (
        groups_client
        if groups_client is not None
        else build_groups_client(opts, group_email=group_email, actor_email=actor_email)
    )
    prog_cfg = load_progress_config(opts)
    prog = (
        progress
        if progress is not None
        else create_progress_reporter(opts, progress_config=prog_cfg)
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
    bytes_restored = 0
    skipped_missing_files = 0
    skipped_oversized = 0
    skipped_errors = 0
    failures: list[MessageFailure] = []
    migrated = False
    snapshot_path: Path | None = None

    if is_sqlite_source:
        with (
            SqliteBackupRepository(
                folder,
                read_only=group_opts.read_only,
                network_storage=opts.network_storage,
            ) as repo,
            RestoreResumeStore(
                resume_path,
                network_storage=opts.network_storage,
                trust_v1_resume=group_opts.trust_v1_resume,
            ) as resume_store,
        ):
            migrated = bool(repo.migration_report and repo.migration_report.migrated)
            snapshot_path = repo.migration_report.backup_path if repo.migration_report else None
            if migrated and repo.migration_report is not None:
                emit(
                    f"Upgraded backup database from {repo.migration_report.previous_version} "
                    f"to v{repo.migration_report.new_version} "
                    f"(backup saved at {snapshot_path})."
                )
            legacy_resume_note = _emit_group_legacy_resume_notice(
                resume_store,
                quiet=opts.quiet,
                emit=emit,
            )

            if group_opts.no_resume:
                resume_store.reset()

            completed = resume_store.completed_keys()
            total_db = repo.count_messages()
            group_rate = RateTracker(config=prog_cfg)

            for msg in repo.iter_messages_for_restore():
                total_examined += 1
                item_key = str(msg.id)
                if item_key in completed:
                    skipped_already_restored += 1
                    continue

                eml_path = folder / msg.rel_path
                try:
                    raw_bytes = repo.read_raw_message(
                        msg,
                        verify_integrity=not group_opts.skip_hash_check,
                    )
                except IntegrityError as exc:
                    skipped_errors += 1
                    err_msg = f"{exc}; skipping."
                    failures.append(
                        MessageFailure(
                            category="corrupt_file",
                            location=str(eml_path),
                            error_response=err_msg,
                            likely_cause=diagnose_failure(
                                category="corrupt_file",
                                error_message=err_msg,
                            ),
                            message_id=msg.rfc822_msgid,
                            size_bytes=(
                                exc.actual_bytes if exc.actual_bytes is not None else msg.size_bytes
                            ),
                        )
                    )
                    print_error(err_msg)
                    continue
                except StorageError as exc:
                    is_missing = "not found" in str(exc).lower()
                    if is_missing:
                        skipped_missing_files += 1
                        cat = "missing_file"
                        err_msg = f"file {eml_path} does not exist for message {msg.id}; skipping."
                    else:
                        skipped_errors += 1
                        cat = "read_error"
                        err_msg = f"{exc}; skipping."
                    failures.append(
                        MessageFailure(
                            category=cat,
                            location=str(eml_path),
                            error_response=err_msg,
                            likely_cause=diagnose_failure(
                                category=cat,
                                error_message=err_msg,
                            ),
                            message_id=msg.rfc822_msgid,
                            size_bytes=msg.size_bytes,
                        )
                    )
                    print_error(err_msg)
                    continue
                if group_opts.cleanup:
                    raw_bytes = clean_message_headers(
                        raw_bytes,
                        cleanup_from=group_opts.cleanup_from,
                        cleanup_date=effective_cleanup_date,
                    )
                if group_opts.subject_prefix:
                    raw_bytes = add_subject_prefix(raw_bytes, group_opts.subject_prefix)

                outcome, failure = _upload_single_group_message(
                    client,
                    resume_store,
                    group_email=group_email,
                    item_key=item_key,
                    location=str(eml_path),
                    raw_bytes=raw_bytes,
                    max_bytes=max_bytes,
                )
                if outcome == "restored":
                    restored += 1
                    bytes_restored += len(raw_bytes)
                elif outcome == "oversized":
                    skipped_oversized += 1
                else:
                    skipped_errors += 1
                if failure is not None:
                    failures.append(failure)

                prog.update(
                    f"restored {restored} of {total_db} messages to {group_email}"
                    f"{group_rate.record(remaining=max(0, total_db - total_examined))}"
                )

            prog.finish(
                _format_group_restore_summary(
                    group_email,
                    restored=restored,
                    skipped_already_restored=skipped_already_restored,
                    skipped_missing_files=skipped_missing_files,
                    skipped_oversized=skipped_oversized,
                    skipped_errors=skipped_errors,
                )
            )

        report_path = _write_group_html_report(
            group_email=group_email,
            actor_email=actor_email,
            folder=folder,
            source_format="sqlite",
            group_opts=group_opts,
            report_opts=report_opts,
            started_at=started_at,
            total_examined=total_examined,
            restored=restored,
            skipped_already_restored=skipped_already_restored,
            skipped_missing_files=skipped_missing_files,
            skipped_oversized=skipped_oversized,
            skipped_errors=skipped_errors,
            bytes_restored=bytes_restored,
            max_bytes=max_bytes,
            failures=failures,
            migrated=migrated,
            snapshot_path=snapshot_path,
            extra_notes=(legacy_resume_note,) if legacy_resume_note else (),
        )
        if report_path is not None:
            emit(f"HTML report written to: {report_path}")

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
            bytes_restored=bytes_restored,
            failures=tuple(failures),
            report_path=report_path,
        )

    # Mbox / EML source
    mbox_files = list(iter_mbox_or_eml_files(folder))
    if not mbox_files:
        raise ConfigError(f"No .mbox, .mbx, or .eml files found in: {folder}")
    with RestoreResumeStore(
        resume_path,
        network_storage=opts.network_storage,
        trust_v1_resume=group_opts.trust_v1_resume,
    ) as resume_store:
        legacy_resume_note = _emit_group_legacy_resume_notice(
            resume_store,
            quiet=opts.quiet,
            emit=emit,
        )
        if group_opts.no_resume:
            resume_store.reset()
        completed = resume_store.completed_keys()
        mbox_group_rate = RateTracker(config=prog_cfg)

        for mbox_file in mbox_files:
            emit(f"Restoring to group {group_email} from {mbox_file}")
            examined_before_file = total_examined
            try:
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
                        if group_opts.subject_prefix:
                            raw_bytes = add_subject_prefix(raw_bytes, group_opts.subject_prefix)

                        loc = (
                            str(mbox_file)
                            if mbox_file.suffix.lower() == ".eml"
                            else f"{mbox_file} (message #{idx})"
                        )
                        outcome, failure = _upload_single_group_message(
                            client,
                            resume_store,
                            group_email=group_email,
                            item_key=rel_key,
                            location=loc,
                            raw_bytes=raw_bytes,
                            max_bytes=max_bytes,
                        )
                        if outcome == "restored":
                            restored += 1
                            bytes_restored += len(raw_bytes)
                        elif outcome == "oversized":
                            skipped_oversized += 1
                        else:
                            skipped_errors += 1
                        if failure is not None:
                            failures.append(failure)

                        pct = int(reader.progress_fraction * 100)
                        prog.update(
                            f"restored {restored} message(s) from {mbox_file.name} ({pct}%)"
                            f"{mbox_group_rate.record()}"
                        )
                        idx += 1
            except StorageError as exc:
                if total_examined == examined_before_file:
                    total_examined += 1
                skipped_errors += 1
                err_msg = str(exc)
                failures.append(
                    MessageFailure(
                        category="read_error",
                        location=str(mbox_file),
                        error_response=err_msg,
                        likely_cause=diagnose_failure(
                            category="read_error",
                            error_message=err_msg,
                        ),
                    )
                )
                print_error(f"{err_msg}; skipping.")

        prog.finish(
            _format_group_restore_summary(
                group_email,
                restored=restored,
                skipped_already_restored=skipped_already_restored,
                skipped_missing_files=0,
                skipped_oversized=skipped_oversized,
                skipped_errors=skipped_errors,
            )
        )

    report_path = _write_group_html_report(
        group_email=group_email,
        actor_email=actor_email,
        folder=folder,
        source_format="mbox",
        group_opts=group_opts,
        report_opts=report_opts,
        started_at=started_at,
        total_examined=total_examined,
        restored=restored,
        skipped_already_restored=skipped_already_restored,
        skipped_missing_files=0,
        skipped_oversized=skipped_oversized,
        skipped_errors=skipped_errors,
        bytes_restored=bytes_restored,
        max_bytes=max_bytes,
        failures=failures,
        extra_notes=(legacy_resume_note,) if legacy_resume_note else (),
    )
    if report_path is not None:
        emit(f"HTML report written to: {report_path}")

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
        bytes_restored=bytes_restored,
        failures=tuple(failures),
        report_path=report_path,
    )


__all__ = [
    "RestoreGroupOptions",
    "RestoreGroupReport",
    "build_groups_client",
    "run_restore_group",
]
