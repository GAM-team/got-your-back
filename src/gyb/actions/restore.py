"""Gmail restore actions from GYB SQLite backups (``gyb restore``) and mbox/Vault/Takeout
folders (``gyb restore-mbox``).
"""

from __future__ import annotations

import datetime as dt
import re
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import click

from gyb.actions import build_gmail_client, default_backup_folder, reject_use_admin, require_email
from gyb.api.concurrency import MAX_CONCURRENT_STREAMS, StreamItem
from gyb.api.gmail import (
    GMAIL_DEFAULT_MAX_BYTES,
    GmailClient,
    GmailImportSpec,
    GmailLabel,
)
from gyb.cli.output import (
    ProgressReporter,
    RateTracker,
    create_progress_reporter,
    load_progress_config,
    print_error,
)
from gyb.config.constants import SYSTEM_LABELS, ImportMode, LabelType, UploadCompression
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
from gyb.storage.labels import (
    clean_message_id_key,
    compute_parent_labels,
    load_vault_metadata_maps,
    normalize_restore_labels,
    sanitize_user_label_name,
)
from gyb.storage.mbox import MboxMessage, MboxReader, iter_mbox_or_eml_files
from gyb.storage.mime import (
    DEFAULT_RESTORE_CLEANUP_FROM,
    clean_message_headers,
    default_cleanup_date,
)
from gyb.storage.resume import RestoreResumeStore, mbox_resume_keys, resolve_resume_db_path
from gyb.storage.sqlite_repo import DB_FILENAME, SqliteBackupRepository

DEFAULT_RESTORE_MAX_STREAMS = 12
DEFAULT_RESTORE_MAX_INFLIGHT_BYTES = 32 * 1024 * 1024  # 32 MiB default restore stream buffer


def _resolve_restore_inflight_bytes(memory_limit_mb: int) -> int:
    return (
        memory_limit_mb * 1024 * 1024 if memory_limit_mb > 0 else DEFAULT_RESTORE_MAX_INFLIGHT_BYTES
    )


@dataclass(slots=True, frozen=True)
class RestoreOptions:
    """Shared options controlling ``gyb restore`` and ``gyb restore-mbox``."""

    folder: Path | None = None
    label_restored: tuple[str, ...] = ()
    label_prefix: str | None = None
    strip_labels: bool = False
    vault: bool = False
    no_resume: bool = False
    trust_v1_resume: bool = False
    dedupe: bool = False
    cleanup: bool = False
    cleanup_date: str | None = None
    cleanup_from: str = DEFAULT_RESTORE_CLEANUP_FROM
    extra_reserved_labels: tuple[str, ...] = ()
    extra_system_labels: tuple[str, ...] = ()
    max_streams: int = DEFAULT_RESTORE_MAX_STREAMS
    memory_limit_mb: int = 0
    import_mode: ImportMode = ImportMode.AUTO
    upload_compression: UploadCompression = UploadCompression.AUTO
    read_only: bool = False
    skip_hash_check: bool = False
    report: ReportOptions | None = None


@dataclass(slots=True, frozen=True)
class RestoreReport:
    """Summary metrics returned by ``run_restore`` and ``run_restore_mbox``."""

    email: str
    folder: Path
    total_examined: int
    skipped_already_restored: int
    restored: int
    skipped_missing_files: int
    skipped_errors: int
    labels_created: int
    skipped_duplicates: int = 0
    migrated_from_v1: bool = False
    backup_snapshot_path: Path | None = None
    bytes_restored: int = 0
    failures: tuple[MessageFailure, ...] = ()
    report_path: Path | None = None


def _noop_emit(_msg: str) -> None:
    return None


def _format_restore_summary(
    email_addr: str,
    *,
    restored: int,
    skipped_already_restored: int,
    skipped_duplicates: int = 0,
    skipped_missing_files: int,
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
    if skipped_duplicates:
        details.append(f"{skipped_duplicates} duplicate(s) skipped")
    if skipped_missing_files:
        details.append(f"{skipped_missing_files} missing file(s)")
    if skipped_errors:
        details.append(f"{skipped_errors} failed/skipped")
    if details:
        return f"Restored {restored} message(s) to {email_addr} ({', '.join(details)})."
    return f"Restored {restored} message(s) to {email_addr}."


_INVALID_LABEL_ERR_RE = re.compile(r"invalid label:\s*([^\s.,;]+)", re.IGNORECASE)


def _strip_rejected_import_label(
    err: ApiError,
    label_ids: Sequence[str],
) -> tuple[str, tuple[str, ...]] | None:
    """If ``err`` is a Gmail 400 ``Invalid label: <X>`` on ``label_ids``, strip ``<X>``."""
    if err.status_code != 400 or not label_ids:
        return None
    match = _INVALID_LABEL_ERR_RE.search(str(err))
    if match is None:
        return None
    rejected = match.group(1).strip().strip("'\"")
    if not rejected:
        return None
    rejected_upper = rejected.upper()
    remaining = tuple(lid for lid in label_ids if lid.upper() != rejected_upper)
    if len(remaining) == len(label_ids):
        return None
    return rejected, remaining


def _validate_restore_options(
    restore_opts: RestoreOptions,
    *,
    folder: Path,
    require_sqlite_db: bool,
) -> None:
    if restore_opts.label_prefix and restore_opts.strip_labels:
        raise ConfigError("Cannot combine --label-prefix with --strip-labels.")
    if restore_opts.no_resume and restore_opts.trust_v1_resume:
        raise ConfigError("Cannot combine --no-resume with --trust-v1-resume.")
    if not (1 <= restore_opts.max_streams <= MAX_CONCURRENT_STREAMS):
        raise ConfigError(
            f"--batch-size must be between 1 and {MAX_CONCURRENT_STREAMS}, "
            f"got {restore_opts.max_streams}."
        )
    if restore_opts.memory_limit_mb < 0:
        raise ConfigError(
            f"--memory-limit must be non-negative, got {restore_opts.memory_limit_mb}."
        )
    if not folder.exists():
        raise ConfigError(f"Local folder does not exist: {folder}")
    if require_sqlite_db:
        if not folder.is_dir():
            raise ConfigError(f"Backup folder must be a directory: {folder}")
        db_path = folder / DB_FILENAME
        if not db_path.is_file():
            raise ConfigError(
                f"Backup database '{db_path}' not found. "
                f"Use 'gyb restore-mbox' to restore from .mbox/.eml files."
            )


class _TargetLabelCache:
    """Caches target mailbox labels and creates missing parent/leaf user labels on demand."""

    def __init__(self, client: GmailClient, *, quiet: bool = False) -> None:
        self._client = client
        self._quiet = quiet
        self._system_by_upper: dict[str, str] = {}
        self._user_by_lower: dict[str, GmailLabel] = {}
        self._existing_user_names: set[str] = set()
        self._warned_missing_system: set[str] = set()
        self.created_count = 0
        self._refresh_from_server()

    def _refresh_from_server(self) -> None:
        for lbl in self._client.list_labels():
            if lbl.label_type == LabelType.SYSTEM:
                self._system_by_upper[lbl.name.upper()] = lbl.id
                self._system_by_upper[lbl.id.upper()] = lbl.id
            else:
                self._user_by_lower[lbl.name.lower()] = lbl
                self._existing_user_names.add(lbl.name)

    def _ensure_user_label(self, name: str, *, allow_fallback: bool = True) -> GmailLabel:
        lower_key = name.lower()
        existing = self._user_by_lower.get(lower_key)
        if existing is not None:
            return existing

        try:
            created = self._client.create_label(name)
        except ApiError as exc:
            is_dup = exc.status_code == 409 or (
                exc.reason is not None and exc.reason.lower() in {"duplicate", "alreadyexists"}
            )
            if is_dup:
                self._refresh_from_server()
                resolved = self._user_by_lower.get(lower_key)
                if resolved is not None:
                    return resolved
                # 409 when no user label exists by this name means Gmail rejected it due
                # to a conflict with a hidden/localized/system reserved label name.

            is_reserved_or_invalid = is_dup or (
                exc.status_code == 400
                and (
                    (
                        exc.reason is not None
                        and exc.reason.lower()
                        in {"invalidargument", "badrequest", "failedprecondition"}
                    )
                    or "invalid label" in str(exc).lower()
                    or "conflict" in str(exc).lower()
                )
            )
            if allow_fallback and is_reserved_or_invalid and not name.startswith("_"):
                fallback_name = sanitize_user_label_name(f"_{name}")
                if fallback_name and fallback_name.lower() != lower_key:
                    sys.stderr.write(
                        f"WARNING: Gmail rejected label {name!r} ({exc}); "
                        f"retrying as {fallback_name!r}.\n"
                    )
                    sys.stderr.flush()
                    for parent in compute_parent_labels(fallback_name):
                        self._ensure_user_label(parent, allow_fallback=False)
                    created = self._ensure_user_label(fallback_name, allow_fallback=False)
                    self._user_by_lower[lower_key] = created
                    return created
            raise

        self._user_by_lower[lower_key] = created
        self._existing_user_names.add(created.name)
        self.created_count += 1
        return created

    def resolve(
        self,
        raw_labels: Sequence[str] | str,
        restore_opts: RestoreOptions,
    ) -> tuple[tuple[str, ...], bool]:
        """Normalize ``raw_labels``, create missing labels, and return ``(labelIds, deleted)``."""
        extra_sys = frozenset(
            lbl.upper() for lbl in restore_opts.extra_system_labels if lbl.strip()
        )
        extra_res = frozenset(
            lbl.lower() for lbl in restore_opts.extra_reserved_labels if lbl.strip()
        )
        effective_system = SYSTEM_LABELS | extra_sys

        normalized = normalize_restore_labels(
            raw_labels,
            strip_labels=restore_opts.strip_labels,
            label_prefix=restore_opts.label_prefix,
            label_restored=restore_opts.label_restored,
            existing_user_labels=self._existing_user_names,
            extra_reserved_labels=extra_res,
            extra_system_labels=extra_sys,
            default_deleted=restore_opts.vault,
        )

        for required_name in normalized.all_required_hierarchy():
            if required_name.upper() in effective_system:
                continue
            self._ensure_user_label(required_name)

        resolved_ids: list[str] = []
        seen_ids: set[str] = set()
        for lbl_name in normalized.labels:
            upper = lbl_name.upper()
            if upper in effective_system:
                if self._system_by_upper and upper not in self._system_by_upper:
                    if upper not in self._warned_missing_system:
                        self._warned_missing_system.add(upper)
                        if not self._quiet:
                            sys.stderr.write(
                                f"WARNING: Target mailbox does not have system label "
                                f"{upper!r}; omitting it on restore.\n"
                            )
                            sys.stderr.flush()
                    continue
                target_id = self._system_by_upper.get(upper, upper)
            else:
                target_id = self._ensure_user_label(lbl_name).id
            if target_id not in seen_ids:
                seen_ids.add(target_id)
                resolved_ids.append(target_id)

        return tuple(resolved_ids), normalized.is_deleted


class _TargetMessageIdDeduper:
    """Checks whether an RFC 2822 ``Message-ID`` already exists in the target Gmail mailbox."""

    def __init__(self, client: GmailClient) -> None:
        self._client = client
        self._cache: dict[str, str | None] = {}

    def find_existing_id(self, raw_message_id: str | None) -> str | None:
        if not raw_message_id:
            return None
        cleaned = clean_message_id_key(raw_message_id)
        if not cleaned or cleaned.lower() == "dummymsgid":
            return None
        if cleaned in self._cache:
            return self._cache[cleaned]

        query = f"rfc822msgid:{cleaned}"
        matches = self._client.list_message_ids(
            query=query,
            include_spam_trash=True,
            max_results=1,
        )
        found_id = matches[0] if matches else None
        self._cache[cleaned] = found_id
        return found_id


class _RestoreUploader:
    """Streams memory-/count-bounded ``messages.import`` windows over HTTP/2 with resume safety."""

    def __init__(
        self,
        client: GmailClient,
        resume_store: RestoreResumeStore,
        *,
        max_streams: int,
        enable_http2: bool = True,
        network_storage: bool = False,
        max_inflight_bytes: int = DEFAULT_RESTORE_MAX_INFLIGHT_BYTES,
        import_mode: ImportMode = ImportMode.AUTO,
        upload_compression: UploadCompression = UploadCompression.AUTO,
        quiet: bool = False,
        on_progress: Callable[[int], None] | None = None,
    ) -> None:
        self._client = client
        self._resume = resume_store
        self._quiet = quiet
        self._warned_stripped_labels: set[str] = set()
        self._effective_streams = 1 if not enable_http2 else max_streams
        self._window_cap = (
            1 if self._effective_streams <= 1 else min(500, max(128, self._effective_streams * 12))
        )
        # Commit incrementally per completion on local WAL (loss <= 0-1 items on crash),
        # or in small batches on network storage to avoid lock thrashing over SMB/NFS.
        self._resume_commit_interval = 8 if network_storage else 1
        self._max_inflight_bytes = max_inflight_bytes
        self._on_progress = on_progress
        configure_fn = getattr(client, "configure_import", None)
        if callable(configure_fn):
            configure_fn(
                import_mode=import_mode,
                upload_compression=upload_compression,
            )
        self._pending: list[GmailImportSpec] = []
        self._pending_bytes = 0
        self._enqueue_seq = 0
        self._seq_by_item: dict[str, int] = {}
        self.restored = 0
        self.bytes_restored = 0
        self.skipped_errors = 0
        self._sequenced_failures: list[tuple[int, MessageFailure]] = []

    @property
    def failures(self) -> list[MessageFailure]:
        """Return recorded failures ordered deterministically by enqueue order."""
        return [f for _, f in sorted(self._sequenced_failures, key=lambda pair: pair[0])]

    def enqueue(self, spec: GmailImportSpec) -> None:
        """Buffer ``spec`` and flush when stream window or memory bound is reached."""
        self._enqueue_seq += 1
        self._seq_by_item[spec.item_id] = self._enqueue_seq
        raw_len = len(spec.raw_bytes)
        exceeds_count = len(self._pending) >= self._window_cap
        exceeds_bytes = bool(self._pending) and (
            self._pending_bytes + raw_len > self._max_inflight_bytes
        )
        if exceeds_count or exceeds_bytes:
            self.flush()

        self._pending.append(spec)
        self._pending_bytes += raw_len
        if (
            len(self._pending) >= self._window_cap
            or self._pending_bytes >= self._max_inflight_bytes
        ):
            self.flush()

    def flush(self) -> None:
        """Flush buffered specs concurrently via ``GmailClient.import_messages``."""
        if not self._pending:
            return
        specs = self._pending
        self._pending = []
        self._pending_bytes = 0

        specs_to_send = list(specs)
        completed_records: list[tuple[str, str | None]] = []

        def _on_ok(
            item: StreamItem[GmailImportSpec, GmailImportSpec],
            resp: dict[str, Any],
        ) -> None:
            resp_id = str(resp.get("id")) if resp.get("id") else None
            completed_records.append((item.metadata.item_id, resp_id))
            if len(completed_records) >= self._resume_commit_interval:
                self._resume.mark_restored_batch(completed_records)
                completed_records.clear()
            self.restored += 1
            self.bytes_restored += len(item.metadata.raw_bytes)
            if self._on_progress is not None:
                self._on_progress(self.restored)

        try:
            while specs_to_send:
                retry_specs: list[GmailImportSpec] = []

                def _on_err(
                    item: StreamItem[GmailImportSpec, GmailImportSpec],
                    err: ApiError,
                    _retry_out: list[GmailImportSpec] = retry_specs,
                ) -> None:
                    spec = item.metadata
                    stripped = _strip_rejected_import_label(err, spec.label_ids)
                    if stripped is not None:
                        rejected_lbl, remaining_ids = stripped
                        warn_key = rejected_lbl.upper()
                        if warn_key not in self._warned_stripped_labels:
                            self._warned_stripped_labels.add(warn_key)
                            if not self._quiet:
                                sys.stderr.write(
                                    f"WARNING: Gmail rejected label {rejected_lbl!r} during "
                                    "message import; retrying without it.\n"
                                )
                                sys.stderr.flush()
                        _retry_out.append(
                            GmailImportSpec(
                                item_id=spec.item_id,
                                raw_bytes=spec.raw_bytes,
                                label_ids=remaining_ids,
                                deleted=spec.deleted,
                                source_desc=spec.source_desc,
                            )
                        )
                        return

                    self.skipped_errors += 1
                    msg_id, subject, sender, date_hdr = extract_message_summary_headers(
                        spec.raw_bytes
                    )
                    is_oversized = isinstance(err, PayloadTooLargeError) or err.status_code == 413
                    category = "oversized" if is_oversized else "restore_import"
                    max_bytes = err.max_bytes if isinstance(err, PayloadTooLargeError) else None
                    if (
                        is_oversized
                        and max_bytes is None
                        and callable(getattr(self._client, "get_max_message_bytes", None))
                    ):
                        max_bytes = self._client.get_max_message_bytes()
                    failure = MessageFailure(
                        category=category,
                        location=spec.source_desc or f"Message {spec.item_id}",
                        error_response=str(err),
                        likely_cause=diagnose_failure(
                            category=category,
                            status_code=err.status_code,
                            reason=err.reason,
                            error_message=str(err),
                            size_bytes=len(spec.raw_bytes),
                            max_bytes=max_bytes,
                        ),
                        status_code=err.status_code,
                        reason=err.reason,
                        message_id=msg_id,
                        subject=subject,
                        sender=sender,
                        date=date_hdr,
                        size_bytes=len(spec.raw_bytes),
                    )
                    self._sequenced_failures.append(
                        (self._seq_by_item.get(spec.item_id, self._enqueue_seq), failure)
                    )
                    print_error(
                        f"Skipping message {format_failure_cli_detail(failure)}",
                    )

                self._client.import_messages(
                    specs_to_send,
                    max_streams=self._effective_streams,
                    max_inflight_bytes=self._max_inflight_bytes,
                    collect_results=False,
                    on_success=_on_ok,
                    on_permanent_error=_on_err,
                )
                specs_to_send = retry_specs
        finally:
            if completed_records:
                self._resume.mark_restored_batch(completed_records)


def _resolve_mbox_raw_labels(
    mbox_msg: MboxMessage,
    *,
    xml_labels: dict[str, str],
    csv_labels: dict[str, str],
    strip_labels: bool,
) -> str:
    """Resolve labels string for an mbox message: Vault XML -> Vault CSV -> X-Gmail-Labels."""
    if strip_labels:
        return ""

    if xml_labels and mbox_msg.envelope_from:
        first_token = mbox_msg.envelope_from.split(None, 1)[0]
        file_id = first_token.split("@", 1)[0].strip()
        if file_id in xml_labels:
            return xml_labels[file_id]

    if csv_labels:
        raw_msgid = mbox_msg.get_header("Message-ID", decode=False)
        if raw_msgid:
            clean_id = clean_message_id_key(raw_msgid)
            if clean_id in csv_labels:
                return csv_labels[clean_id]

    return mbox_msg.get_header("X-Gmail-Labels", decode=True)


def _resolve_client_max_bytes(client: GmailClient) -> int:
    getter = getattr(client, "get_max_message_bytes", None)
    if callable(getter):
        val = getter()
        if isinstance(val, int) and val > 0:
            return val
    return GMAIL_DEFAULT_MAX_BYTES


def _format_upload_compression_meta(
    restore_opts: RestoreOptions,
    client: GmailClient,
) -> str:
    mode_str = restore_opts.upload_compression.value
    stats = getattr(client, "upload_wire_stats", None)
    if isinstance(stats, tuple):
        typed_stats = cast(tuple[object, ...], stats)
        if len(typed_stats) == 3:
            comp_count, uncomp_bytes, wire_bytes = typed_stats
            if (
                isinstance(comp_count, int)
                and isinstance(uncomp_bytes, int)
                and isinstance(wire_bytes, int)
                and comp_count > 0
                and uncomp_bytes > wire_bytes
            ):
                saved = uncomp_bytes - wire_bytes
                return f"{mode_str} ({comp_count:,} compressed, saved {format_bytes(saved)})"
    return mode_str


def _emit_legacy_resume_notice(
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
        f"{bak_note} because GYB 1.9x could mark failed imports as restored. Messages will be "
        "re-verified on import (Gmail deduplicates existing messages automatically; pass "
        "--dedupe to pre-check by Message-ID or --trust-v1-resume to trust 1.9x records)."
    )
    if not quiet:
        sys.stderr.write(f"{warn_msg}\n")
        sys.stderr.flush()
    return warn_msg


def _write_restore_html_report(
    *,
    action: str,
    title: str,
    email_addr: str,
    folder: Path,
    restore_opts: RestoreOptions,
    report_opts: ReportOptions,
    started_at: dt.datetime,
    total_examined: int,
    restored: int,
    skipped_already_restored: int,
    skipped_duplicates: int = 0,
    skipped_missing_files: int,
    skipped_errors: int,
    labels_created: int,
    bytes_restored: int,
    max_bytes: int,
    compression_meta: str,
    failures: Sequence[MessageFailure],
    migrated: bool = False,
    snapshot_path: Path | None = None,
    extra_notes: Sequence[str] = (),
) -> Path | None:
    finished_at = dt.datetime.now(dt.UTC).astimezone()
    total_failures = skipped_errors + skipped_missing_files
    inflight_cap = _resolve_restore_inflight_bytes(restore_opts.memory_limit_mb)
    stats = [
        ReportStat("Messages Examined", f"{total_examined:,}"),
        ReportStat("Newly Restored", f"{restored:,}", tone="ok" if restored else "neutral"),
        ReportStat("Already Restored (Resumed)", f"{skipped_already_restored:,}"),
        ReportStat("Data Uploaded", format_bytes(bytes_restored)),
        ReportStat("Labels Created", f"{labels_created:,}"),
        ReportStat(
            "Permanent Failures / Skipped",
            f"{total_failures:,}",
            tone="error" if total_failures else "ok",
        ),
    ]
    if skipped_duplicates:
        stats.insert(3, ReportStat("Duplicates Skipped (--dedupe)", f"{skipped_duplicates:,}"))
    if skipped_missing_files:
        stats.append(ReportStat("Missing .eml Files", f"{skipped_missing_files:,}", tone="error"))

    meta: list[tuple[str, str]] = [
        ("Max Message Size Limit", f"{format_bytes(max_bytes)} ({max_bytes:,} bytes)"),
        ("Import Mode", restore_opts.import_mode.value),
        ("Upload Compression", compression_meta),
        ("Target Deduplication (--dedupe)", "Yes" if restore_opts.dedupe else "No"),
        ("Batch Size", str(restore_opts.max_streams)),
        ("In-Flight Memory Cap", format_bytes(inflight_cap)),
        ("Read-Only Source", "Yes" if restore_opts.read_only else "No"),
        ("Resume Enabled", "No (--no-resume)" if restore_opts.no_resume else "Yes"),
        ("Header Cleanup", "Yes (--cleanup)" if restore_opts.cleanup else "No"),
        ("Vault Mode (deleted=True)", "Yes" if restore_opts.vault else "No"),
        ("Strip Labels", "Yes" if restore_opts.strip_labels else "No"),
    ]
    if restore_opts.label_prefix:
        meta.append(("Label Prefix", restore_opts.label_prefix))
    if restore_opts.label_restored:
        meta.append(("Extra Restored Labels", ", ".join(restore_opts.label_restored)))

    notes: list[str] = []
    if migrated and snapshot_path is not None:
        notes.append(
            f"Upgraded legacy SQLite database to v200 (snapshot preserved at {snapshot_path})."
        )
    notes.extend(extra_notes)
    if restore_opts.vault:
        notes.append(
            "Imported with --vault (deleted=True): messages are hidden from Gmail UI and visible "
            "only in Google Vault."
        )

    try:
        return write_html_report(
            RunReportData(
                action=action,
                title=title,
                target_email=email_addr,
                folder=folder,
                started_at=started_at,
                finished_at=finished_at,
                stats=tuple(stats),
                metadata=tuple(meta),
                failures=tuple(failures),
                notes=tuple(notes),
                exit_code=7 if total_failures else 0,
            ),
            report_opts,
        )
    except OSError as exc:
        print_error(f"Failed to write HTML report: {exc}")
        return None


def run_restore(
    opts: GlobalOptions,
    restore_opts: RestoreOptions,
    *,
    gmail: GmailClient | None = None,
    progress: ProgressReporter | None = None,
    output_fn: Callable[[str], None] = click.echo,
) -> RestoreReport:
    """Restore messages from a GYB SQLite backup folder into a Gmail mailbox."""
    started_at = dt.datetime.now(dt.UTC).astimezone()
    reject_use_admin(opts, command_name="restore")
    email_addr = require_email(opts, command_name="restore")
    folder = (
        restore_opts.folder.expanduser()
        if restore_opts.folder is not None
        else default_backup_folder(email_addr)
    )
    _validate_restore_options(restore_opts, folder=folder, require_sqlite_db=True)
    report_opts = (
        restore_opts.report
        if restore_opts.report is not None
        else resolve_report_options(quiet=opts.quiet)
    )

    client = (
        gmail
        if gmail is not None
        else build_gmail_client(
            opts,
            command_name="restore",
            target_email=email_addr,
            max_streams=restore_opts.max_streams,
        )
    )
    prog_cfg = load_progress_config(opts)
    prog = (
        progress
        if progress is not None
        else create_progress_reporter(opts, progress_config=prog_cfg)
    )
    emit: Callable[[str], None] = output_fn if not opts.quiet else _noop_emit
    effective_cleanup_date = (
        restore_opts.cleanup_date if restore_opts.cleanup_date else default_cleanup_date()
    )

    resume_path = resolve_resume_db_path(
        folder,
        email_addr,
        read_only_source=restore_opts.read_only,
        config_dir=opts.config_dir,
    )

    with (
        SqliteBackupRepository(
            folder,
            read_only=restore_opts.read_only,
            network_storage=opts.network_storage,
        ) as repo,
        RestoreResumeStore(
            resume_path,
            network_storage=opts.network_storage,
            trust_v1_resume=restore_opts.trust_v1_resume,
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
        legacy_resume_note = _emit_legacy_resume_notice(
            resume_store,
            quiet=opts.quiet,
            emit=emit,
        )

        if restore_opts.no_resume:
            resume_store.reset()

        completed = resume_store.completed_keys()
        total_db = repo.count_messages()
        label_cache = _TargetLabelCache(client, quiet=opts.quiet)
        deduper = _TargetMessageIdDeduper(client) if restore_opts.dedupe else None
        effective_h2 = bool(opts.enable_http2 and getattr(client, "enable_http2", True))
        inflight_bytes = _resolve_restore_inflight_bytes(restore_opts.memory_limit_mb)
        restore_rate = RateTracker(config=prog_cfg)
        uploader = _RestoreUploader(
            client,
            resume_store,
            max_streams=restore_opts.max_streams,
            enable_http2=effective_h2,
            network_storage=opts.network_storage,
            max_inflight_bytes=inflight_bytes,
            import_mode=restore_opts.import_mode,
            upload_compression=restore_opts.upload_compression,
            quiet=opts.quiet,
            on_progress=lambda done: prog.update(
                f"restored {done} of {total_db} messages"
                f"{restore_rate.record(remaining=max(0, total_db - done))}"
            ),
        )

        total_examined = 0
        skipped_already_restored = 0
        skipped_duplicates = 0
        skipped_missing_files = 0
        local_read_errors = 0
        vault_deleted_count = 0
        missing_failures: list[MessageFailure] = []

        if restore_opts.vault:
            emit(
                "Note: --vault enabled (deleted=True) — restored messages are hidden from "
                "Gmail search/All Mail and visible only in Google Vault."
            )
        elif restore_opts.strip_labels and not restore_opts.label_restored:
            emit(
                "Note: --strip-labels removes INBOX and all other labels — restored messages "
                "will appear in 'All Mail' (not Inbox)."
            )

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
                    verify_integrity=not restore_opts.skip_hash_check,
                )
            except IntegrityError as exc:
                local_read_errors += 1
                err_msg = f"{exc}; skipping."
                missing_failures.append(
                    MessageFailure(
                        category="corrupt_file",
                        location=str(eml_path),
                        error_response=err_msg,
                        likely_cause=diagnose_failure(
                            category="corrupt_file",
                            error_message=err_msg,
                        ),
                        message_id=msg.rfc822_msgid,
                        size_bytes=exc.actual_bytes
                        if exc.actual_bytes is not None
                        else msg.size_bytes,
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
                    local_read_errors += 1
                    cat = "read_error"
                    err_msg = f"{exc}; skipping."
                missing_failures.append(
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
            if deduper is not None:
                candidate_msgid = msg.rfc822_msgid
                if not candidate_msgid:
                    candidate_msgid, _, _, _ = extract_message_summary_headers(raw_bytes)
                existing_gid = deduper.find_existing_id(candidate_msgid)
                if existing_gid is not None:
                    skipped_duplicates += 1
                    resume_store.mark_restored(item_key, existing_gid)
                    completed.add(item_key)
                    continue

            if restore_opts.cleanup:
                raw_bytes = clean_message_headers(
                    raw_bytes,
                    cleanup_from=restore_opts.cleanup_from,
                    cleanup_date=effective_cleanup_date,
                )

            label_ids, is_deleted = label_cache.resolve(msg.labels, restore_opts)
            if is_deleted and not restore_opts.vault:
                vault_deleted_count += 1
            # Gmail's users.messages.import rejects body["threadId"] ("threadId not allowed");
            # Gmail threads imported messages automatically from RFC 2822 headers.
            uploader.enqueue(
                GmailImportSpec(
                    item_id=item_key,
                    raw_bytes=raw_bytes,
                    label_ids=label_ids,
                    deleted=is_deleted,
                    source_desc=str(eml_path),
                )
            )

        uploader.flush()
        if vault_deleted_count:
            emit(
                f"Note: {vault_deleted_count} message(s) carried Vault '^DELETED' metadata "
                "and were imported with deleted=True (hidden from Gmail UI, visible only in Vault)."
            )
        total_skipped_errors = uploader.skipped_errors + local_read_errors
        prog.finish(
            _format_restore_summary(
                email_addr,
                restored=uploader.restored,
                skipped_already_restored=skipped_already_restored,
                skipped_duplicates=skipped_duplicates,
                skipped_missing_files=skipped_missing_files,
                skipped_errors=total_skipped_errors,
            )
        )

    all_failures = (*missing_failures, *uploader.failures)
    report_path = _write_restore_html_report(
        action="restore",
        title=f"GYB Restore Report — {email_addr}",
        email_addr=email_addr,
        folder=folder,
        restore_opts=restore_opts,
        report_opts=report_opts,
        started_at=started_at,
        total_examined=total_examined,
        restored=uploader.restored,
        skipped_already_restored=skipped_already_restored,
        skipped_duplicates=skipped_duplicates,
        skipped_missing_files=skipped_missing_files,
        skipped_errors=total_skipped_errors,
        labels_created=label_cache.created_count,
        bytes_restored=uploader.bytes_restored,
        max_bytes=_resolve_client_max_bytes(client),
        compression_meta=_format_upload_compression_meta(restore_opts, client),
        failures=all_failures,
        migrated=migrated,
        snapshot_path=snapshot_path,
        extra_notes=(legacy_resume_note,) if legacy_resume_note else (),
    )
    if report_path is not None:
        emit(f"HTML report written to: {report_path}")

    return RestoreReport(
        email=email_addr,
        folder=folder,
        total_examined=total_examined,
        skipped_already_restored=skipped_already_restored,
        restored=uploader.restored,
        skipped_missing_files=skipped_missing_files,
        skipped_errors=total_skipped_errors,
        labels_created=label_cache.created_count,
        skipped_duplicates=skipped_duplicates,
        migrated_from_v1=migrated,
        backup_snapshot_path=snapshot_path,
        bytes_restored=uploader.bytes_restored,
        failures=all_failures,
        report_path=report_path,
    )


def run_restore_mbox(
    opts: GlobalOptions,
    restore_opts: RestoreOptions,
    *,
    gmail: GmailClient | None = None,
    progress: ProgressReporter | None = None,
    output_fn: Callable[[str], None] = click.echo,
) -> RestoreReport:
    """Restore messages from ``.mbox``, ``.mbx``, and ``.eml`` files (including Vault & Takeout)."""
    started_at = dt.datetime.now(dt.UTC).astimezone()
    reject_use_admin(opts, command_name="restore-mbox")
    email_addr = require_email(opts, command_name="restore-mbox")
    folder = (
        restore_opts.folder.expanduser()
        if restore_opts.folder is not None
        else default_backup_folder(email_addr)
    )
    _validate_restore_options(restore_opts, folder=folder, require_sqlite_db=False)
    report_opts = (
        restore_opts.report
        if restore_opts.report is not None
        else resolve_report_options(quiet=opts.quiet)
    )

    client = (
        gmail
        if gmail is not None
        else build_gmail_client(
            opts,
            command_name="restore-mbox",
            target_email=email_addr,
            max_streams=restore_opts.max_streams,
        )
    )
    prog_cfg = load_progress_config(opts)
    prog = (
        progress
        if progress is not None
        else create_progress_reporter(opts, progress_config=prog_cfg)
    )
    emit: Callable[[str], None] = output_fn if not opts.quiet else _noop_emit
    effective_cleanup_date = (
        restore_opts.cleanup_date if restore_opts.cleanup_date else default_cleanup_date()
    )

    xml_labels: dict[str, str] = {}
    csv_labels: dict[str, str] = {}
    if not restore_opts.strip_labels:
        xml_labels, csv_labels = load_vault_metadata_maps(folder)

    mbox_files = list(iter_mbox_or_eml_files(folder))
    if not mbox_files:
        raise ConfigError(f"No .mbox, .mbx, or .eml files found in: {folder}")
    resume_root = folder if folder.is_dir() else folder.parent
    resume_path = resolve_resume_db_path(
        resume_root,
        email_addr,
        read_only_source=restore_opts.read_only,
        config_dir=opts.config_dir,
    )

    with RestoreResumeStore(
        resume_path,
        network_storage=opts.network_storage,
        trust_v1_resume=restore_opts.trust_v1_resume,
    ) as resume_store:
        legacy_resume_note = _emit_legacy_resume_notice(
            resume_store,
            quiet=opts.quiet,
            emit=emit,
        )
        if restore_opts.no_resume:
            resume_store.reset()

        completed = resume_store.completed_keys()
        label_cache = _TargetLabelCache(client, quiet=opts.quiet)
        deduper = _TargetMessageIdDeduper(client) if restore_opts.dedupe else None
        effective_h2 = bool(opts.enable_http2 and getattr(client, "enable_http2", True))
        inflight_bytes = _resolve_restore_inflight_bytes(restore_opts.memory_limit_mb)
        active_file_label = ""
        active_pct = 0

        mbox_rate = RateTracker(config=prog_cfg)

        def _on_mbox_progress(done: int) -> None:
            rate_str = mbox_rate.record()
            prog.update(
                f"restored {done} message(s) from {active_file_label} ({active_pct}%){rate_str}"
            )

        uploader = _RestoreUploader(
            client,
            resume_store,
            max_streams=restore_opts.max_streams,
            enable_http2=effective_h2,
            network_storage=opts.network_storage,
            max_inflight_bytes=inflight_bytes,
            import_mode=restore_opts.import_mode,
            upload_compression=restore_opts.upload_compression,
            quiet=opts.quiet,
            on_progress=_on_mbox_progress,
        )

        total_examined = 0
        skipped_already_restored = 0
        skipped_duplicates = 0
        read_error_count = 0
        vault_deleted_count = 0
        read_failures: list[MessageFailure] = []

        if restore_opts.vault:
            emit(
                "Note: --vault enabled (deleted=True) — restored messages are hidden from "
                "Gmail search/All Mail and visible only in Google Vault."
            )
        elif restore_opts.strip_labels and not restore_opts.label_restored:
            emit(
                "Note: --strip-labels removes INBOX and all other labels — restored messages "
                "will appear in 'All Mail' (not Inbox)."
            )

        try:
            for mbox_file in mbox_files:
                emit(f"Restoring from {mbox_file}")
                active_file_label = mbox_file.name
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
                            if deduper is not None:
                                existing_gid = deduper.find_existing_id(
                                    mbox_msg.get_header("Message-ID", decode=False)
                                )
                                if existing_gid is not None:
                                    skipped_duplicates += 1
                                    resume_store.mark_restored(rel_key, existing_gid)
                                    completed.add(rel_key)
                                    idx += 1
                                    continue

                            raw_labels_str = _resolve_mbox_raw_labels(
                                mbox_msg,
                                xml_labels=xml_labels,
                                csv_labels=csv_labels,
                                strip_labels=restore_opts.strip_labels,
                            )
                            if restore_opts.cleanup:
                                raw_bytes = clean_message_headers(
                                    raw_bytes,
                                    cleanup_from=restore_opts.cleanup_from,
                                    cleanup_date=effective_cleanup_date,
                                )

                            label_ids, is_deleted = label_cache.resolve(
                                raw_labels_str, restore_opts
                            )
                            if is_deleted and not restore_opts.vault:
                                vault_deleted_count += 1
                            active_pct = int(reader.progress_fraction * 100)
                            source_desc = (
                                str(mbox_file)
                                if mbox_file.suffix.lower() == ".eml"
                                else f"{mbox_file} (message #{idx})"
                            )
                            uploader.enqueue(
                                GmailImportSpec(
                                    item_id=rel_key,
                                    raw_bytes=raw_bytes,
                                    label_ids=label_ids,
                                    deleted=is_deleted,
                                    source_desc=source_desc,
                                )
                            )
                            idx += 1
                except StorageError as exc:
                    if total_examined == examined_before_file:
                        total_examined += 1
                    read_error_count += 1
                    err_msg = str(exc)
                    read_failures.append(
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
        finally:
            uploader.flush()

        total_skipped_errors = uploader.skipped_errors + read_error_count
        if vault_deleted_count:
            emit(
                f"Note: {vault_deleted_count} message(s) carried Vault '^DELETED' metadata "
                "and were imported with deleted=True (hidden from Gmail UI, visible only in Vault)."
            )
        prog.finish(
            _format_restore_summary(
                email_addr,
                restored=uploader.restored,
                skipped_already_restored=skipped_already_restored,
                skipped_duplicates=skipped_duplicates,
                skipped_missing_files=0,
                skipped_errors=total_skipped_errors,
            )
        )

    all_failures = (*read_failures, *uploader.failures)
    report_path = _write_restore_html_report(
        action="restore-mbox",
        title=f"GYB MBOX Restore Report — {email_addr}",
        email_addr=email_addr,
        folder=folder,
        restore_opts=restore_opts,
        report_opts=report_opts,
        started_at=started_at,
        total_examined=total_examined,
        restored=uploader.restored,
        skipped_already_restored=skipped_already_restored,
        skipped_duplicates=skipped_duplicates,
        skipped_missing_files=0,
        skipped_errors=total_skipped_errors,
        labels_created=label_cache.created_count,
        bytes_restored=uploader.bytes_restored,
        max_bytes=_resolve_client_max_bytes(client),
        compression_meta=_format_upload_compression_meta(restore_opts, client),
        failures=all_failures,
        extra_notes=(legacy_resume_note,) if legacy_resume_note else (),
    )
    if report_path is not None:
        emit(f"HTML report written to: {report_path}")

    return RestoreReport(
        email=email_addr,
        folder=folder,
        total_examined=total_examined,
        skipped_already_restored=skipped_already_restored,
        restored=uploader.restored,
        skipped_missing_files=0,
        skipped_errors=total_skipped_errors,
        labels_created=label_cache.created_count,
        skipped_duplicates=skipped_duplicates,
        bytes_restored=uploader.bytes_restored,
        failures=all_failures,
        report_path=report_path,
    )


__all__ = [
    "DEFAULT_RESTORE_CLEANUP_FROM",
    "DEFAULT_RESTORE_MAX_INFLIGHT_BYTES",
    "DEFAULT_RESTORE_MAX_STREAMS",
    "RestoreOptions",
    "RestoreReport",
    "default_cleanup_date",
    "mbox_resume_keys",
    "run_restore",
    "run_restore_mbox",
]
