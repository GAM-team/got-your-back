"""Gmail restore actions from GYB SQLite backups (``gyb restore``) and mbox/Vault/Takeout
folders (``gyb restore-mbox``).
"""

from __future__ import annotations

import email.utils
import hashlib
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

import click

from gyb.actions import build_gmail_client, default_backup_folder, require_email
from gyb.api.batch import DEFAULT_MAX_BATCH_BYTES
from gyb.api.gmail import (
    GMAIL_JSON_IMPORT_THRESHOLD_BYTES,
    GmailClient,
    GmailImportSpec,
    GmailLabel,
)
from gyb.cli.output import ProgressReporter
from gyb.config.constants import SYSTEM_LABELS, LabelType
from gyb.config.settings import GlobalOptions
from gyb.exceptions import ApiError, ConfigError, PayloadTooLargeError
from gyb.storage.labels import (
    clean_message_id_key,
    load_vault_metadata_maps,
    normalize_restore_labels,
)
from gyb.storage.mbox import MboxMessage, MboxReader, iter_mbox_or_eml_files
from gyb.storage.mime import clean_message_headers
from gyb.storage.resume import RestoreResumeStore, resolve_resume_db_path
from gyb.storage.sqlite_repo import DB_FILENAME, SqliteBackupRepository

DEFAULT_RESTORE_CLEANUP_FROM = "GYB Restore <gyb-restore@gyb-restore.local>"


def default_cleanup_date() -> str:
    """Return the current local datetime formatted as an RFC 2822 ``Date`` header."""
    return email.utils.formatdate(localtime=True)


@dataclass(slots=True, frozen=True)
class RestoreOptions:
    """Shared options controlling ``gyb restore`` and ``gyb restore-mbox``."""

    folder: Path | None = None
    label_restored: tuple[str, ...] = ()
    label_prefix: str | None = None
    strip_labels: bool = False
    vault: bool = False
    no_resume: bool = False
    cleanup: bool = False
    cleanup_date: str | None = None
    cleanup_from: str = DEFAULT_RESTORE_CLEANUP_FROM
    extra_reserved_labels: tuple[str, ...] = ()
    extra_system_labels: tuple[str, ...] = ()
    batch_size: int = 1
    read_only: bool = False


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


def _base64_encoded_len(num_bytes: int) -> int:
    return ((num_bytes + 2) // 3) * 4


def _is_invalid_thread_error(err: ApiError) -> bool:
    if err.status_code != 400:
        return False
    lowered = str(err).lower()
    return "thread" in lowered and ("invalid" in lowered or "not found" in lowered)


def _is_soft_import_error(err: ApiError) -> bool:
    return isinstance(err, PayloadTooLargeError) or err.status_code in {400, 413}


def _validate_restore_options(
    restore_opts: RestoreOptions,
    *,
    folder: Path,
    require_sqlite_db: bool,
) -> None:
    if restore_opts.label_prefix and restore_opts.strip_labels:
        raise ConfigError("Cannot combine --label-prefix with --strip-labels.")
    if not (1 <= restore_opts.batch_size <= 100):
        raise ConfigError(f"--batch-size must be between 1 and 100, got {restore_opts.batch_size}.")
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

    def __init__(self, client: GmailClient) -> None:
        self._client = client
        self._system_by_upper: dict[str, str] = {}
        self._user_by_lower: dict[str, GmailLabel] = {}
        self._existing_user_names: set[str] = set()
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

    def _ensure_user_label(self, name: str) -> GmailLabel:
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
            if not is_dup:
                raise
            self._refresh_from_server()
            resolved = self._user_by_lower.get(lower_key)
            if resolved is None:
                raise
            return resolved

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
                target_id = self._system_by_upper.get(upper, upper)
            else:
                target_id = self._ensure_user_label(lbl_name).id
            if target_id not in seen_ids:
                seen_ids.add(target_id)
                resolved_ids.append(target_id)

        return tuple(resolved_ids), normalized.is_deleted


class _RestoreUploader:
    """Handles single and memory-/count-bounded batch ``messages.import`` with resume tracking."""

    def __init__(
        self,
        client: GmailClient,
        resume_store: RestoreResumeStore,
        *,
        batch_size: int,
        quiet: bool,
        max_batch_bytes: int = DEFAULT_MAX_BATCH_BYTES,
    ) -> None:
        self._client = client
        self._resume = resume_store
        self._batch_size = batch_size
        self._quiet = quiet
        self._max_batch_bytes = max_batch_bytes
        self._pending_batch: list[GmailImportSpec] = []
        self._pending_b64_bytes = 0
        self.restored = 0
        self.skipped_errors = 0

    def enqueue(self, spec: GmailImportSpec) -> None:
        """Import ``spec`` singly or queue it into the bounded JSON batch buffer."""
        b64_len = _base64_encoded_len(len(spec.raw_bytes))
        if self._batch_size <= 1 or b64_len > GMAIL_JSON_IMPORT_THRESHOLD_BYTES:
            self.flush()
            self._import_single_with_fallback(spec)
            return

        exceeds_count = len(self._pending_batch) >= self._batch_size
        exceeds_bytes = bool(self._pending_batch) and (
            self._pending_b64_bytes + b64_len > self._max_batch_bytes
        )
        if exceeds_count or exceeds_bytes:
            self.flush()

        self._pending_batch.append(spec)
        self._pending_b64_bytes += b64_len
        if len(self._pending_batch) >= self._batch_size:
            self.flush()

    def _import_single_with_fallback(self, spec: GmailImportSpec) -> None:
        try:
            resp = self._client.import_message_single(
                spec.raw_bytes,
                spec.label_ids,
                deleted=spec.deleted,
                preserve_thread_id=spec.preserve_thread_id,
                soft_errors=False,
            )
        except ApiError as exc:
            if spec.preserve_thread_id is not None and _is_invalid_thread_error(exc):
                try:
                    resp = self._client.import_message_single(
                        spec.raw_bytes,
                        spec.label_ids,
                        deleted=spec.deleted,
                        preserve_thread_id=None,
                        soft_errors=False,
                    )
                except ApiError as retry_exc:
                    if _is_soft_import_error(retry_exc):
                        self.skipped_errors += 1
                        _print_warning(
                            f"Skipping message {spec.item_id} after import error: {retry_exc}",
                            quiet=self._quiet,
                        )
                        return
                    raise
            elif _is_soft_import_error(exc):
                self.skipped_errors += 1
                _print_warning(
                    f"Skipping message {spec.item_id} after import error: {exc}",
                    quiet=self._quiet,
                )
                return
            else:
                raise

        resp_id = str(resp.get("id")) if isinstance(resp, dict) and resp.get("id") else None
        self._resume.mark_restored(spec.item_id, resp_id)
        self.restored += 1

    def flush(self) -> None:
        """Flush any buffered small messages via ``GmailClient.import_messages_batch``."""
        if not self._pending_batch:
            return
        specs = self._pending_batch
        self._pending_batch = []
        self._pending_b64_bytes = 0

        batch_result = self._client.import_messages_batch(
            specs,
            batch_size=self._batch_size,
            max_batch_bytes=self._max_batch_bytes,
        )

        completed_records: list[tuple[str, str | None]] = []
        for item, resp in batch_result.succeeded:
            resp_id = str(resp.get("id")) if resp.get("id") else None
            completed_records.append((item.metadata.item_id, resp_id))
        if completed_records:
            self._resume.mark_restored_batch(completed_records)
            self.restored += len(completed_records)

        for item, err in batch_result.failed:
            spec = item.metadata
            if spec.preserve_thread_id is not None and _is_invalid_thread_error(err):
                fallback_spec = GmailImportSpec(
                    item_id=spec.item_id,
                    raw_bytes=spec.raw_bytes,
                    label_ids=spec.label_ids,
                    deleted=spec.deleted,
                    preserve_thread_id=None,
                )
                self._import_single_with_fallback(fallback_spec)
            elif _is_soft_import_error(err):
                self.skipped_errors += 1
                _print_warning(
                    f"Skipping message {spec.item_id} after import error: {err}",
                    quiet=self._quiet,
                )
            else:
                raise err


def mbox_resume_keys(root: Path, file_path: Path, index_1based: int) -> tuple[str, tuple[str, ...]]:
    """Compute canonical relative POSIX MD5 resume key and legacy 1.97 absolute keys."""
    rel_posix = file_path.name if root.is_file() else file_path.relative_to(root).as_posix()
    rel_key = hashlib.md5(f"{rel_posix}-{index_1based}".encode()).hexdigest()[:25]
    legacy_raw = hashlib.md5(f"{file_path}-{index_1based}".encode()).hexdigest()[:25]
    legacy_resolved = hashlib.md5(f"{file_path.resolve()}-{index_1based}".encode()).hexdigest()[:25]
    legacy_keys = tuple(dict.fromkeys((legacy_raw, legacy_resolved)))
    return rel_key, legacy_keys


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


def run_restore(
    opts: GlobalOptions,
    restore_opts: RestoreOptions,
    *,
    gmail: GmailClient | None = None,
    progress: ProgressReporter | None = None,
    output_fn: Callable[[str], None] = click.echo,
) -> RestoreReport:
    """Restore messages from a GYB SQLite backup folder into a Gmail mailbox."""
    email_addr = require_email(opts, command_name="restore")
    folder = (
        restore_opts.folder
        if restore_opts.folder is not None
        else default_backup_folder(email_addr)
    )
    _validate_restore_options(restore_opts, folder=folder, require_sqlite_db=True)

    client = (
        gmail
        if gmail is not None
        else build_gmail_client(opts, command_name="restore", target_email=email_addr)
    )
    prog = (
        progress if progress is not None else ProgressReporter(debug=opts.debug, quiet=opts.quiet)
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
        SqliteBackupRepository(folder, read_only=restore_opts.read_only) as repo,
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

        if restore_opts.no_resume:
            resume_store.reset()

        completed = resume_store.completed_keys()
        total_db = repo.count_messages()
        label_cache = _TargetLabelCache(client)
        uploader = _RestoreUploader(
            client,
            resume_store,
            batch_size=restore_opts.batch_size,
            quiet=opts.quiet,
        )

        total_examined = 0
        skipped_already_restored = 0
        skipped_missing_files = 0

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
            if restore_opts.cleanup:
                raw_bytes = clean_message_headers(
                    raw_bytes,
                    cleanup_from=restore_opts.cleanup_from,
                    cleanup_date=effective_cleanup_date,
                )

            label_ids, is_deleted = label_cache.resolve(msg.labels, restore_opts)
            uploader.enqueue(
                GmailImportSpec(
                    item_id=item_key,
                    raw_bytes=raw_bytes,
                    label_ids=label_ids,
                    deleted=is_deleted,
                    preserve_thread_id=msg.thread_id,
                )
            )
            prog.update(f"restored {uploader.restored} of {total_db} messages")

        uploader.flush()
        prog.finish(f"Restored {uploader.restored} message(s) to {email_addr}.")

    return RestoreReport(
        email=email_addr,
        folder=folder,
        total_examined=total_examined,
        skipped_already_restored=skipped_already_restored,
        restored=uploader.restored,
        skipped_missing_files=skipped_missing_files,
        skipped_errors=uploader.skipped_errors,
        labels_created=label_cache.created_count,
        migrated_from_v1=migrated,
        backup_snapshot_path=snapshot_path,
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
    email_addr = require_email(opts, command_name="restore-mbox")
    folder = (
        restore_opts.folder
        if restore_opts.folder is not None
        else default_backup_folder(email_addr)
    )
    _validate_restore_options(restore_opts, folder=folder, require_sqlite_db=False)

    client = (
        gmail
        if gmail is not None
        else build_gmail_client(opts, command_name="restore-mbox", target_email=email_addr)
    )
    prog = (
        progress if progress is not None else ProgressReporter(debug=opts.debug, quiet=opts.quiet)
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
    resume_root = folder if folder.is_dir() else folder.parent
    resume_path = resolve_resume_db_path(
        resume_root,
        email_addr,
        read_only_source=restore_opts.read_only,
        config_dir=opts.config_dir,
    )

    with RestoreResumeStore(resume_path) as resume_store:
        if restore_opts.no_resume:
            resume_store.reset()

        completed = resume_store.completed_keys()
        label_cache = _TargetLabelCache(client)
        uploader = _RestoreUploader(
            client,
            resume_store,
            batch_size=restore_opts.batch_size,
            quiet=opts.quiet,
        )

        total_examined = 0
        skipped_already_restored = 0

        for mbox_file in mbox_files:
            emit(f"Restoring from {mbox_file}")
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
                    raw_labels_str = _resolve_mbox_raw_labels(
                        mbox_msg,
                        xml_labels=xml_labels,
                        csv_labels=csv_labels,
                        strip_labels=restore_opts.strip_labels,
                    )
                    raw_bytes = mbox_msg.raw_bytes
                    if restore_opts.cleanup:
                        raw_bytes = clean_message_headers(
                            raw_bytes,
                            cleanup_from=restore_opts.cleanup_from,
                            cleanup_date=effective_cleanup_date,
                        )

                    label_ids, is_deleted = label_cache.resolve(raw_labels_str, restore_opts)
                    uploader.enqueue(
                        GmailImportSpec(
                            item_id=rel_key,
                            raw_bytes=raw_bytes,
                            label_ids=label_ids,
                            deleted=is_deleted,
                            preserve_thread_id=None,
                        )
                    )
                    pct = int(reader.progress_fraction * 100)
                    prog.update(
                        f"restored {uploader.restored} message(s) from {mbox_file.name} ({pct}%)"
                    )
                    idx += 1

                uploader.flush()

        prog.finish(f"Restored {uploader.restored} message(s) to {email_addr}.")

    return RestoreReport(
        email=email_addr,
        folder=folder,
        total_examined=total_examined,
        skipped_already_restored=skipped_already_restored,
        restored=uploader.restored,
        skipped_missing_files=0,
        skipped_errors=uploader.skipped_errors,
        labels_created=label_cache.created_count,
    )


__all__ = [
    "DEFAULT_RESTORE_CLEANUP_FROM",
    "RestoreOptions",
    "RestoreReport",
    "default_cleanup_date",
    "mbox_resume_keys",
    "run_restore",
    "run_restore_mbox",
]
