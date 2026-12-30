"""Offline streaming export from a GYB SQLite + ``.eml`` backup to ``.mbox``."""

from __future__ import annotations

import datetime as dt
import email.header
import email.utils
import os
import re
import sys
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

import click

from gyb.actions import default_backup_folder
from gyb.cli.output import ProgressReporter, print_error
from gyb.config.settings import GlobalOptions
from gyb.exceptions import ConfigError, IntegrityError, StorageError
from gyb.formatting import format_bytes
from gyb.reporting import (
    MessageFailure,
    ReportOptions,
    ReportStat,
    RunReportData,
    diagnose_failure,
    resolve_report_options,
    write_html_report,
)
from gyb.storage.base import StoredMessage
from gyb.storage.sqlite_repo import DB_FILENAME, SqliteBackupRepository

MBOX_EXPORT_WARNING = (
    "WARNING: Exporting to MBOX is not recommended unless MBOX format is strictly required. "
    "Large monolithic MBOX files do not support incremental resume/deduplication cleanly and "
    "may cause storage or memory issues in mail clients. Keep your native GYB backup intact."
)

_MBOXRD_ESCAPE_RE = re.compile(rb"^(>*From )")
_X_GMAIL_LABELS_RE = re.compile(rb"^x-gmail-labels\s*:", re.IGNORECASE)
_FROM_HDR_RE = re.compile(rb"^from\s*:(.*)$", re.IGNORECASE)


@dataclass(slots=True, frozen=True)
class ExportMboxOptions:
    """Options controlling ``gyb export-mbox``."""

    folder: Path | None = None
    output: Path = Path("export.mbox")
    labels: tuple[str, ...] = ()
    after: str | None = None
    before: str | None = None
    max_size_mb: int = 0
    overwrite: bool = False
    skip_hash_check: bool = False
    report: ReportOptions | None = None


@dataclass(slots=True, frozen=True)
class ExportMboxReport:
    """Summary metrics returned by ``run_export_mbox``."""

    folder: Path
    output_files: tuple[Path, ...]
    total_examined: int
    exported: int
    skipped_filtered: int
    skipped_missing_files: int
    bytes_written: int
    failures: tuple[MessageFailure, ...] = ()
    report_path: Path | None = None
    skipped_corrupt_files: int = 0


def _parse_date_bound_ms(
    raw: str | None, *, flag_name: str, end_of_day: bool = False
) -> int | None:
    if raw is None or not raw.strip():
        return None
    text = raw.strip()
    try:
        parsed = dt.date.fromisoformat(text)
    except ValueError as exc:
        raise ConfigError(
            f"Invalid {flag_name} date {raw!r}; expected ISO format YYYY-MM-DD."
        ) from exc
    if end_of_day:
        boundary = dt.datetime(
            parsed.year, parsed.month, parsed.day, 23, 59, 59, 999000, tzinfo=dt.UTC
        )
    else:
        boundary = dt.datetime(parsed.year, parsed.month, parsed.day, 0, 0, 0, tzinfo=dt.UTC)
    return int(boundary.timestamp() * 1000)


def _format_takeout_labels_header(labels: Sequence[str]) -> bytes | None:
    """Format message labels as a Takeout-compatible ``X-Gmail-Labels`` header line."""
    if not labels:
        return None
    formatted: list[str] = []
    for raw_label in labels:
        lbl = raw_label.strip()
        if not lbl:
            continue
        if "," in lbl or '"' in lbl:
            escaped = lbl.replace('"', '""')
            formatted.append(f'"{escaped}"')
        else:
            formatted.append(lbl)
    if not formatted:
        return None
    joined = ",".join(formatted)
    try:
        val_bytes = joined.encode("ascii")
    except UnicodeEncodeError:
        val_bytes = (
            email.header.Header(joined, charset="utf-8", maxlinelen=76).encode().encode("ascii")
        )
    return b"X-Gmail-Labels: " + val_bytes


def _extract_envelope_sender(raw_bytes: bytes) -> str:
    """Extract a clean angle-bracket-free address for the mbox ``From `` envelope."""
    sep_crlf = raw_bytes.find(b"\r\n\r\n")
    sep_lf = raw_bytes.find(b"\n\n")
    if sep_crlf != -1 and (sep_lf == -1 or sep_crlf < sep_lf):
        header_block = raw_bytes[:sep_crlf]
    elif sep_lf != -1:
        header_block = raw_bytes[:sep_lf]
    else:
        header_block = raw_bytes

    for raw_line in header_block.split(b"\n"):
        line = raw_line[:-1] if raw_line.endswith(b"\r") else raw_line
        match = _FROM_HDR_RE.match(line)
        if match is not None:
            raw_val = match.group(1).decode("utf-8", errors="ignore").strip()
            _, addr = email.utils.parseaddr(raw_val)
            cleaned = addr.strip().replace(" ", "")
            if cleaned and "@" in cleaned:
                return cleaned
            break
    return "MAILER-DAEMON"


def _format_mbox_envelope(sender: str, internal_date_ms: int) -> bytes:
    """Build an RFC 4155 ``From <sender> <ctime-UTC>`` envelope separator line."""
    try:
        timestamp = dt.datetime.fromtimestamp(internal_date_ms / 1000.0, tz=dt.UTC)
    except (OSError, OverflowError, ValueError):
        timestamp = dt.datetime(1970, 1, 2, 0, 0, 0, tzinfo=dt.UTC)
    ctime_str = timestamp.strftime("%a %b %d %H:%M:%S +0000 %Y")
    return f"From {sender} {ctime_str}\n".encode("ascii", errors="replace")


def format_message_for_mbox(
    raw_bytes: bytes, *, labels: Sequence[str], internal_date_ms: int
) -> bytes:
    """Format one raw RFC 5322 message as a complete ``mboxrd`` entry with ``X-Gmail-Labels``."""
    normalized = raw_bytes.replace(b"\r\n", b"\n")
    sep_idx = normalized.find(b"\n\n")
    if sep_idx != -1:
        header_part = normalized[:sep_idx]
        body_part = normalized[sep_idx + 2 :]
    else:
        header_part = normalized.rstrip(b"\n")
        body_part = b""

    header_lines = header_part.split(b"\n") if header_part else []
    has_gmail_labels = any(_X_GMAIL_LABELS_RE.match(line) for line in header_lines)
    if not has_gmail_labels:
        labels_hdr = _format_takeout_labels_header(labels)
        if labels_hdr is not None:
            header_lines.insert(0, labels_hdr)

    escaped_body_lines: list[bytes] = []
    if body_part:
        for body_line in body_part.split(b"\n"):
            if _MBOXRD_ESCAPE_RE.match(body_line) is not None:
                escaped_body_lines.append(b">" + body_line)
            else:
                escaped_body_lines.append(body_line)

    sender = _extract_envelope_sender(raw_bytes)
    envelope = _format_mbox_envelope(sender, internal_date_ms)

    out = bytearray(envelope)
    out.extend(b"\n".join(header_lines))
    out.extend(b"\n\n")
    if escaped_body_lines:
        out.extend(b"\n".join(escaped_body_lines))
    if not out.endswith(b"\n"):
        out.append(10)
    out.append(10)  # Trailing blank line framing the next mbox record cleanly
    return bytes(out)


def _part_output_path(base_output: Path, part_index: int, *, split_enabled: bool) -> Path:
    if not split_enabled:
        return base_output
    suffix = base_output.suffix or ".mbox"
    stem = base_output.stem if base_output.suffix else base_output.name
    return base_output.with_name(f"{stem}-{part_index:03d}{suffix}")


class _AtomicMboxWriter:
    """Streams MBOX records to atomic ``.tmp`` files with optional size-based splitting."""

    def __init__(self, base_output: Path, *, max_bytes: int, overwrite: bool) -> None:
        self._base_output = base_output
        self._max_bytes = max_bytes
        self._split_enabled = max_bytes > 0
        self._overwrite = overwrite
        self._part_index = 0
        self._current_final: Path | None = None
        self._current_tmp: Path | None = None
        self._handle: BinaryIO | None = None
        self._current_size = 0
        self.completed_files: list[Path] = []
        self.total_bytes = 0

    def _open_next_part(self) -> None:
        self._finalize_current()
        self._part_index += 1
        final_path = _part_output_path(
            self._base_output,
            self._part_index,
            split_enabled=self._split_enabled,
        )
        if final_path.exists() and not self._overwrite:
            raise ConfigError(
                f"Output file already exists: {final_path}. Pass --overwrite to replace it."
            )
        final_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{final_path.stem}-",
            suffix=".mbox.tmp",
            dir=final_path.parent,
        )
        self._current_final = final_path
        self._current_tmp = Path(tmp_name)
        self._handle = os.fdopen(fd, "wb")
        self._current_size = 0

    def _finalize_current(self) -> None:
        if self._handle is not None:
            self._handle.flush()
            self._handle.close()
            self._handle = None
        if self._current_tmp is not None and self._current_final is not None:
            os.replace(self._current_tmp, self._current_final)
            self.completed_files.append(self._current_final)
            self._current_tmp = None
            self._current_final = None
            self._current_size = 0

    def write_record(self, record: bytes) -> None:
        if self._handle is None or (
            self._split_enabled
            and self._current_size > 0
            and (self._current_size + len(record)) > self._max_bytes
        ):
            self._open_next_part()
        assert self._handle is not None
        self._handle.write(record)
        self._current_size += len(record)
        self.total_bytes += len(record)

    def finish(self) -> list[Path]:
        self._finalize_current()
        return self.completed_files

    def abort(self) -> None:
        if self._handle is not None:
            self._handle.close()
            self._handle = None
        if self._current_tmp is not None:
            self._current_tmp.unlink(missing_ok=True)
            self._current_tmp = None
            self._current_final = None


def _resolve_folder(opts: GlobalOptions, explicit_folder: Path | None) -> Path:
    if explicit_folder is not None:
        return explicit_folder.expanduser()
    if opts.email and opts.email.strip():
        return default_backup_folder(opts.email.strip())
    raise ConfigError("Missing backup folder: pass --folder (-f) or --email (-e).")


def run_export_mbox(
    opts: GlobalOptions,
    export_opts: ExportMboxOptions,
    *,
    progress: ProgressReporter | None = None,
    output_fn: Callable[[str], None] = click.echo,
) -> ExportMboxReport:
    """Export a GYB SQLite + ``.eml`` backup strictly read-only to MBOX format."""
    started_at = dt.datetime.now(dt.UTC).astimezone()
    folder = _resolve_folder(opts, export_opts.folder)
    if not folder.is_dir():
        raise ConfigError(f"Backup folder does not exist: {folder}")
    if not (folder / DB_FILENAME).is_file():
        raise ConfigError(f"Backup database not found: {folder / DB_FILENAME}")
    if export_opts.max_size_mb < 0:
        raise ConfigError(f"--max-size-mb must be non-negative, got {export_opts.max_size_mb}.")

    after_ms = _parse_date_bound_ms(export_opts.after, flag_name="--after", end_of_day=False)
    before_ms = _parse_date_bound_ms(export_opts.before, flag_name="--before", end_of_day=True)
    if after_ms is not None and before_ms is not None and after_ms > before_ms:
        raise ConfigError("--after date cannot be later than --before date.")

    output_path = export_opts.output.expanduser()
    if output_path.is_dir():
        raise ConfigError(f"Output path must be a file, not a directory: {output_path}")

    max_bytes = export_opts.max_size_mb * 1024 * 1024
    first_target = _part_output_path(output_path, 1, split_enabled=(max_bytes > 0))
    if first_target.exists() and not export_opts.overwrite:
        raise ConfigError(
            f"Output file already exists: {first_target}. Pass --overwrite to replace it."
        )

    # Always emit the MBOX trade-off warning to stderr (unless --quiet)
    if not opts.quiet:
        sys.stderr.write(f"{MBOX_EXPORT_WARNING}\n")
        sys.stderr.flush()

    label_filter = {lbl.strip().lower() for lbl in export_opts.labels if lbl.strip()}
    report_opts = (
        export_opts.report
        if export_opts.report is not None
        else resolve_report_options(quiet=opts.quiet)
    )
    prog = (
        progress if progress is not None else ProgressReporter(debug=opts.debug, quiet=opts.quiet)
    )

    total_examined = 0
    exported = 0
    skipped_filtered = 0
    skipped_missing_files = 0
    skipped_corrupt_files = 0
    failures: list[MessageFailure] = []

    writer = _AtomicMboxWriter(output_path, max_bytes=max_bytes, overwrite=export_opts.overwrite)

    try:
        with SqliteBackupRepository(
            folder,
            read_only=True,
            network_storage=opts.network_storage,
        ) as repo:
            target_account = repo.account_email or (opts.email or str(folder.name))
            # Collect metadata in chronological order (oldest -> newest) without holding raw bytes
            ordered_msgs: list[StoredMessage] = sorted(
                repo.iter_messages_for_restore(),
                key=lambda m: (m.internal_date_ms, m.id),
            )
            total_db = len(ordered_msgs)

            for msg in ordered_msgs:
                total_examined += 1
                if after_ms is not None and msg.internal_date_ms < after_ms:
                    skipped_filtered += 1
                    continue
                if before_ms is not None and msg.internal_date_ms > before_ms:
                    skipped_filtered += 1
                    continue
                if label_filter and not any(lbl.lower() in label_filter for lbl in msg.labels):
                    skipped_filtered += 1
                    continue

                eml_path = folder / msg.rel_path
                try:
                    raw_bytes = repo.read_raw_message(
                        msg,
                        verify_integrity=not export_opts.skip_hash_check,
                    )
                except IntegrityError as exc:
                    skipped_corrupt_files += 1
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
                    skipped_missing_files += 1
                    is_missing = "not found" in str(exc).lower()
                    cat = "missing_file" if is_missing else "read_error"
                    err_msg = (
                        f"file {eml_path} does not exist for message {msg.id}; skipping."
                        if is_missing
                        else f"{exc}; skipping."
                    )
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

                record = format_message_for_mbox(
                    raw_bytes,
                    labels=msg.labels,
                    internal_date_ms=msg.internal_date_ms,
                )
                writer.write_record(record)
                exported += 1
                prog.update(f"exported {exported} of {total_db} messages to MBOX")

        completed_files = tuple(writer.finish())
    except Exception:
        writer.abort()
        raise

    summary_parts = [f"Exported {exported} message(s) ({format_bytes(writer.total_bytes)})"]
    if completed_files:
        if len(completed_files) == 1:
            summary_parts.append(f"to {completed_files[0]}")
        else:
            summary_parts.append(f"across {len(completed_files)} MBOX file(s)")
    if skipped_filtered:
        summary_parts.append(f"({skipped_filtered} filtered out)")
    if skipped_missing_files:
        summary_parts.append(f"({skipped_missing_files} missing/unreadable)")
    if skipped_corrupt_files:
        summary_parts.append(f"({skipped_corrupt_files} corrupt SHA-256)")
    prog.finish(" ".join(summary_parts) + ".")

    finished_at = dt.datetime.now(dt.UTC).astimezone()
    bad_files = skipped_missing_files + skipped_corrupt_files
    stats = (
        ReportStat("Messages Examined", f"{total_examined:,}"),
        ReportStat("Exported to MBOX", f"{exported:,}", tone="ok" if exported else "neutral"),
        ReportStat("Filtered Out", f"{skipped_filtered:,}"),
        ReportStat("MBOX Data Written", format_bytes(writer.total_bytes)),
        ReportStat("Output Files", f"{len(completed_files):,}"),
        ReportStat(
            "Missing / Corrupt / Unreadable",
            f"{bad_files:,}",
            tone="error" if bad_files else "ok",
        ),
    )
    meta: list[tuple[str, str]] = [
        ("Source Read-Only", "Yes"),
        ("Output Path", str(output_path)),
        (
            "Split Size Limit",
            f"{export_opts.max_size_mb} MiB" if export_opts.max_size_mb else "Single file",
        ),
    ]
    if export_opts.labels:
        meta.append(("Label Filter", ", ".join(export_opts.labels)))
    if export_opts.after:
        meta.append(("After Date (UTC)", export_opts.after))
    if export_opts.before:
        meta.append(("Before Date (UTC)", export_opts.before))

    report_path: Path | None = None
    try:
        report_path = write_html_report(
            RunReportData(
                action="export-mbox",
                title=f"GYB Export MBOX Report — {target_account}",
                target_email=target_account,
                folder=folder,
                started_at=started_at,
                finished_at=finished_at,
                stats=stats,
                metadata=tuple(meta),
                failures=tuple(failures),
                exit_code=7 if bad_files else 0,
            ),
            report_opts,
        )
    except OSError as exc:
        print_error(f"Failed to write HTML run report: {exc}")

    if report_path is not None and not opts.quiet:
        output_fn(f"HTML report written to: {report_path}")

    return ExportMboxReport(
        folder=folder,
        output_files=completed_files,
        total_examined=total_examined,
        exported=exported,
        skipped_filtered=skipped_filtered,
        skipped_missing_files=skipped_missing_files,
        bytes_written=writer.total_bytes,
        failures=tuple(failures),
        report_path=report_path,
        skipped_corrupt_files=skipped_corrupt_files,
    )


__all__ = [
    "MBOX_EXPORT_WARNING",
    "ExportMboxOptions",
    "ExportMboxReport",
    "format_message_for_mbox",
    "run_export_mbox",
]
