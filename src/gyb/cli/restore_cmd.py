"""Click CLI subcommands for ``gyb restore``, ``gyb restore-mbox``, and ``gyb restore-group``.

IMPORTANT: Any CLI command/option changes here MUST be updated in ``docs/commands.md``
AND synced to ``Command-Reference.md`` in the GitHub Wiki.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar, cast

import click

from gyb.api.concurrency import MAX_CONCURRENT_STREAMS
from gyb.cli.common import ExpandedPath, common_options, get_global_options, report_options
from gyb.config.constants import ImportMode, UploadCompression
from gyb.exceptions import ConfigError, PartialFailureError
from gyb.reporting import resolve_report_options
from gyb.storage.mime import DEFAULT_RESTORE_CLEANUP_FROM

DEFAULT_RESTORE_CLI_STREAMS = 12

F = TypeVar("F", bound=Callable[..., Any])
_OptionDecorator = Callable[[Callable[..., Any]], Callable[..., Any]]


_SHARED_RESTORE_DECORATORS: tuple[_OptionDecorator, ...] = (
    click.option(
        "-f",
        "--folder",
        "--local-folder",
        "folder",
        type=ExpandedPath(),
        default=None,
        help=(
            "Source folder containing GYB backup or .mbox/.eml files "
            "(default: GYB-GMail-Backup-<email>)."
        ),
    ),
    click.option(
        "--label-restored",
        "label_restored",
        type=str,
        multiple=True,
        help="Apply an additional label to every restored message (repeatable).",
    ),
    click.option(
        "--label-prefix",
        "label_prefix",
        type=str,
        default=None,
        help="Prefix restored labels with '<prefix>/' (mutually exclusive with --strip-labels).",
    ),
    click.option(
        "--strip-labels",
        "strip_labels",
        is_flag=True,
        default=False,
        help="Do not restore original labels (mutually exclusive with --label-prefix).",
    ),
    click.option(
        "--vault",
        "vault",
        is_flag=True,
        default=False,
        help=(
            "Import messages with deleted=True so they are hidden from Gmail "
            "and visible only to Google Vault."
        ),
    ),
    click.option(
        "--no-resume",
        "--noresume",
        "no_resume",
        is_flag=True,
        default=False,
        help="Reset restore progress tracking and re-import all messages from scratch.",
    ),
    click.option(
        "--trust-v1-resume",
        "trust_v1_resume",
        is_flag=True,
        default=False,
        help=("Trust unverified GYB 1.9x '-restored.sqlite' entries instead of re-verifying them."),
    ),
    click.option(
        "--dedupe",
        "dedupe",
        is_flag=True,
        default=False,
        help=(
            "Check target mailbox by Message-ID before importing and skip messages "
            "already present (useful when resuming without a local -restored.sqlite)."
        ),
    ),
    click.option(
        "--cleanup",
        "cleanup",
        is_flag=True,
        default=False,
        help="Repair missing/invalid Message-ID, Date, and From headers before importing.",
    ),
    click.option(
        "--cleanup-date",
        "cleanup_date",
        type=str,
        default=None,
        help="Fallback RFC 2822 Date header value for --cleanup (default: current local time).",
    ),
    click.option(
        "--cleanup-from",
        "cleanup_from",
        type=str,
        default=DEFAULT_RESTORE_CLEANUP_FROM,
        show_default=True,
        help="Fallback From header value for --cleanup.",
    ),
    click.option(
        "--extra-reserved-labels",
        "extra_reserved_labels",
        type=str,
        multiple=True,
        help="Additional reserved label names to protect by prefixing with '_' (repeatable).",
    ),
    click.option(
        "--extra-system-labels",
        "extra_system_labels",
        type=str,
        multiple=True,
        help="Additional Gmail system label names to pass through directly (repeatable).",
    ),
    click.option(
        "--batch-size",
        "max_streams",
        type=click.IntRange(1, MAX_CONCURRENT_STREAMS),
        default=DEFAULT_RESTORE_CLI_STREAMS,
        show_default=True,
        help="Maximum concurrent uploads (1-1000; runs sequentially with 1 under --no-http2).",
    ),
    click.option(
        "--memory-limit",
        "memory_limit_mb",
        type=click.IntRange(min=0),
        default=0,
        show_default=True,
        help="Memory cap in MB for in-flight restore message streams (0 = 32 MiB default cap).",
    ),
    click.option(
        "--import-mode",
        "import_mode",
        type=click.Choice([m.value for m in ImportMode], case_sensitive=False),
        default=ImportMode.AUTO.value,
        show_default=True,
        help=(
            "Import wire protocol: auto (<1 MiB JSON, 1-8 MiB binary multipart, "
            ">=8 MiB resumable), json, multipart, or resumable."
        ),
    ),
    click.option(
        "--upload-compression",
        "upload_compression",
        type=click.Choice([c.value for c in UploadCompression], case_sensitive=False),
        default=None,
        help=(
            "Request body gzip compression: auto (default; adapts to message size and "
            "observed link speed), on, or off."
        ),
    ),
    click.option(
        "-z",
        "--compress-uploads",
        "compress_uploads",
        is_flag=True,
        default=False,
        help="Shorthand for --upload-compression on (always gzip non-resumable uploads).",
    ),
    click.option(
        "--no-compress-uploads",
        "no_compress_uploads",
        is_flag=True,
        default=False,
        help="Shorthand for --upload-compression off (disable upload gzip compression).",
    ),
    click.option(
        "--read-only",
        "read_only",
        is_flag=True,
        default=False,
        help="Read backup folder without writing to it (stores resume state under config dir).",
    ),
    click.option(
        "--skip-hash-check",
        "skip_hash_check",
        is_flag=True,
        default=False,
        help="Skip SHA-256 verification of .eml files against msg-db.sqlite during restore.",
    ),
)


def _resolve_upload_compression_flags(
    upload_compression: str | None,
    *,
    compress_uploads: bool,
    no_compress_uploads: bool,
) -> UploadCompression:
    if compress_uploads and no_compress_uploads:
        raise ConfigError("Cannot combine --compress-uploads with --no-compress-uploads.")
    explicit = UploadCompression(upload_compression.lower()) if upload_compression else None
    if compress_uploads:
        if explicit is not None and explicit != UploadCompression.ON:
            raise ConfigError(
                f"Cannot combine --compress-uploads with --upload-compression {explicit.value}."
            )
        return UploadCompression.ON
    if no_compress_uploads:
        if explicit is not None and explicit != UploadCompression.OFF:
            raise ConfigError(
                f"Cannot combine --no-compress-uploads with --upload-compression {explicit.value}."
            )
        return UploadCompression.OFF
    return explicit if explicit is not None else UploadCompression.AUTO


def _restore_options(func: F) -> F:
    decorated: Callable[..., Any] = func
    for dec in reversed(_SHARED_RESTORE_DECORATORS):
        decorated = dec(decorated)
    return cast(F, decorated)


@click.command("restore", help="Restore messages from a GYB backup to Gmail.")
@_restore_options
@report_options
@common_options
@click.pass_context
def restore_command(
    ctx: click.Context,
    folder: Path | None,
    label_restored: tuple[str, ...],
    label_prefix: str | None,
    strip_labels: bool,
    vault: bool,
    no_resume: bool,
    trust_v1_resume: bool,
    dedupe: bool,
    cleanup: bool,
    cleanup_date: str | None,
    cleanup_from: str,
    extra_reserved_labels: tuple[str, ...],
    extra_system_labels: tuple[str, ...],
    max_streams: int,
    memory_limit_mb: int,
    import_mode: str,
    upload_compression: str | None,
    compress_uploads: bool,
    no_compress_uploads: bool,
    read_only: bool,
    skip_hash_check: bool,
    report: str | None,
    no_report: bool,
) -> None:
    """Restore messages from a GYB SQLite backup folder into a Gmail mailbox."""
    from gyb.actions.restore import RestoreOptions, run_restore

    opts = get_global_options(ctx)
    comp_mode = _resolve_upload_compression_flags(
        upload_compression,
        compress_uploads=compress_uploads,
        no_compress_uploads=no_compress_uploads,
    )
    rep_opts = resolve_report_options(
        report=report,
        no_report=no_report,
        quiet=opts.quiet,
    )
    restore_report = run_restore(
        opts,
        RestoreOptions(
            folder=folder,
            label_restored=label_restored,
            label_prefix=label_prefix,
            strip_labels=strip_labels,
            vault=vault,
            no_resume=no_resume,
            trust_v1_resume=trust_v1_resume,
            dedupe=dedupe,
            cleanup=cleanup,
            cleanup_date=cleanup_date,
            cleanup_from=cleanup_from,
            extra_reserved_labels=extra_reserved_labels,
            extra_system_labels=extra_system_labels,
            max_streams=max_streams,
            memory_limit_mb=memory_limit_mb,
            import_mode=ImportMode(import_mode.lower()),
            upload_compression=comp_mode,
            read_only=read_only,
            skip_hash_check=skip_hash_check,
            report=rep_opts,
        ),
    )
    if restore_report.skipped_errors or restore_report.skipped_missing_files:
        raise PartialFailureError(
            f"Restore completed with errors ({restore_report.skipped_errors} failed/skipped, "
            f"{restore_report.skipped_missing_files} missing file(s))."
        )


@click.command(
    "restore-mbox",
    short_help="Restore messages from MBOX or EML files.",
    help="Restore messages from MBOX, EML, Google Takeout, or Google Vault files into Gmail.",
)
@_restore_options
@report_options
@common_options
@click.pass_context
def restore_mbox_command(
    ctx: click.Context,
    folder: Path | None,
    label_restored: tuple[str, ...],
    label_prefix: str | None,
    strip_labels: bool,
    vault: bool,
    no_resume: bool,
    trust_v1_resume: bool,
    dedupe: bool,
    cleanup: bool,
    cleanup_date: str | None,
    cleanup_from: str,
    extra_reserved_labels: tuple[str, ...],
    extra_system_labels: tuple[str, ...],
    max_streams: int,
    memory_limit_mb: int,
    import_mode: str,
    upload_compression: str | None,
    compress_uploads: bool,
    no_compress_uploads: bool,
    read_only: bool,
    skip_hash_check: bool,
    report: str | None,
    no_report: bool,
) -> None:
    """Restore messages from mbox, Google Takeout, or Google Vault exports into Gmail."""
    from gyb.actions.restore import RestoreOptions, run_restore_mbox

    opts = get_global_options(ctx)
    comp_mode = _resolve_upload_compression_flags(
        upload_compression,
        compress_uploads=compress_uploads,
        no_compress_uploads=no_compress_uploads,
    )
    rep_opts = resolve_report_options(
        report=report,
        no_report=no_report,
        quiet=opts.quiet,
    )
    restore_report = run_restore_mbox(
        opts,
        RestoreOptions(
            folder=folder,
            label_restored=label_restored,
            label_prefix=label_prefix,
            strip_labels=strip_labels,
            vault=vault,
            no_resume=no_resume,
            trust_v1_resume=trust_v1_resume,
            dedupe=dedupe,
            cleanup=cleanup,
            cleanup_date=cleanup_date,
            cleanup_from=cleanup_from,
            extra_reserved_labels=extra_reserved_labels,
            extra_system_labels=extra_system_labels,
            max_streams=max_streams,
            memory_limit_mb=memory_limit_mb,
            import_mode=ImportMode(import_mode.lower()),
            upload_compression=comp_mode,
            read_only=read_only,
            skip_hash_check=skip_hash_check,
            report=rep_opts,
        ),
    )
    if restore_report.skipped_errors or restore_report.skipped_missing_files:
        raise PartialFailureError(
            f"MBOX restore completed with errors ({restore_report.skipped_errors} failed/skipped, "
            f"{restore_report.skipped_missing_files} missing file(s))."
        )


@click.command(
    "restore-group",
    short_help="Restore messages to a Google Workspace Group.",
    help="Restore messages from a GYB backup or MBOX folder to a Google Workspace Group.",
)
@click.option(
    "-f",
    "--folder",
    "--local-folder",
    "folder",
    type=ExpandedPath(),
    default=None,
    help="Source folder containing GYB backup or .mbox/.eml files.",
)
@click.option(
    "--no-resume",
    "--noresume",
    "no_resume",
    is_flag=True,
    default=False,
    help="Reset restore progress tracking and re-upload all messages.",
)
@click.option(
    "--trust-v1-resume",
    "trust_v1_resume",
    is_flag=True,
    default=False,
    help="Trust unverified GYB 1.9x '-restored.sqlite' entries instead of re-uploading them.",
)
@click.option(
    "--cleanup",
    "cleanup",
    is_flag=True,
    default=False,
    help="Repair missing/invalid Message-ID, Date, and From headers before uploading.",
)
@click.option(
    "--cleanup-date",
    "cleanup_date",
    type=str,
    default=None,
    help="Fallback RFC 2822 Date header value for --cleanup (default: current local time).",
)
@click.option(
    "--cleanup-from",
    "cleanup_from",
    type=str,
    default=DEFAULT_RESTORE_CLEANUP_FROM,
    show_default=True,
    help="Fallback From header value for --cleanup.",
)
@click.option(
    "--subject-prefix",
    "subject_prefix",
    type=str,
    default=None,
    help=(
        "Prepend PREFIX to each uploaded message's Subject header in memory "
        "(e.g. '[jdoe]') without modifying local .eml files."
    ),
)
@click.option(
    "--read-only",
    "read_only",
    is_flag=True,
    default=False,
    help="Read backup folder without writing to it (stores resume state under config dir).",
)
@click.option(
    "--skip-hash-check",
    "skip_hash_check",
    is_flag=True,
    default=False,
    help="Skip SHA-256 verification of .eml files against msg-db.sqlite during restore.",
)
@report_options
@common_options
@click.pass_context
def restore_group_command(
    ctx: click.Context,
    folder: Path | None,
    no_resume: bool,
    trust_v1_resume: bool,
    cleanup: bool,
    cleanup_date: str | None,
    cleanup_from: str,
    subject_prefix: str | None,
    read_only: bool,
    skip_hash_check: bool,
    report: str | None,
    no_report: bool,
) -> None:
    """Restore messages into a Workspace Group archive via the Groups Migration API."""
    from gyb.actions.restore_group import RestoreGroupOptions, run_restore_group

    opts = get_global_options(ctx)
    rep_opts = resolve_report_options(
        report=report,
        no_report=no_report,
        quiet=opts.quiet,
    )
    group_report = run_restore_group(
        opts,
        RestoreGroupOptions(
            folder=folder,
            no_resume=no_resume,
            trust_v1_resume=trust_v1_resume,
            cleanup=cleanup,
            cleanup_date=cleanup_date,
            cleanup_from=cleanup_from,
            subject_prefix=subject_prefix,
            read_only=read_only,
            skip_hash_check=skip_hash_check,
            report=rep_opts,
        ),
    )
    if (
        group_report.skipped_errors
        or group_report.skipped_missing_files
        or group_report.skipped_oversized
    ):
        raise PartialFailureError(
            f"Group restore completed with skipped/failed messages "
            f"({group_report.skipped_errors} failed, {group_report.skipped_oversized} oversized, "
            f"{group_report.skipped_missing_files} missing file(s))."
        )


__all__ = [
    "restore_command",
    "restore_group_command",
    "restore_mbox_command",
]
