"""Mailbox inspection actions: ``gyb count``, ``gyb estimate``, and ``gyb quota``."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import click

from gyb.actions import (
    build_drive_quota_client,
    build_gmail_client,
    default_backup_folder,
    require_email,
)
from gyb.api.drive import DriveQuotaClient, QuotaReport
from gyb.api.gmail import GmailClient
from gyb.cli.output import ProgressReporter, format_bytes, print_error
from gyb.config.settings import GlobalOptions
from gyb.storage.sqlite_repo import DB_FILENAME, SqliteBackupRepository


@dataclass(slots=True, frozen=True)
class CountOptions:
    """Options for ``gyb count``."""

    search: str = "-is:chat"
    spam_trash: bool = False


@dataclass(slots=True, frozen=True)
class CountReport:
    """Result of ``gyb count``."""

    email: str
    count: int


@dataclass(slots=True, frozen=True)
class EstimateOptions:
    """Options for ``gyb estimate``."""

    folder: Path | None = None
    search: str = "-is:chat"
    spam_trash: bool = False
    batch_size: int = 10
    read_only: bool = False


@dataclass(slots=True, frozen=True)
class EstimateReport:
    """Result of ``gyb estimate``."""

    email: str
    folder: Path
    examined: int
    already_backed_up: int
    estimated_messages: int
    total_bytes: int
    failed: int


def run_count(
    opts: GlobalOptions,
    count_opts: CountOptions,
    *,
    gmail: GmailClient | None = None,
    output_fn: Callable[[str], None] = click.echo,
) -> CountReport:
    """Count matching Gmail messages and print exact ``<email>,<count>`` CSV output."""
    email = require_email(opts, command_name="count")
    client = (
        gmail
        if gmail is not None
        else build_gmail_client(opts, command_name="count", target_email=email)
    )

    ids = client.list_message_ids(
        query=count_opts.search,
        include_spam_trash=count_opts.spam_trash,
        max_results=500,
    )
    count = len(ids)
    output_fn(f"{email},{count}")
    return CountReport(email=email, count=count)


def run_estimate(
    opts: GlobalOptions,
    estimate_opts: EstimateOptions,
    *,
    gmail: GmailClient | None = None,
    progress: ProgressReporter | None = None,
    output_fn: Callable[[str], None] = click.echo,
) -> EstimateReport:
    """Estimate total download size for messages not yet backed up in ``folder``.

    Always inspects any existing ``msg-db.sqlite`` in strictly read-only mode
    and never creates or mutates a database or folder.
    """
    email = require_email(opts, command_name="estimate")
    folder = (
        estimate_opts.folder if estimate_opts.folder is not None else default_backup_folder(email)
    )
    client = (
        gmail
        if gmail is not None
        else build_gmail_client(opts, command_name="estimate", target_email=email)
    )
    prog = (
        progress if progress is not None else ProgressReporter(debug=opts.debug, quiet=opts.quiet)
    )

    all_ids = client.list_message_ids(
        query=estimate_opts.search,
        include_spam_trash=estimate_opts.spam_trash,
        max_results=500,
        on_page=lambda total: prog.update(f"Got {total} Message IDs"),
    )
    prog.finish()

    existing_ids: set[str] = set()
    db_path = folder / DB_FILENAME
    if db_path.is_file() and db_path.stat().st_size > 0:
        # Read-only inspection guarantees estimate never dirties or upgrades a folder.
        with SqliteBackupRepository(folder, read_only=True) as repo:
            existing_ids = repo.existing_gmail_ids(all_ids)

    to_estimate = [mid for mid in all_ids if mid not in existing_ids]
    examined = len(all_ids)
    already_backed_up = examined - len(to_estimate)

    if not opts.quiet:
        output_fn(f"GYB needs to examine {examined} messages")
        output_fn(f"GYB already has a backup of {already_backed_up} messages")

    total_bytes = 0
    failed = 0
    processed = 0
    total_to_estimate = len(to_estimate)

    if to_estimate:
        for start in range(0, total_to_estimate, estimate_opts.batch_size):
            chunk = to_estimate[start : start + estimate_opts.batch_size]
            batch_result = client.get_messages_minimal_batch(
                chunk,
                fields="id,sizeEstimate",
                batch_size=estimate_opts.batch_size,
            )
            for _item, resp in batch_result.succeeded:
                raw_size = resp.get("sizeEstimate")
                if isinstance(raw_size, int):
                    total_bytes += raw_size
                elif isinstance(raw_size, str) and raw_size.isdigit():
                    total_bytes += int(raw_size)
            for item, err in batch_result.failed:
                failed += 1
                if not opts.quiet:
                    print_error(f"Failed to estimate message {item.metadata}: {err}")

            processed += len(chunk)
            prog.update(
                f"estimated {processed} of {total_to_estimate} messages "
                f"({format_bytes(total_bytes)})"
            )
        prog.finish()

    output_fn(
        f"Messages to estimate: {total_to_estimate} | "
        f"Estimated size: {format_bytes(total_bytes)} ({total_bytes} bytes)"
    )

    return EstimateReport(
        email=email,
        folder=folder,
        examined=examined,
        already_backed_up=already_backed_up,
        estimated_messages=total_to_estimate,
        total_bytes=total_bytes,
        failed=failed,
    )


def run_quota(
    opts: GlobalOptions,
    *,
    drive: DriveQuotaClient | None = None,
    output_fn: Callable[[str], None] = click.echo,
) -> QuotaReport:
    """Query Google storage quota via Drive v2 and print a human-readable breakdown."""
    email = require_email(opts, command_name="quota")
    client = drive if drive is not None else build_drive_quota_client(opts, target_email=email)

    report = client.get_storage_quota()

    if report.quota_type is not None:
        output_fn(f"Quota Type: {report.quota_type}")
    total_str = format_bytes(report.bytes_total) if report.bytes_total is not None else "Unlimited"
    output_fn(f"Total Quota: {total_str}")
    output_fn(f"Aggregate Used: {format_bytes(report.bytes_used_aggregate)}")
    output_fn(f"Used in Trash: {format_bytes(report.bytes_used_in_trash)}")

    if report.services:
        output_fn("Service Usage:")
        for svc in report.services:
            pretty_name = svc.service_name[0].upper() + svc.service_name[1:].lower()
            output_fn(f"  {pretty_name}: {format_bytes(svc.bytes_used)}")

    return report


__all__ = [
    "CountOptions",
    "CountReport",
    "EstimateOptions",
    "EstimateReport",
    "run_count",
    "run_estimate",
    "run_quota",
]
