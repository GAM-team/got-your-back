"""Mailbox inspection actions: ``gyb count``, ``gyb estimate``, and ``gyb quota``."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import click

from gyb.actions import (
    build_drive_quota_client,
    build_gmail_client,
    default_backup_folder,
    reject_use_admin,
    require_email,
)
from gyb.api.concurrency import MAX_CONCURRENT_STREAMS, StreamItem
from gyb.api.drive import DriveQuotaClient, QuotaReport
from gyb.api.gmail import GmailClient
from gyb.cli.output import ProgressReporter, format_bytes, print_error
from gyb.config.settings import GlobalOptions
from gyb.exceptions import ApiError, ConfigError
from gyb.storage.sqlite_repo import DB_FILENAME, SqliteBackupRepository

DEFAULT_ESTIMATE_MAX_STREAMS = 20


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
    max_streams: int = DEFAULT_ESTIMATE_MAX_STREAMS
    read_only: bool = False
    batch_size: int | None = None

    def __post_init__(self) -> None:
        if self.batch_size is not None:
            object.__setattr__(self, "max_streams", self.batch_size)
        if not (1 <= self.max_streams <= MAX_CONCURRENT_STREAMS):
            raise ConfigError(
                f"--max-streams must be between 1 and {MAX_CONCURRENT_STREAMS}, "
                f"got {self.max_streams}."
            )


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
    reject_use_admin(opts, command_name="count")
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
    reject_use_admin(opts, command_name="estimate")
    email = require_email(opts, command_name="estimate")
    folder = (
        estimate_opts.folder.expanduser()
        if estimate_opts.folder is not None
        else default_backup_folder(email)
    )
    client = (
        gmail
        if gmail is not None
        else build_gmail_client(
            opts,
            command_name="estimate",
            target_email=email,
            max_streams=estimate_opts.max_streams,
        )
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
        with SqliteBackupRepository(
            folder,
            read_only=True,
            network_storage=opts.network_storage,
        ) as repo:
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

    def _on_est_success(_item: StreamItem[str, str], resp: dict[str, Any]) -> None:
        nonlocal total_bytes, processed
        processed += 1
        raw_size = resp.get("sizeEstimate")
        if isinstance(raw_size, int):
            total_bytes += raw_size
        elif isinstance(raw_size, str) and raw_size.isdigit():
            total_bytes += int(raw_size)
        prog.update(
            f"estimated {processed} of {total_to_estimate} messages ({format_bytes(total_bytes)})"
        )

    def _on_est_error(item: StreamItem[str, str], err: ApiError) -> None:
        nonlocal failed, processed
        processed += 1
        failed += 1
        print_error(f"Failed to estimate message {item.metadata}: {err}")
        prog.update(
            f"estimated {processed} of {total_to_estimate} messages ({format_bytes(total_bytes)})"
        )

    if to_estimate:
        client.get_messages_minimal(
            to_estimate,
            fields="id,sizeEstimate",
            max_streams=estimate_opts.max_streams,
            collect_results=False,
            on_success=_on_est_success,
            on_permanent_error=_on_est_error,
        )
        prog.finish()

    summary = (
        f"Messages to estimate: {total_to_estimate} | "
        f"Estimated size: {format_bytes(total_bytes)} ({total_bytes} bytes)"
    )
    if failed:
        summary += f" | Failed: {failed}"
    output_fn(summary)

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
    reject_use_admin(opts, command_name="quota")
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
    "DEFAULT_ESTIMATE_MAX_STREAMS",
    "CountOptions",
    "CountReport",
    "EstimateOptions",
    "EstimateReport",
    "run_count",
    "run_estimate",
    "run_quota",
]
