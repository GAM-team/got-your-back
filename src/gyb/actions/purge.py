"""Permanent Gmail message deletion action (``gyb purge``)."""

from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import dataclass

import click

from gyb.actions import build_gmail_client, require_email
from gyb.api.gmail import GMAIL_BATCH_DELETE_MAX_IDS, GmailClient
from gyb.cli.output import ProgressReporter
from gyb.config.settings import GlobalOptions
from gyb.exceptions import ConfigError


@dataclass(slots=True, frozen=True)
class PurgeOptions:
    """Options controlling ``gyb purge``."""

    search: str = "-is:chat"
    batch_size: int = GMAIL_BATCH_DELETE_MAX_IDS
    dry_run: bool = False
    yes: bool = False


@dataclass(slots=True, frozen=True)
class PurgeReport:
    """Summary metrics produced by ``run_purge``."""

    email: str
    matched: int
    purged: int
    dry_run: bool = False
    aborted: bool = False


def _stdin_is_tty() -> bool:
    isatty_fn = getattr(sys.stdin, "isatty", None)
    return bool(isatty_fn()) if callable(isatty_fn) else False


def run_purge(
    opts: GlobalOptions,
    purge_opts: PurgeOptions,
    *,
    gmail: GmailClient | None = None,
    progress: ProgressReporter | None = None,
    is_tty: bool | None = None,
    confirm_fn: Callable[[str], bool] | None = None,
    output_fn: Callable[[str], None] = click.echo,
) -> PurgeReport:
    """Permanently delete matching Gmail messages (always including Spam & Trash)."""
    email = require_email(opts, command_name="purge")
    if not (1 <= purge_opts.batch_size <= GMAIL_BATCH_DELETE_MAX_IDS):
        raise ConfigError(
            f"--batch-size for purge must be between 1 and {GMAIL_BATCH_DELETE_MAX_IDS}, "
            f"got {purge_opts.batch_size}."
        )

    client = (
        gmail
        if gmail is not None
        else build_gmail_client(opts, command_name="purge", target_email=email)
    )
    prog = (
        progress if progress is not None else ProgressReporter(debug=opts.debug, quiet=opts.quiet)
    )

    # Exact 1.97 parity: purge ALWAYS sets includeSpamTrash=True.
    ids = client.list_message_ids(
        query=purge_opts.search,
        include_spam_trash=True,
        max_results=500,
        on_page=lambda total: prog.update(f"Got {total} Message IDs"),
    )
    prog.finish()

    matched = len(ids)
    if matched == 0:
        if not opts.quiet:
            output_fn(f"No messages matched query {purge_opts.search!r} in {email}.")
        return PurgeReport(
            email=email,
            matched=0,
            purged=0,
            dry_run=purge_opts.dry_run,
            aborted=False,
        )

    if purge_opts.dry_run:
        output_fn(
            f"[dry-run] Would permanently delete {matched} message(s) from {email} "
            f"(query: {purge_opts.search!r})."
        )
        return PurgeReport(
            email=email,
            matched=matched,
            purged=0,
            dry_run=True,
            aborted=False,
        )

    interactive = _stdin_is_tty() if is_tty is None else is_tty
    if not purge_opts.yes:
        if not interactive:
            raise ConfigError(
                f"Refusing destructive 'purge' of {matched} message(s) in non-interactive mode "
                "without --yes (-y). Pass --dry-run to preview or --yes to confirm."
            )
        prompt_text = f"Permanently delete {matched} messages from {email}?"
        confirmed = (
            confirm_fn(prompt_text)
            if confirm_fn is not None
            else click.confirm(prompt_text, default=False)
        )
        if not confirmed:
            if not opts.quiet:
                output_fn("Purge cancelled.")
            return PurgeReport(email=email, matched=matched, purged=0, aborted=True)

    purged = 0
    for start in range(0, matched, purge_opts.batch_size):
        chunk = ids[start : start + purge_opts.batch_size]
        client.batch_delete_messages(chunk)
        purged += len(chunk)
        prog.update(f"purged {purged} of {matched} messages")
    prog.finish()

    if not opts.quiet:
        output_fn(f"Permanently deleted {purged} messages from {email}.")

    return PurgeReport(email=email, matched=matched, purged=purged, aborted=False)


__all__ = [
    "PurgeOptions",
    "PurgeReport",
    "run_purge",
]
