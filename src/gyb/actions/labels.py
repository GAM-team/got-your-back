"""Gmail label management actions: ``list``, ``create``, and ``purge``."""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass

import click

from gyb.actions import build_gmail_client, require_email
from gyb.api.gmail import GmailClient, GmailLabel
from gyb.cli.output import ProgressReporter
from gyb.config.constants import LabelType
from gyb.config.settings import GlobalOptions
from gyb.exceptions import ApiError, ConfigError
from gyb.storage.labels import expand_label_hierarchy


@dataclass(slots=True, frozen=True)
class LabelsListReport:
    """Result of ``gyb labels list``."""

    system_labels: tuple[GmailLabel, ...]
    user_labels: tuple[GmailLabel, ...]


@dataclass(slots=True, frozen=True)
class LabelsCreateReport:
    """Result of ``gyb labels create``."""

    requested: tuple[str, ...]
    created: tuple[GmailLabel, ...]
    existing: tuple[str, ...]


@dataclass(slots=True, frozen=True)
class LabelsPurgeOptions:
    """Options controlling ``gyb labels purge``."""

    pattern: str = ".*"
    dry_run: bool = False
    yes: bool = False


@dataclass(slots=True, frozen=True)
class LabelsPurgeReport:
    """Result of ``gyb labels purge``."""

    pattern: str
    matched: tuple[GmailLabel, ...]
    deleted: tuple[GmailLabel, ...]
    dry_run: bool = False
    aborted: bool = False


def _stdin_is_tty() -> bool:
    isatty_fn = getattr(sys.stdin, "isatty", None)
    return bool(isatty_fn()) if callable(isatty_fn) else False


def run_labels_list(
    opts: GlobalOptions,
    *,
    as_json: bool = False,
    gmail: GmailClient | None = None,
    output_fn: Callable[[str], None] = click.echo,
) -> LabelsListReport:
    """List sorted system labels followed by sorted user labels."""
    email = require_email(opts, command_name="labels list")
    client = (
        gmail
        if gmail is not None
        else build_gmail_client(opts, command_name="labels list", target_email=email)
    )

    all_labels = client.list_labels()
    system_labels = tuple(
        sorted(
            (lbl for lbl in all_labels if lbl.label_type == LabelType.SYSTEM), key=lambda x: x.name
        )
    )
    user_labels = tuple(
        sorted(
            (lbl for lbl in all_labels if lbl.label_type != LabelType.SYSTEM), key=lambda x: x.name
        )
    )

    if as_json:
        payload = [
            {"id": lbl.id, "name": lbl.name, "type": lbl.label_type.value}
            for lbl in (*system_labels, *user_labels)
        ]
        output_fn(json.dumps(payload, indent=2))
    else:
        for lbl in (*system_labels, *user_labels):
            output_fn(f"{lbl.name} ({lbl.id})")

    return LabelsListReport(system_labels=system_labels, user_labels=user_labels)


def run_labels_create(
    opts: GlobalOptions,
    labels: Sequence[str],
    *,
    gmail: GmailClient | None = None,
    output_fn: Callable[[str], None] = click.echo,
) -> LabelsCreateReport:
    """Idempotently create one or more user labels including nested parent hierarchies."""
    email = require_email(opts, command_name="labels create")
    cleaned = tuple(lbl.strip() for lbl in labels if lbl.strip())
    if not cleaned:
        raise ConfigError(
            "At least one label name must be provided (as positional argument or --label)."
        )

    client = (
        gmail
        if gmail is not None
        else build_gmail_client(opts, command_name="labels create", target_email=email)
    )

    hierarchy = expand_label_hierarchy(cleaned)
    existing_by_lower: dict[str, GmailLabel] = {
        lbl.name.lower(): lbl for lbl in client.list_labels()
    }

    created: list[GmailLabel] = []
    already_existing: list[str] = []

    for label_name in hierarchy:
        key = label_name.lower()
        if key in existing_by_lower:
            already_existing.append(label_name)
            continue

        try:
            new_label = client.create_label(label_name)
        except ApiError as exc:
            if exc.status_code == 409 or (
                exc.reason is not None and exc.reason.lower() in {"duplicate", "alreadyexists"}
            ):
                already_existing.append(label_name)
                continue
            raise

        existing_by_lower[key] = new_label
        created.append(new_label)
        if not opts.quiet:
            output_fn(f"Created label: {new_label.name} ({new_label.id})")

    return LabelsCreateReport(
        requested=cleaned,
        created=tuple(created),
        existing=tuple(already_existing),
    )


def run_labels_purge(
    opts: GlobalOptions,
    purge_opts: LabelsPurgeOptions,
    *,
    gmail: GmailClient | None = None,
    progress: ProgressReporter | None = None,
    is_tty: bool | None = None,
    confirm_fn: Callable[[str], bool] | None = None,
    output_fn: Callable[[str], None] = click.echo,
) -> LabelsPurgeReport:
    """Delete matching Gmail user labels (never deleting system labels)."""
    email = require_email(opts, command_name="labels purge")
    raw_pattern = purge_opts.pattern.strip()
    effective_pattern = ".*" if (not raw_pattern or raw_pattern == "-is:chat") else raw_pattern

    try:
        regex = re.compile(effective_pattern)
    except re.error as exc:
        raise ConfigError(f"Invalid regular expression {effective_pattern!r}: {exc}") from exc

    client = (
        gmail
        if gmail is not None
        else build_gmail_client(opts, command_name="labels purge", target_email=email)
    )
    prog = (
        progress if progress is not None else ProgressReporter(debug=opts.debug, quiet=opts.quiet)
    )

    all_labels = client.list_labels()
    matched = tuple(
        sorted(
            (
                lbl
                for lbl in all_labels
                if lbl.label_type == LabelType.USER and regex.search(lbl.name) is not None
            ),
            key=lambda x: x.name,
        )
    )

    if not matched:
        if not opts.quiet:
            output_fn(f"No user labels matched pattern {effective_pattern!r}.")
        return LabelsPurgeReport(
            pattern=effective_pattern,
            matched=(),
            deleted=(),
            dry_run=purge_opts.dry_run,
            aborted=False,
        )

    if purge_opts.dry_run:
        for lbl in matched:
            output_fn(f"[dry-run] Would delete label: {lbl.name} ({lbl.id})")
        return LabelsPurgeReport(
            pattern=effective_pattern,
            matched=matched,
            deleted=(),
            dry_run=True,
            aborted=False,
        )

    interactive = _stdin_is_tty() if is_tty is None else is_tty
    if not purge_opts.yes:
        if not interactive:
            raise ConfigError(
                f"Refusing destructive 'labels purge' of {len(matched)} label(s) in "
                "non-interactive mode without --yes (-y). Pass --dry-run to preview or --yes."
            )
        prompt_text = f"Delete {len(matched)} user label(s) from {email}?"
        confirmed = (
            confirm_fn(prompt_text)
            if confirm_fn is not None
            else click.confirm(prompt_text, default=False)
        )
        if not confirmed:
            if not opts.quiet:
                output_fn("Label purge cancelled.")
            return LabelsPurgeReport(
                pattern=effective_pattern,
                matched=matched,
                deleted=(),
                dry_run=False,
                aborted=True,
            )

    deleted: list[GmailLabel] = []
    for lbl in matched:
        prog.update(f"Deleting label {lbl.name}")
        client.delete_label(lbl.id)
        deleted.append(lbl)
    prog.finish()

    if not opts.quiet:
        output_fn(f"Deleted {len(deleted)} user label(s) from {email}.")

    return LabelsPurgeReport(
        pattern=effective_pattern,
        matched=matched,
        deleted=tuple(deleted),
        dry_run=False,
        aborted=False,
    )


__all__ = [
    "LabelsCreateReport",
    "LabelsListReport",
    "LabelsPurgeOptions",
    "LabelsPurgeReport",
    "run_labels_create",
    "run_labels_list",
    "run_labels_purge",
]
