"""Least-privilege OAuth 2.0 scope definitions, presets, and superset satisfaction checks."""

from __future__ import annotations

from collections.abc import Collection

from gyb.exceptions import ConfigError

SCOPE_EMAIL = "https://www.googleapis.com/auth/userinfo.email"
SCOPE_GMAIL_READONLY = "https://www.googleapis.com/auth/gmail.readonly"
SCOPE_GMAIL_INSERT = "https://www.googleapis.com/auth/gmail.insert"
SCOPE_GMAIL_LABELS = "https://www.googleapis.com/auth/gmail.labels"
SCOPE_GMAIL_MODIFY = "https://www.googleapis.com/auth/gmail.modify"
SCOPE_GMAIL_FULL = "https://mail.google.com/"
SCOPE_GROUPS_MIGRATION = "https://www.googleapis.com/auth/apps.groups.migration"
SCOPE_DRIVE_APPDATA = "https://www.googleapis.com/auth/drive.appdata"
SCOPE_CLOUD_PLATFORM = "https://www.googleapis.com/auth/cloud-platform"
SCOPE_IAM = "https://www.googleapis.com/auth/iam"

DWD_CHECK_SCOPES: dict[str, str] = {
    "email": SCOPE_EMAIL,
    "drive": SCOPE_DRIVE_APPDATA,
    "gmail": SCOPE_GMAIL_FULL,
    "groupsmigration": SCOPE_GROUPS_MIGRATION,
}

DWD_READONLY_CHECK_SCOPES: dict[str, str] = {
    "email": SCOPE_EMAIL,
    "drive": SCOPE_DRIVE_APPDATA,
    "gmail": SCOPE_GMAIL_READONLY,
}

READONLY_GMAIL_COMMANDS: frozenset[str] = frozenset(
    {
        "backup",
        "estimate",
        "count",
        "labels list",
        "print-labels",
    }
)

_SCOPE_ALIASES: dict[str, str] = {
    "email": SCOPE_EMAIL,
    "https://mail.google.com": SCOPE_GMAIL_FULL,
}

# Superset scope implication map: holding a broader Gmail scope satisfies narrower ones
# so existing tokens never trigger unnecessary re-authentication.
SCOPE_IMPLIES: dict[str, frozenset[str]] = {
    SCOPE_GMAIL_FULL: frozenset(
        {
            SCOPE_GMAIL_FULL,
            SCOPE_GMAIL_MODIFY,
            SCOPE_GMAIL_READONLY,
            SCOPE_GMAIL_INSERT,
            SCOPE_GMAIL_LABELS,
        }
    ),
    SCOPE_GMAIL_MODIFY: frozenset(
        {
            SCOPE_GMAIL_MODIFY,
            SCOPE_GMAIL_READONLY,
            SCOPE_GMAIL_INSERT,
            SCOPE_GMAIL_LABELS,
        }
    ),
}

COMMAND_SCOPES: dict[str, tuple[str, ...]] = {
    "backup": (SCOPE_GMAIL_READONLY,),
    "estimate": (SCOPE_GMAIL_READONLY,),
    "count": (SCOPE_GMAIL_READONLY,),
    "labels list": (SCOPE_GMAIL_READONLY,),
    "print-labels": (SCOPE_GMAIL_READONLY,),
    "restore": (SCOPE_GMAIL_INSERT, SCOPE_GMAIL_LABELS),
    "restore-mbox": (SCOPE_GMAIL_INSERT, SCOPE_GMAIL_LABELS),
    "labels create": (SCOPE_GMAIL_INSERT, SCOPE_GMAIL_LABELS),
    "create-label": (SCOPE_GMAIL_INSERT, SCOPE_GMAIL_LABELS),
    "labels purge": (SCOPE_GMAIL_LABELS,),
    "purge-labels": (SCOPE_GMAIL_LABELS,),
    "purge": (SCOPE_GMAIL_FULL,),
    "restore-group": (SCOPE_GROUPS_MIGRATION,),
    "quota": (SCOPE_DRIVE_APPDATA,),
}

SCOPE_PRESETS: dict[str, tuple[str, ...]] = {
    "backup": (SCOPE_GMAIL_READONLY,),
    "restore": (SCOPE_GMAIL_INSERT, SCOPE_GMAIL_LABELS),
    "modify": (SCOPE_GMAIL_MODIFY,),
    "full": (SCOPE_GMAIL_FULL,),
}


def normalize_scope(scope: str) -> str:
    """Canonicalize a scope string (e.g., ``'email'`` -> ``userinfo.email``)."""
    stripped = scope.strip()
    return _SCOPE_ALIASES.get(stripped, stripped)


def expand_granted_scopes(granted: Collection[str]) -> frozenset[str]:
    """Return all scopes directly granted plus any narrower scopes they imply."""
    expanded: set[str] = set()
    for raw in granted:
        canonical = normalize_scope(raw)
        if not canonical:
            continue
        expanded.add(canonical)
        implied = SCOPE_IMPLIES.get(canonical)
        if implied is not None:
            expanded.update(implied)
    return frozenset(expanded)


SCOPE_DESCRIPTIONS: dict[str, str] = {
    SCOPE_EMAIL: "View your email address",
    SCOPE_GMAIL_READONLY: "View your email messages and settings (gmail.readonly)",
    SCOPE_GMAIL_INSERT: "Insert messages into Gmail (gmail.insert)",
    SCOPE_GMAIL_LABELS: "Manage Gmail labels (gmail.labels)",
    SCOPE_GMAIL_MODIFY: "Read, compose, and modify Gmail messages and labels (gmail.modify)",
    SCOPE_GMAIL_FULL: "Full Gmail access (mail.google.com)",
    SCOPE_GROUPS_MIGRATION: "Insert messages into Google Groups (apps.groups.migration)",
    SCOPE_DRIVE_APPDATA: "View Google Drive app data for storage quota (drive.appdata)",
    SCOPE_CLOUD_PLATFORM: "Manage Google Cloud projects (cloud-platform)",
}


def missing_scopes(granted: Collection[str], required: Collection[str]) -> tuple[str, ...]:
    """Return canonical required scopes not satisfied by ``granted`` (excluding ``openid``)."""
    expanded = expand_granted_scopes(granted)
    missing: list[str] = []
    for raw in required:
        canonical = normalize_scope(raw)
        if not canonical or canonical == "openid":
            continue
        if canonical not in expanded and canonical not in missing:
            missing.append(canonical)
    return tuple(missing)


def describe_scope(scope: str) -> str:
    """Return a human-friendly description for a Google OAuth scope."""
    canonical = normalize_scope(scope)
    desc = SCOPE_DESCRIPTIONS.get(canonical)
    return f"{desc} [{canonical}]" if desc else canonical


def scopes_satisfied(granted: Collection[str], required: Collection[str]) -> bool:
    """Return True when ``granted`` scopes satisfy every scope in ``required``."""
    expanded = expand_granted_scopes(granted)
    return all(normalize_scope(req) in expanded for req in required if req.strip())


_GMAIL_SCOPES: frozenset[str] = frozenset(
    {
        SCOPE_GMAIL_FULL,
        SCOPE_GMAIL_MODIFY,
        SCOPE_GMAIL_READONLY,
        SCOPE_GMAIL_INSERT,
        SCOPE_GMAIL_LABELS,
    }
)


def canonicalize_adc_scopes(
    scopes: Collection[str],
    *,
    readonly: bool = False,
) -> tuple[str, ...]:
    """Canonicalize scopes for Google Workspace Service Account / ADC DwD.

    By default, Google Workspace Admin Console Domain-Wide Delegation checks exact
    scope strings against the Admin Console allowlist (where ``gyb check-service-account``
    authorizes ``https://mail.google.com/``). Mapping all Gmail scopes to
    ``SCOPE_GMAIL_FULL`` matches GYB 1.97/1.98 behavior and prevents
    ``unauthorized_client`` errors.

    When ``readonly=True`` (opt-in ``--readonly-scope`` / ``[auth].adc_readonly = true``),
    ``SCOPE_GMAIL_READONLY`` is preserved as-is and any write/full Gmail scope raises
    ``ConfigError``.
    """
    ordered: list[str] = []
    for raw in scopes:
        canonical = normalize_scope(raw)
        if not canonical:
            continue
        if canonical in _GMAIL_SCOPES:
            if readonly:
                if canonical != SCOPE_GMAIL_READONLY:
                    raise ConfigError(
                        f"Scope '{canonical}' requires write access and is disallowed "
                        "under --readonly-scope / [auth].adc_readonly."
                    )
                mapped = SCOPE_GMAIL_READONLY
            else:
                mapped = SCOPE_GMAIL_FULL
        else:
            mapped = canonical
        if mapped not in ordered:
            ordered.append(mapped)
    return tuple(ordered)


def scopes_for_command(command: str, *, include_email: bool = False) -> tuple[str, ...]:
    """Return the least-privilege scopes required for a GYB CLI command."""
    key = command.strip().lower()
    if key not in COMMAND_SCOPES:
        raise ValueError(f"Unknown command for scope resolution: {command!r}")
    base = COMMAND_SCOPES[key]
    if include_email and SCOPE_EMAIL not in base:
        return (SCOPE_EMAIL, *base)
    return base


def scopes_for_preset(
    preset: str,
    *,
    include_groups: bool = False,
    include_quota: bool = False,
    include_email: bool = True,
) -> tuple[str, ...]:
    """Build a deduplicated scope tuple for ``gyb auth login --scopes <preset>``."""
    key = preset.strip().lower()
    if key not in SCOPE_PRESETS:
        valid = ", ".join(sorted(SCOPE_PRESETS))
        raise ValueError(f"Unknown scope preset {preset!r}. Expected one of: {valid}")
    ordered: list[str] = []
    if include_email:
        ordered.append(SCOPE_EMAIL)
    for scope in SCOPE_PRESETS[key]:
        if scope not in ordered:
            ordered.append(scope)
    if include_groups and SCOPE_GROUPS_MIGRATION not in ordered:
        ordered.append(SCOPE_GROUPS_MIGRATION)
    if include_quota and SCOPE_DRIVE_APPDATA not in ordered:
        ordered.append(SCOPE_DRIVE_APPDATA)
    return tuple(ordered)


__all__ = [
    "COMMAND_SCOPES",
    "DWD_CHECK_SCOPES",
    "DWD_READONLY_CHECK_SCOPES",
    "READONLY_GMAIL_COMMANDS",
    "SCOPE_CLOUD_PLATFORM",
    "SCOPE_DESCRIPTIONS",
    "SCOPE_DRIVE_APPDATA",
    "SCOPE_EMAIL",
    "SCOPE_GMAIL_FULL",
    "SCOPE_GMAIL_INSERT",
    "SCOPE_GMAIL_LABELS",
    "SCOPE_GMAIL_MODIFY",
    "SCOPE_GMAIL_READONLY",
    "SCOPE_GROUPS_MIGRATION",
    "SCOPE_IAM",
    "SCOPE_IMPLIES",
    "SCOPE_PRESETS",
    "canonicalize_adc_scopes",
    "describe_scope",
    "expand_granted_scopes",
    "missing_scopes",
    "normalize_scope",
    "scopes_for_command",
    "scopes_for_preset",
    "scopes_satisfied",
]
