#!/usr/bin/env python3
"""Refresh localized Gmail system labels and reserved label names via Gmail API + IMAP.

Minimal OAuth 2.0 scopes required:
  1. https://mail.google.com/
     Required by Gmail IMAP XOAUTH2 (``imap.gmail.com:993``) and also covers
     ``users.labels.create`` / ``users.labels.delete`` for reserved-label probing.
  2. https://www.googleapis.com/auth/gmail.settings.basic
     Required for ``users.settings.getLanguage`` and ``users.settings.updateLanguage``.

Only ``gmail.settings.basic`` is beyond GYB's standard test/DwD scopes.

Authentication modes:
  * Dedicated 3LO token JSON (recommended for GitHub Actions secrets):
      Pass ``--token-json <path>`` or set ``GYB_LABELLANG_TOKEN_JSON`` to the
      raw JSON contents of a token generated via ``--authorize``.
  * Keyless ADC / Workload Identity Federation (Domain-Wide Delegation):
      Pass ``--service-account`` (and optionally ``--service-account-email``).

Usage examples:
  # One-time interactive 3LO authorization for a dedicated test mailbox:
  uv run python scripts/refresh_labellang.py --authorize -e bot@example.com --token-out token.json

  # Run refresh using a 3LO token file or GYB_LABELLANG_TOKEN_JSON env var:
  uv run python scripts/refresh_labellang.py -e bot@example.com --token-json token.json

  # Run refresh using ADC / WIF service account DwD:
  uv run python scripts/refresh_labellang.py -e bot@example.com --service-account
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import imaplib
import json
import os
import re
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import google.auth.exceptions
import google_auth_httplib2
import googleapiclient.errors
from google.oauth2.credentials import Credentials

from gyb.api.rate_limit import extract_http_error_info
from gyb.api.transport import build_google_service, create_http
from gyb.auth.adc import get_adc_credentials
from gyb.auth.oauth import run_pkce_oauth_flow
from gyb.auth.scopes import SCOPE_GMAIL_FULL
from gyb.auth.store import DEFAULT_OAUTH_TOKEN_URI
from gyb.config.constants import SYSTEM_LABELS
from gyb.config.paths import resolve_config_dir

SCOPE_GMAIL_SETTINGS_BASIC = "https://www.googleapis.com/auth/gmail.settings.basic"
MINIMAL_REFRESH_SCOPES: tuple[str, ...] = (
    SCOPE_GMAIL_FULL,
    SCOPE_GMAIL_SETTINGS_BASIC,
)

IMAP_HOST = "imap.gmail.com"
IMAP_PORT = 993

# RFC 6154 IMAP special-use attributes mapped to canonical Gmail system label IDs.
IMAP_FLAG_TO_SYSTEM_LABEL: dict[str, str] = {
    "\\sent": "SENT",
    "\\drafts": "DRAFT",
    "\\trash": "TRASH",
    "\\junk": "SPAM",
    "\\flagged": "STARRED",
    "\\important": "IMPORTANT",
}

# Full list of Gmail BCP-47 display languages (all 73 legacy GYB languages + newer locales).
# Any code rejected with HTTP 400 by Gmail's updateLanguage endpoint is gracefully skipped.
GMAIL_DISPLAY_LANGUAGES: tuple[str, ...] = (
    "af",
    "az",
    "id",
    "ms",
    "ca",
    "cs",
    "cy",
    "da",
    "de",
    "et",
    "en-GB",
    "en",
    "es",
    "es-419",
    "eu",
    "fil",
    "fr",
    "fr-CA",
    "ga",
    "gl",
    "hr",
    "it",
    "zu",
    "is",
    "sw",
    "lv",
    "lt",
    "hu",
    "no",
    "nl",
    "pl",
    "pt-BR",
    "pt-PT",
    "ro",
    "sk",
    "sl",
    "fi",
    "sv",
    "vi",
    "tr",
    "el",
    "bg",
    "mn",
    "ru",
    "sr",
    "uk",
    "hy",
    "he",
    "ur",
    "ar",
    "fa",
    "ne",
    "mr",
    "hi",
    "bn",
    "gu",
    "ta",
    "te",
    "kn",
    "ml",
    "si",
    "th",
    "lo",
    "my",
    "ka",
    "am",
    "chr",
    "km",
    "zh-HK",
    "zh-CN",
    "zh-TW",
    "ja",
    "ko",
    # Newer Gmail display languages (skipped gracefully if unsupported)
    "be",
    "bs",
    "kk",
    "ky",
    "mk",
    "or",
    "pa",
    "sq",
    "uz",
)

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LABELLANG_PATH = REPO_ROOT / "src" / "gyb" / "storage" / "labellang.py"
DEFAULT_CONSTANTS_PATH = REPO_ROOT / "src" / "gyb" / "config" / "constants.py"

_IMAP_LIST_RE = re.compile(
    r'^\((?P<flags>[^)]*)\)\s+(?P<delim>"(?:\\.|[^"])*"|NIL)\s+(?P<name>.*)$'
)
_MOD_UTF7_RE = re.compile(r"&([^-]*)-")
_LANG_HEADER_RE = re.compile(r"^\s*#\s*(?P<lang>[A-Za-z0-9-]+)\b")
_RESERVED_BLOCK_RE = re.compile(
    r"(RESERVED_LABELS:\s*frozenset\[str\]\s*=\s*frozenset\(\s*\{)(?P<body>.*?)(\}\s*\))",
    re.DOTALL,
)


@dataclass(slots=True, frozen=True)
class ImapMailboxEntry:
    """Parsed entry from an IMAP ``LIST`` / ``XLIST`` response."""

    flags: frozenset[str]
    delimiter: str
    mailbox_name: str

    @property
    def leaf_name(self) -> str:
        if self.delimiter and self.delimiter in self.mailbox_name:
            return self.mailbox_name.rsplit(self.delimiter, 1)[-1]
        return self.mailbox_name


@dataclass(slots=True, frozen=True)
class RefreshResult:
    """Summary of newly discovered localized system labels and reserved labels."""

    languages_processed: int
    languages_skipped: tuple[str, ...]
    new_localized_labels: dict[str, list[tuple[str, str]]]
    new_reserved_labels: tuple[str, ...]
    labellang_changed: bool
    constants_changed: bool


def decode_imap_utf7(text: str) -> str:
    """Decode RFC 3501 Section 5.1.3 Modified UTF-7 mailbox names into Unicode."""
    if "&" not in text:
        return text

    def _replace(match: re.Match[str]) -> str:
        encoded = match.group(1)
        if not encoded:
            return "&"
        b64 = encoded.replace(",", "/")
        pad = (-len(b64)) % 4
        try:
            raw = base64.b64decode(b64 + ("=" * pad))
            return raw.decode("utf-16-be")
        except (ValueError, UnicodeDecodeError):
            return match.group(0)

    return _MOD_UTF7_RE.sub(_replace, text)


def _unescape_imap_quoted(raw: str) -> str:
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        inner = raw[1:-1]
        return inner.replace('\\"', '"').replace("\\\\", "\\")
    return raw


def parse_imap_list_item(
    item: bytes | tuple[bytes, bytes],
    *,
    utf8_enabled: bool = False,
) -> ImapMailboxEntry | None:
    """Parse one element from ``imaplib.IMAP4_SSL.list()`` into an ``ImapMailboxEntry``."""
    literal_name: str | None = None
    if isinstance(item, tuple):
        header_bytes, name_bytes = item
        header = header_bytes.decode("utf-8", errors="replace")
        literal_name = name_bytes.decode("utf-8", errors="replace")
    else:
        header = item.decode("utf-8", errors="replace")

    match = _IMAP_LIST_RE.match(header.strip())
    if match is None:
        return None

    flags = frozenset(tok.lower() for tok in match.group("flags").split() if tok.strip())
    delim_raw = match.group("delim")
    delimiter = "" if delim_raw == "NIL" else _unescape_imap_quoted(delim_raw)

    if literal_name is not None:
        mailbox_name = literal_name
    else:
        raw_name = _unescape_imap_quoted(match.group("name").strip())
        mailbox_name = raw_name if utf8_enabled else decode_imap_utf7(raw_name)

    return ImapMailboxEntry(flags=flags, delimiter=delimiter, mailbox_name=mailbox_name)


def extract_labels_from_imap_entries(
    entries: Sequence[ImapMailboxEntry],
) -> tuple[dict[str, str], set[str]]:
    """Extract ``{UPPER_LOCALIZED: CANONICAL_SYSTEM_ID}`` and reserved-label candidates."""
    localized: dict[str, str] = {}
    reserved_candidates: set[str] = set()

    for entry in entries:
        leaf = entry.leaf_name.strip()
        if not leaf:
            continue

        # Record localized '[Gmail]' root container (e.g., '[Google Mail]') or '\All' leaf
        if "\\all" in entry.flags:
            reserved_candidates.add(leaf)
            if entry.delimiter and entry.delimiter in entry.mailbox_name:
                root = entry.mailbox_name.split(entry.delimiter, 1)[0].strip()
                if root:
                    reserved_candidates.add(root)
            continue

        for flag, canonical in IMAP_FLAG_TO_SYSTEM_LABEL.items():
            if flag in entry.flags:
                upper_leaf = leaf.upper()
                if upper_leaf not in SYSTEM_LABELS:
                    localized[upper_leaf] = canonical
                break

    return localized, reserved_candidates


def fetch_imap_entries(email: str, access_token: str) -> list[ImapMailboxEntry]:
    """Connect to Gmail IMAP via XOAUTH2 and return parsed ``LIST "" "*"`` entries."""
    auth_bytes = f"user={email}\x01auth=Bearer {access_token}\x01\x01".encode()
    imap = imaplib.IMAP4_SSL(IMAP_HOST, IMAP_PORT, timeout=30)
    try:
        imap.authenticate("XOAUTH2", lambda _challenge: auth_bytes)
        utf8_enabled = False
        try:
            typ, _ = imap.enable("UTF8=ACCEPT")
            utf8_enabled = typ == "OK"
        except imaplib.IMAP4.error:
            utf8_enabled = False

        status, raw_items = imap.list('""', '"*"')
        if status != "OK" or not raw_items:
            return []

        parsed: list[ImapMailboxEntry] = []
        for item in raw_items:
            if isinstance(item, bytes):
                entry = parse_imap_list_item(item, utf8_enabled=utf8_enabled)
            elif isinstance(item, tuple) and len(item) == 2:
                entry = parse_imap_list_item((item[0], item[1]), utf8_enabled=utf8_enabled)
            else:
                entry = None
            if entry is not None:
                parsed.append(entry)
        return parsed
    finally:
        with contextlib.suppress(Exception):
            imap.logout()


def probe_reserved_label(
    gmail_service: Any,
    candidate: str,
    *,
    existing_user_labels: frozenset[str] = frozenset(),
) -> bool:
    """Probe Gmail ``users.labels.create`` to check whether ``candidate`` is reserved.

    If Gmail allows creating the label, it is immediately deleted to keep the
    test mailbox clean.
    """
    if candidate.casefold() in existing_user_labels:
        return False
    try:
        created = cast(
            dict[str, Any],
            gmail_service.users().labels().create(userId="me", body={"name": candidate}).execute(),
        )
    except googleapiclient.errors.HttpError as exc:
        info = extract_http_error_info(exc)
        # 400 (Invalid label name) or 409 (conflicts with hidden/system label when not a user label)
        return info.status_code in {400, 409}

    label_id = created.get("id")
    if isinstance(label_id, str) and label_id:
        with contextlib.suppress(Exception):
            gmail_service.users().labels().delete(userId="me", id=label_id).execute()
    return False


def _parse_iso_expiry(raw: object) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is not None:
        return dt.astimezone(UTC).replace(tzinfo=None)
    return dt


def load_token_json_credentials(raw_json: str) -> Credentials:
    """Load ``google.oauth2.credentials.Credentials`` from a GYB token JSON string."""
    data_raw = json.loads(raw_json)
    if not isinstance(data_raw, dict):
        raise ValueError("Token JSON must be a JSON object.")
    data = cast(dict[str, Any], data_raw)
    scopes_raw = data.get("scopes")
    scopes = (
        [str(s) for s in cast(list[object], scopes_raw)]
        if isinstance(scopes_raw, list)
        else list(MINIMAL_REFRESH_SCOPES)
    )
    ctor: Any = Credentials
    return cast(
        Credentials,
        ctor(
            token=data.get("token"),
            refresh_token=data.get("refresh_token"),
            token_uri=data.get("token_uri") or DEFAULT_OAUTH_TOKEN_URI,
            client_id=data.get("client_id"),
            client_secret=data.get("client_secret"),
            scopes=scopes,
            expiry=_parse_iso_expiry(data.get("expiry")),
        ),
    )


def merge_labellang_source(
    source_text: str,
    additions_by_lang: Mapping[str, Sequence[tuple[str, str]]],
) -> tuple[str, dict[str, list[tuple[str, str]]]]:
    """Additively insert newly discovered labels into ``labellang.py`` source text.

    Existing keys are never removed or modified so historical Takeout exports
    continue to restore reliably.
    """
    existing_keys: set[str] = set()
    for m in re.finditer(r'^\s*"((?:\\.|[^"])*)"\s*:\s*"([A-Z_]+)"', source_text, re.MULTILINE):
        try:
            existing_keys.add(json.loads(f'"{m.group(1)}"'))
        except json.JSONDecodeError:
            existing_keys.add(m.group(1))

    filtered: dict[str, list[tuple[str, str]]] = {}
    for lang, pairs in additions_by_lang.items():
        new_for_lang: list[tuple[str, str]] = []
        for localized_key, canonical in sorted(pairs):
            if canonical not in SYSTEM_LABELS:
                continue
            if localized_key in SYSTEM_LABELS or localized_key in existing_keys:
                continue
            existing_keys.add(localized_key)
            new_for_lang.append((localized_key, canonical))
        if new_for_lang:
            filtered[lang] = new_for_lang

    if not filtered:
        return source_text, {}

    lines = source_text.splitlines(keepends=True)
    # Locate each '# <lang>' section header line index
    lang_line_index: dict[str, int] = {}
    for idx, line in enumerate(lines):
        header_match = _LANG_HEADER_RE.match(line)
        if header_match is not None:
            lang_line_index.setdefault(header_match.group("lang"), idx)

    # Find closing brace of MappingProxyType({ ... })
    closing_idx: int | None = None
    for idx, line in enumerate(lines):
        if line.strip() == "}":
            closing_idx = idx
            break
    if closing_idx is None:
        raise ValueError("Could not locate closing '}' of LOCALIZED_SYSTEM_LABELS.")

    # Insert from bottom to top so line indices remain stable
    inserts: list[tuple[int, list[str]]] = []
    unmatched_langs: list[tuple[str, list[tuple[str, str]]]] = []
    for lang, pairs in filtered.items():
        entry_lines = [
            f"        {json.dumps(k, ensure_ascii=False)}: {json.dumps(v)},\n" for k, v in pairs
        ]
        if lang in lang_line_index:
            # Insert at end of that language's block (right before next '# ' or '}')
            insert_at = lang_line_index[lang] + 1
            while insert_at < closing_idx:
                stripped = lines[insert_at].strip()
                if stripped.startswith("#"):
                    break
                insert_at += 1
            inserts.append((insert_at, entry_lines))
        else:
            unmatched_langs.append((lang, pairs))

    for insert_at, entry_lines in sorted(inserts, key=lambda x: x[0], reverse=True):
        lines[insert_at:insert_at] = entry_lines
        closing_idx += len(entry_lines)

    if unmatched_langs:
        extra_lines: list[str] = []
        for lang, pairs in sorted(unmatched_langs):
            extra_lines.append(f"        # {lang}\n")
            for k, v in pairs:
                extra_lines.append(
                    f"        {json.dumps(k, ensure_ascii=False)}: {json.dumps(v)},\n"
                )
        lines[closing_idx:closing_idx] = extra_lines

    return "".join(lines), filtered


def _extract_reserved_labels_from_source(source_text: str) -> set[str]:
    match = _RESERVED_BLOCK_RE.search(source_text)
    if match is None:
        return set()
    body = match.group("body")
    result: set[str] = set()
    for m in re.finditer(r'"((?:\\.|[^"])*)"', body):
        try:
            result.add(json.loads(f'"{m.group(1)}"').casefold())
        except json.JSONDecodeError:
            result.add(m.group(1).casefold())
    return result


def merge_reserved_labels_source(
    source_text: str,
    new_reserved: Sequence[str],
) -> tuple[str, tuple[str, ...]]:
    """Additively insert confirmed reserved label names into ``constants.py``."""
    match = _RESERVED_BLOCK_RE.search(source_text)
    if match is None:
        raise ValueError("Could not locate RESERVED_LABELS block in constants.py.")

    body = match.group("body")
    existing_set = _extract_reserved_labels_from_source(source_text)
    to_add: list[str] = []
    for candidate in sorted({c.strip().casefold() for c in new_reserved if c.strip()}):
        if candidate not in existing_set:
            existing_set.add(candidate)
            to_add.append(candidate)

    if not to_add:
        return source_text, ()

    new_lines = "".join(f"        {json.dumps(name, ensure_ascii=False)},\n" for name in to_add)
    updated_body = body.rstrip() + "\n" + new_lines + "    "
    updated = source_text[: match.start("body")] + updated_body + source_text[match.end("body") :]
    return updated, tuple(to_add)


def run_refresh(
    *,
    email: str,
    credentials: Any,
    languages: Sequence[str] = GMAIL_DISPLAY_LANGUAGES,
    labellang_path: Path = DEFAULT_LABELLANG_PATH,
    constants_path: Path = DEFAULT_CONSTANTS_PATH,
    probe_reserved: bool = True,
    dry_run: bool = False,
    propagation_delay: float = 1.5,
    max_imap_polls: int = 3,
    gmail_service: Any | None = None,
    imap_fetcher: Callable[[str, str], list[ImapMailboxEntry]] = fetch_imap_entries,
    sleeper: Callable[[float], None] = time.sleep,
    output_fn: Callable[[str], None] = print,
) -> RefreshResult:
    """Iterate Gmail display languages, inspect IMAP folders, and update GYB label maps."""
    http = create_http()
    auth_req = google_auth_httplib2.Request(http)
    creds_any: Any = credentials
    # Always refresh at startup when a refresh_token is available so stored 3LO
    # secrets without an explicit 'expiry' field start with a fresh 1-hour token.
    if getattr(creds_any, "refresh_token", None) or (
        not getattr(creds_any, "valid", False) or not getattr(creds_any, "token", None)
    ):
        creds_any.refresh(auth_req)

    svc = (
        gmail_service
        if gmail_service is not None
        else build_google_service(
            "gmail",
            "v1",
            http=google_auth_httplib2.AuthorizedHttp(credentials, http=http),
        )
    )

    lang_api = svc.users().settings()
    orig_resp = cast(dict[str, Any], lang_api.getLanguage(userId="me").execute())
    original_language = str(orig_resp.get("displayLanguage") or "en")
    output_fn(f"Original displayLanguage for {email}: {original_language}")

    existing_user_labels_set: set[str] = set()
    if probe_reserved:
        with contextlib.suppress(Exception):
            lbl_resp = cast(dict[str, Any], svc.users().labels().list(userId="me").execute())
            raw_lbls = lbl_resp.get("labels")
            if isinstance(raw_lbls, list):
                for raw_lbl in cast(list[object], raw_lbls):
                    if isinstance(raw_lbl, dict):
                        lbl_dict = cast(dict[str, Any], raw_lbl)
                        if str(lbl_dict.get("type", "")).lower() == "user":
                            lbl_name = str(lbl_dict.get("name", "")).strip()
                            if lbl_name:
                                existing_user_labels_set.add(lbl_name.casefold())
    existing_user_labels = frozenset(existing_user_labels_set)

    discovered_by_lang: dict[str, list[tuple[str, str]]] = {}
    confirmed_reserved: set[str] = set()
    constants_orig = constants_path.read_text(encoding="utf-8")
    probed_candidates: set[str] = _extract_reserved_labels_from_source(constants_orig) | {
        k.casefold() for k in SYSTEM_LABELS
    }
    skipped_langs: list[str] = []
    processed = 0
    prev_snapshot: frozenset[str] = frozenset()

    try:
        for lang in languages:
            try:
                lang_api.updateLanguage(
                    userId="me",
                    body={"displayLanguage": lang},
                ).execute()
            except googleapiclient.errors.HttpError as exc:
                info = extract_http_error_info(exc)
                if info.status_code == 400:
                    skipped_langs.append(lang)
                    output_fn(f"  [skip] {lang}: unsupported by Gmail ({info.message})")
                    continue
                raise

            if not getattr(creds_any, "valid", False) or not getattr(creds_any, "token", None):
                creds_any.refresh(auth_req)

            entries: list[ImapMailboxEntry] = []
            for attempt in range(max(1, max_imap_polls)):
                if propagation_delay > 0:
                    sleeper(propagation_delay)
                for net_try in range(3):
                    token = str(creds_any.token or "")
                    try:
                        entries = imap_fetcher(email, token)
                        break
                    except imaplib.IMAP4.error as exc:
                        if "AUTHENTICATIONFAILED" in str(exc).upper() and net_try < 2:
                            creds_any.refresh(auth_req)
                            continue
                        if net_try < 2:
                            sleeper(2.0 * (2**net_try))
                            continue
                        raise
                    except (TimeoutError, OSError):
                        if net_try < 2:
                            sleeper(2.0 * (2**net_try))
                            continue
                        raise
                snapshot = frozenset(e.mailbox_name for e in entries)
                if snapshot != prev_snapshot or attempt == max_imap_polls - 1:
                    prev_snapshot = snapshot
                    break

            loc_map, res_candidates = extract_labels_from_imap_entries(entries)
            if loc_map:
                discovered_by_lang[lang] = sorted(loc_map.items())
            processed += 1
            output_fn(
                f"  [{processed}/{len(languages)}] {lang}: "
                f"{len(loc_map)} system label(s), {len(res_candidates)} reserved candidate(s)"
            )

            if probe_reserved:
                for cand in sorted(res_candidates):
                    key = cand.casefold()
                    if key in probed_candidates:
                        continue
                    probed_candidates.add(key)
                    if probe_reserved_label(svc, cand, existing_user_labels=existing_user_labels):
                        confirmed_reserved.add(key)
                        output_fn(f"    -> confirmed reserved label: {cand!r}")
    finally:
        try:
            lang_api.updateLanguage(
                userId="me",
                body={"displayLanguage": original_language},
            ).execute()
            output_fn(f"Restored displayLanguage to {original_language}.")
        except Exception as exc:
            output_fn(f"WARNING: Failed to restore displayLanguage to {original_language}: {exc}")

    labellang_orig = labellang_path.read_text(encoding="utf-8")
    labellang_new, added_localized = merge_labellang_source(labellang_orig, discovered_by_lang)
    labellang_changed = labellang_new != labellang_orig

    constants_orig = constants_path.read_text(encoding="utf-8")
    constants_new, added_reserved = merge_reserved_labels_source(
        constants_orig, sorted(confirmed_reserved)
    )
    constants_changed = constants_new != constants_orig

    if not dry_run:
        if labellang_changed:
            labellang_path.write_text(labellang_new, encoding="utf-8")
        if constants_changed:
            constants_path.write_text(constants_new, encoding="utf-8")

    total_new_loc = sum(len(v) for v in added_localized.values())
    mode_tag = " (dry-run)" if dry_run else ""
    output_fn(
        f"Refresh complete{mode_tag}: {total_new_loc} new localized label(s), "
        f"{len(added_reserved)} new reserved label(s)."
    )

    return RefreshResult(
        languages_processed=processed,
        languages_skipped=tuple(skipped_langs),
        new_localized_labels=added_localized,
        new_reserved_labels=added_reserved,
        labellang_changed=labellang_changed,
        constants_changed=constants_changed,
    )


def _authorize_dedicated_token(
    email: str,
    *,
    config_dir: Path,
    token_out: Path,
    headless: bool,
) -> None:
    """Run S256 PKCE OAuth requesting ONLY the 2 minimal scopes and write token JSON."""
    creds = run_pkce_oauth_flow(
        email,
        MINIMAL_REFRESH_SCOPES,
        config_dir=config_dir,
        headless=headless,
        save=False,
        verify_email=True,
    )
    creds_any: Any = creds
    payload: dict[str, Any] = {
        "token": creds_any.token,
        "refresh_token": creds_any.refresh_token,
        "token_uri": creds_any.token_uri or DEFAULT_OAUTH_TOKEN_URI,
        "client_id": creds_any.client_id,
        "client_secret": creds_any.client_secret,
        "scopes": list(creds_any.scopes or MINIMAL_REFRESH_SCOPES),
    }
    token_out.parent.mkdir(parents=True, exist_ok=True)
    token_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    if os.name != "nt":
        os.chmod(token_out, 0o600)
    print(f"\nSaved minimal-scope token JSON to {token_out}")
    print("Store its contents in GitHub Secret: GYB_LABELLANG_TOKEN_JSON")


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Refresh src/gyb/storage/labellang.py and RESERVED_LABELS in "
            "src/gyb/config/constants.py via Gmail API + IMAP XOAUTH2."
        )
    )
    parser.add_argument(
        "-e",
        "--email",
        default=os.environ.get("GYB_LABELLANG_EMAIL", ""),
        help="Dedicated test Gmail/Workspace mailbox email (or env GYB_LABELLANG_EMAIL).",
    )
    parser.add_argument(
        "--authorize",
        action="store_true",
        help="Run interactive PKCE OAuth for the minimal 2 scopes and save token JSON.",
    )
    parser.add_argument(
        "--token-out",
        type=Path,
        default=Path("labellang-token.json"),
        help="Output path for --authorize token JSON (default: ./labellang-token.json).",
    )
    parser.add_argument(
        "--token-json",
        type=Path,
        default=None,
        help="Path to 3LO token JSON (alternative: env GYB_LABELLANG_TOKEN_JSON).",
    )
    parser.add_argument(
        "-s",
        "--service-account",
        action="store_true",
        help="Authenticate via keyless ADC / WIF Domain-Wide Delegation instead of 3LO token.",
    )
    parser.add_argument(
        "--service-account-email",
        default=os.environ.get("GYB_SERVICE_ACCOUNT_EMAIL") or None,
        help="Explicit service account email for ADC IAM signJwt impersonation.",
    )
    parser.add_argument(
        "--config-dir",
        type=Path,
        default=None,
        help="GYB config directory containing client_secrets.json / config.toml.",
    )
    parser.add_argument(
        "--headless",
        action="store_true",
        help="Use paste-back OAuth prompt during --authorize.",
    )
    parser.add_argument(
        "--languages",
        default=None,
        help="Comma-separated subset of BCP-47 language codes to scan (default: all).",
    )
    parser.add_argument(
        "--skip-reserved-probe",
        action="store_true",
        help="Do not probe users.labels.create for reserved label candidates.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Report discoveries without modifying labellang.py or constants.py.",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=1.5,
        help="Seconds to wait after updateLanguage before querying IMAP (default: 1.5).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    email = str(args.email or "").strip()
    if not email:
        parser.error("Missing --email (or GYB_LABELLANG_EMAIL environment variable).")

    config_dir = resolve_config_dir(args.config_dir)

    if args.authorize:
        _authorize_dedicated_token(
            email,
            config_dir=config_dir,
            token_out=args.token_out.expanduser(),
            headless=bool(args.headless),
        )
        return 0

    creds: Any
    env_token_json = os.environ.get("GYB_LABELLANG_TOKEN_JSON", "").strip()
    if args.service_account:
        creds = get_adc_credentials(
            email,
            MINIMAL_REFRESH_SCOPES,
            config_dir=config_dir,
            service_account_email=args.service_account_email,
        )
    elif args.token_json is not None:
        creds = load_token_json_credentials(
            args.token_json.expanduser().read_text(encoding="utf-8")
        )
    elif env_token_json:
        creds = load_token_json_credentials(env_token_json)
    else:
        parser.error(
            "Provide --token-json, GYB_LABELLANG_TOKEN_JSON, --service-account, or --authorize."
        )

    languages = (
        tuple(tok.strip() for tok in args.languages.split(",") if tok.strip())
        if args.languages
        else GMAIL_DISPLAY_LANGUAGES
    )

    try:
        run_refresh(
            email=email,
            credentials=creds,
            languages=languages,
            probe_reserved=not bool(args.skip_reserved_probe),
            dry_run=bool(args.dry_run),
            propagation_delay=float(args.delay),
        )
    except google.auth.exceptions.GoogleAuthError as exc:
        print(f"ERROR: Authentication failed: {exc}", file=sys.stderr)
        return 5
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
