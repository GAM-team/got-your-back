"""RFC 5322 / RFC 2047 MIME header hygiene (``--cleanup``) preserving 8-bit MIME bytes."""

from __future__ import annotations

import email
import email.generator
import email.policy
import email.utils
import io
import re

DEFAULT_CLEANUP_FROM = "gyb-restore@gyb-restore.local"
DEFAULT_CLEANUP_DATE = "Thu, 01 Jan 1970 00:00:00 +0000"
_TZ_COMMENT_RE = re.compile(r"(\s\(\w{1,6}\))$")


def _extract_fallback_addr(fallback_from: str) -> str:
    _, parsed_addr = email.utils.parseaddr(fallback_from)
    if parsed_addr and parsed_addr.count("@") == 1:
        return parsed_addr
    return DEFAULT_CLEANUP_FROM


def sanitize_from_header(
    old_from: str | None,
    *,
    cleanup_from: str = DEFAULT_CLEANUP_FROM,
) -> str:
    """Validate and repair an RFC 5322 ``From`` header while preserving display names.

    If ``old_from`` is missing or lacks a single-``@`` email address, preserves any
    real display name (e.g., ``Joe Schmo`` -> ``Joe Schmo <gyb-restore@gyb-restore.local>``)
    or falls back to ``cleanup_from``.
    """
    if not old_from or not old_from.strip():
        return cleanup_from

    stripped = old_from.strip()
    name, addr = email.utils.parseaddr(old_from)

    if addr and addr.count("@") == 1:
        return email.utils.formataddr((name, addr))

    fallback_addr = _extract_fallback_addr(cleanup_from)
    if name:
        return email.utils.formataddr((name, fallback_addr))

    # email.utils.parseaddr("Joe Schmo") returns ("", "Joe") because unbracketed
    # words look like a malformed addr-spec. Preserve the display name when there
    # are no angle brackets or '@' characters.
    if "<" not in stripped and ">" not in stripped and "@" not in stripped:
        return email.utils.formataddr((stripped, fallback_addr))

    return cleanup_from


def clean_message_headers(
    raw_bytes: bytes,
    *,
    cleanup_from: str = DEFAULT_CLEANUP_FROM,
    cleanup_date: str | None = None,
) -> bytes:
    """Ensure ``Message-ID``, ``Date``, and ``From`` headers are valid RFC 5322 headers.

    Uses ``email.policy.compat32`` throughout parsing and ``BytesGenerator``
    serialization so raw 8-bit / ISO-8859-1 bodies and headers never raise
    ``UnicodeEncodeError``.
    """
    omsg = email.message_from_bytes(raw_bytes, policy=email.policy.compat32)
    orig_id = omsg["message-id"]
    orig_date = omsg["date"]
    orig_from = omsg["from"]

    changes: list[str] = []

    # 1. Message-ID
    _, orig_id_addr = email.utils.parseaddr(orig_id or "")
    if not orig_id_addr:
        new_id = email.utils.make_msgid(domain="gyb-restore.local")
        if orig_id is not None:
            omsg.replace_header("Message-ID", new_id)
            omsg.add_header("X-GYB-Orig-Msg-Id", orig_id)
            changes.append("replaced msgid")
        else:
            omsg.add_header("Message-ID", new_id)
            changes.append("added msgid")

    # 2. Date
    fallback_date = cleanup_date or DEFAULT_CLEANUP_DATE
    new_date: str
    new_date_gmt: str | None = None
    if not orig_date:
        new_date = fallback_date
        date_needs_change = True
    else:
        try:
            parsed_dt = email.utils.parsedate_to_datetime(orig_date)
            new_date = email.utils.format_datetime(parsed_dt)
            tz_match = _TZ_COMMENT_RE.search(orig_date.strip())
            if tz_match:
                new_date += tz_match.group(1)
            try:
                gmt_formatted = email.utils.format_datetime(parsed_dt, usegmt=True)
                if tz_match:
                    gmt_formatted += tz_match.group(1)
                new_date_gmt = gmt_formatted
            except (TypeError, ValueError):
                new_date_gmt = None
            date_needs_change = orig_date != new_date and (
                new_date_gmt is None or orig_date != new_date_gmt
            )
        except (TypeError, ValueError, IndexError, OverflowError):
            new_date = fallback_date
            date_needs_change = True

    if date_needs_change:
        if orig_date is not None:
            omsg.replace_header("Date", new_date)
            omsg.add_header("X-GYB-Orig-Msg-Date", orig_date)
            changes.append("replaced date")
        else:
            omsg.add_header("Date", new_date)
            changes.append("added date")

    # 3. From
    new_from = sanitize_from_header(orig_from, cleanup_from=cleanup_from)
    if orig_from != new_from:
        if orig_from is not None:
            omsg.replace_header("From", new_from)
            omsg.add_header("X-GYB-Orig-Msg-From", orig_from)
            changes.append("replaced from")
        else:
            omsg.add_header("From", new_from)
            changes.append("added from")

    # 4. Audit trail headers
    if changes:
        omsg.add_header("X-GYB-Changes", ", ".join(changes))
        omsg.add_header("X-GYB-Changes-Made", email.utils.formatdate(localtime=True))

    buf = io.BytesIO()
    generator = email.generator.BytesGenerator(
        buf,
        mangle_from_=False,
        policy=email.policy.compat32,
    )
    generator.flatten(omsg)
    return buf.getvalue()


__all__ = [
    "DEFAULT_CLEANUP_DATE",
    "DEFAULT_CLEANUP_FROM",
    "clean_message_headers",
    "sanitize_from_header",
]
