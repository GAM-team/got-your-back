"""RFC 5322 / RFC 2047 MIME header hygiene (``--cleanup``) preserving 8-bit MIME bytes."""

from __future__ import annotations

import email
import email.generator
import email.header
import email.policy
import email.utils
import io
import re

DEFAULT_CLEANUP_FROM = "gyb-restore@gyb-restore.local"
DEFAULT_RESTORE_CLEANUP_FROM = "GYB Restore <gyb-restore@gyb-restore.local>"
DEFAULT_CLEANUP_DATE = "Thu, 01 Jan 1970 00:00:00 +0000"
GMAIL_MAX_SINGLE_HEADER_BYTES = 32_768
_TRUNCATED_HEADER_SAFE_BYTES = 32_000
_TZ_COMMENT_RE = re.compile(r"(\s\(\w{1,6}\))$")
_SUBJECT_HEADER_RE = re.compile(rb"^subject\s*:", re.IGNORECASE)


def default_cleanup_date() -> str:
    """Return the current local datetime formatted as an RFC 2822 ``Date`` header."""
    return email.utils.formatdate(localtime=True)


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


def _format_subject_header_value(subject_text: str) -> bytes:
    """Encode a Subject header value cleanly as ASCII or RFC 2047 UTF-8."""
    try:
        return subject_text.encode("ascii")
    except UnicodeEncodeError:
        encoded = email.header.Header(subject_text, charset="utf-8", maxlinelen=76).encode()
        return encoded.encode("ascii")


def add_subject_prefix(raw_bytes: bytes, prefix: str) -> bytes:
    """Prepend ``prefix`` to the RFC 5322 ``Subject`` header without parsing the MIME body.

    Operates strictly on the header block (before the first blank line) so body
    bytes, 8-bit encodings, and attachments remain completely untouched.
    """
    if not prefix:
        return raw_bytes

    crlf_idx = raw_bytes.find(b"\r\n\r\n")
    lf_idx = raw_bytes.find(b"\n\n")
    if crlf_idx != -1 and (lf_idx == -1 or crlf_idx < lf_idx):
        header_block = raw_bytes[:crlf_idx]
        rest = raw_bytes[crlf_idx:]
        eol = b"\r\n"
    elif lf_idx != -1:
        header_block = raw_bytes[:lf_idx]
        rest = raw_bytes[lf_idx:]
        eol = b"\n"
    else:
        header_block = raw_bytes
        rest = b""
        eol = b"\r\n" if b"\r\n" in raw_bytes else b"\n"

    raw_lines = header_block.split(b"\n")
    # Reconstruct logical lines (preserving original order), locating first Subject:
    logical_headers: list[list[bytes]] = []
    for raw_line in raw_lines:
        clean_line = raw_line[:-1] if raw_line.endswith(b"\r") else raw_line
        if logical_headers and clean_line.startswith((b" ", b"\t")):
            logical_headers[-1].append(clean_line)
        else:
            logical_headers.append([clean_line])

    sep_prefix = prefix if prefix.endswith((" ", "\t")) else f"{prefix} "
    found_subject = False
    rebuilt_lines: list[bytes] = []

    for group in logical_headers:
        first = group[0]
        if not found_subject and _SUBJECT_HEADER_RE.match(first):
            found_subject = True
            colon_idx = first.index(b":")
            val_parts = [first[colon_idx + 1 :].strip()] + [cont.strip() for cont in group[1:]]
            raw_val_bytes = b" ".join(p for p in val_parts if p)
            try:
                raw_val_str = raw_val_bytes.decode("utf-8")
            except UnicodeDecodeError:
                raw_val_str = raw_val_bytes.decode("latin-1")
            decoded_parts = email.header.decode_header(raw_val_str)
            decoded_chunks: list[str] = []
            for chunk, charset in decoded_parts:
                if isinstance(chunk, str):
                    decoded_chunks.append(chunk)
                else:
                    enc = charset or "utf-8"
                    try:
                        decoded_chunks.append(chunk.decode(enc, errors="replace"))
                    except LookupError:
                        decoded_chunks.append(chunk.decode("latin-1", errors="replace"))
            orig_subject = "".join(decoded_chunks).strip()
            new_subject = f"{sep_prefix}{orig_subject}" if orig_subject else prefix.strip()
            encoded_val = _format_subject_header_value(new_subject)
            rebuilt_lines.append(b"Subject: " + encoded_val.replace(b"\n", eol))
        else:
            rebuilt_lines.extend(group)

    if not found_subject:
        encoded_val = _format_subject_header_value(prefix.strip())
        subject_line = b"Subject: " + encoded_val.replace(b"\n", eol)
        if rebuilt_lines == [b""]:
            rebuilt_lines = [subject_line]
        else:
            rebuilt_lines.append(subject_line)

    return eol.join(rebuilt_lines) + rest


def clean_message_headers(
    raw_bytes: bytes,
    *,
    cleanup_from: str = DEFAULT_CLEANUP_FROM,
    cleanup_date: str | None = None,
) -> bytes:
    """Ensure ``Message-ID``, ``Date``, ``From``, NUL bytes, and oversized headers are Gmail-safe.

    Opt-in only (``--cleanup``) so normal restores never pay MIME-parsing overhead
    or modify original message bytes. Uses ``email.policy.compat32`` throughout
    parsing and ``BytesGenerator`` serialization so raw 8-bit / ISO-8859-1 bodies
    and headers never raise ``UnicodeEncodeError``.
    """
    changes: list[str] = []

    # 0. Strip bare NUL bytes that Gmail rejects with 400
    if b"\x00" in raw_bytes:
        raw_bytes = raw_bytes.replace(b"\x00", b"")
        changes.append("stripped nul bytes")

    omsg = email.message_from_bytes(raw_bytes, policy=email.policy.compat32)
    orig_id = omsg["message-id"]
    orig_date = omsg["date"]
    orig_from = omsg["from"]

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

    # 4. Repair oversized individual headers (>32,768 bytes — Google's single-header limit)
    raw_headers = list(omsg.items())
    oversized_found = False
    rebuilt_headers: list[tuple[str, str]] = []
    for hdr_name, hdr_val in raw_headers:
        val_bytes = str(hdr_val).encode("utf-8", errors="surrogateescape")
        if len(val_bytes) > GMAIL_MAX_SINGLE_HEADER_BYTES:
            oversized_found = True
            lower_name = hdr_name.lower()
            if lower_name == "bcc":
                changes.append("removed oversized bcc")
                continue
            suffix = "... [truncated by GYB]"
            cut = _TRUNCATED_HEADER_SAFE_BYTES - len(suffix)
            truncated_str = val_bytes[:cut].decode("utf-8", errors="ignore") + suffix
            rebuilt_headers.append((hdr_name, truncated_str))
            changes.append(f"truncated oversized {lower_name}")
        else:
            rebuilt_headers.append((hdr_name, str(hdr_val)))

    if oversized_found:
        for hdr_name in list(omsg.keys()):
            del omsg[hdr_name]
        for hdr_name, hdr_val in rebuilt_headers:
            omsg[hdr_name] = hdr_val

    # 5. Audit trail headers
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
    "DEFAULT_RESTORE_CLEANUP_FROM",
    "GMAIL_MAX_SINGLE_HEADER_BYTES",
    "add_subject_prefix",
    "clean_message_headers",
    "default_cleanup_date",
    "sanitize_from_header",
]
