"""Canonical MIME comparison and golden-corpus helpers for GYB data-fidelity E2E tests.

Google's Gmail servers legitimately add or normalize transport headers (``Received``,
``Delivered-To``, ``X-Received``, ``Return-Path``, ``ARC-*``, CRLF line endings) when
importing a message. This module canonicalizes messages to their semantic core headers
and exact decoded MIME leaf part SHA-256 digests so tests can prove byte-level payload
and attachment fidelity across ``restore -> Gmail -> backup -> export-mbox -> restore-mbox``.
"""

from __future__ import annotations

import base64
import datetime as dt
import email
import email.policy
import email.utils
import hashlib
import mailbox
import random
import re
import sqlite3
from dataclasses import dataclass
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path

from gyb.config.constants import SYSTEM_LABELS, LabelType
from gyb.storage.base import NewBackupMessage
from gyb.storage.sqlite_repo import SqliteBackupRepository

FIDELITY_LABEL_PREFIX = "gyb2-fidelity"


@dataclass(slots=True, frozen=True)
class GoldenMessage:
    """A deterministic test message with known headers, attachments, labels, and date."""

    message_id: str
    subject: str
    sender: str
    recipient: str
    date_header: str
    expected_epoch_s: int
    expected_labels: frozenset[str]
    raw_bytes: bytes


@dataclass(slots=True, frozen=True)
class CanonicalPart:
    """Canonical representation of a single MIME leaf part."""

    content_type: str
    filename: str
    size_bytes: int
    sha256: str


@dataclass(slots=True, frozen=True)
class CanonicalMessage:
    """Canonical semantic representation of an RFC 822 / MIME message."""

    message_id: str
    subject: str
    from_addr: str
    to_addr: str
    date: str
    parts: tuple[CanonicalPart, ...]


@dataclass(slots=True, frozen=True)
class BackupRecord:
    """Message metadata, labels, and raw `.eml` bytes loaded from a GYB backup folder."""

    gmail_id: str
    message_id: str
    rel_path: str
    internal_date_ms: int
    labels: frozenset[str]
    raw_bytes: bytes


@dataclass(slots=True, frozen=True)
class MboxRecord:
    """Message labels and raw bytes loaded from an exported `.mbox` via stdlib ``mailbox``."""

    message_id: str
    x_gmail_labels: frozenset[str]
    raw_bytes: bytes


def normalize_message_id(value: str | None) -> str:
    """Normalize an RFC 822 ``Message-ID`` header for reliable dictionary matching."""
    if not value:
        return ""
    return re.sub(r"\s+", "", value.strip()).lower()


def _normalize_header(value: str | None) -> str:
    if not value:
        return ""
    return re.sub(r"\s+", " ", str(value).strip())


def canonicalize_message(raw_bytes: bytes) -> CanonicalMessage:
    """Parse ``raw_bytes`` and return canonical core headers + decoded MIME part hashes."""
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    parts: list[CanonicalPart] = []

    for part in msg.walk():
        if part.is_multipart():
            continue
        content_type = part.get_content_type().lower()
        filename = str(part.get_filename() or "").strip()
        raw_payload = part.get_payload(decode=True)
        if not isinstance(raw_payload, bytes):
            raw_payload = str(raw_payload or "").encode("utf-8")

        if content_type.startswith("text/") and not filename:
            # Normalize CRLF/LF and single trailing newline variance introduced by SMTP/MBOX
            normalized = raw_payload.replace(b"\r\n", b"\n").rstrip(b"\n")
            digest = hashlib.sha256(normalized).hexdigest()
            size = len(normalized)
        else:
            # Binary attachments must match 100% byte-for-byte with zero normalization
            digest = hashlib.sha256(raw_payload).hexdigest()
            size = len(raw_payload)

        parts.append(
            CanonicalPart(
                content_type=content_type,
                filename=filename,
                size_bytes=size,
                sha256=digest,
            )
        )

    return CanonicalMessage(
        message_id=normalize_message_id(msg.get("Message-ID")),
        subject=_normalize_header(msg.get("Subject")),
        from_addr=_normalize_header(msg.get("From")),
        to_addr=_normalize_header(msg.get("To")),
        date=_normalize_header(msg.get("Date")),
        parts=tuple(parts),
    )


def assert_canonical_messages_equal(
    expected_raw: bytes,
    actual_raw: bytes,
    *,
    context: str = "",
) -> None:
    """Assert two RFC 822 messages are canonically identical (headers + all MIME parts)."""
    exp = canonicalize_message(expected_raw)
    act = canonicalize_message(actual_raw)
    prefix = f"[{context}] " if context else ""
    assert act.message_id == exp.message_id, (
        f"{prefix}Message-ID mismatch: {act.message_id!r} != {exp.message_id!r}"
    )
    assert act.subject == exp.subject, (
        f"{prefix}Subject mismatch: {act.subject!r} != {exp.subject!r}"
    )
    assert act.from_addr == exp.from_addr, (
        f"{prefix}From mismatch: {act.from_addr!r} != {exp.from_addr!r}"
    )
    assert act.to_addr == exp.to_addr, f"{prefix}To mismatch: {act.to_addr!r} != {exp.to_addr!r}"
    assert len(act.parts) == len(exp.parts), (
        f"{prefix}MIME part count mismatch: {len(act.parts)} != {len(exp.parts)}"
    )
    for idx, (e_part, a_part) in enumerate(zip(exp.parts, act.parts, strict=True)):
        assert a_part == e_part, (
            f"{prefix}MIME part #{idx} mismatch:\n  expected={e_part}\n  actual={a_part}"
        )


def _deterministic_bytes(seed: int, length: int) -> bytes:
    rng = random.Random(seed)
    return rng.randbytes(length)


def _make_simple_msg(
    *,
    message_id: str,
    sender: str,
    recipient: str,
    subject: str,
    date_dt: dt.datetime,
    body_text: str,
    labels: frozenset[str],
) -> GoldenMessage:
    msg = MIMEText(body_text, "plain", "utf-8")
    date_hdr = email.utils.format_datetime(date_dt)
    msg["Message-ID"] = message_id
    msg["From"] = sender
    msg["To"] = recipient
    msg["Subject"] = subject
    msg["Date"] = date_hdr
    return GoldenMessage(
        message_id=normalize_message_id(message_id),
        subject=_normalize_header(subject),
        sender=_normalize_header(sender),
        recipient=_normalize_header(recipient),
        date_header=date_hdr,
        expected_epoch_s=int(date_dt.timestamp()),
        expected_labels=labels,
        raw_bytes=msg.as_bytes(),
    )


def _make_multipart_with_attachment(
    *,
    message_id: str,
    sender: str,
    recipient: str,
    subject: str,
    date_dt: dt.datetime,
    plain_text: str,
    html_text: str | None,
    attachment_name: str,
    attachment_bytes: bytes,
    labels: frozenset[str],
) -> GoldenMessage:
    root = MIMEMultipart("mixed")
    date_hdr = email.utils.format_datetime(date_dt)
    root["Message-ID"] = message_id
    root["From"] = sender
    root["To"] = recipient
    root["Subject"] = subject
    root["Date"] = date_hdr

    if html_text is not None:
        alt = MIMEMultipart("alternative")
        alt.attach(MIMEText(plain_text, "plain", "utf-8"))
        alt.attach(MIMEText(html_text, "html", "utf-8"))
        root.attach(alt)
    else:
        root.attach(MIMEText(plain_text, "plain", "utf-8"))

    att = MIMEApplication(attachment_bytes, _subtype="octet-stream")
    att.add_header("Content-Disposition", "attachment", filename=attachment_name)
    root.attach(att)

    return GoldenMessage(
        message_id=normalize_message_id(message_id),
        subject=_normalize_header(subject),
        sender=_normalize_header(sender),
        recipient=_normalize_header(recipient),
        date_header=date_hdr,
        expected_epoch_s=int(date_dt.timestamp()),
        expected_labels=labels,
        raw_bytes=root.as_bytes(),
    )


def build_golden_corpus(
    target_email: str,
    *,
    run_tag: str = "fidelity",
    include_large_tiers: bool = True,
) -> list[GoldenMessage]:
    """Build a deterministic corpus covering Unicode, attachments, From-lines, and upload tiers."""
    sender = "GYB Fidelity Tester <fidelity-sender@example.com>"
    messages: list[GoldenMessage] = [
        # 1. UTF-8 / emoji / CJK + nested & Unicode labels + 2019 historical date
        _make_simple_msg(
            message_id=f"<{run_tag}-unicode-1@gyb.test>",
            sender=sender,
            recipient=target_email,
            subject="Fidelity UTF-8: señor 日本語 🚀",
            date_dt=dt.datetime(2019, 6, 15, 14, 30, 0, tzinfo=dt.UTC),
            body_text="Hello señor! 日本語テスト — café naïve 🚀\nLine 2 with tabs:\t1\t2\t3\n",
            labels=frozenset(
                {
                    "INBOX",
                    "STARRED",
                    f"{FIDELITY_LABEL_PREFIX}/nested",
                    f"{FIDELITY_LABEL_PREFIX}/señor",
                }
            ),
        ),
        # 2. Multipart/alternative + all 256 byte values (0x00..0xFF) binary attachment
        _make_multipart_with_attachment(
            message_id=f"<{run_tag}-binary-2@gyb.test>",
            sender=sender,
            recipient=target_email,
            subject="Fidelity Binary 0x00-0xFF Attachment",
            date_dt=dt.datetime(2020, 11, 3, 9, 15, 0, tzinfo=dt.UTC),
            plain_text="Plain body accompanying binary attachment.\n",
            html_text=(
                "<html><body><p><b>HTML</b> body with <i>binary</i> attachment.</p></body></html>"
            ),
            attachment_name="allbytes.bin",
            attachment_bytes=bytes(range(256)) * 64,  # 16 KiB
            labels=frozenset({"INBOX", f"{FIDELITY_LABEL_PREFIX}/attachments"}),
        ),
        # 3. Body lines starting with "From " and ">From " (MBOX escaping hazard)
        _make_simple_msg(
            message_id=f"<{run_tag}-fromline-3@gyb.test>",
            sender=sender,
            recipient=target_email,
            subject="Fidelity MBOX From-line Escaping",
            date_dt=dt.datetime(2021, 4, 20, 18, 0, 0, tzinfo=dt.UTC),
            body_text=(
                "Paragraph before From line.\n"
                "From alice@example.com Tue Apr 20 18:00:00 2021\n"
                ">From bob@example.com Wed Apr 21 19:00:00 2021\n"
                "From the desk of QA: this line starts with From too.\n"
            ),
            labels=frozenset({f"{FIDELITY_LABEL_PREFIX}/from-escape"}),
        ),
        # 4. Archived message (no INBOX) with 2017 historical date
        _make_simple_msg(
            message_id=f"<{run_tag}-archived-4@gyb.test>",
            sender=sender,
            recipient=target_email,
            subject="Fidelity Archived 2017 Message",
            date_dt=dt.datetime(2017, 3, 10, 12, 0, 0, tzinfo=dt.UTC),
            body_text="Archived message without INBOX label.\n",
            labels=frozenset({f"{FIDELITY_LABEL_PREFIX}/archived"}),
        ),
    ]

    if include_large_tiers:
        # 5. ~1.5 MiB binary attachment (exercises Gmail multipart/related + gzip tier)
        messages.append(
            _make_multipart_with_attachment(
                message_id=f"<{run_tag}-tier-multipart-5@gyb.test>",
                sender=sender,
                recipient=target_email,
                subject="Fidelity 1.5 MiB Multipart Tier",
                date_dt=dt.datetime(2022, 8, 1, 7, 45, 0, tzinfo=dt.UTC),
                plain_text="Testing 1.5 MiB multipart/related upload round-trip.\n",
                html_text=None,
                attachment_name="tier-1.5mb.bin",
                attachment_bytes=_deterministic_bytes(1500, 1_500_000),
                labels=frozenset({f"{FIDELITY_LABEL_PREFIX}/tiers"}),
            )
        )
        # 6. ~5.5 MiB binary attachment (exercises Gmail resumable upload tier)
        messages.append(
            _make_multipart_with_attachment(
                message_id=f"<{run_tag}-tier-resumable-6@gyb.test>",
                sender=sender,
                recipient=target_email,
                subject="Fidelity 5.5 MiB Resumable Tier",
                date_dt=dt.datetime(2023, 2, 14, 21, 10, 0, tzinfo=dt.UTC),
                plain_text="Testing 5.5 MiB resumable upload round-trip.\n",
                html_text=None,
                attachment_name="tier-5.5mb.bin",
                attachment_bytes=_deterministic_bytes(5500, 5_500_000),
                labels=frozenset({f"{FIDELITY_LABEL_PREFIX}/tiers"}),
            )
        )

    return messages


def write_golden_gyb_backup(
    folder: Path,
    account_email: str,
    corpus: list[GoldenMessage],
) -> None:
    """Populate a valid GYB v2 backup directory from ``corpus`` ready for ``gyb restore``."""
    with SqliteBackupRepository(folder, account_email=account_email) as repo:
        to_store = [
            NewBackupMessage(
                gmail_id=f"golden-{idx:04d}",
                thread_id=f"thread-{idx:04d}",
                internal_date_ms=msg.expected_epoch_s * 1000,
                raw_bytes=msg.raw_bytes,
                labels=tuple(
                    (lbl, LabelType.SYSTEM if lbl in SYSTEM_LABELS else LabelType.USER)
                    for lbl in sorted(msg.expected_labels)
                ),
                is_chat=False,
            )
            for idx, msg in enumerate(corpus, start=1)
        ]
        repo.store_messages(to_store)


def load_backup_messages_by_msgid(backup_dir: Path) -> dict[str, BackupRecord]:
    """Read all backed-up messages, labels, and `.eml` bytes from a GYB v2 backup folder."""
    db_path = backup_dir / "msg-db.sqlite"
    assert db_path.is_file(), f"Missing backup DB: {db_path}"

    records: dict[str, BackupRecord] = {}
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute(
            "SELECT id, gmail_id, rel_path, internal_date_ms FROM messages"
        ).fetchall()
        for row_id, gmail_id, rel_path, internal_date_ms in rows:
            lbl_rows = conn.execute(
                """
                SELECT l.name
                FROM labels l
                JOIN message_labels ml ON ml.label_id = l.id
                WHERE ml.message_id = ?
                """,
                (row_id,),
            ).fetchall()
            labels = frozenset(str(r[0]) for r in lbl_rows)
            eml_path = backup_dir / str(rel_path)
            assert eml_path.is_file(), f"Missing .eml file on disk: {eml_path}"
            raw_bytes = eml_path.read_bytes()
            parsed_msgid = canonicalize_message(raw_bytes).message_id
            assert parsed_msgid, f"Message {gmail_id} has no Message-ID"
            records[parsed_msgid] = BackupRecord(
                gmail_id=str(gmail_id),
                message_id=parsed_msgid,
                rel_path=str(rel_path),
                internal_date_ms=int(internal_date_ms),
                labels=labels,
                raw_bytes=raw_bytes,
            )
    return records


def parse_mbox_messages_by_msgid(mbox_path: Path) -> dict[str, MboxRecord]:
    """Independently parse an exported `.mbox` via stdlib ``mailbox.mbox``."""
    assert mbox_path.is_file(), f"Missing exported mbox: {mbox_path}"
    records: dict[str, MboxRecord] = {}
    mbox = mailbox.mbox(str(mbox_path), create=False)
    try:
        for msg in mbox:
            raw_bytes = msg.as_bytes()
            parsed_msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
            parsed_msgid = normalize_message_id(parsed_msg.get("Message-ID"))
            assert parsed_msgid, "Exported MBOX message missing Message-ID"
            raw_labels = str(parsed_msg.get("X-Gmail-Labels", "") or "")
            labels = frozenset(
                part.strip().strip('"') for part in raw_labels.split(",") if part.strip()
            )
            records[parsed_msgid] = MboxRecord(
                message_id=parsed_msgid,
                x_gmail_labels=labels,
                raw_bytes=raw_bytes,
            )
    finally:
        mbox.close()
    return records


def decode_gmail_raw_b64(raw_b64: str) -> bytes:
    """Decode a Gmail API ``format='raw'`` base64url string into exact RFC 822 bytes."""
    padded = raw_b64 + "=" * (-len(raw_b64) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))
