"""Unit tests for ``gyb.storage.mime`` (RFC 5322/2047 message hygiene)."""

from __future__ import annotations

import email
import email.policy
import email.utils
from pathlib import Path

import pytest

from gyb.storage.mbox import MboxReader
from gyb.storage.mime import (
    DEFAULT_CLEANUP_FROM,
    clean_message_headers,
    sanitize_from_header,
)

SAMPLES_DIR = Path(__file__).resolve().parents[2] / "samples"


@pytest.mark.parametrize(
    "mbox_name",
    ["odd-mails.mbox", "rfc2047-samples.mbox", "mozillaes.mbox", "sample.mbox"],
)
def test_clean_message_headers_on_all_historic_sample_mboxes(mbox_name: str) -> None:
    path = SAMPLES_DIR / "historic-public-mbox" / mbox_name
    with MboxReader(path) as reader:
        count = 0
        for msg in reader:
            cleaned = clean_message_headers(msg.raw_bytes)
            parsed = email.message_from_bytes(cleaned, policy=email.policy.compat32)
            # Every cleaned message must have valid Message-ID, Date, and From
            _, msgid_addr = email.utils.parseaddr(parsed["Message-ID"] or "")
            assert msgid_addr
            assert email.utils.parsedate_to_datetime(parsed["Date"]) is not None
            _, from_addr = email.utils.parseaddr(parsed["From"] or "")
            assert from_addr.count("@") == 1
            count += 1
        assert count > 0


def test_clean_message_headers_leaves_valid_message_untouched() -> None:
    raw = (
        b"From: Alice <alice@example.com>\n"
        b"To: Bob <bob@example.com>\n"
        b"Date: Tue, 16 Apr 2019 17:48:21 -0400 (EDT)\n"
        b"Message-ID: <valid-123@example.com>\n"
        b"Subject: Clean\n"
        b"\n"
        b"Body text\n"
    )
    cleaned = clean_message_headers(raw)
    parsed = email.message_from_bytes(cleaned, policy=email.policy.compat32)
    assert parsed["X-GYB-Changes"] is None
    assert parsed["X-GYB-Changes-Made"] is None
    assert parsed["Date"] == "Tue, 16 Apr 2019 17:48:21 -0400 (EDT)"
    assert parsed["From"] == "Alice <alice@example.com>"
    assert parsed["Message-ID"] == "<valid-123@example.com>"


def test_clean_message_headers_preserves_gmt_date_format() -> None:
    raw = (
        b"From: alice@example.com\n"
        b"Date: Tue, 16 Apr 2019 17:48:21 GMT\n"
        b"Message-ID: <valid-gmt@example.com>\n"
        b"\n"
        b"Body\n"
    )
    cleaned = clean_message_headers(raw)
    parsed = email.message_from_bytes(cleaned, policy=email.policy.compat32)
    assert parsed["X-GYB-Changes"] is None
    assert parsed["Date"] == "Tue, 16 Apr 2019 17:48:21 GMT"


def test_clean_message_headers_adds_missing_headers_and_records_changes() -> None:
    raw = b"Subject: Minimal\n\nJust a body.\n"
    fallback_date = "Wed, 01 Jan 2020 00:00:00 +0000"
    cleaned = clean_message_headers(
        raw,
        cleanup_from="custom@example.org",
        cleanup_date=fallback_date,
    )
    parsed = email.message_from_bytes(cleaned, policy=email.policy.compat32)
    assert parsed["Message-ID"].endswith("@gyb-restore.local>")
    assert parsed["Date"] == fallback_date
    assert parsed["From"] == "custom@example.org"
    assert parsed["X-GYB-Changes"] == "added msgid, added date, added from"
    assert parsed["X-GYB-Changes-Made"] is not None
    assert parsed["X-GYB-Orig-Msg-Id"] is None
    assert parsed["X-GYB-Orig-Msg-Date"] is None
    assert parsed["X-GYB-Orig-Msg-From"] is None


def test_clean_message_headers_replaces_corrupt_headers_and_preserves_originals() -> None:
    raw = (
        b"Message-ID: <>\n"
        b"Date: not a real date\n"
        b"From: Joe Schmo\n"
        b"Subject: Broken headers\n"
        b"\n"
        b"Body with 8-bit ISO-8859-1 bytes: caf\xe9\n"
    )
    cleaned = clean_message_headers(raw)
    parsed = email.message_from_bytes(cleaned, policy=email.policy.compat32)
    assert parsed["X-GYB-Orig-Msg-Id"] == "<>"
    assert parsed["X-GYB-Orig-Msg-Date"] == "not a real date"
    assert parsed["X-GYB-Orig-Msg-From"] == "Joe Schmo"
    assert parsed["From"] == f"Joe Schmo <{DEFAULT_CLEANUP_FROM}>"
    assert parsed["X-GYB-Changes"] == "replaced msgid, replaced date, replaced from"
    # Raw 8-bit body byte preserved intact
    assert b"caf\xe9" in cleaned


@pytest.mark.parametrize(
    ("old_from", "expected"),
    [
        (None, DEFAULT_CLEANUP_FROM),
        ("", DEFAULT_CLEANUP_FROM),
        ("Joe Schmo", f"Joe Schmo <{DEFAULT_CLEANUP_FROM}>"),
        ("Joe Schmo <notanemail>", f"Joe Schmo <{DEFAULT_CLEANUP_FROM}>"),
        ("<notanemail>", DEFAULT_CLEANUP_FROM),
        ("a@b@c", DEFAULT_CLEANUP_FROM),
        ("<a@b.c>", "a@b.c"),
        ("Alice <alice@example.com>", "Alice <alice@example.com>"),
    ],
)
def test_sanitize_from_header(old_from: str | None, expected: str) -> None:
    assert sanitize_from_header(old_from) == expected
