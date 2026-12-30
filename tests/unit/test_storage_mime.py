"""Unit tests for ``gyb.storage.mime`` (RFC 5322/2047 message hygiene)."""

from __future__ import annotations

import email
import email.header
import email.policy
import email.utils
from pathlib import Path

import pytest

from gyb.storage.mbox import MboxReader
from gyb.storage.mime import (
    DEFAULT_CLEANUP_FROM,
    GMAIL_MAX_SINGLE_HEADER_BYTES,
    add_subject_prefix,
    clean_message_headers,
    sanitize_from_header,
)

SAMPLES_DIR = Path(__file__).resolve().parents[1] / "samples"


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


def test_add_subject_prefix_preserves_raw_body_and_handles_rfc2047_and_missing() -> None:
    # 1. Plain ASCII subject + raw 8-bit body bytes stay completely untouched (#581)
    raw = b"From: a@example.com\r\nSubject: Quarterly Plan\r\n\r\nRaw body caf\xe9 \xff\xfe\r\n"
    prefixed = add_subject_prefix(raw, "[jdoe]")
    assert b"Subject: [jdoe] Quarterly Plan\r\n" in prefixed
    assert prefixed.endswith(b"\r\n\r\nRaw body caf\xe9 \xff\xfe\r\n")

    # 2. RFC 2047 UTF-8 subject decoded & re-encoded cleanly
    raw_utf8 = b"From: a@example.com\nSubject: =?utf-8?b?Q2Fmw6k=?=\n\nBody\n"
    prefixed_utf8 = add_subject_prefix(raw_utf8, "[archive]")
    parsed = email.message_from_bytes(prefixed_utf8, policy=email.policy.compat32)
    decoded = str(email.header.make_header(email.header.decode_header(parsed["Subject"])))
    assert decoded == "[archive] Café"

    # 3. Missing Subject header inserts one cleanly
    raw_no_subj = b"From: a@example.com\r\n\r\nBody\r\n"
    prefixed_no_subj = add_subject_prefix(raw_no_subj, "[former]")
    assert b"Subject: [former]\r\n" in prefixed_no_subj
    assert prefixed_no_subj.endswith(b"\r\n\r\nBody\r\n")


def test_clean_message_headers_strips_nul_bytes_and_repairs_oversized_headers() -> None:
    # Regression (#581): bare NUL bytes stripped, oversized Bcc removed, oversized X-* truncated
    huge_bcc = ", ".join(f"user{i}@example.com" for i in range(2500))
    assert len(huge_bcc.encode()) > GMAIL_MAX_SINGLE_HEADER_BYTES
    huge_custom = "Z" * (GMAIL_MAX_SINGLE_HEADER_BYTES + 2000)

    raw = (
        f"From: alice@example.com\n"
        f"Date: Tue, 16 Apr 2019 17:48:21 +0000\n"
        f"Message-ID: <big-hdr@example.com>\n"
        f"Bcc: {huge_bcc}\n"
        f"X-Giant: {huge_custom}\n"
        f"Subject: Big\n"
        f"\n"
        f"Hello\x00World\n"
    ).encode()

    cleaned = clean_message_headers(raw)
    assert b"\x00" not in cleaned
    parsed = email.message_from_bytes(cleaned, policy=email.policy.compat32)
    assert parsed["Bcc"] is None
    assert len(str(parsed["X-Giant"]).encode()) <= GMAIL_MAX_SINGLE_HEADER_BYTES
    unfolded_giant = " ".join(str(parsed["X-Giant"]).split())
    assert unfolded_giant.endswith("... [truncated by GYB]")
    changes = str(parsed["X-GYB-Changes"])
    assert "stripped nul bytes" in changes
    assert "removed oversized bcc" in changes
    assert "truncated oversized x-giant" in changes


def test_clean_message_headers_raw_utf8_emoji_and_duplicate_from_headers() -> None:
    # Regression (#433, #359): raw unencoded UTF-8 / Korean / emoji / ® in From:
    # returns email.header.Header under compat32 and must decode + RFC2047-encode cleanly.
    for display, addr in [
        ('"(주)한웰이쇼핑"', "help@daisomall.co.kr"),
        ("🔥Keto_Rapid_Diet🔥", "promo@example.org"),
        ("Brand® Team", "brand@example.com"),
    ]:
        raw_utf8 = (
            f"From: {display} <{addr}>\r\n"
            "Date: Tue, 16 Apr 2019 17:48:21 +0000\r\n"
            "Message-ID: <utf8-from@example.com>\r\n\r\n"
            "Body\r\n"
        ).encode()
        cleaned = clean_message_headers(raw_utf8)
        parsed = email.message_from_bytes(cleaned, policy=email.policy.compat32)
        from_headers = parsed.get_all("From") or []
        assert len(from_headers) == 1
        assert isinstance(from_headers[0], str)
        decoded_name, parsed_addr = email.utils.parseaddr(from_headers[0])
        assert parsed_addr == addr
        decoded_display = str(email.header.make_header(email.header.decode_header(decoded_name)))
        assert decoded_display == display.strip('"')
        assert "replaced from" in str(parsed["X-GYB-Changes"])

    # Regression (#358): duplicate From: headers are collapsed into a single valid From:
    raw_dup = (
        b"From: Invalid Sender Without At\r\n"
        b"From: Real Sender <real@example.com>\r\n"
        b"Date: Tue, 16 Apr 2019 17:48:21 +0000\r\n"
        b"Message-ID: <dup-from@example.com>\r\n\r\n"
        b"Body\r\n"
    )
    cleaned_dup = clean_message_headers(raw_dup)
    parsed_dup = email.message_from_bytes(cleaned_dup, policy=email.policy.compat32)
    assert parsed_dup.get_all("From") == ["Real Sender <real@example.com>"]
    assert "deduplicated from" in str(parsed_dup["X-GYB-Changes"])
    assert "Invalid Sender Without At" in str(parsed_dup["X-GYB-Orig-Msg-From"])
