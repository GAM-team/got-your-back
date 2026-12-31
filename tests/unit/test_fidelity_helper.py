"""Unit tests for canonical MIME fidelity comparison and golden corpus helpers."""

from __future__ import annotations

from pathlib import Path

import pytest

from gyb.actions.export_mbox import ExportMboxOptions, run_export_mbox
from gyb.config.settings import GlobalOptions
from tests.fidelity_helper import (
    FIDELITY_LABEL_PREFIX,
    assert_canonical_messages_equal,
    build_golden_corpus,
    load_backup_messages_by_msgid,
    parse_mbox_messages_by_msgid,
    write_golden_gyb_backup,
)


def test_canonicalizer_tolerates_google_added_headers_and_catches_payload_corruption() -> None:
    corpus = build_golden_corpus("user@example.com", run_tag="unit", include_large_tiers=False)
    binary_msg = corpus[1]

    # Prepending Google transport headers + normalizing LF -> CRLF must still compare equal
    with_google_headers = (
        b"Delivered-To: user@example.com\r\n"
        b"Received: by 2002:a05:6000:1 with SMTP id abc; Thu, 31 Dec 2026 12:00:00 +0000\r\n"
        b"X-Received: by 2002:a05:6000:2 with SMTP id def\r\n"
        + binary_msg.raw_bytes.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    )
    assert_canonical_messages_equal(binary_msg.raw_bytes, with_google_headers, context="headers")

    # Corrupting a single byte of the base64 attachment payload must fail loudly
    corrupted = binary_msg.raw_bytes.replace(b"AAECAwQFBgc", b"AAECAwQFBgd", 1)
    assert corrupted != binary_msg.raw_bytes
    with pytest.raises(AssertionError, match="MIME part"):
        assert_canonical_messages_equal(binary_msg.raw_bytes, corrupted, context="corrupt")


def test_golden_corpus_gyb_backup_and_export_mbox_canonical_parity(tmp_path: Path) -> None:
    corpus = build_golden_corpus("user@example.com", run_tag="mbox", include_large_tiers=False)
    backup_dir = tmp_path / "golden-backup"
    write_golden_gyb_backup(backup_dir, "user@example.com", corpus)

    loaded = load_backup_messages_by_msgid(backup_dir)
    assert len(loaded) == len(corpus)
    for golden in corpus:
        rec = loaded[golden.message_id]
        assert_canonical_messages_equal(golden.raw_bytes, rec.raw_bytes, context=golden.message_id)
        assert golden.expected_labels == rec.labels

    # Offline export-mbox -> independent stdlib mailbox.mbox parse -> canonical parity
    mbox_path = tmp_path / "export.mbox"
    run_export_mbox(
        GlobalOptions(email="user@example.com", config_dir=tmp_path / "cfg", quiet=True),
        ExportMboxOptions(folder=backup_dir, output=mbox_path),
    )
    parsed_mbox = parse_mbox_messages_by_msgid(mbox_path)
    assert len(parsed_mbox) == len(corpus)
    for golden in corpus:
        mrec = parsed_mbox[golden.message_id]
        assert_canonical_messages_equal(
            golden.raw_bytes,
            mrec.raw_bytes,
            context=f"mbox {golden.message_id}",
        )
        expected_custom = {
            lbl for lbl in golden.expected_labels if lbl.startswith(FIDELITY_LABEL_PREFIX)
        }
        assert expected_custom.issubset(mrec.x_gmail_labels)
