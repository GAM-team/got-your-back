"""Unit tests for ``gyb.storage.labellang`` and ``gyb.storage.labels``."""

from __future__ import annotations

from pathlib import Path

import pytest

from gyb.config.constants import SYSTEM_LABELS
from gyb.storage.labellang import LOCALIZED_SYSTEM_LABELS
from gyb.storage.labels import (
    clean_message_id_key,
    compute_parent_labels,
    expand_label_hierarchy,
    load_vault_metadata_maps,
    normalize_restore_labels,
    parse_vault_csv_labels,
    parse_vault_xml_labels,
    split_label_string,
)
from gyb.storage.mbox import MboxReader

SAMPLES_DIR = Path(__file__).resolve().parents[2] / "samples"


def test_localized_system_labels_completeness_and_validity() -> None:
    # 73 languages deduplicated to 431 unique localized keys
    assert len(LOCALIZED_SYSTEM_LABELS) == 431
    assert all(canonical in SYSTEM_LABELS for canonical in LOCALIZED_SYSTEM_LABELS.values())
    # Spot-check diverse languages
    assert LOCALIZED_SYSTEM_LABELS["POSTEINGANG"] == "INBOX"
    assert LOCALIZED_SYSTEM_LABELS["CORBEILLE"] == "TRASH"
    assert LOCALIZED_SYSTEM_LABELS["受信トレイ"] == "INBOX"
    assert LOCALIZED_SYSTEM_LABELS["받은편지함"] == "INBOX"
    assert LOCALIZED_SYSTEM_LABELS["收件箱"] == "INBOX"
    assert LOCALIZED_SYSTEM_LABELS["DORUČENÁ POŠTA"] == "INBOX"
    assert LOCALIZED_SYSTEM_LABELS["RECIBIDOS"] == "INBOX"
    assert LOCALIZED_SYSTEM_LABELS["INKASSIE"] == "INBOX"


def test_vault_export_sample_xml_and_csv_mapping() -> None:
    vault_dir = SAMPLES_DIR / "vault-export-mbox"
    xml_map, csv_map = load_vault_metadata_maps(vault_dir)

    # 53 messages in Vault XML; results-count.csv harmlessly ignored
    assert len(xml_map) == 53
    assert csv_map == {}

    mbox_path = vault_dir / "ubuntu_me@u.jaylee.us_0.mbox"
    matched = 0
    with MboxReader(mbox_path) as reader:
        for msg in reader:
            file_id = msg.envelope_from.split("@", 1)[0]
            assert file_id in xml_map
            norm = normalize_restore_labels(xml_map[file_id])
            assert "INBOX" in norm.labels or len(norm.labels) >= 1
            matched += 1
    assert matched == 53


def test_parse_vault_csv_labels_fixes_msgid_angle_bracket_bug(tmp_path: Path) -> None:
    csv_file = tmp_path / "vault-export.csv"
    csv_file.write_text(
        "Rfc822MessageId,Labels\n"
        '<abc-123@example.com>,"^INBOX,^UNREAD,Finance/2025"\n'
        "bare-id@example.com,^DELETED\n",
        encoding="utf-8",
    )
    parsed = parse_vault_csv_labels(csv_file)
    assert parsed == {
        "abc-123@example.com": "^INBOX,^UNREAD,Finance/2025",
        "bare-id@example.com": "^DELETED",
    }
    # Lookup key normalization strips both < and > cleanly (not legacy [1:-2])
    assert clean_message_id_key(" <abc-123@example.com> ") == "abc-123@example.com"
    assert parsed[clean_message_id_key("<abc-123@example.com>")] == "^INBOX,^UNREAD,Finance/2025"


def test_parse_vault_xml_labels_direct_and_results_count_csv_skip() -> None:
    vault_dir = SAMPLES_DIR / "vault-export-mbox"
    xml_path = next(vault_dir.glob("*.xml"))
    csv_path = next(vault_dir.glob("*.csv"))
    assert len(parse_vault_xml_labels(xml_path)) == 53
    assert parse_vault_csv_labels(csv_path) == {}


def test_takeout_sample_label_normalization() -> None:
    mbox_path = SAMPLES_DIR / "google-takeout" / "takeout.mbox"
    with MboxReader(mbox_path) as reader:
        msgs = list(reader)

    # Message 1: folded RFC 2047 with quoted comma
    n1 = normalize_restore_labels(msgs[1].get_header("X-Gmail-Labels"))
    assert n1.labels == ("1.Organizační", "3. Culture, Hledání ztraceného času", "IMPORTANT")
    assert n1.parent_labels == ()

    # Message 6: nested path with comma inside quotes -> 3 parent labels
    n6 = normalize_restore_labels(msgs[6].get_header("X-Gmail-Labels"))
    assert n6.labels == (
        "1.Organizační",
        "X/@s-itsolution.cz (2011-2015)/Procesy/Resource Man. (PLAKA,CLARA2)",
    )
    assert n6.parent_labels == (
        "X",
        "X/@s-itsolution.cz (2011-2015)",
        "X/@s-itsolution.cz (2011-2015)/Procesy",
    )

    # Message 9: reserved 'Archived' prefixed with '_', emoji & single quote preserved
    n9 = normalize_restore_labels(msgs[9].get_header("X-Gmail-Labels"))
    assert n9.labels == ("_Archived", "☯", "\\'single-quote", "takeout")


def test_normalize_restore_labels_vault_tokens_and_options() -> None:
    res = normalize_restore_labels(
        "^OPENED,^DELETED,^INBOX,^UNREAD,POSTEINGANG,CHAT,CHATS,DRAFTS,a/b/c",
        label_prefix="Restored/",
        label_restored=("AuditTag",),
    )
    # ^OPENED dropped, ^DELETED sets is_deleted=True, UNREAD is NEVER prefixed!
    assert res.is_deleted is True
    assert "UNREAD" in res.labels
    assert "Restored/UNREAD" not in res.labels
    assert "Restored/INBOX" in res.labels
    assert "Restored/Chats_restored" in res.labels
    assert "Restored/DRAFT" in res.labels
    assert "Restored/a/b/c" in res.labels
    assert "AuditTag" in res.labels
    assert res.parent_labels == ("Restored", "Restored/a", "Restored/a/b")
    assert res.all_required_hierarchy()[:3] == ("Restored", "Restored/a", "Restored/a/b")


def test_normalize_restore_labels_strip_labels_keeps_label_restored() -> None:
    res = normalize_restore_labels(
        "^DELETED,INBOX,Work",
        strip_labels=True,
        label_restored=("RestoredBatch",),
        default_deleted=True,
    )
    assert res.labels == ("RestoredBatch",)
    assert res.is_deleted is True


def test_reserved_label_collision_and_existing_user_label_override() -> None:
    r1 = normalize_restore_labels(["todo/sub", "archive"])
    assert r1.labels == ("_todo/sub", "_archive")
    assert r1.parent_labels == ("_todo",)

    r2 = normalize_restore_labels(
        ["todo/sub", "custom_reserved"],
        existing_user_labels={"todo"},
        extra_reserved_labels={"custom_reserved"},
    )
    assert r2.labels == ("todo/sub", "_custom_reserved")
    assert r2.parent_labels == ("todo",)


def test_split_and_hierarchy_helpers() -> None:
    assert split_label_string('Inbox, "Work, Urgent", Team/Alpha') == [
        "Inbox",
        "Work, Urgent",
        "Team/Alpha",
    ]
    assert compute_parent_labels("a/b/c") == ["a", "a/b"]
    assert compute_parent_labels("flat") == []
    assert expand_label_hierarchy(["a/b/c", "a/d"]) == ("a", "a/b", "a/b/c", "a/d")


def test_parse_vault_errors_on_missing_files(tmp_path: Path) -> None:
    with pytest.raises(Exception, match="not found"):
        parse_vault_xml_labels(tmp_path / "missing.xml")
    with pytest.raises(Exception, match="not found"):
        parse_vault_csv_labels(tmp_path / "missing.csv")
