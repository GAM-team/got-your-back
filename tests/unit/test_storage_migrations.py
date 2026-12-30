"""Unit tests for ``gyb.storage.migrations`` (1.9x v3-v6 -> v200 upgrade engine)."""

from __future__ import annotations

import hashlib
import shutil
import sqlite3
from pathlib import Path

import pytest

from gyb.exceptions import SchemaVersionError, StorageError
from gyb.storage.migrations import (
    DEFAULT_FALLBACK_TIMESTAMP_MS,
    SCHEMA_VERSION,
    detect_schema_state,
    migrate_v1_to_v200,
    normalize_rel_path,
    parse_legacy_timestamp_ms,
)
from gyb.storage.sqlite_repo import DB_FILENAME, SqliteBackupRepository

SAMPLES_GYB_DIR = Path(__file__).resolve().parents[1] / "samples" / "gyb-format"


def test_migrate_real_sample_v6_database(tmp_path: Path) -> None:
    work = tmp_path / "gyb-sample"
    shutil.copytree(SAMPLES_GYB_DIR, work)
    db_path = work / DB_FILENAME
    orig_eml_files = sorted(p.relative_to(work).as_posix() for p in work.rglob("*.eml"))

    report = migrate_v1_to_v200(db_path)
    assert report.migrated is True
    assert report.previous_version == "v6"
    assert report.new_version == SCHEMA_VERSION
    assert report.messages_migrated == 11
    assert report.message_labels_migrated == 22
    assert report.backup_path == work / "msg-db.sqlite.v1.bak"
    assert report.backup_path is not None
    assert report.backup_path.is_file()

    # Pre-upgrade backup passes quick_check and retains v6 schema
    bak_conn = sqlite3.connect(f"file:{report.backup_path}?mode=ro", uri=True)
    try:
        assert bak_conn.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        assert bak_conn.execute("PRAGMA user_version").fetchone()[0] == 0
        assert bak_conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 11
    finally:
        bak_conn.close()

    # Zero .eml files were moved or modified
    after_eml_files = sorted(p.relative_to(work).as_posix() for p in work.rglob("*.eml"))
    assert after_eml_files == orig_eml_files

    # Inspect migrated v200 DB via SqliteBackupRepository
    with SqliteBackupRepository(work) as repo:
        assert repo.account_email == "gyb-travis-1@pdl.jaylee.us"
        assert repo.count_messages() == 11
        msgs = list(repo.iter_messages_for_restore())
        assert len(msgs) == 11

        by_id = {m.id: m for m in msgs}
        assert set(by_id.keys()) == set(range(1, 12))

        # Row 11: UID-less baddate.eml with fractional .001 timestamp
        assert by_id[11].gmail_id is None
        assert by_id[11].rel_path == "2019/4/16/baddate.eml"
        assert by_id[11].internal_date_ms == 1_555_436_139_001
        assert by_id[11].labels == ()

        # Unicode & emoji & nested labels preserved
        assert "señor" in by_id[3].labels
        assert "💩💩💩💩" in by_id[7].labels
        assert "top/nested" in by_id[1].labels

    # Re-running migration on v200 is an idempotent no-op
    report_again = migrate_v1_to_v200(db_path)
    assert report_again.migrated is False
    assert report_again.previous_version == "v200"
    assert report_again.backup_path is None


def test_migrate_does_not_clobber_existing_v1_bak(tmp_path: Path) -> None:
    work = tmp_path / "gyb-sample-bak"
    shutil.copytree(SAMPLES_GYB_DIR, work)
    db_path = work / DB_FILENAME
    sentinel = work / "msg-db.sqlite.v1.bak"
    sentinel.write_bytes(b"ORIGINAL_BACKUP_SENTINEL")

    report = migrate_v1_to_v200(db_path)
    assert report.migrated is True
    assert sentinel.read_bytes() == b"ORIGINAL_BACKUP_SENTINEL"
    assert report.backup_path is not None
    assert report.backup_path != sentinel
    assert report.backup_path.is_file()
    assert ".v1." in report.backup_path.name


def test_migrate_keep_backup_false_removes_snapshot(tmp_path: Path) -> None:
    work = tmp_path / "gyb-no-bak"
    shutil.copytree(SAMPLES_GYB_DIR, work)
    report = migrate_v1_to_v200(work / DB_FILENAME, keep_backup=False)
    assert report.migrated is True
    assert report.backup_path is None
    assert not (work / "msg-db.sqlite.v1.bak").exists()


def test_migrate_v3_v4_v5_historic_schemas_windows_paths_and_flags(tmp_path: Path) -> None:
    db_path = tmp_path / DB_FILENAME
    conn = sqlite3.connect(db_path)
    with conn:
        conn.executescript(
            """
            CREATE TABLE settings (name TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE messages (
                message_num INTEGER PRIMARY KEY,
                message_filename TEXT,
                message_internaldate TIMESTAMP,
                rfc822_msgid TEXT
            );
            CREATE TABLE uids (message_num INTEGER, uid TEXT PRIMARY KEY);
            CREATE TABLE labels (message_num INTEGER, label TEXT);
            CREATE TABLE flags (message_num INTEGER, flag TEXT);

            INSERT INTO settings (name, value) VALUES
                ('email_address', 'legacy@example.com'),
                ('db_version', " '5' "),
                ('uidvalidity', '123456');

            INSERT INTO messages VALUES
                (1, '2018\\12\\01\\win_msg.eml', '2018-12-01 08:30:00', '<win1@example.com>'),
                (2, '\\2018\\12\\02\\chat_msg.eml', '2018-12-02T09:15:00Z', NULL),
                (3, '2018/12/03/corrupt_date.eml', 'not-a-timestamp', '');

            INSERT INTO uids VALUES (1, 'uid_001'), (2, 'uid_002');
            INSERT INTO labels VALUES
                (1, 'INBOX'),
                (1, 'INBOX'),
                (1, 'Finance/2018'),
                (2, 'CHAT'),
                (999, 'ORPHAN_LABEL');
            INSERT INTO flags VALUES (1, '\\Seen');
            """
        )
    conn.close()

    report = migrate_v1_to_v200(db_path)
    assert report.migrated is True
    assert report.previous_version == "v5"
    assert report.messages_migrated == 3
    # Duplicate (1, 'INBOX') deduplicated and orphan message_num=999 excluded
    assert report.message_labels_migrated == 3

    conn = sqlite3.connect(db_path)
    try:
        tables = {
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        }
        assert "flags" not in tables
        assert "_v1_flags" not in tables
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        meta = dict(conn.execute("SELECT key, value FROM metadata").fetchall())
        assert meta["account_email"] == "legacy@example.com"
        assert meta["legacy_uidvalidity"] == "123456"
    finally:
        conn.close()

    with SqliteBackupRepository(tmp_path) as repo:
        by_id = {m.id: m for m in repo.iter_messages_for_restore()}
        assert by_id[1].rel_path == "2018/12/01/win_msg.eml"
        assert by_id[1].rfc822_msgid == "<win1@example.com>"
        assert by_id[2].rel_path == "2018/12/02/chat_msg.eml"
        assert by_id[2].is_chat is True
        assert by_id[3].gmail_id is None
        assert by_id[3].internal_date_ms == DEFAULT_FALLBACK_TIMESTAMP_MS


def test_migrate_legacy_without_uids_table(tmp_path: Path) -> None:
    db_path = tmp_path / DB_FILENAME
    conn = sqlite3.connect(db_path)
    with conn:
        conn.executescript(
            """
            CREATE TABLE settings (name TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE messages (
                message_num INTEGER PRIMARY KEY,
                message_filename TEXT,
                message_internaldate TIMESTAMP
            );
            INSERT INTO settings VALUES ('email_address', 'early@example.com'), ('db_version', '3');
            INSERT INTO messages VALUES (1, '2011/1/1/1.eml', '2011-01-01 00:00:00');
            """
        )
    conn.close()

    report = migrate_v1_to_v200(db_path)
    assert report.migrated is True
    assert report.messages_migrated == 1
    with SqliteBackupRepository(tmp_path) as repo:
        msgs = list(repo.iter_messages_for_restore())
        assert len(msgs) == 1
        assert msgs[0].gmail_id is None


def test_mid_migration_failure_rolls_back_and_restores_from_v1_bak(tmp_path: Path) -> None:
    work = tmp_path / "gyb-rollback"
    shutil.copytree(SAMPLES_GYB_DIR, work)
    db_path = work / DB_FILENAME
    orig_bytes = db_path.read_bytes()
    orig_sha = hashlib.sha256(orig_bytes).hexdigest()

    def _inject_fault(conn: sqlite3.Connection) -> None:
        # Delete a row to trigger invariant failure OR raise directly
        conn.execute("DELETE FROM messages WHERE id = 11")

    with pytest.raises(StorageError, match="rolled back"):
        migrate_v1_to_v200(db_path, _fault_hook=_inject_fault)

    # DB was restored to original unmigrated v6 state
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        state = detect_schema_state(conn)
        assert state.kind == "legacy"
        assert state.legacy_db_version == "6"
        assert conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 11
    finally:
        conn.close()

    # And the v1 backup file matches original bytes cleanly
    bak_path = work / "msg-db.sqlite.v1.bak"
    assert bak_path.is_file()
    assert orig_sha == hashlib.sha256(orig_bytes).hexdigest()


@pytest.mark.parametrize(
    ("setup_sql", "match"),
    [
        (
            "CREATE TABLE settings (name TEXT PRIMARY KEY, value TEXT); "
            "INSERT INTO settings VALUES ('db_version', '2');",
            "Unsupported legacy",
        ),
        (
            "CREATE TABLE settings (name TEXT PRIMARY KEY, value TEXT); "
            "INSERT INTO settings VALUES ('db_version', '7');",
            "Unsupported legacy",
        ),
        ("PRAGMA user_version = 201;", "Unsupported database schema version 201"),
        ("PRAGMA user_version = 50;", "user_version=50"),
        ("CREATE TABLE random_table (x INTEGER);", "no legacy 'settings'"),
    ],
)
def test_unsupported_schema_versions_raise(tmp_path: Path, setup_sql: str, match: str) -> None:
    db_path = tmp_path / DB_FILENAME
    conn = sqlite3.connect(db_path)
    with conn:
        conn.executescript(setup_sql)
    conn.close()

    with pytest.raises(SchemaVersionError, match=match) as exc_info:
        migrate_v1_to_v200(db_path)
    assert exc_info.value.exit_code == 4


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("2019-04-16 17:48:21", 1_555_436_901_000),
        ("2019-04-16 17:35:39.001", 1_555_436_139_001),
        ("2019-04-16T17:48:21Z", 1_555_436_901_000),
        ("2019-04-16T19:48:21+02:00", 1_555_436_901_000),
        ("Tue, 16 Apr 2019 17:48:21 +0000", 1_555_436_901_000),
        (1_555_436_901, 1_555_436_901_000),
        (1_555_436_901.5, 1_555_436_901_500),
        (1_555_436_901_000, 1_555_436_901_000),
        ("1555436901", 1_555_436_901_000),
        ("1555436901000", 1_555_436_901_000),
        (b"2019-04-16 17:48:21", 1_555_436_901_000),
        (None, DEFAULT_FALLBACK_TIMESTAMP_MS),
        ("", DEFAULT_FALLBACK_TIMESTAMP_MS),
        ("   ", DEFAULT_FALLBACK_TIMESTAMP_MS),
        ("totally-broken-date", DEFAULT_FALLBACK_TIMESTAMP_MS),
        (float("nan"), DEFAULT_FALLBACK_TIMESTAMP_MS),
        (True, DEFAULT_FALLBACK_TIMESTAMP_MS),
    ],
)
def test_parse_legacy_timestamp_ms(raw: object, expected: int) -> None:
    assert parse_legacy_timestamp_ms(raw) == expected


def test_normalize_rel_path() -> None:
    assert normalize_rel_path(r"2019\4\16\abc.eml") == "2019/4/16/abc.eml"
    assert normalize_rel_path("/2019//04/16/abc.eml") == "2019/04/16/abc.eml"


def test_migrate_deduplicates_duplicate_v1_rel_paths(tmp_path: Path) -> None:
    """Reproduces #588 item 1: 1.98 re-downloading a deleted .eml inserts a second
    messages row with the same filename and repoints uids via REPLACE INTO uids.
    """
    from gyb.actions.maintenance import UpgradeDbOptions, run_upgrade_db
    from gyb.config.settings import GlobalOptions

    folder = tmp_path / "dup-v1-backup"
    folder.mkdir()
    eml_path = folder / "2019" / "4" / "16" / "16a2813ba1bcfd42.eml"
    eml_path.parent.mkdir(parents=True)
    eml_path.write_bytes(b"From: a@example.com\r\nMessage-ID: <m1@example.com>\r\n\r\nbody\r\n")

    db_path = folder / DB_FILENAME
    conn = sqlite3.connect(db_path)
    with conn:
        conn.executescript(
            """
            CREATE TABLE settings (name TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE messages (
                message_num INTEGER PRIMARY KEY,
                message_filename TEXT,
                message_internaldate TIMESTAMP,
                rfc822_msgid TEXT
            );
            CREATE TABLE uids (message_num INTEGER, uid TEXT PRIMARY KEY);
            CREATE TABLE labels (message_num INTEGER, label TEXT);

            INSERT INTO settings VALUES
                ('email_address', 'dup@example.com'),
                ('db_version', '6');

            -- Original row 1 left orphaned when 1.98 re-downloaded the .eml as row 3
            INSERT INTO messages VALUES
                (1, '2019\\4\\16\\16a2813ba1bcfd42.eml', '2019-04-16 17:48:21', '<m1@example.com>'),
                (2, '2019/4/16/other.eml', '2019-04-16 18:00:00', '<m2@example.com>'),
                (3, '2019/4/16/16a2813ba1bcfd42.eml', '2019-04-16 17:48:21', NULL);

            INSERT INTO uids VALUES
                (3, '16a2813ba1bcfd42'),
                (2, 'other_uid');

            INSERT INTO labels VALUES
                (1, 'StaleLabelBeforeQuarantine'),
                (3, 'INBOX'),
                (3, 'CurrentLabel'),
                (2, 'SENT');
            """
        )
    conn.close()

    # Read-only mode deduplicates without modifying the 1.98 database
    with SqliteBackupRepository(folder, read_only=True) as ro_repo:
        assert ro_repo.count_messages() == 2
        ro_msgs = {m.rel_path: m for m in ro_repo.iter_messages_for_restore()}
        assert set(ro_msgs.keys()) == {"2019/4/16/16a2813ba1bcfd42.eml", "2019/4/16/other.eml"}
        winner_ro = ro_msgs["2019/4/16/16a2813ba1bcfd42.eml"]
        assert winner_ro.id == 3
        assert winner_ro.gmail_id == "16a2813ba1bcfd42"
        assert winner_ro.rfc822_msgid == "<m1@example.com>"
        assert winner_ro.labels == ("CurrentLabel", "INBOX")

    # Dry-run upgrade reports deduplicated counts accurately
    opts = GlobalOptions(config_dir=tmp_path / "cfg", no_update_check=True)
    dry_report = run_upgrade_db(opts, UpgradeDbOptions(folder=folder, dry_run=True))
    assert dry_report.messages_count == 2
    assert dry_report.labels_count == 3
    assert dry_report.message_labels_count == 3

    # Full v200 migration succeeds cleanly without UNIQUE constraint failure
    report = migrate_v1_to_v200(db_path)
    assert report.migrated is True
    assert report.messages_migrated == 2
    assert report.duplicates_deduplicated == 1
    assert report.labels_migrated == 3
    assert report.message_labels_migrated == 3

    with SqliteBackupRepository(folder) as repo:
        assert repo.count_messages() == 2
        msgs = {m.rel_path: m for m in repo.iter_messages_for_restore()}
        winner = msgs["2019/4/16/16a2813ba1bcfd42.eml"]
        assert winner.id == 3
        assert winner.gmail_id == "16a2813ba1bcfd42"
        assert winner.rfc822_msgid == "<m1@example.com>"
        assert winner.labels == ("CurrentLabel", "INBOX")
