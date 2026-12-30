"""Unit tests for ``gyb.storage.sqlite_repo``."""

from __future__ import annotations

import hashlib
import shutil
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest

from gyb.config.constants import LabelType
from gyb.exceptions import AccountMismatchError, SchemaVersionError, StorageError
from gyb.storage.base import BackupRepository, NewBackupMessage, StoredMessage
from gyb.storage.migrations import SCHEMA_VERSION
from gyb.storage.sqlite_repo import DB_FILENAME, SqliteBackupRepository

SAMPLES_GYB_DIR = Path(__file__).resolve().parents[1] / "samples" / "gyb-format"


def _make_raw_eml(msgid: str, subject: str = "Test", body: str = "Hello world") -> bytes:
    return (
        f"From: sender@example.com\r\n"
        f"To: receiver@example.com\r\n"
        f"Date: Tue, 16 Apr 2019 17:48:21 +0000\r\n"
        f"Message-ID: {msgid}\r\n"
        f"Subject: {subject}\r\n"
        f"\r\n"
        f"{body}\r\n"
    ).encode()


def test_fresh_v200_repo_schema_and_pragmas(tmp_path: Path) -> None:
    folder = tmp_path / "backup"
    with SqliteBackupRepository(folder, account_email="user@example.com") as repo:
        assert isinstance(repo, BackupRepository)
        assert repo.account_email == "user@example.com"
        assert repo.count_messages() == 0

    conn = sqlite3.connect(folder / DB_FILENAME)
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
        assert str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower() == "wal"
        tables = {
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        }
        assert tables == {"metadata", "messages", "labels", "message_labels"}
    finally:
        conn.close()


def test_account_ownership_guard(tmp_path: Path) -> None:
    folder = tmp_path / "backup"
    with SqliteBackupRepository(folder) as repo:
        initial_email = repo.account_email
        assert initial_email is None
        repo.validate_account_for_write("Alice@Example.com")
        assert repo.account_email == "Alice@Example.com"
        # Case-insensitive match succeeds
        repo.validate_account_for_write("alice@example.com")
        # Different account fails with AccountMismatchError (exit code 5)
        with pytest.raises(AccountMismatchError) as exc_info:
            repo.validate_account_for_write("bob@example.com")
        assert exc_info.value.exit_code == 5

    # Restoring from another account's folder does not call validate_account_for_write
    with SqliteBackupRepository(folder, read_only=True) as ro_repo:
        assert ro_repo.account_email == "Alice@Example.com"
        assert list(ro_repo.iter_messages_for_restore()) == []


def test_store_messages_atomic_write_and_disk_check(tmp_path: Path) -> None:
    folder = tmp_path / "backup"
    ts_old = int(datetime(2024, 1, 5, 10, 0, 0, tzinfo=UTC).timestamp() * 1000)
    ts_new = int(datetime(2025, 3, 14, 15, 30, 0, tzinfo=UTC).timestamp() * 1000)
    raw1 = _make_raw_eml("<msg1@example.com>", "First")
    raw2 = _make_raw_eml("<msg2@example.com>", "Second")

    with SqliteBackupRepository(folder, account_email="user@example.com") as repo:
        stored = repo.store_messages(
            [
                NewBackupMessage(
                    gmail_id="18f1000000000001",
                    thread_id="t1",
                    internal_date_ms=ts_old,
                    raw_bytes=raw1,
                    labels=[("INBOX", LabelType.SYSTEM), ("Work/Projects", LabelType.USER)],
                ),
                NewBackupMessage(
                    gmail_id="18f1000000000002",
                    thread_id="t2",
                    internal_date_ms=ts_new,
                    raw_bytes=raw2,
                    labels=[("SENT", LabelType.SYSTEM)],
                ),
            ]
        )
        assert stored == 2
        assert repo.count_messages() == 2

        # Files stored under YYYY/MM/DD/<gmail_id>.eml in UTC
        eml1 = folder / "2024/01/05/18f1000000000001.eml"
        eml2 = folder / "2025/03/14/18f1000000000002.eml"
        assert eml1.is_file()
        assert eml2.is_file()
        assert eml1.read_bytes() == raw1

        assert repo.existing_gmail_ids(["18f1000000000001", "18f1000000000002", "missing"]) == {
            "18f1000000000001",
            "18f1000000000002",
        }

        # Restore iterator yields newest first
        msgs = list(repo.iter_messages_for_restore())
        assert [m.gmail_id for m in msgs] == ["18f1000000000002", "18f1000000000001"]
        assert msgs[1].rfc822_msgid == "<msg1@example.com>"
        assert msgs[1].size_bytes == len(raw1)
        assert msgs[1].sha256 == hashlib.sha256(raw1).hexdigest()
        assert msgs[1].labels == ("INBOX", "Work/Projects")
        assert repo.read_raw_message(msgs[1]) == raw1

        # Manual deletion of .eml causes existing_gmail_ids to exclude it
        eml1.unlink()
        assert repo.existing_gmail_ids(["18f1000000000001", "18f1000000000002"]) == {
            "18f1000000000002"
        }

        # Re-storing the deleted message updates the existing row cleanly
        re_stored = repo.store_messages(
            [
                NewBackupMessage(
                    gmail_id="18f1000000000001",
                    thread_id="t1-updated",
                    internal_date_ms=ts_old,
                    raw_bytes=raw1,
                    labels=[("STARRED", LabelType.SYSTEM)],
                )
            ]
        )
        assert re_stored == 1
        assert repo.count_messages() == 2
        assert "18f1000000000001" in repo.existing_gmail_ids(["18f1000000000001"])
        msgs_after = list(repo.iter_messages_for_restore())
        assert msgs_after[1].thread_id == "t1-updated"
        assert msgs_after[1].labels == ("STARRED",)


def test_existing_gmail_ids_chunks_large_candidate_lists(tmp_path: Path) -> None:
    folder = tmp_path / "backup"
    with SqliteBackupRepository(folder, account_email="user@example.com") as repo:
        repo.store_messages(
            [
                NewBackupMessage(
                    gmail_id="aaaa1111bbbb2222",
                    thread_id=None,
                    internal_date_ms=1_700_000_000_000,
                    raw_bytes=_make_raw_eml("<x@example.com>"),
                    labels=[],
                )
            ]
        )
        candidates = [f"id-{i:04d}" for i in range(1200)] + ["aaaa1111bbbb2222"]
        assert repo.existing_gmail_ids(candidates) == {"aaaa1111bbbb2222"}


def test_refresh_message_labels(tmp_path: Path) -> None:
    folder = tmp_path / "backup"
    with SqliteBackupRepository(folder, account_email="user@example.com") as repo:
        repo.store_messages(
            [
                NewBackupMessage(
                    gmail_id="16a281f4eb2462ec",
                    thread_id="t1",
                    internal_date_ms=1_700_000_000_000,
                    raw_bytes=_make_raw_eml("<m@example.com>"),
                    labels=[("INBOX", LabelType.SYSTEM), ("OldLabel", LabelType.USER)],
                )
            ]
        )
        assert repo.refresh_message_labels("unknown-id", [("INBOX", LabelType.SYSTEM)]) is False
        assert (
            repo.refresh_message_labels(
                "16a281f4eb2462ec",
                [("INBOX", LabelType.SYSTEM), ("NewLabel", LabelType.USER)],
            )
            is True
        )
        msg = next(repo.iter_messages_for_restore())
        assert msg.labels == ("INBOX", "NewLabel")

        # Clearing all labels works cleanly
        assert repo.refresh_message_labels("16a281f4eb2462ec", []) is True
        msg_cleared = next(repo.iter_messages_for_restore())
        assert msg_cleared.labels == ()


def test_read_raw_message_guards_traversal_and_missing(tmp_path: Path) -> None:
    folder = tmp_path / "backup"
    with SqliteBackupRepository(folder, account_email="user@example.com") as repo:
        bad_msg = StoredMessage(
            id=1,
            gmail_id="abc",
            thread_id=None,
            rfc822_msgid=None,
            internal_date_ms=1000,
            size_bytes=None,
            sha256=None,
            rel_path="../../etc/passwd",
            labels=(),
        )
        with pytest.raises(StorageError, match="escapes backup directory"):
            repo.read_raw_message(bad_msg)

        missing_msg = StoredMessage(
            id=2,
            gmail_id="def",
            thread_id=None,
            rfc822_msgid=None,
            internal_date_ms=1000,
            size_bytes=None,
            sha256=None,
            rel_path="2025/01/01/missing.eml",
            labels=(),
        )
        with pytest.raises(StorageError, match="not found"):
            repo.read_raw_message(missing_msg)

        # Stored SHA-256 mismatch raises IntegrityError unless verify_integrity=False (#588 #6)
        from gyb.exceptions import IntegrityError

        repo.store_messages(
            [
                NewBackupMessage(
                    gmail_id="18f2000000000001",
                    thread_id=None,
                    internal_date_ms=1_700_000_000_000,
                    raw_bytes=_make_raw_eml("<intact@example.com>", body="intact payload"),
                    labels=[],
                )
            ]
        )
        stored_msg = next(repo.iter_messages_for_restore())
        eml_file = folder / stored_msg.rel_path
        eml_file.write_bytes(b"From: damaged@example.com\r\n\r\ntampered\r\n")

        with pytest.raises(IntegrityError, match="SHA-256 integrity mismatch") as exc_info:
            repo.read_raw_message(stored_msg)
        assert exc_info.value.expected_sha256 == stored_msg.sha256
        assert exc_info.value.actual_bytes == len(eml_file.read_bytes())
        assert repo.read_raw_message(stored_msg, verify_integrity=False).endswith(b"tampered\r\n")


def test_reindex_populates_metadata_indexes_untracked_and_detects_corruption(
    tmp_path: Path,
) -> None:
    work = tmp_path / "gyb-copy"
    shutil.copytree(SAMPLES_GYB_DIR, work)

    with SqliteBackupRepository(work) as repo:
        assert repo.migration_report is not None
        assert repo.migration_report.migrated is True

        # Initial reindex populates rfc822_msgid, size_bytes, sha256 on all 11 migrated rows
        report1 = repo.reindex(verify_hashes=True)
        assert report1.total_db_messages == 11
        assert report1.updated_metadata == 11
        assert report1.indexed_untracked_files == 0
        assert report1.missing_files == ()
        assert report1.corrupt_hashes == ()

        # Add an untracked .eml file with a Gmail-like hex stem and another non-hex stem
        untracked_hex = work / "2020/05/06/abcdef1234567890.eml"
        untracked_hex.parent.mkdir(parents=True, exist_ok=True)
        untracked_hex.write_bytes(_make_raw_eml("<untracked-hex@example.com>"))

        untracked_named = work / "2020/05/06/manual-note.eml"
        untracked_named.write_bytes(_make_raw_eml("<untracked-named@example.com>"))

        # Corrupt one existing .eml file and delete another
        corrupt_target = work / "2019/4/16/16a281f4eb2462ec.eml"
        orig_sha256 = hashlib.sha256(corrupt_target.read_bytes()).hexdigest()
        orig_size = len(corrupt_target.read_bytes())
        corrupt_target.write_bytes(corrupt_target.read_bytes() + b"\nCORRUPTED")
        missing_target = work / "2019/4/16/16a2813ba1bcfd42.eml"
        missing_target.unlink()

        report2 = repo.reindex(verify_hashes=True, prune_missing=False)
        assert report2.indexed_untracked_files == 2
        assert report2.missing_files == ("2019/4/16/16a2813ba1bcfd42.eml",)
        assert report2.corrupt_hashes == ("2019/4/16/16a281f4eb2462ec.eml",)
        assert report2.removed_missing == 0
        assert report2.total_db_messages == 13
        assert "abcdef1234567890" in repo.existing_gmail_ids(["abcdef1234567890"])

        # Regression (#566): stored sha256/size_bytes must NOT be overwritten with corrupt bytes,
        # so a subsequent --verify-hashes run still detects the exact same mismatch.
        corrupt_row = next(
            m
            for m in repo.iter_messages_for_restore()
            if m.rel_path == "2019/4/16/16a281f4eb2462ec.eml"
        )
        assert corrupt_row.sha256 == orig_sha256
        assert corrupt_row.size_bytes == orig_size
        report2_repeat = repo.reindex(verify_hashes=True, prune_missing=False)
        assert report2_repeat.corrupt_hashes == ("2019/4/16/16a281f4eb2462ec.eml",)

        # Prune missing row
        report3 = repo.reindex(prune_missing=True)
        assert report3.removed_missing == 1
        assert report3.total_db_messages == 12


def test_read_only_mode_on_unmigrated_v6_writes_zero_bytes(tmp_path: Path) -> None:
    work = tmp_path / "gyb-ro"
    shutil.copytree(SAMPLES_GYB_DIR, work)
    before_files = sorted(p.relative_to(work).as_posix() for p in work.rglob("*"))
    before_hash = hashlib.sha256((work / DB_FILENAME).read_bytes()).hexdigest()

    with SqliteBackupRepository(work, read_only=True) as repo:
        assert repo.account_email == "gyb-travis-1@pdl.jaylee.us"
        assert repo.count_messages() == 11
        assert repo.existing_gmail_ids(["16a281f4eb2462ec", "16a2813ba1bcfd42", "nope"]) == {
            "16a281f4eb2462ec",
            "16a2813ba1bcfd42",
        }
        msgs = list(repo.iter_messages_for_restore())
        assert len(msgs) == 11
        # Verify UID-less row 11 is present
        row11 = next(m for m in msgs if m.id == 11)
        assert row11.gmail_id is None
        assert row11.rel_path == "2019/4/16/baddate.eml"
        assert row11.internal_date_ms == 1_555_436_139_001
        assert b"CONFIRM s1904162147276305" in repo.read_raw_message(row11)

        # Write operations are rejected on read-only repo
        with pytest.raises(StorageError, match="read-only"):
            repo.store_messages([])
        with pytest.raises(StorageError, match="read-only"):
            repo.refresh_message_labels("16a281f4eb2462ec", [])
        with pytest.raises(StorageError, match="read-only"):
            repo.reindex()
        with pytest.raises(StorageError, match="read-only"):
            repo.validate_account_for_write("gyb-travis-1@pdl.jaylee.us")

    after_files = sorted(p.relative_to(work).as_posix() for p in work.rglob("*"))
    after_hash = hashlib.sha256((work / DB_FILENAME).read_bytes()).hexdigest()
    assert after_files == before_files
    assert after_hash == before_hash
    assert not (work / "msg-db.sqlite.v1.bak").exists()
    assert not (work / "msg-db.sqlite-wal").exists()
    assert not (work / "msg-db.sqlite-shm").exists()


def test_read_only_missing_or_empty_db_errors(tmp_path: Path) -> None:
    with pytest.raises(StorageError, match="not found"):
        SqliteBackupRepository(tmp_path / "does-not-exist", read_only=True)

    empty_dir = tmp_path / "empty-db"
    empty_dir.mkdir()
    sqlite3.connect(empty_dir / DB_FILENAME).close()
    with pytest.raises(SchemaVersionError):
        SqliteBackupRepository(empty_dir, read_only=True)


def test_auto_migrate_false_rejects_legacy_db(tmp_path: Path) -> None:
    work = tmp_path / "legacy-no-auto"
    shutil.copytree(SAMPLES_GYB_DIR, work)
    with pytest.raises(SchemaVersionError, match="upgrade-db"):
        SqliteBackupRepository(work, auto_migrate=False)


def test_special_uri_chars_in_backup_folder_path(tmp_path: Path) -> None:
    work = tmp_path / "Backup #1 & 100%Test"
    shutil.copytree(SAMPLES_GYB_DIR, work)
    with SqliteBackupRepository(work, read_only=True) as ro_repo:
        assert ro_repo.count_messages() == 11
    with SqliteBackupRepository(work, account_email="gyb-travis-1@pdl.jaylee.us") as rw_repo:
        assert rw_repo.count_messages() == 11
        assert rw_repo.migration_report is not None
        assert rw_repo.migration_report.migrated is True


def test_network_storage_delete_journal_wal_fallback_retry_and_manifest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import os

    from gyb.storage.migrations import apply_rw_pragmas
    from gyb.storage.resume import RestoreResumeStore
    from gyb.storage.sqlite_repo import _atomic_write_bytes  # pyright: ignore[reportPrivateUsage]

    # 1. --network-storage uses DELETE journal mode and 30s busy_timeout on repo + resume store
    net_dir = tmp_path / "net-bkp"
    with SqliteBackupRepository(
        net_dir, account_email="u@example.com", network_storage=True
    ) as repo:
        assert repo.journal_mode == "delete"
        assert not (net_dir / f"{DB_FILENAME}-wal").exists()
        assert not (net_dir / f"{DB_FILENAME}-shm").exists()

    with RestoreResumeStore(net_dir / "u@example.com-restored.sqlite", network_storage=True) as rs:
        assert rs.journal_mode == "delete"
        rs.mark_restored("k1", "g1")
        assert len(rs.completed_keys()) == 1

    # 2. Automatic WAL -> DELETE fallback when filesystem rejects WAL (#579)
    class _WalRejectingConn:
        def __init__(self) -> None:
            self.pragmas: list[str] = []

        def execute(self, sql: str) -> None:
            self.pragmas.append(sql)
            if "journal_mode = WAL" in sql:
                raise sqlite3.OperationalError("disk I/O error")

    fake_conn = _WalRejectingConn()
    mode = apply_rw_pragmas(fake_conn)  # type: ignore[arg-type]
    assert mode == "delete"
    assert "PRAGMA journal_mode = DELETE" in fake_conn.pragmas
    assert "--network-storage" in capsys.readouterr().err

    # 3. _atomic_write_bytes retries transient PermissionError under network_storage=True
    orig_replace = os.replace
    attempts = 0

    def _flaky_replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise PermissionError("OneDrive lock")
        orig_replace(src, dst)

    def _noop_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(os, "replace", _flaky_replace)
    monkeypatch.setattr("gyb.storage.sqlite_repo.time.sleep", _noop_sleep)
    target = tmp_path / "retry.eml"
    _atomic_write_bytes(target, b"From: a@b.com\r\n\r\nhi", network_storage=True)
    assert attempts == 3
    assert target.read_bytes() == b"From: a@b.com\r\n\r\nhi"

    # 4. Windows manifest declares longPathAware=true (#579)
    manifest = (
        Path(__file__).resolve().parents[2] / "tools" / "packaging" / "gyb.exe.manifest"
    ).read_text(encoding="utf-8")
    assert "longPathAware" in manifest
    assert ">true<" in manifest


def test_store_messages_reconciles_existing_uidless_rel_path_row(tmp_path: Path) -> None:
    folder = tmp_path / "uidless-relpath"
    ts_ms = int(datetime(2024, 1, 5, 10, 0, 0, tzinfo=UTC).timestamp() * 1000)
    raw = _make_raw_eml("<reconcile@example.com>")

    with SqliteBackupRepository(folder, account_email="user@example.com") as repo:
        # Insert a UID-less row occupying the target rel_path
        with repo._conn:  # pyright: ignore[reportPrivateUsage]
            repo._conn.execute(  # pyright: ignore[reportPrivateUsage]
                """
                INSERT INTO messages (
                    gmail_id, thread_id, rfc822_msgid, internal_date_ms,
                    size_bytes, sha256, rel_path, is_chat, backed_up_at_ms
                ) VALUES (NULL, NULL, NULL, ?, NULL, NULL, '2024/01/05/18f1000000000099.eml', 0, ?)
                """,
                (ts_ms, ts_ms),
            )

        stored = repo.store_messages(
            [
                NewBackupMessage(
                    gmail_id="18f1000000000099",
                    thread_id="t99",
                    internal_date_ms=ts_ms,
                    raw_bytes=raw,
                    labels=[("INBOX", LabelType.SYSTEM)],
                )
            ]
        )
        assert stored == 1
        assert repo.count_messages() == 1
        msgs = list(repo.iter_messages_for_restore())
        assert msgs[0].gmail_id == "18f1000000000099"
        assert msgs[0].labels == ("INBOX",)


def test_sqlite_repo_write_lock_blocks_concurrent_writers_allows_ro_readers(
    tmp_path: Path,
) -> None:
    folder = tmp_path / "locked-repo"
    with SqliteBackupRepository(folder, account_email="user@example.com") as writer:
        assert writer.count_messages() == 0
        # Second writer fails fast with StorageError (exit 8)
        with pytest.raises(StorageError, match="Another GYB process is already using") as exc_info:
            SqliteBackupRepository(folder, account_email="user@example.com")
        assert exc_info.value.exit_code == 8

        # Read-only readers still succeed concurrently without acquiring a write lock
        with (
            SqliteBackupRepository(folder, read_only=True) as ro1,
            SqliteBackupRepository(folder, read_only=True) as ro2,
        ):
            assert ro1.count_messages() == 0
            assert ro2.count_messages() == 0
