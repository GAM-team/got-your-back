"""Unit tests for ``gyb.storage.resume``."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from gyb.exceptions import SchemaVersionError
from gyb.storage.resume import (
    RESUME_SCHEMA_VERSION,
    RestoreResumeStore,
    resolve_resume_db_path,
)


def test_fresh_resume_store_lifecycle(tmp_path: Path) -> None:
    db_path = resolve_resume_db_path(tmp_path, "target@example.com")
    assert db_path == tmp_path / "target@example.com-restored.sqlite"

    with RestoreResumeStore(db_path) as store:
        assert store.backup_path is None
        assert store.completed_keys() == set()

        store.mark_restored("1", "gmail_id_1")
        store.mark_restored_batch([("2", "gmail_id_2"), ("3", None)])
        assert store.completed_keys() == {"1", "2", "3"}

        # --no-resume resets cleanly
        store.reset()
        assert store.completed_keys() == set()

    conn = sqlite3.connect(db_path)
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == RESUME_SCHEMA_VERSION
    finally:
        conn.close()


@pytest.mark.parametrize(
    ("column_type", "sample_keys"),
    [
        ("INTEGER", [1, 2, 11]),
        ("TEXT", ["a1b2c3d4e5", "f6e7d8c9b0"]),
    ],
)
def test_legacy_19x_resume_db_ignored_by_default_and_trusted_on_opt_in(
    tmp_path: Path,
    column_type: str,
    sample_keys: list[int | str],
) -> None:
    # 1. Default (trust_v1_resume=False): unverified 1.9x rows are NOT trusted (#588 item 2)
    untrusted_path = tmp_path / "untrusted-restored.sqlite"
    conn = sqlite3.connect(untrusted_path)
    with conn:
        conn.execute(f"CREATE TABLE restored_messages (message_num {column_type} PRIMARY KEY)")
        conn.executemany(
            "INSERT INTO restored_messages (message_num) VALUES (?)",
            [(k,) for k in sample_keys],
        )
    conn.close()

    with RestoreResumeStore(untrusted_path) as store:
        assert store.had_legacy_v1_records is True
        assert store.legacy_v1_count == len(sample_keys)
        assert store.imported_legacy_v1 is False
        assert store.backup_path == untrusted_path.with_name(f"{untrusted_path.name}.v1.bak")
        assert store.backup_path is not None
        assert store.backup_path.is_file()
        assert store.completed_keys() == set()
        store.mark_restored("new-key", "gid-99")
        assert store.completed_keys() == {"new-key"}

    # Verify .v1.bak preserves the untouched 1.9x restored_messages rows (#588 item 3)
    bak_conn = sqlite3.connect(f"file:{untrusted_path}.v1.bak?mode=ro", uri=True)
    try:
        assert bak_conn.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        assert bak_conn.execute("PRAGMA user_version").fetchone()[0] == 0
        bak_rows = [r[0] for r in bak_conn.execute("SELECT message_num FROM restored_messages")]
        assert bak_rows == sample_keys
    finally:
        bak_conn.close()

    conn = sqlite3.connect(untrusted_path)
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == RESUME_SCHEMA_VERSION
        tables = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
        }
        assert "restored_messages" not in tables
        assert "restored_items" in tables
    finally:
        conn.close()

    # 2. Opt-in (trust_v1_resume=True): imports legacy rows into restored_items
    trusted_path = tmp_path / "trusted-restored.sqlite"
    conn = sqlite3.connect(trusted_path)
    with conn:
        conn.execute(f"CREATE TABLE restored_messages (message_num {column_type} PRIMARY KEY)")
        conn.executemany(
            "INSERT INTO restored_messages (message_num) VALUES (?)",
            [(k,) for k in sample_keys],
        )
    conn.close()

    # Pre-existing .v1.bak is never clobbered
    sentinel = trusted_path.with_name(f"{trusted_path.name}.v1.bak")
    sentinel.write_bytes(b"PRE_EXISTING_V1_BAK")

    with RestoreResumeStore(trusted_path, trust_v1_resume=True) as store:
        assert store.had_legacy_v1_records is True
        assert store.legacy_v1_count == len(sample_keys)
        assert store.imported_legacy_v1 is True
        assert store.backup_path is not None
        assert store.backup_path != sentinel
        assert store.backup_path.is_file()
        assert sentinel.read_bytes() == b"PRE_EXISTING_V1_BAK"
        assert store.completed_keys() == {str(k) for k in sample_keys}


def test_read_only_source_places_resume_db_in_config_dir(tmp_path: Path) -> None:
    source_folder = tmp_path / "readonly-media"
    source_folder.mkdir()
    config_dir = tmp_path / "gyb-config"

    ro_path = resolve_resume_db_path(
        source_folder,
        "target@example.com",
        read_only_source=True,
        config_dir=config_dir,
    )
    assert ro_path.parent == config_dir / "resume"
    assert ro_path.name.endswith("-target@example.com-restored.sqlite")

    # Source folder remains completely untouched when opening the resume store
    with RestoreResumeStore(ro_path) as store:
        store.mark_restored("42", "gid42")
        assert "42" in store.completed_keys()
    assert list(source_folder.iterdir()) == []


def test_unsupported_resume_schema_version_raises(tmp_path: Path) -> None:
    db_path = tmp_path / "bad-restored.sqlite"
    conn = sqlite3.connect(db_path)
    with conn:
        conn.execute("PRAGMA user_version = 999")
    conn.close()

    with pytest.raises(SchemaVersionError):
        RestoreResumeStore(db_path)


def test_concurrent_resume_store_locks_out_second_runner(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reproduces #588 item 5: concurrent restores targeting the same resume DB fail fast."""
    import errno
    import sys

    from gyb.exceptions import StorageError
    from gyb.storage.lock import ProcessFileLock

    db_path = tmp_path / "target@example.com-restored.sqlite"
    with RestoreResumeStore(db_path) as first_store:
        first_store.mark_restored("1", "gid1")
        with pytest.raises(StorageError, match="Another GYB process is already using") as exc_info:
            RestoreResumeStore(db_path)
        assert exc_info.value.exit_code == 8
        if sys.platform != "win32":
            assert "pid=" in str(exc_info.value)

    # Once first store closes, a subsequent run acquires the lock cleanly
    with RestoreResumeStore(db_path) as second_store:
        assert second_store.completed_keys() == {"1"}

    # Fallback sidecar lock works when filesystem rejects flock with ENOSYS
    def _enosys_lock(_fd: int) -> None:
        raise OSError(errno.ENOSYS, "Function not implemented")

    monkeypatch.setattr("gyb.storage.lock._try_os_lock", _enosys_lock)
    fb_target = tmp_path / "nfs-resume.sqlite"
    with (
        ProcessFileLock(fb_target, description="NFS resume DB"),
        pytest.raises(StorageError, match="Another GYB process is already using"),
        ProcessFileLock(fb_target, description="NFS resume DB"),
    ):
        pass
    # Fallback sidecar is removed on release
    with ProcessFileLock(fb_target, description="NFS resume DB"):
        pass
