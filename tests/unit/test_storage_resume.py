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
        assert store.count() == 0
        assert store.completed_keys() == set()
        assert store.is_restored("1") is False

        store.mark_restored("1", "gmail_id_1")
        store.mark_restored_batch([("2", "gmail_id_2"), ("3", None)])
        assert store.count() == 3
        assert store.is_restored("1") is True
        assert store.is_restored("3") is True
        assert store.completed_keys() == {"1", "2", "3"}

        # --no-resume resets cleanly
        store.reset()
        assert store.count() == 0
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
def test_auto_upgrade_legacy_19x_resume_db(
    tmp_path: Path,
    column_type: str,
    sample_keys: list[int | str],
) -> None:
    db_path = tmp_path / "user@example.com-restored.sqlite"
    conn = sqlite3.connect(db_path)
    with conn:
        conn.execute(f"CREATE TABLE restored_messages (message_num {column_type} PRIMARY KEY)")
        conn.executemany(
            "INSERT INTO restored_messages (message_num) VALUES (?)",
            [(k,) for k in sample_keys],
        )
    conn.close()

    with RestoreResumeStore(db_path) as store:
        expected = {str(k) for k in sample_keys}
        assert store.completed_keys() == expected
        assert store.count() == len(expected)
        store.mark_restored("new-key", "gid-99")
        assert store.is_restored("new-key") is True

    conn = sqlite3.connect(db_path)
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
        assert store.is_restored("42") is True
    assert list(source_folder.iterdir()) == []


def test_unsupported_resume_schema_version_raises(tmp_path: Path) -> None:
    db_path = tmp_path / "bad-restored.sqlite"
    conn = sqlite3.connect(db_path)
    with conn:
        conn.execute("PRAGMA user_version = 999")
    conn.close()

    with pytest.raises(SchemaVersionError):
        RestoreResumeStore(db_path)
