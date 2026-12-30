"""Companion SQLite restore-progress store with automatic 1.9x upgrade."""

from __future__ import annotations

import hashlib
import sqlite3
import time
from collections.abc import Sequence
from pathlib import Path
from types import TracebackType
from typing import Self

from gyb.config.paths import resolve_config_dir
from gyb.exceptions import SchemaVersionError
from gyb.storage.lock import ProcessFileLock
from gyb.storage.migrations import (
    apply_rw_pragmas,
    create_v1_backup,
    restore_from_v1_backup,
    sqlite_ro_uri,
)

RESUME_SCHEMA_VERSION = 200


def resolve_resume_db_path(
    source_folder: Path,
    target_email: str,
    *,
    read_only_source: bool = False,
    config_dir: Path | None = None,
) -> Path:
    """Resolve the companion restore-resume SQLite path.

    When ``read_only_source`` is ``False``, stores ``<target_email>-restored.sqlite``
    directly inside ``source_folder``. When ``read_only_source`` is ``True``, places
    the resume DB under ``<config_dir>/resume/<folder_hash>-<target_email>-restored.sqlite``
    so read-only media still supports resumable restores.
    """
    filename = f"{target_email}-restored.sqlite"
    if not read_only_source:
        return source_folder / filename

    base_config = config_dir if config_dir is not None else resolve_config_dir()
    folder_hash = hashlib.sha256(str(source_folder.resolve()).encode("utf-8")).hexdigest()[:16]
    return base_config / "resume" / f"{folder_hash}-{filename}"


def mbox_resume_keys(root: Path, file_path: Path, index_1based: int) -> tuple[str, tuple[str, ...]]:
    """Compute canonical relative POSIX MD5 resume key and legacy 1.9x absolute keys."""
    rel_posix = file_path.name if root.is_file() else file_path.relative_to(root).as_posix()
    rel_key = hashlib.md5(f"{rel_posix}-{index_1based}".encode()).hexdigest()[:25]
    legacy_raw = hashlib.md5(f"{file_path}-{index_1based}".encode()).hexdigest()[:25]
    legacy_resolved = hashlib.md5(f"{file_path.resolve()}-{index_1based}".encode()).hexdigest()[:25]
    legacy_keys = tuple(dict.fromkeys((legacy_raw, legacy_resolved)))
    return rel_key, legacy_keys


class RestoreResumeStore:
    """SQLite store tracking restored item keys for resumable restores."""

    def __init__(
        self,
        db_path: Path,
        *,
        network_storage: bool = False,
        trust_v1_resume: bool = False,
    ) -> None:
        self.db_path = db_path
        self.network_storage = network_storage
        self.trust_v1_resume = trust_v1_resume
        self.had_legacy_v1_records = False
        self.legacy_v1_count = 0
        self.imported_legacy_v1 = False
        self.backup_path: Path | None = None
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._closed = False
        self._lock = ProcessFileLock(
            self.db_path,
            description=f"restore resume database '{self.db_path}'",
        )
        self._lock.acquire()
        conn: sqlite3.Connection | None = None
        try:
            if self._needs_legacy_v1_backup():
                self.backup_path = create_v1_backup(self.db_path)
            conn = sqlite3.connect(self.db_path)
            self._conn = conn
            self.journal_mode = apply_rw_pragmas(self._conn, network_storage=network_storage)
            self._initialize_or_upgrade()
        except Exception:
            if conn is not None:
                conn.close()
            if self.backup_path is not None:
                restore_from_v1_backup(self.db_path, self.backup_path)
            self._lock.release()
            raise

    def _needs_legacy_v1_backup(self) -> bool:
        """Return True if ``db_path`` is an existing legacy 1.9x ``restored_messages`` DB."""
        if not self.db_path.is_file() or self.db_path.stat().st_size == 0:
            return False
        conn = sqlite3.connect(sqlite_ro_uri(self.db_path), uri=True)
        try:
            row = conn.execute("PRAGMA user_version").fetchone()
            user_version = int(row[0]) if row is not None else 0
            if user_version != 0:
                return False
            has_legacy = (
                conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' "
                    "AND name = 'restored_messages'"
                ).fetchone()
                is not None
            )
            return has_legacy
        finally:
            conn.close()

    def _initialize_or_upgrade(self) -> None:
        row = self._conn.execute("PRAGMA user_version").fetchone()
        user_version = int(row[0]) if row is not None else 0

        if user_version == RESUME_SCHEMA_VERSION:
            with self._conn:
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS restored_items (
                        item_key          TEXT PRIMARY KEY,
                        restored_gmail_id TEXT,
                        restored_at_ms    INTEGER NOT NULL
                    ) WITHOUT ROWID, STRICT
                    """
                )
            return

        if user_version != 0:
            raise SchemaVersionError(
                f"Unsupported resume database schema version {user_version} in {self.db_path}."
            )

        has_legacy = (
            self._conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'restored_messages'"
            ).fetchone()
            is not None
        )
        now_ms = int(time.time() * 1000)

        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS restored_items (
                    item_key          TEXT PRIMARY KEY,
                    restored_gmail_id TEXT,
                    restored_at_ms    INTEGER NOT NULL
                ) WITHOUT ROWID, STRICT
                """
            )
            if has_legacy:
                self.had_legacy_v1_records = True
                count_row = self._conn.execute(
                    "SELECT COUNT(*) FROM restored_messages WHERE message_num IS NOT NULL"
                ).fetchone()
                self.legacy_v1_count = int(count_row[0]) if count_row is not None else 0
                if self.trust_v1_resume:
                    self._conn.execute(
                        """
                        INSERT OR IGNORE INTO restored_items (
                            item_key, restored_gmail_id, restored_at_ms
                        )
                        SELECT CAST(message_num AS TEXT), NULL, ?
                        FROM restored_messages
                        WHERE message_num IS NOT NULL
                        """,
                        (now_ms,),
                    )
                    self.imported_legacy_v1 = True
                self._conn.execute("DROP TABLE restored_messages")
            self._conn.execute(f"PRAGMA user_version = {RESUME_SCHEMA_VERSION}")

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        if not self._closed:
            try:
                self._conn.close()
            finally:
                self._lock.release()
                self._closed = True

    def reset(self) -> None:
        """Clear all recorded restored items (used by ``--no-resume``)."""
        with self._conn:
            self._conn.execute("DELETE FROM restored_items")

    def completed_keys(self) -> set[str]:
        """Return the set of all item keys already marked as restored."""
        rows = self._conn.execute("SELECT item_key FROM restored_items").fetchall()
        return {str(row[0]) for row in rows}

    def mark_restored(
        self,
        item_key: str,
        gmail_id: str | None = None,
    ) -> None:
        """Record ``item_key`` (and optional restored ``gmail_id``) as completed."""
        now_ms = int(time.time() * 1000)
        with self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO restored_items (
                    item_key, restored_gmail_id, restored_at_ms
                ) VALUES (?, ?, ?)
                """,
                (item_key, gmail_id, now_ms),
            )

    def mark_restored_batch(self, items: Sequence[tuple[str, str | None]]) -> None:
        """Record a batch of ``(item_key, gmail_id)`` entries in a single transaction."""
        if not items:
            return
        now_ms = int(time.time() * 1000)
        with self._conn:
            self._conn.executemany(
                """
                INSERT OR REPLACE INTO restored_items (
                    item_key, restored_gmail_id, restored_at_ms
                ) VALUES (?, ?, ?)
                """,
                [(key, gid, now_ms) for key, gid in items],
            )


__all__ = [
    "RESUME_SCHEMA_VERSION",
    "RestoreResumeStore",
    "mbox_resume_keys",
    "resolve_resume_db_path",
]
