"""Modernized WAL-mode SQLite v200 backup repository with read-only v1/v2 support."""

from __future__ import annotations

import contextlib
import email.parser
import email.policy
import email.utils
import hashlib
import os
import re
import sqlite3
import tempfile
import time
from collections.abc import Iterable, Iterator, Sequence
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Self

from gyb.config.constants import LabelType
from gyb.exceptions import AccountMismatchError, IntegrityError, SchemaVersionError, StorageError
from gyb.storage.base import (
    BackupRepository,
    MigrationReport,
    NewBackupMessage,
    ReindexReport,
    StoredMessage,
)
from gyb.storage.lock import ProcessFileLock
from gyb.storage.migrations import (
    DEFAULT_FALLBACK_TIMESTAMP_MS,
    apply_rw_pragmas,
    detect_schema_state,
    fetch_deduplicated_legacy_messages,
    initialize_v200_schema,
    migrate_v1_to_v200,
    normalize_rel_path,
    sqlite_ro_uri,
)

DB_FILENAME = "msg-db.sqlite"
_CHUNK_SIZE = 500
_GMAIL_HEX_ID_RE = re.compile(r"^[0-9a-fA-F]{12,32}$")
_HEADER_PARSER = email.parser.BytesHeaderParser(policy=email.policy.compat32)


def _extract_rfc822_msgid(raw_bytes: bytes) -> str | None:
    """Extract the ``Message-ID`` header value from raw RFC 5322 bytes, if present."""
    try:
        headers = _HEADER_PARSER.parsebytes(raw_bytes)
        raw_val = headers.get("message-id")
    except Exception:
        return None
    if not isinstance(raw_val, str):
        return None
    cleaned = raw_val.strip()
    return cleaned or None


def _extract_date_ms(raw_bytes: bytes, fallback_ms: int) -> int:
    """Extract ``Date`` header from raw RFC 5322 bytes as UTC epoch ms, or ``fallback_ms``."""
    try:
        headers = _HEADER_PARSER.parsebytes(raw_bytes)
        raw_val = headers.get("date")
    except Exception:
        return fallback_ms
    if not isinstance(raw_val, str) or not raw_val.strip():
        return fallback_ms
    try:
        dt = email.utils.parsedate_to_datetime(raw_val.strip())
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return round(dt.timestamp() * 1000.0)
    except (TypeError, ValueError, IndexError, OverflowError):
        return fallback_ms


def _atomic_write_bytes(
    dest: Path,
    data: bytes,
    *,
    network_storage: bool = False,
) -> None:
    """Atomically write ``data`` to ``dest`` via a sibling ``.tmp`` file and ``os.replace``.

    Under ``network_storage=True`` (SMB/NFS/OneDrive/AV-scanned shares), retries
    transient ``OSError`` / ``PermissionError`` failures during file creation or
    rename with short exponential backoff.
    """
    max_attempts = 5 if network_storage else 1
    last_exc: OSError | None = None

    for attempt in range(max_attempts):
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp_path: Path | None = None
        try:
            fd, tmp_name = tempfile.mkstemp(
                prefix=f".{dest.stem}-",
                suffix=".eml.tmp",
                dir=dest.parent,
            )
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
            os.replace(tmp_path, dest)
            return
        except OSError as exc:
            last_exc = exc
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
            if attempt + 1 < max_attempts:
                time.sleep(0.1 * (2**attempt))
                continue
            break

    raise StorageError(f"Failed to atomically write message file {dest}: {last_exc}") from last_exc


def _read_file_bytes(path: Path, *, network_storage: bool = False) -> bytes:
    """Read ``path`` bytes with transient retry backoff under ``network_storage=True``."""
    max_attempts = 5 if network_storage else 1
    last_exc: OSError | None = None
    for attempt in range(max_attempts):
        try:
            return path.read_bytes()
        except OSError as exc:
            last_exc = exc
            if attempt + 1 < max_attempts:
                time.sleep(0.1 * (2**attempt))
                continue
            break
    raise StorageError(f"Failed to read message file {path}: {last_exc}") from last_exc


def _build_new_rel_path(gmail_id: str, internal_date_ms: int) -> str:
    """Compute canonical GYB 2.0 relative path ``YYYY/MM/DD/<gmail_id>.eml`` in UTC."""
    try:
        dt = datetime.fromtimestamp(internal_date_ms / 1000.0, tz=UTC)
    except (OSError, OverflowError, ValueError):
        dt = datetime.fromtimestamp(DEFAULT_FALLBACK_TIMESTAMP_MS / 1000.0, tz=UTC)
    return f"{dt.year}/{dt.month:02d}/{dt.day:02d}/{gmail_id}.eml"


class SqliteBackupRepository(BackupRepository):
    """SQLite v200 backup repository with transparent read-only 1.9x compatibility."""

    def __init__(
        self,
        folder: Path,
        *,
        account_email: str | None = None,
        read_only: bool = False,
        auto_migrate: bool = True,
        network_storage: bool = False,
    ) -> None:
        self.folder = folder
        self.db_path = folder / DB_FILENAME
        self.read_only = read_only
        self.network_storage = network_storage
        self.journal_mode: str = "ro"
        self.migration_report: MigrationReport | None = None
        self._is_legacy_ro = False
        self._legacy_has_uids = False
        self._legacy_has_labels = False
        self._legacy_has_msgid = False
        self._closed = False
        self._lock: ProcessFileLock | None = None
        if not self.read_only:
            self.folder.mkdir(parents=True, exist_ok=True)
            self._lock = ProcessFileLock(
                self.db_path,
                description=f"backup folder '{self.folder}'",
            )
            self._lock.acquire()
        try:
            self._conn = self._open_connection(
                account_email=account_email,
                auto_migrate=auto_migrate,
            )
        except Exception:
            if self._lock is not None:
                self._lock.release()
            raise

    def _open_connection(
        self,
        *,
        account_email: str | None,
        auto_migrate: bool,
    ) -> sqlite3.Connection:
        if self.read_only:
            if not self.db_path.is_file():
                raise StorageError(f"Backup database not found: {self.db_path}")
            conn = sqlite3.connect(sqlite_ro_uri(self.db_path), uri=True)
            try:
                conn.execute(f"PRAGMA busy_timeout = {30000 if self.network_storage else 5000}")
                conn.execute("PRAGMA query_only = ON")
                state = detect_schema_state(conn)
                if state.kind == "v200":
                    self._is_legacy_ro = False
                elif state.kind == "legacy":
                    self._is_legacy_ro = True
                    tables = {
                        str(r[0])
                        for r in conn.execute(
                            "SELECT name FROM sqlite_master WHERE type = 'table'"
                        ).fetchall()
                    }
                    self._legacy_has_uids = "uids" in tables
                    self._legacy_has_labels = "labels" in tables
                    cols = {
                        str(r[1]) for r in conn.execute("PRAGMA table_info(messages)").fetchall()
                    }
                    self._legacy_has_msgid = "rfc822_msgid" in cols
                else:
                    raise SchemaVersionError(
                        f"Cannot open empty backup database in read-only mode: {self.db_path}"
                    )
            except Exception:
                conn.close()
                raise
            return conn

        # Read-write mode
        self.folder.mkdir(parents=True, exist_ok=True)
        db_exists = self.db_path.is_file() and self.db_path.stat().st_size > 0
        if db_exists:
            peek = sqlite3.connect(sqlite_ro_uri(self.db_path), uri=True)
            try:
                state = detect_schema_state(peek)
            finally:
                peek.close()

            if state.kind == "legacy":
                if not auto_migrate:
                    raise SchemaVersionError(
                        f"Backup database {self.db_path} uses legacy schema "
                        f"v{state.legacy_db_version}; run 'gyb upgrade-db' or open with "
                        f"--read-only."
                    )
                self.migration_report = migrate_v1_to_v200(
                    self.db_path,
                    network_storage=self.network_storage,
                )
            elif state.kind == "empty":
                init_conn = sqlite3.connect(self.db_path)
                try:
                    initialize_v200_schema(
                        init_conn,
                        account_email=account_email,
                        network_storage=self.network_storage,
                    )
                finally:
                    init_conn.close()
        else:
            init_conn = sqlite3.connect(self.db_path)
            try:
                initialize_v200_schema(
                    init_conn,
                    account_email=account_email,
                    network_storage=self.network_storage,
                )
            finally:
                init_conn.close()

        conn = sqlite3.connect(self.db_path)
        try:
            self.journal_mode = apply_rw_pragmas(conn, network_storage=self.network_storage)
            if account_email is not None:
                row = conn.execute(
                    "SELECT value FROM metadata WHERE key = 'account_email'"
                ).fetchone()
                if row is None:
                    with conn:
                        conn.execute(
                            "INSERT INTO metadata (key, value) VALUES ('account_email', ?)",
                            (account_email,),
                        )
        except Exception:
            conn.close()
            raise
        return conn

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
                if not self.read_only and self.journal_mode == "wal":
                    with contextlib.suppress(sqlite3.Error):
                        self._conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
                self._conn.close()
            finally:
                if self._lock is not None:
                    self._lock.release()
                self._closed = True

    def _require_writable(self, operation: str) -> None:
        if self.read_only:
            raise StorageError(f"Cannot perform '{operation}' on a read-only backup repository.")

    def _resolve_safe_path(self, rel_path: str) -> Path:
        normalized = normalize_rel_path(rel_path)
        root_resolved = self.folder.resolve()
        candidate = (root_resolved / normalized).resolve()
        if not candidate.is_relative_to(root_resolved):
            raise StorageError(f"Message path escapes backup directory: {rel_path!r}")
        return candidate

    @property
    def account_email(self) -> str | None:
        if self._is_legacy_ro:
            row = self._conn.execute(
                "SELECT value FROM settings WHERE name = 'email_address'"
            ).fetchone()
        else:
            row = self._conn.execute(
                "SELECT value FROM metadata WHERE key = 'account_email'"
            ).fetchone()
        if row is None or row[0] is None:
            return None
        val = str(row[0]).strip()
        return val or None

    def validate_account_for_write(self, target_email: str) -> None:
        """Verify backup DB ownership matches ``target_email``, raising ``AccountMismatchError``."""
        self._require_writable("validate_account_for_write")
        stored = self.account_email
        if stored is None:
            with self._conn:
                self._conn.execute(
                    "INSERT OR REPLACE INTO metadata (key, value) VALUES ('account_email', ?)",
                    (target_email,),
                )
            return
        if stored.lower() != target_email.lower():
            raise AccountMismatchError(
                f"Backup folder '{self.folder}' belongs to account '{stored}', "
                f"not '{target_email}'. Use a separate folder for incremental backups "
                f"or use restore to import into another account."
            )

    def existing_gmail_ids(self, candidates: Iterable[str]) -> set[str]:
        candidate_list = list(dict.fromkeys(candidates))
        if not candidate_list:
            return set()
        if self._is_legacy_ro and not self._legacy_has_uids:
            return set()

        found: set[str] = set()
        for start in range(0, len(candidate_list), _CHUNK_SIZE):
            chunk = candidate_list[start : start + _CHUNK_SIZE]
            placeholders = ",".join("?" for _ in chunk)
            if self._is_legacy_ro:
                rows = self._conn.execute(
                    f"""
                    SELECT u.uid, m.message_filename
                    FROM uids u
                    JOIN messages m ON m.message_num = u.message_num
                    WHERE u.uid IN ({placeholders})
                    """,
                    chunk,
                ).fetchall()
            else:
                rows = self._conn.execute(
                    f"SELECT gmail_id, rel_path FROM messages WHERE gmail_id IN ({placeholders})",
                    chunk,
                ).fetchall()
            for uid, rel_path in rows:
                if uid is not None and rel_path is not None:
                    normalized = normalize_rel_path(str(rel_path))
                    if (self.folder / normalized).is_file():
                        found.add(str(uid))
        return found

    def _upsert_label_ids(self, labels: Sequence[tuple[str, LabelType]]) -> list[int]:
        label_ids: list[int] = []
        seen: set[str] = set()
        for name, label_type in labels:
            if name in seen:
                continue
            seen.add(name)
            self._conn.execute(
                "INSERT OR IGNORE INTO labels (name, label_type) VALUES (?, ?)",
                (name, label_type.value),
            )
            row = self._conn.execute(
                "SELECT id FROM labels WHERE name = ?",
                (name,),
            ).fetchone()
            assert row is not None
            label_ids.append(int(row[0]))
        return label_ids

    def store_messages(self, batch: Sequence[NewBackupMessage]) -> int:
        self._require_writable("store_messages")
        if not batch:
            return 0

        now_ms = int(time.time() * 1000)
        prepared: list[
            tuple[
                NewBackupMessage,
                str,
                str | None,
                int,
                str,
            ]
        ] = []

        # Write all .eml files atomically BEFORE inserting into SQLite.
        for msg in batch:
            rel_path = _build_new_rel_path(msg.gmail_id, msg.internal_date_ms)
            dest = self._resolve_safe_path(rel_path)
            _atomic_write_bytes(dest, msg.raw_bytes, network_storage=self.network_storage)
            rfc822_msgid = msg.rfc822_msgid or _extract_rfc822_msgid(msg.raw_bytes)
            size_bytes = len(msg.raw_bytes)
            sha256 = hashlib.sha256(msg.raw_bytes).hexdigest()
            prepared.append((msg, rel_path, rfc822_msgid, size_bytes, sha256))

        with self._conn:
            for msg, rel_path, rfc822_msgid, size_bytes, sha256 in prepared:
                existing = self._conn.execute(
                    """
                    SELECT id
                    FROM messages
                    WHERE gmail_id = ? OR rel_path = ?
                    ORDER BY (gmail_id = ?) DESC, id DESC
                    LIMIT 1
                    """,
                    (msg.gmail_id, rel_path, msg.gmail_id),
                ).fetchone()
                is_chat_int = 1 if msg.is_chat else 0
                if existing is not None:
                    message_id = int(existing[0])
                    self._conn.execute(
                        "DELETE FROM messages WHERE rel_path = ? AND id != ?",
                        (rel_path, message_id),
                    )
                    self._conn.execute(
                        """
                        UPDATE messages
                        SET gmail_id = ?,
                            thread_id = ?,
                            rfc822_msgid = ?,
                            internal_date_ms = ?,
                            size_bytes = ?,
                            sha256 = ?,
                            rel_path = ?,
                            is_chat = ?,
                            backed_up_at_ms = ?
                        WHERE id = ?
                        """,
                        (
                            msg.gmail_id,
                            msg.thread_id,
                            rfc822_msgid,
                            msg.internal_date_ms,
                            size_bytes,
                            sha256,
                            rel_path,
                            is_chat_int,
                            now_ms,
                            message_id,
                        ),
                    )
                    self._conn.execute(
                        "DELETE FROM message_labels WHERE message_id = ?",
                        (message_id,),
                    )
                else:
                    cur = self._conn.execute(
                        """
                        INSERT INTO messages (
                            gmail_id, thread_id, rfc822_msgid, internal_date_ms,
                            size_bytes, sha256, rel_path, is_chat, backed_up_at_ms
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            msg.gmail_id,
                            msg.thread_id,
                            rfc822_msgid,
                            msg.internal_date_ms,
                            size_bytes,
                            sha256,
                            rel_path,
                            is_chat_int,
                            now_ms,
                        ),
                    )
                    assert cur.lastrowid is not None
                    message_id = int(cur.lastrowid)

                label_ids = self._upsert_label_ids(msg.labels)
                if label_ids:
                    self._conn.executemany(
                        "INSERT OR IGNORE INTO message_labels (message_id, label_id) VALUES (?, ?)",
                        [(message_id, lid) for lid in label_ids],
                    )

        return len(prepared)

    def refresh_message_labels(
        self,
        gmail_id: str,
        labels: Sequence[tuple[str, LabelType]],
    ) -> bool:
        self._require_writable("refresh_message_labels")
        row = self._conn.execute(
            "SELECT id FROM messages WHERE gmail_id = ?",
            (gmail_id,),
        ).fetchone()
        if row is None:
            return False
        message_id = int(row[0])

        with self._conn:
            label_ids = self._upsert_label_ids(labels)
            if label_ids:
                placeholders = ",".join("?" for _ in label_ids)
                self._conn.execute(
                    f"DELETE FROM message_labels WHERE message_id = ? "
                    f"AND label_id NOT IN ({placeholders})",
                    [message_id, *label_ids],
                )
                self._conn.executemany(
                    "INSERT OR IGNORE INTO message_labels (message_id, label_id) VALUES (?, ?)",
                    [(message_id, lid) for lid in label_ids],
                )
            else:
                self._conn.execute(
                    "DELETE FROM message_labels WHERE message_id = ?",
                    (message_id,),
                )
        return True

    def _fetch_labels_for_ids_v200(self, message_ids: Sequence[int]) -> dict[int, tuple[str, ...]]:
        if not message_ids:
            return {}
        placeholders = ",".join("?" for _ in message_ids)
        rows = self._conn.execute(
            f"""
            SELECT ml.message_id, l.name
            FROM message_labels ml
            JOIN labels l ON l.id = ml.label_id
            WHERE ml.message_id IN ({placeholders})
            ORDER BY ml.message_id ASC, l.name ASC
            """,
            message_ids,
        ).fetchall()
        grouped: dict[int, list[str]] = {}
        for mid, lname in rows:
            grouped.setdefault(int(mid), []).append(str(lname))
        return {mid: tuple(names) for mid, names in grouped.items()}

    def _fetch_labels_for_ids_legacy(
        self, message_ids: Sequence[int]
    ) -> dict[int, tuple[str, ...]]:
        if not message_ids or not self._legacy_has_labels:
            return {}
        placeholders = ",".join("?" for _ in message_ids)
        rows = self._conn.execute(
            f"""
            SELECT DISTINCT message_num, label
            FROM labels
            WHERE message_num IN ({placeholders}) AND label IS NOT NULL
            ORDER BY message_num ASC, label ASC
            """,
            message_ids,
        ).fetchall()
        grouped: dict[int, list[str]] = {}
        for mid, lname in rows:
            grouped.setdefault(int(mid), []).append(str(lname))
        return {mid: tuple(names) for mid, names in grouped.items()}

    def iter_messages_for_restore(self) -> Iterator[StoredMessage]:
        if self._is_legacy_ro:
            yield from self._iter_legacy_messages()
            return

        cursor = self._conn.execute(
            """
            SELECT id, gmail_id, thread_id, rfc822_msgid, internal_date_ms,
                   size_bytes, sha256, rel_path, is_chat
            FROM messages
            ORDER BY internal_date_ms DESC, id DESC
            """
        )
        while True:
            rows = cursor.fetchmany(_CHUNK_SIZE)
            if not rows:
                break
            ids = [int(r[0]) for r in rows]
            labels_map = self._fetch_labels_for_ids_v200(ids)
            for (
                msg_id,
                gmail_id,
                thread_id,
                rfc822_msgid,
                internal_date_ms,
                size_bytes,
                sha256,
                rel_path,
                is_chat,
            ) in rows:
                mid = int(msg_id)
                yield StoredMessage(
                    id=mid,
                    gmail_id=str(gmail_id) if gmail_id is not None else None,
                    thread_id=str(thread_id) if thread_id is not None else None,
                    rfc822_msgid=str(rfc822_msgid) if rfc822_msgid is not None else None,
                    internal_date_ms=int(internal_date_ms),
                    size_bytes=int(size_bytes) if size_bytes is not None else None,
                    sha256=str(sha256) if sha256 is not None else None,
                    rel_path=str(rel_path),
                    labels=labels_map.get(mid, ()),
                    is_chat=bool(is_chat),
                )

    def _iter_legacy_messages(self) -> Iterator[StoredMessage]:
        deduped_rows, _ = fetch_deduplicated_legacy_messages(
            self._conn,
            has_uids=self._legacy_has_uids,
            has_msgid=self._legacy_has_msgid,
        )
        deduped_rows.sort(key=lambda item: (item.internal_date_ms, item.message_num), reverse=True)

        for start in range(0, len(deduped_rows), _CHUNK_SIZE):
            chunk = deduped_rows[start : start + _CHUNK_SIZE]
            ids = [item.message_num for item in chunk]
            labels_map = self._fetch_labels_for_ids_legacy(ids)
            for row in chunk:
                msg_labels = labels_map.get(row.message_num, ())
                is_chat = any(lbl.upper() in {"CHAT", "CHATS"} for lbl in msg_labels)
                yield StoredMessage(
                    id=row.message_num,
                    gmail_id=row.gmail_id,
                    thread_id=None,
                    rfc822_msgid=row.rfc822_msgid,
                    internal_date_ms=row.internal_date_ms,
                    size_bytes=None,
                    sha256=None,
                    rel_path=row.rel_path,
                    labels=msg_labels,
                    is_chat=is_chat,
                )

    def read_raw_message(
        self,
        msg: StoredMessage,
        *,
        verify_integrity: bool = True,
    ) -> bytes:
        full_path = self._resolve_safe_path(msg.rel_path)
        if not full_path.is_file():
            raise StorageError(f"Message file not found: {full_path}")
        raw_bytes = _read_file_bytes(full_path, network_storage=self.network_storage)
        if verify_integrity and msg.sha256 is not None:
            actual_sha256 = hashlib.sha256(raw_bytes).hexdigest()
            if actual_sha256 != msg.sha256.lower():
                raise IntegrityError(
                    f"SHA-256 integrity mismatch for {full_path}: expected "
                    f"{msg.sha256.lower()}, got {actual_sha256} "
                    f"({len(raw_bytes):,} bytes on disk)",
                    expected_sha256=msg.sha256.lower(),
                    actual_sha256=actual_sha256,
                    expected_bytes=msg.size_bytes,
                    actual_bytes=len(raw_bytes),
                )
        return raw_bytes

    def count_messages(self) -> int:
        if self._is_legacy_ro:
            deduped_rows, _ = fetch_deduplicated_legacy_messages(
                self._conn,
                has_uids=self._legacy_has_uids,
                has_msgid=self._legacy_has_msgid,
            )
            return len(deduped_rows)
        row = self._conn.execute("SELECT COUNT(*) FROM messages").fetchone()
        return int(row[0]) if row is not None else 0

    def reindex(
        self,
        *,
        verify_hashes: bool = False,
        prune_missing: bool = False,
    ) -> ReindexReport:
        """Reconcile ``.eml`` files on disk with ``msg-db.sqlite``."""
        self._require_writable("reindex")
        now_ms = int(time.time() * 1000)

        rows = self._conn.execute(
            "SELECT id, gmail_id, rfc822_msgid, size_bytes, sha256, rel_path FROM messages"
        ).fetchall()

        tracked_paths: set[str] = set()
        used_gmail_ids: set[str] = set()
        missing_files: list[str] = []
        corrupt_hashes: list[str] = []
        updated_metadata = 0
        removed_missing = 0
        ids_to_delete: list[int] = []
        updates: list[tuple[str | None, str | None, int, str, int]] = []

        for _msg_id, gmail_id, _rfc822_msgid, _size_bytes, _sha256, rel_path in rows:
            norm_path = normalize_rel_path(str(rel_path))
            tracked_paths.add(norm_path)
            if gmail_id is not None:
                used_gmail_ids.add(str(gmail_id))

        for msg_id, gmail_id, rfc822_msgid, size_bytes, sha256, rel_path in rows:
            mid = int(msg_id)
            norm_path = normalize_rel_path(str(rel_path))

            full_path = self._resolve_safe_path(norm_path)
            if not full_path.is_file():
                missing_files.append(norm_path)
                if prune_missing:
                    ids_to_delete.append(mid)
                continue

            new_gmail_id: str | None = str(gmail_id) if gmail_id is not None else None
            if new_gmail_id is None:
                stem = full_path.stem
                if _GMAIL_HEX_ID_RE.match(stem) and stem not in used_gmail_ids:
                    new_gmail_id = stem
                    used_gmail_ids.add(stem)

            needs_read = (
                rfc822_msgid is None
                or size_bytes is None
                or sha256 is None
                or verify_hashes
                or new_gmail_id != gmail_id
            )
            if not needs_read:
                continue

            raw_bytes = full_path.read_bytes()
            actual_size = len(raw_bytes)
            actual_sha256 = hashlib.sha256(raw_bytes).hexdigest()

            is_corrupt = sha256 is not None and str(sha256) != actual_sha256
            if verify_hashes and is_corrupt:
                corrupt_hashes.append(norm_path)

            extracted_msgid = _extract_rfc822_msgid(raw_bytes) or "<DummyMsgID>"
            new_msgid = str(rfc822_msgid) if rfc822_msgid is not None else extracted_msgid
            # Never overwrite an already-recorded integrity hash or size on corruption.
            new_size = int(size_bytes) if (size_bytes is not None and is_corrupt) else actual_size
            new_sha256 = str(sha256) if sha256 is not None else actual_sha256
            if (
                new_gmail_id != gmail_id
                or new_msgid != rfc822_msgid
                or new_size != size_bytes
                or new_sha256 != sha256
            ):
                updates.append((new_gmail_id, new_msgid, new_size, new_sha256, mid))

        # Discover untracked .eml files on disk
        untracked_inserts: list[tuple[str | None, str | None, int, int, str, str, int]] = []
        for candidate in sorted(self.folder.rglob("*.eml")):
            if not candidate.is_file():
                continue
            rel_posix = candidate.relative_to(self.folder).as_posix()
            if rel_posix in tracked_paths:
                continue

            raw_bytes = candidate.read_bytes()
            stat_mtime_ms = int(candidate.stat().st_mtime * 1000)
            rfc822_msgid = _extract_rfc822_msgid(raw_bytes) or "<DummyMsgID>"
            internal_date_ms = _extract_date_ms(raw_bytes, stat_mtime_ms)
            size_bytes = len(raw_bytes)
            sha256 = hashlib.sha256(raw_bytes).hexdigest()

            stem = candidate.stem
            inferred_gmail_id: str | None = None
            if _GMAIL_HEX_ID_RE.match(stem) and stem not in used_gmail_ids:
                inferred_gmail_id = stem
                used_gmail_ids.add(stem)

            tracked_paths.add(rel_posix)
            untracked_inserts.append(
                (
                    inferred_gmail_id,
                    rfc822_msgid,
                    internal_date_ms,
                    size_bytes,
                    sha256,
                    rel_posix,
                    now_ms,
                )
            )

        with self._conn:
            if updates:
                self._conn.executemany(
                    """
                    UPDATE messages
                    SET gmail_id = ?, rfc822_msgid = ?, size_bytes = ?, sha256 = ?
                    WHERE id = ?
                    """,
                    updates,
                )
                updated_metadata = len(updates)

            if ids_to_delete:
                self._conn.executemany(
                    "DELETE FROM messages WHERE id = ?",
                    [(mid,) for mid in ids_to_delete],
                )
                removed_missing = len(ids_to_delete)

            if untracked_inserts:
                self._conn.executemany(
                    """
                    INSERT INTO messages (
                        gmail_id, thread_id, rfc822_msgid, internal_date_ms,
                        size_bytes, sha256, rel_path, is_chat, backed_up_at_ms
                    ) VALUES (?, NULL, ?, ?, ?, ?, ?, 0, ?)
                    """,
                    untracked_inserts,
                )

        total_db_messages = self.count_messages()
        return ReindexReport(
            total_db_messages=total_db_messages,
            updated_metadata=updated_metadata,
            indexed_untracked_files=len(untracked_inserts),
            missing_files=tuple(sorted(missing_files)),
            corrupt_hashes=tuple(sorted(corrupt_hashes)),
            removed_missing=removed_missing,
        )


__all__ = [
    "DB_FILENAME",
    "SqliteBackupRepository",
]
