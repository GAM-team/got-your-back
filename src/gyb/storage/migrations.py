"""SQLite v200 schema definition and transactional 1.9x -> 2.0 migration engine."""

from __future__ import annotations

import email.utils
import errno
import math
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from gyb.config.constants import SYSTEM_LABELS, LabelType
from gyb.exceptions import SchemaVersionError, StorageError
from gyb.storage.base import MigrationReport

SCHEMA_VERSION = 200
LEGACY_SUPPORTED_VERSIONS: frozenset[str] = frozenset({"3", "4", "5", "6"})
DEFAULT_FALLBACK_TIMESTAMP_MS = 86_400_000  # 1970-01-02T00:00:00Z
_NUMERIC_RE = re.compile(r"^[+-]?\d+(?:\.\d+)?$")
_MULTI_SLASH_RE = re.compile(r"/+")

V200_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE metadata (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    ) STRICT
    """,
    """
    CREATE TABLE messages (
        id               INTEGER PRIMARY KEY,
        gmail_id         TEXT UNIQUE,
        thread_id        TEXT,
        rfc822_msgid     TEXT,
        internal_date_ms INTEGER NOT NULL,
        size_bytes       INTEGER,
        sha256           TEXT,
        rel_path         TEXT NOT NULL UNIQUE,
        is_chat          INTEGER NOT NULL DEFAULT 0,
        backed_up_at_ms  INTEGER NOT NULL
    ) STRICT
    """,
    "CREATE INDEX idx_messages_internal_date ON messages (internal_date_ms DESC)",
    (
        "CREATE INDEX idx_messages_rfc822_msgid ON messages (rfc822_msgid) "
        "WHERE rfc822_msgid IS NOT NULL"
    ),
    """
    CREATE TABLE labels (
        id         INTEGER PRIMARY KEY,
        name       TEXT NOT NULL UNIQUE,
        label_type TEXT NOT NULL DEFAULT 'user'
    ) STRICT
    """,
    """
    CREATE TABLE message_labels (
        message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
        label_id   INTEGER NOT NULL REFERENCES labels(id)   ON DELETE CASCADE,
        PRIMARY KEY (message_id, label_id)
    ) WITHOUT ROWID, STRICT
    """,
    "CREATE INDEX idx_message_labels_label ON message_labels (label_id)",
)


@dataclass(slots=True, frozen=True)
class SchemaState:
    """Detected schema state of a GYB SQLite backup database."""

    kind: Literal["empty", "v200", "legacy"]
    user_version: int
    legacy_db_version: str | None = None


def sqlite_ro_uri(db_path: Path) -> str:
    """Build a cross-platform RFC 3986 ``file:///...?mode=ro`` SQLite URI."""
    return f"{db_path.resolve().as_uri()}?mode=ro"


def apply_rw_pragmas(
    conn: sqlite3.Connection,
    *,
    network_storage: bool = False,
) -> str:
    """Apply GYB 2.0 read-write SQLite pragmas and return active journal mode.

    Under ``network_storage=True`` (NAS/SMB/NFS/cloud-synced folders), uses
    ``DELETE`` journal mode (no ``-shm`` mmap files), ``synchronous = FULL``,
    and a 30-second busy timeout. When ``network_storage=False``, enables WAL
    and automatically falls back to ``DELETE`` with a warning if the filesystem
    rejects WAL mode with ``sqlite3.OperationalError``.
    """
    conn.execute("PRAGMA foreign_keys = ON")
    if network_storage:
        conn.execute("PRAGMA journal_mode = DELETE")
        conn.execute("PRAGMA synchronous = FULL")
        conn.execute("PRAGMA busy_timeout = 30000")
        return "delete"

    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute("PRAGMA busy_timeout = 5000")
        return "wal"
    except sqlite3.OperationalError as exc:
        sys.stderr.write(
            f"WARNING: SQLite WAL mode failed ({exc}); falling back to DELETE journal mode. "
            "If this backup folder is on NAS/SMB/NFS or cloud-synced storage, pass "
            "--network-storage (or move the backup to a local disk).\n"
        )
        sys.stderr.flush()
        conn.execute("PRAGMA journal_mode = DELETE")
        conn.execute("PRAGMA synchronous = FULL")
        conn.execute("PRAGMA busy_timeout = 30000")
        return "delete"


def normalize_rel_path(path: str) -> str:
    """Normalize a stored backup relative path to POSIX separators without leading slashes."""
    normalized = path.replace("\\", "/")
    normalized = _MULTI_SLASH_RE.sub("/", normalized)
    return normalized.lstrip("/")


def infer_label_type(label_name: str) -> LabelType:
    """Infer whether ``label_name`` is a canonical Gmail system label or a user label."""
    if label_name in SYSTEM_LABELS:
        return LabelType.SYSTEM
    return LabelType.USER


def parse_legacy_timestamp_ms(value: object) -> int:
    """Parse any historic 1.9x ``message_internaldate`` value into UTC epoch milliseconds.

    Handles:
    - ``'YYYY-MM-DD HH:MM:SS'``
    - ``'YYYY-MM-DD HH:MM:SS.fff...'``
    - ISO-8601 strings with ``T``, ``Z``, or timezone offsets
    - RFC 2822 date strings
    - Integer/float Unix seconds or milliseconds (or numeric strings)
    - Falls back to ``86400_000`` if corrupted or empty.
    """
    if value is None or isinstance(value, bool):
        return DEFAULT_FALLBACK_TIMESTAMP_MS

    if isinstance(value, (int, float)):
        if math.isnan(value) or math.isinf(value):
            return DEFAULT_FALLBACK_TIMESTAMP_MS
        if abs(value) >= 1e11:
            return int(value)
        return round(value * 1000.0)

    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="ignore").strip()
    elif isinstance(value, str):
        text = value.strip()
    else:
        return DEFAULT_FALLBACK_TIMESTAMP_MS

    if not text:
        return DEFAULT_FALLBACK_TIMESTAMP_MS

    if _NUMERIC_RE.match(text):
        try:
            num = float(text)
        except ValueError:
            return DEFAULT_FALLBACK_TIMESTAMP_MS
        if math.isnan(num) or math.isinf(num):
            return DEFAULT_FALLBACK_TIMESTAMP_MS
        if abs(num) >= 1e11:
            return int(num)
        return round(num * 1000.0)

    iso_candidate = f"{text[:-1]}+00:00" if text.endswith(("Z", "z")) else text
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return round(dt.timestamp() * 1000.0)
    except ValueError:
        pass

    try:
        rfc_dt = email.utils.parsedate_to_datetime(text)
        if rfc_dt.tzinfo is None:
            rfc_dt = rfc_dt.replace(tzinfo=UTC)
        return round(rfc_dt.timestamp() * 1000.0)
    except (TypeError, ValueError, IndexError, OverflowError):
        return DEFAULT_FALLBACK_TIMESTAMP_MS


@dataclass(slots=True, frozen=True)
class LegacyMessageRow:
    """Normalized, deduplicated legacy 1.9x ``messages`` row."""

    message_num: int
    gmail_id: str | None
    rel_path: str
    internal_date_ms: int
    rfc822_msgid: str | None


def fetch_deduplicated_legacy_messages(
    conn: sqlite3.Connection,
    *,
    messages_table: str = "messages",
    uids_table: str = "uids",
    has_uids: bool,
    has_msgid: bool,
) -> tuple[list[LegacyMessageRow], int]:
    """Fetch legacy ``messages`` rows deduplicated by normalized ``rel_path``.

    GYB 1.9x lacked a ``UNIQUE`` constraint on ``messages.message_filename``; when a
    backed-up ``.eml`` was deleted (e.g. by antivirus quarantine) and re-downloaded,
    1.9x inserted a second ``messages`` row with the same filename and repointed
    ``uids`` via ``REPLACE INTO uids``. When multiple rows normalize to the same
    ``rel_path``, this selects the row owning a ``uids`` entry (preferring the
    newest ``message_num`` on ties) and backfills ``rfc822_msgid`` if needed.

    Returns ``(deduplicated_rows_sorted_by_message_num, duplicate_rows_collapsed)``.
    """
    msgid_select = "m.rfc822_msgid" if has_msgid else "NULL"
    if has_uids:
        query = (
            f"SELECT m.message_num, MIN(u.uid), m.message_filename, "
            f"m.message_internaldate, {msgid_select} "
            f"FROM {messages_table} m "
            f"LEFT JOIN {uids_table} u ON u.message_num = m.message_num "
            f"GROUP BY m.message_num "
            f"ORDER BY m.message_num ASC"
        )
    else:
        query = (
            f"SELECT m.message_num, NULL, m.message_filename, "
            f"m.message_internaldate, {msgid_select} "
            f"FROM {messages_table} m "
            f"ORDER BY m.message_num ASC"
        )

    raw_rows = conn.execute(query).fetchall()
    winners_by_path: dict[str, LegacyMessageRow] = {}
    fallback_msgid_by_path: dict[str, str] = {}

    for msg_num, uid, filename, raw_date, raw_msgid in raw_rows:
        num = int(msg_num)
        gmail_id = str(uid).strip() if uid is not None and str(uid).strip() else None
        rfc822_msgid = (
            str(raw_msgid).strip() if raw_msgid is not None and str(raw_msgid).strip() else None
        )
        rel_path = normalize_rel_path(str(filename))
        internal_date_ms = parse_legacy_timestamp_ms(raw_date)
        if rfc822_msgid is not None:
            fallback_msgid_by_path[rel_path] = rfc822_msgid

        candidate = LegacyMessageRow(
            message_num=num,
            gmail_id=gmail_id,
            rel_path=rel_path,
            internal_date_ms=internal_date_ms,
            rfc822_msgid=rfc822_msgid,
        )
        incumbent = winners_by_path.get(rel_path)
        if incumbent is None:
            winners_by_path[rel_path] = candidate
            continue

        incumbent_rank = (1 if incumbent.gmail_id is not None else 0, incumbent.message_num)
        candidate_rank = (1 if candidate.gmail_id is not None else 0, candidate.message_num)
        if candidate_rank >= incumbent_rank:
            winners_by_path[rel_path] = candidate

    deduped: list[LegacyMessageRow] = []
    for rel_path, winner in winners_by_path.items():
        if winner.rfc822_msgid is None and rel_path in fallback_msgid_by_path:
            winner = LegacyMessageRow(
                message_num=winner.message_num,
                gmail_id=winner.gmail_id,
                rel_path=winner.rel_path,
                internal_date_ms=winner.internal_date_ms,
                rfc822_msgid=fallback_msgid_by_path[rel_path],
            )
        deduped.append(winner)

    deduped.sort(key=lambda row: row.message_num)
    duplicates_collapsed = len(raw_rows) - len(deduped)
    return deduped, duplicates_collapsed


def _list_user_tables(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
    ).fetchall()
    return {str(row[0]) for row in rows}


def _table_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
    rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    return {str(row[1]) for row in rows}


def detect_schema_state(conn: sqlite3.Connection) -> SchemaState:
    """Detect whether an open SQLite connection is empty, v200, or legacy 1.9x (v3-v6)."""
    try:
        version_row = conn.execute("PRAGMA user_version").fetchone()
    except sqlite3.DatabaseError as exc:
        raise SchemaVersionError(f"Database is corrupt or unreadable: {exc}") from exc

    user_version = int(version_row[0]) if version_row is not None else 0
    tables = _list_user_tables(conn)

    if user_version == SCHEMA_VERSION:
        required = {"metadata", "messages", "labels", "message_labels"}
        if not required.issubset(tables):
            missing = sorted(required - tables)
            raise SchemaVersionError(
                f"Database declares schema v{SCHEMA_VERSION} but is missing tables: "
                f"{', '.join(missing)}"
            )
        return SchemaState(kind="v200", user_version=SCHEMA_VERSION)

    if user_version > SCHEMA_VERSION:
        raise SchemaVersionError(
            f"Unsupported database schema version {user_version}; "
            f"this version of GYB supports up to v{SCHEMA_VERSION}."
        )

    if user_version > 0:
        raise SchemaVersionError(
            f"Unsupported database schema user_version={user_version} "
            f"(expected 0 for legacy 1.9x or {SCHEMA_VERSION} for GYB 2.0)."
        )

    if not tables:
        return SchemaState(kind="empty", user_version=0)

    if "settings" not in tables:
        raise SchemaVersionError(
            "Unrecognized SQLite database: user_version=0 and no legacy 'settings' table found."
        )

    row = conn.execute("SELECT value FROM settings WHERE name = 'db_version'").fetchone()
    if row is None or row[0] is None:
        raise SchemaVersionError(
            "Legacy GYB database 'settings' table is missing required 'db_version' entry."
        )

    raw_version = str(row[0]).strip().strip("'\"")
    if raw_version not in LEGACY_SUPPORTED_VERSIONS:
        raise SchemaVersionError(
            f"Unsupported legacy GYB database version {raw_version!r}; "
            f"supported legacy versions are 3 through 6."
        )

    if "messages" not in tables:
        raise SchemaVersionError(
            f"Legacy GYB v{raw_version} database is missing the 'messages' table."
        )

    return SchemaState(kind="legacy", user_version=0, legacy_db_version=raw_version)


def initialize_v200_schema(
    conn: sqlite3.Connection,
    *,
    account_email: str | None = None,
    network_storage: bool = False,
) -> None:
    """Create the GYB 2.0 (v200) schema on an empty SQLite database."""
    apply_rw_pragmas(conn, network_storage=network_storage)
    with conn:
        for stmt in V200_SCHEMA_STATEMENTS:
            conn.execute(stmt)
        if account_email is not None:
            conn.execute(
                "INSERT OR REPLACE INTO metadata (key, value) VALUES ('account_email', ?)",
                (account_email,),
            )
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")


def _next_backup_path(db_path: Path) -> Path:
    """Choose a non-clobbering ``.v1.bak`` path for ``db_path``."""
    primary = db_path.with_name(f"{db_path.name}.v1.bak")
    if not primary.exists():
        return primary
    ts = int(time.time())
    candidate = db_path.with_name(f"{db_path.name}.v1.{ts}.bak")
    counter = 1
    while candidate.exists():
        candidate = db_path.with_name(f"{db_path.name}.v1.{ts}.{counter}.bak")
        counter += 1
    return candidate


def create_v1_backup(db_path: Path) -> Path:
    """Create and ``PRAGMA quick_check``-verify an atomic SQLite snapshot before migration."""
    bak_path = _next_backup_path(db_path)
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{db_path.name}.v1-",
            suffix=".bak.tmp",
            dir=db_path.parent,
        )
    except OSError as exc:
        ro_hint = ""
        if isinstance(exc, PermissionError) or exc.errno in {errno.EROFS, errno.EACCES}:
            ro_hint = (
                " Tip: pass '--read-only' to restore or estimate from a 1.9x backup on "
                "read-only media without modifying it."
            )
        raise StorageError(
            f"Failed to create pre-migration backup for {db_path}: {exc}{ro_hint}"
        ) from exc
    os.close(fd)
    tmp_path = Path(tmp_name)

    src_conn: sqlite3.Connection | None = None
    dst_conn: sqlite3.Connection | None = None
    try:
        src_conn = sqlite3.connect(sqlite_ro_uri(db_path), uri=True)
        dst_conn = sqlite3.connect(tmp_path)
        src_conn.backup(dst_conn)
        check_row = dst_conn.execute("PRAGMA quick_check").fetchone()
        if check_row is None or str(check_row[0]).lower() != "ok":
            raise StorageError(f"Pre-migration backup failed PRAGMA quick_check: {check_row!r}")
        dst_conn.close()
        dst_conn = None
        src_conn.close()
        src_conn = None
        os.replace(tmp_path, bak_path)
        return bak_path
    except Exception as exc:
        if dst_conn is not None:
            dst_conn.close()
        if src_conn is not None:
            src_conn.close()
        tmp_path.unlink(missing_ok=True)
        if isinstance(exc, StorageError):
            raise
        ro_hint = ""
        is_ro_err = (
            isinstance(exc, PermissionError)
            or (isinstance(exc, OSError) and exc.errno in {errno.EROFS, errno.EACCES})
            or "readonly" in str(exc).lower()
            or "read-only" in str(exc).lower()
        )
        if is_ro_err:
            ro_hint = (
                " Tip: pass '--read-only' to restore or estimate from a 1.9x backup on "
                "read-only media without modifying it."
            )
        raise StorageError(
            f"Failed to create pre-migration backup for {db_path}: {exc}{ro_hint}"
        ) from exc


def restore_from_v1_backup(db_path: Path, backup_path: Path) -> None:
    """Atomically restore ``db_path`` from ``backup_path`` and remove stale journal files."""
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{db_path.name}.restore-",
        suffix=".tmp",
        dir=db_path.parent,
    )
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        shutil.copy2(backup_path, tmp_path)
        os.replace(tmp_path, db_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = db_path.with_name(f"{db_path.name}{suffix}")
        sidecar.unlink(missing_ok=True)


def migrate_v1_to_v200(
    db_path: Path,
    *,
    keep_backup: bool = True,
    network_storage: bool = False,
    _fault_hook: Callable[[sqlite3.Connection], None] | None = None,
) -> MigrationReport:
    """Non-destructively migrate a 1.9x (v3-v6) SQLite backup DB to GYB 2.0 (v200).

    Creates a verified ``.v1.bak`` snapshot via SQLite's online backup API before
    applying all DDL and data migration inside a single ``BEGIN IMMEDIATE ... COMMIT``
    transaction. On any error or failed post-migration invariant check, rolls back
    and atomically restores ``db_path`` from the verified backup before raising
    ``StorageError``.
    """
    if not db_path.is_file():
        raise StorageError(f"Backup database not found: {db_path}")

    peek_conn = sqlite3.connect(sqlite_ro_uri(db_path), uri=True)
    try:
        state = detect_schema_state(peek_conn)
    finally:
        peek_conn.close()

    if state.kind == "v200":
        return MigrationReport(
            previous_version=f"v{SCHEMA_VERSION}",
            new_version=SCHEMA_VERSION,
            migrated=False,
            backup_path=None,
            messages_migrated=0,
            labels_migrated=0,
            message_labels_migrated=0,
        )

    if state.kind == "empty":
        init_conn = sqlite3.connect(db_path)
        try:
            initialize_v200_schema(init_conn, network_storage=network_storage)
        finally:
            init_conn.close()
        return MigrationReport(
            previous_version="new",
            new_version=SCHEMA_VERSION,
            migrated=False,
            backup_path=None,
            messages_migrated=0,
            labels_migrated=0,
            message_labels_migrated=0,
        )

    assert state.legacy_db_version is not None
    legacy_ver = state.legacy_db_version
    backup_path = create_v1_backup(db_path)
    now_ms = int(time.time() * 1000)

    conn = sqlite3.connect(db_path, isolation_level=None)
    messages_count = 0
    labels_count = 0
    msg_labels_count = 0
    duplicates_collapsed = 0
    try:
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("BEGIN IMMEDIATE")

        existing_tables = _list_user_tables(conn)
        has_uids = "uids" in existing_tables
        has_labels = "labels" in existing_tables
        has_flags = "flags" in existing_tables

        conn.execute("ALTER TABLE settings RENAME TO _v1_settings")
        conn.execute("ALTER TABLE messages RENAME TO _v1_messages")
        if has_uids:
            conn.execute("ALTER TABLE uids RENAME TO _v1_uids")
        if has_labels:
            conn.execute("ALTER TABLE labels RENAME TO _v1_labels")
        if has_flags:
            conn.execute("ALTER TABLE flags RENAME TO _v1_flags")

        for stmt in V200_SCHEMA_STATEMENTS:
            conn.execute(stmt)

        # 1. Migrate settings -> metadata
        for setting_name, setting_val in conn.execute(
            "SELECT name, value FROM _v1_settings"
        ).fetchall():
            if setting_name is None or setting_val is None:
                continue
            key_str = str(setting_name).strip()
            val_str = str(setting_val).strip()
            if key_str == "email_address":
                conn.execute(
                    "INSERT OR REPLACE INTO metadata (key, value) VALUES ('account_email', ?)",
                    (val_str,),
                )
            elif key_str == "db_version":
                continue
            else:
                conn.execute(
                    "INSERT OR REPLACE INTO metadata (key, value) VALUES (?, ?)",
                    (f"legacy_{key_str}", val_str),
                )

        conn.execute(
            "INSERT OR REPLACE INTO metadata (key, value) VALUES ('migrated_from_v1_version', ?)",
            (legacy_ver,),
        )
        conn.execute(
            "INSERT OR REPLACE INTO metadata (key, value) VALUES ('migrated_at_ms', ?)",
            (str(now_ms),),
        )

        # 2. Migrate messages (+ optional LEFT JOIN uids + optional rfc822_msgid)
        v1_msg_cols = _table_columns(conn, "_v1_messages")
        deduped_rows, duplicates_collapsed = fetch_deduplicated_legacy_messages(
            conn,
            messages_table="_v1_messages",
            uids_table="_v1_uids",
            has_uids=has_uids,
            has_msgid="rfc822_msgid" in v1_msg_cols,
        )
        if duplicates_collapsed > 0:
            conn.execute(
                "INSERT OR REPLACE INTO metadata (key, value) "
                "VALUES ('legacy_duplicates_deduplicated', ?)",
                (str(duplicates_collapsed),),
            )

        insert_rows: list[tuple[int, str | None, str | None, int, str, int]] = [
            (
                row.message_num,
                row.gmail_id,
                row.rfc822_msgid,
                row.internal_date_ms,
                row.rel_path,
                now_ms,
            )
            for row in deduped_rows
        ]

        conn.executemany(
            """
            INSERT INTO messages (
                id, gmail_id, thread_id, rfc822_msgid, internal_date_ms,
                size_bytes, sha256, rel_path, is_chat, backed_up_at_ms
            ) VALUES (?, ?, NULL, ?, ?, NULL, NULL, ?, 0, ?)
            """,
            insert_rows,
        )

        # 3. Migrate labels -> labels + message_labels
        if has_labels:
            distinct_labels = conn.execute(
                """
                SELECT DISTINCT label
                FROM _v1_labels
                WHERE label IS NOT NULL
                  AND message_num IN (SELECT id FROM messages)
                ORDER BY label ASC
                """
            ).fetchall()
            conn.executemany(
                "INSERT OR IGNORE INTO labels (name, label_type) VALUES (?, ?)",
                [(str(row[0]), infer_label_type(str(row[0])).value) for row in distinct_labels],
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO message_labels (message_id, label_id)
                SELECT DISTINCT vl.message_num, l.id
                FROM _v1_labels vl
                JOIN labels l ON l.name = vl.label
                WHERE vl.label IS NOT NULL
                  AND vl.message_num IN (SELECT id FROM messages)
                """
            )
            conn.execute(
                """
                UPDATE messages
                SET is_chat = 1
                WHERE id IN (
                    SELECT ml.message_id
                    FROM message_labels ml
                    JOIN labels l ON l.id = ml.label_id
                    WHERE UPPER(l.name) IN ('CHAT', 'CHATS')
                )
                """
            )

        if _fault_hook is not None:
            _fault_hook(conn)

        # 4. Verify post-migration invariants before dropping legacy tables
        v1_msg_count = int(conn.execute("SELECT COUNT(*) FROM _v1_messages").fetchone()[0])
        expected_msg_count = v1_msg_count - duplicates_collapsed
        messages_count = int(conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0])
        if messages_count != expected_msg_count:
            raise StorageError(
                f"Post-migration message count mismatch: expected {expected_msg_count}, "
                f"got {messages_count}."
            )

        labels_count = int(conn.execute("SELECT COUNT(*) FROM labels").fetchone()[0])
        msg_labels_count = int(conn.execute("SELECT COUNT(*) FROM message_labels").fetchone()[0])
        if has_labels:
            expected_pairs = int(
                conn.execute(
                    """
                    SELECT COUNT(*) FROM (
                        SELECT DISTINCT message_num, label
                        FROM _v1_labels
                        WHERE label IS NOT NULL
                          AND message_num IN (SELECT id FROM messages)
                    )
                    """
                ).fetchone()[0]
            )
            if msg_labels_count != expected_pairs:
                raise StorageError(
                    f"Post-migration message_labels count mismatch: expected {expected_pairs}, "
                    f"got {msg_labels_count}."
                )

        fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
        if fk_violations:
            raise StorageError(
                f"Post-migration foreign_key_check failed with {len(fk_violations)} violation(s)."
            )

        # 5. Drop renamed legacy tables & bump user_version
        conn.execute("DROP TABLE _v1_settings")
        conn.execute("DROP TABLE _v1_messages")
        if has_uids:
            conn.execute("DROP TABLE _v1_uids")
        if has_labels:
            conn.execute("DROP TABLE _v1_labels")
        if has_flags:
            conn.execute("DROP TABLE _v1_flags")

        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        conn.execute("COMMIT")
    except Exception as exc:
        try:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        conn.close()
        restore_from_v1_backup(db_path, backup_path)
        raise StorageError(
            f"Migration from v{legacy_ver} to v{SCHEMA_VERSION} failed and was rolled back "
            f"from {backup_path}: {exc}"
        ) from exc

    try:
        apply_rw_pragmas(conn, network_storage=network_storage)
    finally:
        conn.close()

    returned_backup: Path | None = backup_path
    if not keep_backup:
        backup_path.unlink(missing_ok=True)
        returned_backup = None

    return MigrationReport(
        previous_version=f"v{legacy_ver}",
        new_version=SCHEMA_VERSION,
        migrated=True,
        backup_path=returned_backup,
        messages_migrated=messages_count,
        labels_migrated=labels_count,
        message_labels_migrated=msg_labels_count,
        duplicates_deduplicated=duplicates_collapsed,
    )


__all__ = [
    "DEFAULT_FALLBACK_TIMESTAMP_MS",
    "LEGACY_SUPPORTED_VERSIONS",
    "SCHEMA_VERSION",
    "V200_SCHEMA_STATEMENTS",
    "LegacyMessageRow",
    "SchemaState",
    "apply_rw_pragmas",
    "create_v1_backup",
    "detect_schema_state",
    "fetch_deduplicated_legacy_messages",
    "infer_label_type",
    "initialize_v200_schema",
    "migrate_v1_to_v200",
    "normalize_rel_path",
    "parse_legacy_timestamp_ms",
    "restore_from_v1_backup",
]
