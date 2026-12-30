"""Abstract storage protocols and immutable message/report models for GYB 2.0."""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Protocol, Self, runtime_checkable

from gyb.config.constants import LabelType


@dataclass(slots=True, frozen=True)
class StoredMessage:
    """Message metadata record stored in a backup repository."""

    id: int
    gmail_id: str | None
    thread_id: str | None
    rfc822_msgid: str | None
    internal_date_ms: int
    size_bytes: int | None
    sha256: str | None
    rel_path: str
    labels: tuple[str, ...]
    is_chat: bool = False


@dataclass(slots=True, frozen=True)
class NewBackupMessage:
    """New Gmail message payload ready to be persisted by a backup repository."""

    gmail_id: str
    thread_id: str | None
    internal_date_ms: int
    raw_bytes: bytes
    labels: Sequence[tuple[str, LabelType]]
    is_chat: bool = False
    rfc822_msgid: str | None = None


@dataclass(slots=True, frozen=True)
class ReindexReport:
    """Summary returned by ``BackupRepository.reindex``."""

    total_db_messages: int
    updated_metadata: int
    indexed_untracked_files: int
    missing_files: tuple[str, ...]
    corrupt_hashes: tuple[str, ...]
    removed_missing: int = 0


@dataclass(slots=True, frozen=True)
class MigrationReport:
    """Summary returned by SQLite schema migration operations."""

    previous_version: str
    new_version: int
    migrated: bool
    backup_path: Path | None
    messages_migrated: int
    labels_migrated: int
    message_labels_migrated: int
    duplicates_deduplicated: int = 0


@runtime_checkable
class BackupRepository(Protocol):
    """Context-managed storage backend interface for GYB backups and restores."""

    def __enter__(self) -> Self: ...

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None: ...

    def close(self) -> None: ...

    @property
    def account_email(self) -> str | None: ...

    def validate_account_for_write(self, target_email: str) -> None: ...

    def existing_gmail_ids(self, candidates: Iterable[str]) -> set[str]: ...

    def store_messages(self, batch: Sequence[NewBackupMessage]) -> int: ...

    def refresh_message_labels(
        self,
        gmail_id: str,
        labels: Sequence[tuple[str, LabelType]],
    ) -> bool: ...

    def iter_messages_for_restore(self) -> Iterator[StoredMessage]: ...

    def read_raw_message(
        self,
        msg: StoredMessage,
        *,
        verify_integrity: bool = True,
    ) -> bytes: ...

    def count_messages(self) -> int: ...

    def reindex(
        self,
        *,
        verify_hashes: bool = False,
        prune_missing: bool = False,
    ) -> ReindexReport: ...


__all__ = [
    "BackupRepository",
    "MigrationReport",
    "NewBackupMessage",
    "ReindexReport",
    "StoredMessage",
]
