"""Cross-platform non-blocking advisory process file locks for GYB SQLite stores."""

from __future__ import annotations

import contextlib
import errno
import os
import socket
import sys
from pathlib import Path
from types import TracebackType
from typing import Self

from gyb.exceptions import StorageError

_UNSUPPORTED_LOCK_ERRNOS: frozenset[int] = frozenset(
    {
        errno.ENOSYS,
        errno.ENOLCK,
        getattr(errno, "EOPNOTSUPP", errno.ENOSYS),
        getattr(errno, "ENOTSUP", errno.ENOSYS),
    }
)


def _try_os_lock(fd: int) -> None:
    """Acquire a non-blocking exclusive OS lock on ``fd``."""
    if sys.platform == "win32":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        # Ensure at least 1 byte exists so msvcrt.locking locks a valid byte range
        end_pos = os.lseek(fd, 0, os.SEEK_END)
        if end_pos == 0:
            os.write(fd, b" ")
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock_os_lock(fd: int) -> None:
    """Release an OS lock on ``fd`` prior to closing."""
    if sys.platform == "win32":
        import msvcrt

        with contextlib.suppress(OSError):
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)


def _is_lock_contended_error(exc: OSError) -> bool:
    if isinstance(exc, (BlockingIOError, PermissionError)):
        return True
    return exc.errno in {
        errno.EACCES,
        errno.EAGAIN,
        getattr(errno, "EWOULDBLOCK", errno.EAGAIN),
        getattr(errno, "EDEADLK", errno.EAGAIN),
    }


class ProcessFileLock:
    """Non-blocking exclusive lock guarding a GYB backup or restore database.

    Uses per-open-file-description ``fcntl.flock`` on POSIX and ``msvcrt.locking``
    on Windows (falling back to an atomic ``O_CREAT | O_EXCL`` sidecar if a network
    filesystem returns ``ENOSYS`` / ``ENOLCK``). Does not unlink the primary
    ``.lock`` inode on release, avoiding the classic POSIX unlink/recreate race.
    """

    def __init__(self, target_path: Path, *, description: str | None = None) -> None:
        self.target_path = target_path
        self.lock_path = target_path.with_name(f"{target_path.name}.lock")
        self._excl_fallback_path = target_path.with_name(f"{target_path.name}.excl.lock")
        self._description = description or str(target_path)
        self._fd: int | None = None
        self._using_excl_fallback = False

    def acquire(self) -> None:
        """Acquire the lock immediately or raise ``StorageError`` (exit code 8)."""
        if self._fd is not None or self._using_excl_fallback:
            return

        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        except OSError as exc:
            raise StorageError(
                f"Failed to open lock file {self.lock_path} for {self._description}: {exc}"
            ) from exc

        try:
            _try_os_lock(fd)
        except OSError as exc:
            if exc.errno in _UNSUPPORTED_LOCK_ERRNOS:
                os.close(fd)
                self._acquire_excl_fallback()
                return
            holder_info = self._read_holder_info(fd)
            os.close(fd)
            if _is_lock_contended_error(exc):
                holder_note = f" ({holder_info})" if holder_info else ""
                raise StorageError(
                    f"Another GYB process is already using {self._description}"
                    f"{holder_note}. Wait for the active run to finish before starting "
                    "another."
                ) from exc
            raise StorageError(
                f"Failed to acquire lock {self.lock_path} for {self._description}: {exc}"
            ) from exc

        self._fd = fd
        self._write_holder_info(fd)

    def _acquire_excl_fallback(self) -> None:
        try:
            excl_fd = os.open(
                self._excl_fallback_path,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
            )
        except FileExistsError as exc:
            holder = ""
            with contextlib.suppress(OSError):
                holder = self._excl_fallback_path.read_text(encoding="utf-8").strip()
            holder_note = f" ({holder})" if holder else ""
            raise StorageError(
                f"Another GYB process is already using {self._description}"
                f"{holder_note}. Wait for the active run to finish before starting another."
            ) from exc
        except OSError as exc:
            raise StorageError(
                f"Failed to create fallback lock {self._excl_fallback_path}: {exc}"
            ) from exc

        try:
            payload = self._format_holder_payload()
            os.write(excl_fd, payload)
        finally:
            os.close(excl_fd)
        self._using_excl_fallback = True

    @staticmethod
    def _format_holder_payload() -> bytes:
        host = "unknown"
        with contextlib.suppress(OSError):
            host = socket.gethostname()
        return f"pid={os.getpid()} host={host}\n".encode()

    def _write_holder_info(self, fd: int) -> None:
        payload = self._format_holder_payload()
        with contextlib.suppress(OSError):
            if sys.platform != "win32":
                os.ftruncate(fd, 0)
                os.lseek(fd, 0, os.SEEK_SET)
                os.write(fd, payload)
            else:
                os.lseek(fd, 1, os.SEEK_SET)
                os.write(fd, payload)

    @staticmethod
    def _read_holder_info(fd: int) -> str:
        with contextlib.suppress(OSError):
            os.lseek(fd, 0, os.SEEK_SET)
            raw = os.read(fd, 256)
            return raw.decode("utf-8", errors="ignore").strip()
        return ""

    def release(self) -> None:
        """Release the held lock (idempotent)."""
        if self._fd is not None:
            fd = self._fd
            self._fd = None
            _unlock_os_lock(fd)
            with contextlib.suppress(OSError):
                os.close(fd)
        if self._using_excl_fallback:
            self._using_excl_fallback = False
            with contextlib.suppress(OSError):
                self._excl_fallback_path.unlink(missing_ok=True)

    def __enter__(self) -> Self:
        self.acquire()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.release()


__all__ = ["ProcessFileLock"]
