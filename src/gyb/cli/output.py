"""TTY-aware progress reporting and terminal formatting helpers."""

from __future__ import annotations

import sys
from types import TracebackType
from typing import Self, TextIO

_BYTE_UNITS: tuple[str, ...] = ("B", "KB", "MB", "GB", "TB", "PB")


def format_bytes(num_bytes: int) -> str:
    """Format a byte count into a concise human-readable string."""
    if num_bytes < 0:
        return f"-{format_bytes(-num_bytes)}"
    if num_bytes < 1024:
        return f"{num_bytes} B"

    value = float(num_bytes)
    unit_index = 0
    while value >= 1024.0 and unit_index < len(_BYTE_UNITS) - 1:
        value /= 1024.0
        unit_index += 1
    return f"{value:.2f} {_BYTE_UNITS[unit_index]}"


def print_error(message: str, *, stream: TextIO | None = None) -> None:
    """Write a formatted ``ERROR: <message>`` line to stderr."""
    target = sys.stderr if stream is None else stream
    target.write(f"ERROR: {message}\n")
    target.flush()


class ProgressReporter:
    """TTY-aware single-line progress reporter.

    - When ``quiet=True``: suppresses all output.
    - When ``debug=True`` or non-TTY: emits one newline-terminated line per update.
    - When interactive TTY and ``not debug``: rewrites the current line using ``\\r``.
    """

    def __init__(
        self,
        *,
        stream: TextIO | None = None,
        debug: bool = False,
        quiet: bool = False,
        is_tty: bool | None = None,
    ) -> None:
        self._stream: TextIO = sys.stderr if stream is None else stream
        self._debug = debug
        self._quiet = quiet
        if is_tty is None:
            isatty_fn = getattr(self._stream, "isatty", None)
            self._is_tty = bool(isatty_fn()) if callable(isatty_fn) else False
        else:
            self._is_tty = is_tty
        self._last_len = 0

    @property
    def is_tty(self) -> bool:
        """Whether this reporter rewrites lines in-place."""
        return self._is_tty and not self._debug

    def update(self, message: str) -> None:
        """Emit a progress update."""
        if self._quiet:
            return

        if self.is_tty:
            padding = " " * max(0, self._last_len - len(message))
            self._stream.write(f"\r{message}{padding}")
            self._stream.flush()
            self._last_len = len(message)
        else:
            self._stream.write(f"{message}\n")
            self._stream.flush()

    def finish(self, final_message: str | None = None) -> None:
        """Complete progress reporting and ensure the cursor moves to a new line."""
        if self._quiet:
            return

        if final_message is not None:
            if self.is_tty:
                padding = " " * max(0, self._last_len - len(final_message))
                self._stream.write(f"\r{final_message}{padding}\n")
                self._last_len = 0
            else:
                self._stream.write(f"{final_message}\n")
            self._stream.flush()
        elif self.is_tty and self._last_len > 0:
            self._stream.write("\n")
            self._stream.flush()
            self._last_len = 0

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.finish()


__all__ = [
    "ProgressReporter",
    "format_bytes",
    "print_error",
]
