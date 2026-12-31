"""TTY-aware progress reporting and terminal formatting helpers."""

from __future__ import annotations

import sys
import time
from collections import deque
from collections.abc import Callable
from types import TracebackType
from typing import Self, TextIO

from gyb.formatting import format_bytes


class RateTracker:
    """Rolling-window throughput tracker for live progress speed display."""

    def __init__(
        self,
        *,
        window_seconds: float = 30.0,
        min_elapsed_seconds: float = 0.5,
        min_samples: int = 2,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._window_seconds = window_seconds
        self._min_elapsed_seconds = min_elapsed_seconds
        self._min_samples = min_samples
        self._clock = clock
        self._started_at: float = clock()
        self._samples: deque[tuple[float, int]] = deque()
        self._count: int = 0

    def record(self, delta: int = 1) -> str:
        """Record ``delta`` completed items and return a formatted rate suffix (or ``''``)."""
        now = self._clock()
        self._count += delta
        self._samples.append((now, self._count))
        cutoff = now - self._window_seconds
        while len(self._samples) > 1 and self._samples[0][0] < cutoff:
            self._samples.popleft()

        if self._count < self._min_samples:
            return ""

        oldest_t, oldest_c = self._samples[0]
        if oldest_c == self._count:
            span = now - self._started_at
            items_in_span = self._count
        else:
            span = now - oldest_t
            items_in_span = self._count - oldest_c

        if span < self._min_elapsed_seconds or items_in_span <= 0:
            return ""

        per_sec = items_in_span / span
        per_min = per_sec * 60.0
        return f" ({per_sec:.1f} msgs/s, {per_min:,.0f}/min)"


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
    "RateTracker",
    "format_bytes",
    "print_error",
]
