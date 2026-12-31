"""TTY-aware progress reporting and terminal formatting helpers."""

from __future__ import annotations

import sys
import time
from collections import deque
from collections.abc import Callable
from types import TracebackType
from typing import Self, TextIO

from gyb.formatting import format_bytes


def format_eta(seconds: float) -> str:
    """Format an estimated duration in compact, human-friendly relative units."""
    if seconds < 60.0:
        return "< 1m left"
    total_mins = round(seconds / 60.0)
    if total_mins < 60:
        return f"~{total_mins}m left"
    if total_mins < 24 * 60:
        hours, mins = divmod(total_mins, 60)
        if hours < 24:
            return f"~{hours}h {mins}m left" if mins else f"~{hours}h left"
    total_hours = round(seconds / 3600.0)
    days, hours = divmod(total_hours, 24)
    return f"~{days}d {hours}h left" if hours else f"~{days}d left"


class RateTracker:
    """1-minute and 30-minute rolling throughput + ETA tracker for progress output."""

    def __init__(
        self,
        *,
        short_window_seconds: float = 60.0,
        long_window_seconds: float = 1800.0,
        min_elapsed_seconds: float = 1.0,
        min_samples: int = 2,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._short_window = short_window_seconds
        self._long_window = long_window_seconds
        self._min_elapsed_seconds = min_elapsed_seconds
        self._min_samples = min_samples
        self._clock = clock
        self._started_at: float = clock()
        self._samples_short: deque[tuple[float, int]] = deque([(self._started_at, 0)])
        self._samples_long: deque[tuple[float, int]] = deque([(self._started_at, 0)])
        self._count: int = 0

    @staticmethod
    def _push_bucketed(
        samples: deque[tuple[float, int]],
        now: float,
        count: int,
        window_seconds: float,
    ) -> None:
        if len(samples) >= 2 and (now - samples[-1][0]) < 1.0:
            samples[-1] = (now, count)
        else:
            samples.append((now, count))
        cutoff = now - window_seconds
        while len(samples) > 2 and samples[1][0] <= cutoff:
            samples.popleft()

    @staticmethod
    def _window_rate_per_min(
        samples: deque[tuple[float, int]],
        now: float,
        count: int,
    ) -> float | None:
        oldest_t, oldest_c = samples[0]
        span = now - oldest_t
        items = count - oldest_c
        if span <= 0.0 or items <= 0:
            return None
        return (items / span) * 60.0

    def record(self, delta: int = 1, *, remaining: int | None = None) -> str:
        """Record ``delta`` completed items and return a formatted rate/ETA suffix."""
        now = self._clock()
        self._count += delta
        self._push_bucketed(self._samples_short, now, self._count, self._short_window)
        self._push_bucketed(self._samples_long, now, self._count, self._long_window)

        elapsed = now - self._started_at
        if self._count < self._min_samples or elapsed < self._min_elapsed_seconds:
            return ""

        short_rate = self._window_rate_per_min(self._samples_short, now, self._count)
        if short_rate is None:
            return ""

        if elapsed >= self._short_window:
            long_rate = self._window_rate_per_min(self._samples_long, now, self._count)
            eta_rate = long_rate if long_rate is not None else short_rate
            rate_text = (
                f"1m: {short_rate:,.0f}/min, 30m: {eta_rate:,.0f}/min"
                if long_rate is not None
                else f"{short_rate:,.0f}/min"
            )
        else:
            eta_rate = short_rate
            rate_text = f"{short_rate:,.0f}/min"

        if remaining is not None and remaining > 0 and eta_rate > 0.0:
            eta_seconds = (remaining / eta_rate) * 60.0
            return f" ({rate_text}, {format_eta(eta_seconds)})"
        return f" ({rate_text})"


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
    "format_eta",
    "print_error",
]
