"""TTY-aware progress reporting and terminal formatting helpers."""

from __future__ import annotations

import datetime as dt
import sys
import time
from collections import deque
from collections.abc import Callable, Sequence
from types import TracebackType
from typing import Self, TextIO

from gyb.config.settings import (
    DEFAULT_PROGRESS_METRICS,
    GlobalOptions,
    ProgressConfig,
    ProgressMode,
    load_project_config,
)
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


def format_eta_time(
    seconds: float,
    *,
    now_wall: dt.datetime | None = None,
) -> str:
    """Format an estimated local wall-clock completion time."""
    base = now_wall if now_wall is not None else dt.datetime.now().astimezone()
    target = base + dt.timedelta(seconds=max(0.0, seconds))
    day_diff = (target.date() - base.date()).days
    if day_diff == 0:
        return f"done ~{target.strftime('%H:%M')}"
    if 0 < day_diff < 7:
        return f"done ~{target.strftime('%a %H:%M')}"
    return f"done ~{target.strftime('%b %d %H:%M')}"


class RateTracker:
    """Configurable rolling throughput and ETA tracker for live progress output.

    Uses a single 1-second-bucketed 1-hour deque (<= 3,600 entries) to compute
    1m, 30m, 1h, and per-second rates alongside total-runtime average and ETA.
    """

    def __init__(
        self,
        *,
        metrics: Sequence[str] | None = None,
        config: ProgressConfig | None = None,
        min_elapsed_seconds: float = 1.0,
        min_samples: int = 2,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], dt.datetime] | None = None,
    ) -> None:
        if metrics is not None:
            self._metrics: tuple[str, ...] = tuple(metrics)
        elif config is not None:
            self._metrics = config.metrics
        else:
            self._metrics = DEFAULT_PROGRESS_METRICS
        self._min_elapsed_seconds = min_elapsed_seconds
        self._min_samples = min_samples
        self._clock = clock
        self._wall_clock = wall_clock
        self._started_at: float = clock()
        # Single 1-hour bucketed deque supports 1m, 30m, and 1h lookups in bounded memory.
        self._samples: deque[tuple[float, int]] = deque([(self._started_at, 0)])
        self._count: int = 0

    def _window_rate_per_min(self, now: float, window_seconds: float) -> float | None:
        cutoff = now - window_seconds
        # Find the oldest sample at or after cutoff (or the immediately preceding sample).
        oldest_t, oldest_c = self._samples[0]
        if oldest_t < cutoff:
            for ts, cnt in self._samples:
                if ts <= cutoff:
                    oldest_t, oldest_c = ts, cnt
                else:
                    break
        span = now - oldest_t
        items = self._count - oldest_c
        if span <= 0.0 or items <= 0:
            return None
        return (items / span) * 60.0

    def record(self, delta: int = 1, *, remaining: int | None = None) -> str:
        """Record ``delta`` completed items and return a formatted metrics suffix."""
        now = self._clock()
        self._count += delta
        if not self._metrics:
            return ""

        if len(self._samples) >= 2 and (now - self._samples[-1][0]) < 1.0:
            self._samples[-1] = (now, self._count)
        else:
            self._samples.append((now, self._count))
        cutoff_1h = now - 3600.0
        while len(self._samples) > 2 and self._samples[1][0] <= cutoff_1h:
            self._samples.popleft()

        elapsed = now - self._started_at
        if self._count < self._min_samples or elapsed < self._min_elapsed_seconds:
            return ""

        rate_1m = self._window_rate_per_min(now, 60.0)
        rate_30m = self._window_rate_per_min(now, 1800.0)
        rate_1h = self._window_rate_per_min(now, 3600.0)
        rate_total = (self._count / elapsed) * 60.0 if elapsed > 0.0 else None

        # Choose which /min windows are active right now (hide 30m/1h during the first
        # minute when rate_1m is also present so we don't print duplicate identical values).
        has_1m = "rate_1m" in self._metrics
        show_30m = "rate_30m" in self._metrics and (elapsed >= 60.0 or not has_1m)
        show_1h = "rate_1h" in self._metrics and (elapsed >= 60.0 or not has_1m)
        multi_per_min = (
            sum(
                [
                    has_1m and rate_1m is not None,
                    show_30m and rate_30m is not None,
                    show_1h and rate_1h is not None,
                    "rate_total" in self._metrics and rate_total is not None,
                ]
            )
            > 1
        )

        eta_rate = (rate_30m if elapsed >= 60.0 else rate_1m) or rate_total
        eta_seconds: float | None = None
        if remaining is not None and remaining > 0 and eta_rate is not None and eta_rate > 0.0:
            eta_seconds = (remaining / eta_rate) * 60.0

        parts: list[str] = []
        for token in self._metrics:
            if token == "rate_1s" and rate_1m is not None:
                parts.append(f"{rate_1m / 60.0:.1f}/s")
            elif token == "rate_1m" and rate_1m is not None:
                parts.append(f"1m: {rate_1m:,.0f}/min" if multi_per_min else f"{rate_1m:,.0f}/min")
            elif token == "rate_30m" and show_30m and rate_30m is not None:
                parts.append(
                    f"30m: {rate_30m:,.0f}/min" if multi_per_min else f"{rate_30m:,.0f}/min"
                )
            elif token == "rate_1h" and show_1h and rate_1h is not None:
                parts.append(f"1h: {rate_1h:,.0f}/min" if multi_per_min else f"{rate_1h:,.0f}/min")
            elif token == "rate_total" and rate_total is not None:
                parts.append(
                    f"avg: {rate_total:,.0f}/min" if multi_per_min else f"{rate_total:,.0f}/min"
                )
            elif token == "eta" and eta_seconds is not None:
                parts.append(format_eta(eta_seconds))
            elif token == "eta_time" and eta_seconds is not None:
                now_wall = self._wall_clock() if self._wall_clock is not None else None
                parts.append(format_eta_time(eta_seconds, now_wall=now_wall))

        return f" ({', '.join(parts)})" if parts else ""


def print_error(message: str, *, stream: TextIO | None = None) -> None:
    """Write a formatted ``ERROR: <message>`` line to stderr."""
    target = sys.stderr if stream is None else stream
    target.write(f"ERROR: {message}\n")
    target.flush()


class ProgressReporter:
    """TTY-aware single-line progress reporter with configurable mode and update interval.

    - When ``quiet=True``: suppresses all output.
    - When ``mode="newline"``, ``debug=True``, or non-TTY under ``mode="auto"``:
      emits newline-terminated lines (never ``\\r``).
    - When ``mode="inline"`` or interactive TTY under ``mode="auto"`` (and ``not debug``):
      rewrites the current line using ``\\r``.
    - When ``interval_seconds > 0``: throttles intermediate updates while always
      emitting the first and final update.
    """

    def __init__(
        self,
        *,
        stream: TextIO | None = None,
        debug: bool = False,
        quiet: bool = False,
        is_tty: bool | None = None,
        mode: ProgressMode = "auto",
        interval_seconds: float = 0.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._stream: TextIO = sys.stderr if stream is None else stream
        self._debug = debug
        self._quiet = quiet
        self._mode: ProgressMode = mode
        self._interval_seconds = max(0.0, interval_seconds)
        self._clock = clock
        if is_tty is None:
            isatty_fn = getattr(self._stream, "isatty", None)
            self._is_tty = bool(isatty_fn()) if callable(isatty_fn) else False
        else:
            self._is_tty = is_tty
        self._last_len = 0
        self._last_emit_at: float | None = None
        self._pending_message: str | None = None

    @property
    def is_tty(self) -> bool:
        """Whether this reporter rewrites lines in-place."""
        if self._debug or self._mode == "newline":
            return False
        if self._mode == "inline":
            return True
        return self._is_tty

    def _write_message(self, message: str) -> None:
        if self.is_tty:
            padding = " " * max(0, self._last_len - len(message))
            self._stream.write(f"\r{message}{padding}")
            self._stream.flush()
            self._last_len = len(message)
        else:
            self._stream.write(f"{message}\n")
            self._stream.flush()

    def update(self, message: str, *, force: bool = False) -> None:
        """Emit a progress update (throttled when ``interval_seconds > 0``)."""
        if self._quiet:
            return

        if self._interval_seconds > 0.0 and not force:
            now = self._clock()
            if (
                self._last_emit_at is not None
                and (now - self._last_emit_at) < self._interval_seconds
            ):
                self._pending_message = message
                return
            self._last_emit_at = now
            self._pending_message = None

        self._write_message(message)

    def finish(self, final_message: str | None = None) -> None:
        """Complete progress reporting, flushing any throttled update and trailing newline."""
        if self._quiet:
            return

        if final_message is not None:
            self._pending_message = None
            if self.is_tty:
                padding = " " * max(0, self._last_len - len(final_message))
                self._stream.write(f"\r{final_message}{padding}\n")
                self._last_len = 0
            else:
                self._stream.write(f"{final_message}\n")
            self._stream.flush()
            return

        if self._pending_message is not None:
            pending = self._pending_message
            self._pending_message = None
            self._write_message(pending)

        if self.is_tty and self._last_len > 0:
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


def load_progress_config(opts: GlobalOptions) -> ProgressConfig:
    """Load the ``[progress]`` configuration from ``<config_dir>/config.toml``."""
    return load_project_config(opts.config_dir).progress


def create_progress_reporter(
    opts: GlobalOptions,
    *,
    progress_config: ProgressConfig | None = None,
) -> ProgressReporter:
    """Build a ``ProgressReporter`` honoring ``opts`` and ``[progress]`` config."""
    cfg = progress_config if progress_config is not None else load_progress_config(opts)
    return ProgressReporter(
        debug=opts.debug,
        quiet=opts.quiet,
        mode=cfg.mode,
        interval_seconds=cfg.interval_seconds,
    )


__all__ = [
    "ProgressReporter",
    "RateTracker",
    "create_progress_reporter",
    "format_bytes",
    "format_eta",
    "format_eta_time",
    "load_progress_config",
    "print_error",
]
