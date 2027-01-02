"""Sliding-window HTTP/2 stream executor with sequential HTTP/1.1 fallback."""

from __future__ import annotations

import logging
import os
import sys
import time
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Any, Generic, TypeVar

from gyb.api.rate_limit import THROTTLE_REASONS, request_shutdown
from gyb.diagnostics import format_diagnostic_dump
from gyb.exceptions import ApiError

logger = logging.getLogger("gyb.api.concurrency")

TInput = TypeVar("TInput")
TMeta = TypeVar("TMeta")
TOut = TypeVar("TOut")

DEFAULT_MAX_INFLIGHT_BYTES = 8 * 1024 * 1024
DEFAULT_STALL_TIMEOUT_SECONDS = 30.0
MAX_CONCURRENT_STREAMS = 1000

FATAL_AUTH_403_REASONS: frozenset[str] = frozenset(
    {
        "insufficientPermissions",
        "accessNotConfigured",
        "unauthorizedClient",
        "dailyLimitExceededUnreg",
        "sslRequired",
    }
)


@dataclass(slots=True, frozen=True)
class StreamItem(Generic[TInput, TMeta]):
    """A single unit of work scheduled across concurrent HTTP/2 streams."""

    item_id: str
    payload: TInput
    metadata: TMeta
    estimated_bytes: int = 0


def _empty_list() -> list[Any]:
    return []


@dataclass(slots=True)
class StreamResult(Generic[TMeta, TOut]):
    """Outcome summary of executing a sequence/stream of ``StreamItem`` tasks."""

    succeeded: list[tuple[TMeta, TOut]] = field(default_factory=_empty_list)
    failed: list[tuple[TMeta, ApiError]] = field(default_factory=_empty_list)
    succeeded_count: int = 0
    failed_count: int = 0


def is_fatal_api_error(err: ApiError) -> bool:
    """Return True for credential/project-level auth ``ApiError``s that must abort all streams.

    Per-message HTTP 403 rejections (such as ``forbidden`` or ``domainPolicy`` on a
    specific message's content, sender, or DLP rule) return ``False`` so callers can
    record and skip the offending message without aborting the entire run.
    """
    if err.status_code == 401:
        return True
    if err.status_code != 403 or err.reason in THROTTLE_REASONS:
        return False
    if err.reason in FATAL_AUTH_403_REASONS:
        return True
    msg_lower = str(err).lower()
    return any(
        marker in msg_lower
        for marker in (
            "insufficient permission",
            "insufficient authentication scopes",
            "api has not been used",
            "has not been enabled",
        )
    )


def _attach_item_context(err: ApiError, item: StreamItem[Any, Any]) -> ApiError:
    loc = getattr(item.metadata, "source_desc", None) or item.item_id
    if not loc or str(loc) in str(err):
        return err
    return ApiError(
        f"{err} (while processing {loc})",
        status_code=err.status_code,
        reason=err.reason,
        exit_code=err.exit_code,
    )


def _resolve_stall_timeout(explicit: float | None) -> float:
    if explicit is not None:
        return max(0.0, float(explicit))
    raw_env = os.environ.get("GYB_STALL_TIMEOUT", "").strip()
    if raw_env:
        try:
            return max(0.0, float(raw_env))
        except ValueError:
            pass
    return DEFAULT_STALL_TIMEOUT_SECONDS


def execute_streams(
    items: Iterable[StreamItem[TInput, TMeta]],
    worker_fn: Callable[[StreamItem[TInput, TMeta]], TOut],
    *,
    max_streams: int = 10,
    enable_http2: bool = True,
    max_inflight_bytes: int = 0,
    collect_results: bool = True,
    stall_timeout_seconds: float | None = None,
    on_success: Callable[[StreamItem[TInput, TMeta], TOut], None] | None = None,
    on_permanent_error: Callable[[StreamItem[TInput, TMeta], ApiError], None] | None = None,
    on_stall: Callable[[float, int, str], None] | None = None,
) -> StreamResult[TMeta, TOut]:
    """Execute ``items`` across multiplexed HTTP/2 streams (or sequentially under ``--no-http2``).

    Callbacks ``on_success`` and ``on_permanent_error`` always execute on the
    calling thread so callers can safely mutate SQLite state and CLI progress
    without synchronization.
    """
    if not (1 <= max_streams <= MAX_CONCURRENT_STREAMS):
        raise ValueError(f"max_streams must be between 1 and {MAX_CONCURRENT_STREAMS}")
    if max_inflight_bytes < 0:
        raise ValueError("max_inflight_bytes must be non-negative")

    result: StreamResult[TMeta, TOut] = StreamResult()
    effective_max = 1 if not enable_http2 else max_streams

    # Sequential inline fast path (--no-http2 or --batch-size 1): zero threads spawned.
    if effective_max == 1:
        for item in items:
            try:
                out = worker_fn(item)
            except ApiError as err:
                if is_fatal_api_error(err):
                    raise _attach_item_context(err, item) from err
                result.failed_count += 1
                if collect_results:
                    result.failed.append((item.metadata, err))
                if on_permanent_error is not None:
                    on_permanent_error(item, err)
                continue

            result.succeeded_count += 1
            if collect_results:
                result.succeeded.append((item.metadata, out))
            if on_success is not None:
                on_success(item, out)
        return result

    iterator = iter(items)
    try:
        first_item = next(iterator)
    except StopIteration:
        return result

    try:
        second_item = next(iterator)
    except StopIteration:
        # Single-item input: execute inline without spawning a ThreadPoolExecutor.
        try:
            out = worker_fn(first_item)
        except ApiError as err:
            if is_fatal_api_error(err):
                raise _attach_item_context(err, first_item) from err
            result.failed_count += 1
            if collect_results:
                result.failed.append((first_item.metadata, err))
            if on_permanent_error is not None:
                on_permanent_error(first_item, err)
            return result

        result.succeeded_count += 1
        if collect_results:
            result.succeeded.append((first_item.metadata, out))
        if on_success is not None:
            on_success(first_item, out)
        return result

    if isinstance(items, Sequence):
        pool_workers = max(1, min(effective_max, len(items)))
    else:
        pool_workers = effective_max

    indexed_succeeded: list[tuple[int, TMeta, TOut]] = []
    indexed_failed: list[tuple[int, TMeta, ApiError]] = []

    in_flight: dict[Future[TOut], tuple[int, StreamItem[TInput, TMeta], int, float]] = {}
    inflight_bytes = 0
    next_index = 0
    buffered_next: StreamItem[TInput, TMeta] | None = first_item
    second_queued: StreamItem[TInput, TMeta] | None = second_item
    exhausted = False
    stall_timeout = _resolve_stall_timeout(stall_timeout_seconds)
    last_progress_at = time.monotonic()
    next_stall_dump_at = stall_timeout
    emitted_tty_stall_hint = False

    if logger.isEnabledFor(logging.DEBUG):
        logger.debug(
            "execute_streams starting: pool_workers=%d, max_streams=%d, "
            "enable_http2=%s, max_inflight_bytes=%d, stall_timeout=%.1fs",
            pool_workers,
            max_streams,
            enable_http2,
            max_inflight_bytes,
            stall_timeout,
        )

    def _pull_next() -> StreamItem[TInput, TMeta] | None:
        nonlocal buffered_next, second_queued, exhausted
        if buffered_next is not None:
            it = buffered_next
            buffered_next = None
            return it
        if second_queued is not None:
            it = second_queued
            second_queued = None
            return it
        if exhausted:
            return None
        try:
            return next(iterator)
        except StopIteration:
            exhausted = True
            return None

    pending_candidate: StreamItem[TInput, TMeta] | None = None
    pool = ThreadPoolExecutor(max_workers=pool_workers, thread_name_prefix="gyb-h2")
    try:
        while True:
            while len(in_flight) < pool_workers:
                if pending_candidate is None:
                    pending_candidate = _pull_next()
                if pending_candidate is None:
                    break

                item_bytes = max(0, pending_candidate.estimated_bytes)
                if (
                    max_inflight_bytes > 0
                    and in_flight
                    and (inflight_bytes + item_bytes > max_inflight_bytes)
                ):
                    break

                fut = pool.submit(worker_fn, pending_candidate)
                in_flight[fut] = (next_index, pending_candidate, item_bytes, time.monotonic())
                inflight_bytes += item_bytes
                next_index += 1
                pending_candidate = None

            if not in_flight:
                break

            done, _ = wait(in_flight.keys(), timeout=0.25, return_when=FIRST_COMPLETED)
            if not done:
                if stall_timeout > 0.0:
                    now = time.monotonic()
                    stalled_for = now - last_progress_at
                    if stalled_for >= next_stall_dump_at:
                        oldest = sorted(in_flight.values(), key=lambda entry: entry[3])[:20]
                        in_flight_lines = [
                            f"seq={s_idx} item_id={it.item_id!r} "
                            f"age={now - sub_at:.1f}s est_bytes={ib}"
                            for s_idx, it, ib, sub_at in oldest
                        ]
                        extra_lines = [
                            f"pool_workers={pool_workers}, in_flight={len(in_flight)}, "
                            f"succeeded={result.succeeded_count}, failed={result.failed_count}, "
                            f"inflight_bytes={inflight_bytes}, stalled_for={stalled_for:.1f}s"
                        ]
                        dump_text = format_diagnostic_dump(
                            f"Concurrent stream batch stalled for {stalled_for:.1f}s "
                            f"with {len(in_flight)} request(s) in flight",
                            in_flight_summary=in_flight_lines,
                            extra_lines=extra_lines,
                        )
                        if logger.isEnabledFor(logging.DEBUG):
                            logger.debug("%s", dump_text)
                        if on_stall is not None:
                            on_stall(stalled_for, len(in_flight), dump_text)
                        elif not emitted_tty_stall_hint and not logger.isEnabledFor(logging.DEBUG):
                            isatty_fn = getattr(sys.stderr, "isatty", None)
                            if callable(isatty_fn) and bool(isatty_fn()):
                                emitted_tty_stall_hint = True
                                sys.stderr.write(
                                    f"\nNote: {len(in_flight)} in-flight request(s) have waited "
                                    f"{stalled_for:.0f}s with no response. Re-run with "
                                    "'--debug --log-file gyb-debug.log' or run 'gyb diagnose' "
                                    "if this hangs (or pass '--no-http2').\n"
                                )
                                sys.stderr.flush()
                        next_stall_dump_at = stalled_for + max(stall_timeout * 2.0, 60.0)
                continue

            last_progress_at = time.monotonic()
            next_stall_dump_at = stall_timeout
            for fut in done:
                seq_idx, item, item_bytes, _submitted_at = in_flight.pop(fut)
                inflight_bytes = max(0, inflight_bytes - item_bytes)

                try:
                    out = fut.result()
                except ApiError as err:
                    if is_fatal_api_error(err):
                        raise _attach_item_context(err, item) from err
                    result.failed_count += 1
                    if collect_results:
                        indexed_failed.append((seq_idx, item.metadata, err))
                    if on_permanent_error is not None:
                        on_permanent_error(item, err)
                    continue

                result.succeeded_count += 1
                if collect_results:
                    indexed_succeeded.append((seq_idx, item.metadata, out))
                if on_success is not None:
                    on_success(item, out)
    except KeyboardInterrupt:
        request_shutdown()
        pool.shutdown(wait=False, cancel_futures=True)
        raise
    except BaseException:
        pool.shutdown(wait=False, cancel_futures=True)
        raise
    else:
        pool.shutdown(wait=True)

    if collect_results:
        indexed_succeeded.sort(key=lambda entry: entry[0])
        indexed_failed.sort(key=lambda entry: entry[0])
        result.succeeded = [(meta, out) for _, meta, out in indexed_succeeded]
        result.failed = [(meta, err) for _, meta, err in indexed_failed]

    if logger.isEnabledFor(logging.DEBUG):
        logger.debug(
            "execute_streams finished: succeeded=%d, failed=%d",
            result.succeeded_count,
            result.failed_count,
        )
    return result


__all__ = [
    "DEFAULT_MAX_INFLIGHT_BYTES",
    "DEFAULT_STALL_TIMEOUT_SECONDS",
    "FATAL_AUTH_403_REASONS",
    "MAX_CONCURRENT_STREAMS",
    "StreamItem",
    "StreamResult",
    "execute_streams",
    "is_fatal_api_error",
]
