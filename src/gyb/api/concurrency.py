"""Sliding-window HTTP/2 stream executor with sequential HTTP/1.1 fallback."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Any, Generic, TypeVar

from gyb.api.rate_limit import THROTTLE_REASONS, request_shutdown
from gyb.exceptions import ApiError

TInput = TypeVar("TInput")
TMeta = TypeVar("TMeta")
TOut = TypeVar("TOut")

DEFAULT_MAX_INFLIGHT_BYTES = 8 * 1024 * 1024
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


def execute_streams(
    items: Iterable[StreamItem[TInput, TMeta]],
    worker_fn: Callable[[StreamItem[TInput, TMeta]], TOut],
    *,
    max_streams: int = 10,
    enable_http2: bool = True,
    max_inflight_bytes: int = 0,
    collect_results: bool = True,
    on_success: Callable[[StreamItem[TInput, TMeta], TOut], None] | None = None,
    on_permanent_error: Callable[[StreamItem[TInput, TMeta], ApiError], None] | None = None,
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

    in_flight: dict[Future[TOut], tuple[int, StreamItem[TInput, TMeta], int]] = {}
    inflight_bytes = 0
    next_index = 0
    buffered_next: StreamItem[TInput, TMeta] | None = first_item
    second_queued: StreamItem[TInput, TMeta] | None = second_item
    exhausted = False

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
                in_flight[fut] = (next_index, pending_candidate, item_bytes)
                inflight_bytes += item_bytes
                next_index += 1
                pending_candidate = None

            if not in_flight:
                break

            done, _ = wait(in_flight.keys(), timeout=0.25, return_when=FIRST_COMPLETED)
            if not done:
                continue
            for fut in done:
                seq_idx, item, item_bytes = in_flight.pop(fut)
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

    return result


__all__ = [
    "DEFAULT_MAX_INFLIGHT_BYTES",
    "FATAL_AUTH_403_REASONS",
    "MAX_CONCURRENT_STREAMS",
    "StreamItem",
    "StreamResult",
    "execute_streams",
    "is_fatal_api_error",
]
