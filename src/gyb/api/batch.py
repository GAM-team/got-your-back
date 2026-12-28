"""Memory- and count-bounded Google API batch executor with per-subrequest retry."""

from __future__ import annotations

import ssl
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Generic, TypeVar, cast

import googleapiclient.errors
import modern_httplib2

from gyb.api.rate_limit import (
    AdaptiveRateLimiter,
    extract_http_error_info,
    is_throttle_error,
    is_transient_http_error,
)
from gyb.exceptions import ApiError, TransportError

TReq = TypeVar("TReq")
TMeta = TypeVar("TMeta")

DEFAULT_MAX_BATCH_BYTES = 8 * 1024 * 1024
MAX_GMAIL_BATCH_ITEMS = 100

_OUTER_NETWORK_ERRORS: tuple[type[BaseException], ...] = (
    OSError,
    ssl.SSLEOFError,
    TimeoutError,
    modern_httplib2.ServerNotFoundError,
    modern_httplib2.HttpLib2Error,
)


@dataclass(slots=True, frozen=True)
class BatchItem(Generic[TReq, TMeta]):
    """A single subrequest scheduled inside a Google API multipart batch."""

    request_id: str
    request: TReq
    metadata: TMeta
    estimated_bytes: int = 0


def _empty_list() -> list[Any]:
    return []


@dataclass(slots=True)
class BatchResult(Generic[TReq, TMeta]):
    """Aggregated outcome of executing one or more batch chunks."""

    succeeded: list[tuple[BatchItem[TReq, TMeta], dict[str, Any]]] = field(
        default_factory=_empty_list
    )
    failed: list[tuple[BatchItem[TReq, TMeta], ApiError]] = field(default_factory=_empty_list)
    waves_executed: int = 0
    retried_items: int = 0


class BatchExecutor:
    """Chunk and execute Google API batch requests with per-subrequest 429/5xx retries."""

    def __init__(
        self,
        *,
        new_batch: Callable[[], Any],
        limiter: AdaptiveRateLimiter,
        max_items: int = 10,
        max_batch_bytes: int = DEFAULT_MAX_BATCH_BYTES,
        max_retries: int = 10,
    ) -> None:
        if not (1 <= max_items <= MAX_GMAIL_BATCH_ITEMS):
            raise ValueError(f"max_items must be between 1 and {MAX_GMAIL_BATCH_ITEMS}")
        if max_batch_bytes <= 0:
            raise ValueError("max_batch_bytes must be positive")
        if max_retries < 0:
            raise ValueError("max_retries must be non-negative")

        self._new_batch = new_batch
        self._limiter = limiter
        self._max_items = max_items
        self._max_batch_bytes = max_batch_bytes
        self._max_retries = max_retries

    @property
    def max_items(self) -> int:
        return self._max_items

    @property
    def max_batch_bytes(self) -> int:
        return self._max_batch_bytes

    def chunk_items(
        self,
        items: Sequence[BatchItem[TReq, TMeta]],
    ) -> list[list[BatchItem[TReq, TMeta]]]:
        """Partition ``items`` respecting both ``max_items`` and ``max_batch_bytes``."""
        chunks: list[list[BatchItem[TReq, TMeta]]] = []
        current: list[BatchItem[TReq, TMeta]] = []
        current_bytes = 0

        for item in items:
            item_bytes = max(0, item.estimated_bytes)
            exceeds_count = len(current) >= self._max_items
            exceeds_bytes = bool(current) and (current_bytes + item_bytes > self._max_batch_bytes)
            if exceeds_count or exceeds_bytes:
                chunks.append(current)
                current = []
                current_bytes = 0
            current.append(item)
            current_bytes += item_bytes

        if current:
            chunks.append(current)
        return chunks

    def execute(
        self,
        items: Sequence[BatchItem[TReq, TMeta]],
        *,
        on_success: Callable[[BatchItem[TReq, TMeta], dict[str, Any]], None] | None = None,
        on_permanent_error: Callable[[BatchItem[TReq, TMeta], ApiError], None] | None = None,
    ) -> BatchResult[TReq, TMeta]:
        """Execute all ``items`` in bounded batches, retrying only failed 429/5xx subrequests."""
        result: BatchResult[TReq, TMeta] = BatchResult()
        if not items:
            return result

        for chunk in self.chunk_items(items):
            self._execute_chunk(
                chunk,
                result=result,
                on_success=on_success,
                on_permanent_error=on_permanent_error,
            )
        return result

    def _execute_chunk(
        self,
        chunk: Sequence[BatchItem[TReq, TMeta]],
        *,
        result: BatchResult[TReq, TMeta],
        on_success: Callable[[BatchItem[TReq, TMeta], dict[str, Any]], None] | None,
        on_permanent_error: Callable[[BatchItem[TReq, TMeta], ApiError], None] | None,
    ) -> None:
        pending: list[BatchItem[TReq, TMeta]] = list(chunk)
        attempt = 0

        while pending:
            item_by_id: dict[str, BatchItem[TReq, TMeta]] = {
                item.request_id: item for item in pending
            }
            outcomes: list[tuple[str, Any, BaseException | None]] = []

            def _callback(
                request_id: str,
                response: Any,
                exception: BaseException | None,
                _outcomes: list[tuple[str, Any, BaseException | None]] = outcomes,
            ) -> None:
                _outcomes.append((request_id, response, exception))

            batch = self._new_batch()
            for item in pending:
                req_obj = item.request() if callable(item.request) else item.request
                batch.add(req_obj, callback=_callback, request_id=item.request_id)

            self._limiter.acquire(weight=float(len(pending)))
            result.waves_executed += 1

            try:
                batch.execute()
            except googleapiclient.errors.HttpError as exc:
                info = extract_http_error_info(exc)
                if (is_throttle_error(info) or is_transient_http_error(info)) and (
                    attempt < self._max_retries
                ):
                    wait_s = self._limiter.record_throttle(attempt, info.retry_after)
                    self._limiter.sleep(wait_s)
                    result.retried_items += len(pending)
                    attempt += 1
                    continue
                raise ApiError(
                    info.message,
                    status_code=info.status_code,
                    reason=info.reason,
                ) from exc
            except _OUTER_NETWORK_ERRORS as exc:
                if attempt < self._max_retries:
                    wait_s = self._limiter.compute_backoff(attempt)
                    self._limiter.sleep(wait_s)
                    result.retried_items += len(pending)
                    attempt += 1
                    continue
                raise TransportError(
                    f"Batch request failed after {self._max_retries + 1} attempts: {exc}"
                ) from exc

            retry_queue: list[BatchItem[TReq, TMeta]] = []
            wave_retry_after: str | None = None
            wave_had_success = False

            for req_id, response, sub_exc in outcomes:
                item = item_by_id[req_id]
                if sub_exc is None:
                    wave_had_success = True
                    resp_dict: dict[str, Any] = (
                        dict(cast(dict[str, Any], response)) if isinstance(response, dict) else {}
                    )
                    result.succeeded.append((item, resp_dict))
                    if on_success is not None:
                        on_success(item, resp_dict)
                    continue

                if isinstance(sub_exc, googleapiclient.errors.HttpError):
                    info = extract_http_error_info(sub_exc)
                    should_retry = is_throttle_error(info) or is_transient_http_error(info)
                    if should_retry and attempt < self._max_retries:
                        retry_queue.append(item)
                        if info.retry_after is not None and wave_retry_after is None:
                            wave_retry_after = info.retry_after
                        continue

                    api_err = ApiError(
                        info.message,
                        status_code=info.status_code,
                        reason=info.reason,
                    )
                    result.failed.append((item, api_err))
                    if on_permanent_error is not None:
                        on_permanent_error(item, api_err)
                    continue

                api_err = ApiError(str(sub_exc))
                result.failed.append((item, api_err))
                if on_permanent_error is not None:
                    on_permanent_error(item, api_err)

            if retry_queue:
                wait_s = self._limiter.record_throttle(attempt, wave_retry_after)
                self._limiter.sleep(wait_s)
                result.retried_items += len(retry_queue)
                pending = retry_queue
                attempt += 1
            else:
                if wave_had_success:
                    self._limiter.record_success()
                pending = []


__all__ = [
    "DEFAULT_MAX_BATCH_BYTES",
    "MAX_GMAIL_BATCH_ITEMS",
    "BatchExecutor",
    "BatchItem",
    "BatchResult",
]
