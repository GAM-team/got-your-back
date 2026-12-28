"""Unit tests for GYB 2.0 memory-bounded BatchExecutor with per-subrequest retry."""

from __future__ import annotations

import json
import random
from collections.abc import Callable
from typing import Any

import googleapiclient.errors
import modern_httplib2
import pytest

from gyb.api.batch import BatchExecutor, BatchItem
from gyb.api.rate_limit import AdaptiveRateLimiter
from gyb.exceptions import ApiError, TransportError


class FakeClock:
    def __init__(self) -> None:
        self.mono = 0.0
        self.wall = 1_700_000_000.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.mono

    def time(self) -> float:
        return self.wall

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.mono += seconds
        self.wall += seconds


def make_http_error(
    status: int,
    *,
    reason: str | None = None,
    message: str = "err",
    retry_after: str | None = None,
) -> googleapiclient.errors.HttpError:
    headers: dict[str, str] = {"status": str(status)}
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    resp = modern_httplib2.Response(headers)
    err: dict[str, Any] = {"code": status, "message": message}
    if reason is not None:
        err["errors"] = [{"reason": reason, "message": message}]
    return googleapiclient.errors.HttpError(resp, json.dumps({"error": err}).encode("utf-8"))


class FakeBatchHttpRequest:
    """In-memory stand-in for ``googleapiclient.http.BatchHttpRequest``."""

    def __init__(
        self,
        responder: Callable[[list[tuple[str, Any]]], list[tuple[str, Any, BaseException | None]]],
    ) -> None:
        self._responder = responder
        self._entries: list[tuple[str, Any, Callable[[str, Any, BaseException | None], None]]] = []

    def add(
        self,
        request: Any,
        callback: Callable[[str, Any, BaseException | None], None],
        request_id: str,
    ) -> None:
        self._entries.append((request_id, request, callback))

    def execute(self) -> None:
        outcomes = self._responder([(rid, req) for rid, req, _ in self._entries])
        callbacks = {rid: cb for rid, _, cb in self._entries}
        for rid, response, exc in outcomes:
            callbacks[rid](rid, response, exc)


def test_chunk_items_respects_both_count_and_byte_bounds() -> None:
    clock = FakeClock()
    limiter = AdaptiveRateLimiter(clock=clock.monotonic, wall_clock=clock.time, sleeper=clock.sleep)
    executor = BatchExecutor(
        new_batch=lambda: None,
        limiter=limiter,
        max_items=3,
        max_batch_bytes=1000,
    )

    items = [
        BatchItem(request_id="1", request="r1", metadata="m1", estimated_bytes=400),
        BatchItem(request_id="2", request="r2", metadata="m2", estimated_bytes=400),
        BatchItem(request_id="3", request="r3", metadata="m3", estimated_bytes=400),  # byte split
        BatchItem(request_id="4", request="r4", metadata="m4", estimated_bytes=100),
        BatchItem(request_id="5", request="r5", metadata="m5", estimated_bytes=100),
        BatchItem(request_id="6", request="r6", metadata="m6", estimated_bytes=100),  # count split
        BatchItem(
            request_id="7", request="r7", metadata="m7", estimated_bytes=2000
        ),  # single > max
    ]

    chunks = executor.chunk_items(items)
    assert [[it.request_id for it in chunk] for chunk in chunks] == [
        ["1", "2"],
        ["3", "4", "5"],
        ["6"],
        ["7"],
    ]


def test_batch_executor_retries_only_failed_429_403_and_5xx_subrequests() -> None:
    clock = FakeClock()
    limiter = AdaptiveRateLimiter(
        initial_rate=20.0,
        clock=clock.monotonic,
        wall_clock=clock.time,
        sleeper=clock.sleep,
        rng=random.Random(99),
    )

    executed_waves: list[list[str]] = []

    def responder(
        batch_reqs: list[tuple[str, Any]],
    ) -> list[tuple[str, Any, BaseException | None]]:
        ids = [rid for rid, _ in batch_reqs]
        executed_waves.append(ids)
        if len(executed_waves) == 1:
            return [
                ("m1", {"id": "m1"}, None),
                ("m2", None, make_http_error(429, reason="rateLimitExceeded", retry_after="3")),
                ("m3", {"id": "m3"}, None),
                ("m4", None, make_http_error(403, reason="userRateLimitExceeded")),
                ("m5", None, make_http_error(503, reason="backendError")),
            ]
        # Wave 2: only m2, m4, m5 are retried and all succeed
        return [(rid, {"id": rid}, None) for rid in ids]

    executor = BatchExecutor(
        new_batch=lambda: FakeBatchHttpRequest(responder),
        limiter=limiter,
        max_items=10,
        max_retries=5,
    )

    items = [
        BatchItem(request_id=f"m{i}", request=lambda i=i: f"req-{i}", metadata=i)
        for i in range(1, 6)
    ]
    result = executor.execute(items)

    # Wave 1 had all 5; Wave 2 retried ONLY the 3 transient/throttled items (never re-sent m1/m3!)
    assert executed_waves == [["m1", "m2", "m3", "m4", "m5"], ["m2", "m4", "m5"]]
    assert sorted(item.request_id for item, _ in result.succeeded) == ["m1", "m2", "m3", "m4", "m5"]
    assert result.failed == []
    assert result.waves_executed == 2
    assert result.retried_items == 3
    # Rate decreased ONCE for wave 1 (20 -> 10), then increased ONCE on wave 2 success (10 + 2/10)
    assert limiter.rate == pytest.approx(10.2)
    assert 3.0 in clock.sleeps


def test_batch_executor_400_invokes_on_permanent_error_without_aborting_batch() -> None:
    clock = FakeClock()
    limiter = AdaptiveRateLimiter(clock=clock.monotonic, wall_clock=clock.time, sleeper=clock.sleep)

    def responder(
        batch_reqs: list[tuple[str, Any]],
    ) -> list[tuple[str, Any, BaseException | None]]:
        return [
            ("good1", {"id": "good1"}, None),
            (
                "bad_mime",
                None,
                make_http_error(400, reason="invalidArgument", message="Malformed MIME"),
            ),
            ("good2", {"id": "good2"}, None),
        ]

    executor = BatchExecutor(
        new_batch=lambda: FakeBatchHttpRequest(responder),
        limiter=limiter,
        max_items=10,
    )

    permanent_errors: list[tuple[str, int | None, str | None]] = []
    items = [
        BatchItem(request_id="good1", request="r1", metadata="g1"),
        BatchItem(request_id="bad_mime", request="r2", metadata="bad"),
        BatchItem(request_id="good2", request="r3", metadata="g2"),
    ]
    result = executor.execute(
        items,
        on_permanent_error=lambda it, err: permanent_errors.append(
            (it.request_id, err.status_code, err.reason)
        ),
    )

    assert [it.request_id for it, _ in result.succeeded] == ["good1", "good2"]
    assert len(result.failed) == 1
    assert permanent_errors == [("bad_mime", 400, "invalidArgument")]
    assert result.waves_executed == 1


def test_batch_executor_handles_outer_batch_http_and_network_errors() -> None:
    clock = FakeClock()
    limiter = AdaptiveRateLimiter(
        clock=clock.monotonic,
        wall_clock=clock.time,
        sleeper=clock.sleep,
        rng=random.Random(1),
    )

    outer_calls = 0

    def responder(
        batch_reqs: list[tuple[str, Any]],
    ) -> list[tuple[str, Any, BaseException | None]]:
        nonlocal outer_calls
        outer_calls += 1
        if outer_calls == 1:
            raise make_http_error(429, reason="rateLimitExceeded", retry_after="1")
        if outer_calls == 2:
            raise OSError("connection reset")
        return [(rid, {"id": rid}, None) for rid, _ in batch_reqs]

    executor = BatchExecutor(
        new_batch=lambda: FakeBatchHttpRequest(responder),
        limiter=limiter,
        max_items=10,
        max_retries=3,
    )
    res = executor.execute([BatchItem(request_id="a", request="ra", metadata="a")])
    assert len(res.succeeded) == 1
    assert outer_calls == 3

    # Exhausted outer OSError raises TransportError
    def always_disconnect(_reqs: Any) -> Any:
        raise OSError("down")

    fail_exec = BatchExecutor(
        new_batch=lambda: FakeBatchHttpRequest(always_disconnect),
        limiter=limiter,
        max_retries=1,
    )
    with pytest.raises(TransportError):
        fail_exec.execute([BatchItem(request_id="a", request="ra", metadata="a")])

    # Non-retryable outer 401 raises ApiError immediately
    def always_401(_reqs: Any) -> Any:
        raise make_http_error(401, reason="authError")

    auth_exec = BatchExecutor(
        new_batch=lambda: FakeBatchHttpRequest(always_401),
        limiter=limiter,
        max_retries=3,
    )
    with pytest.raises(ApiError) as exc_info:
        auth_exec.execute([BatchItem(request_id="a", request="ra", metadata="a")])
    assert exc_info.value.status_code == 401

    # Exhausted subrequest retries record failure and invoke on_permanent_error
    def always_sub_503(
        batch_reqs: list[tuple[str, Any]],
    ) -> list[tuple[str, Any, BaseException | None]]:
        return [(rid, None, make_http_error(503, reason="backendError")) for rid, _ in batch_reqs]

    exhausted_errors: list[int | None] = []
    sub_exec = BatchExecutor(
        new_batch=lambda: FakeBatchHttpRequest(always_sub_503),
        limiter=limiter,
        max_items=5,
        max_retries=1,
    )
    sub_res = sub_exec.execute(
        [BatchItem(request_id="x", request="rx", metadata="x")],
        on_permanent_error=lambda _it, err: exhausted_errors.append(err.status_code),
    )
    assert sub_res.succeeded == []
    assert len(sub_res.failed) == 1
    assert exhausted_errors == [503]
    assert sub_exec.execute([]).waves_executed == 0

    # Validation guards
    with pytest.raises(ValueError, match="max_items"):
        BatchExecutor(new_batch=lambda: None, limiter=limiter, max_items=101)
    with pytest.raises(ValueError, match="max_batch_bytes"):
        BatchExecutor(new_batch=lambda: None, limiter=limiter, max_batch_bytes=0)
