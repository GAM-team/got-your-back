"""Unit tests for GYB 2.0 HTTP/2 sliding-window stream executor and --no-http2 fallback."""

from __future__ import annotations

import threading
import time

import pytest

from gyb.api.concurrency import (
    MAX_CONCURRENT_STREAMS,
    StreamItem,
    chunk_items_by_bounds,
    execute_streams,
    is_fatal_api_error,
)
from gyb.exceptions import ApiError, TransportError


def test_chunk_items_by_bounds_respects_count_and_bytes() -> None:
    items = [
        StreamItem(item_id="1", payload="r1", metadata="m1", estimated_bytes=400),
        StreamItem(item_id="2", payload="r2", metadata="m2", estimated_bytes=400),
        StreamItem(item_id="3", payload="r3", metadata="m3", estimated_bytes=400),  # byte split
        StreamItem(item_id="4", payload="r4", metadata="m4", estimated_bytes=100),
        StreamItem(item_id="5", payload="r5", metadata="m5", estimated_bytes=100),
        StreamItem(item_id="6", payload="r6", metadata="m6", estimated_bytes=100),  # count split
        StreamItem(item_id="7", payload="r7", metadata="m7", estimated_bytes=2000),  # > max
    ]

    chunks = chunk_items_by_bounds(items, max_items=3, max_bytes=1000)
    assert [[it.item_id for it in chunk] for chunk in chunks] == [
        ["1", "2"],
        ["3", "4", "5"],
        ["6"],
        ["7"],
    ]

    with pytest.raises(ValueError, match="max_items"):
        chunk_items_by_bounds(items, max_items=MAX_CONCURRENT_STREAMS + 1)
    with pytest.raises(ValueError, match="max_bytes"):
        chunk_items_by_bounds(items, max_items=5, max_bytes=0)


def test_execute_streams_multiplexes_concurrently_and_preserves_order() -> None:
    barrier = threading.Barrier(4, timeout=5.0)
    caller_thread_id = threading.get_ident()
    callback_threads: set[int] = set()
    worker_threads: set[int] = set()
    lock = threading.Lock()

    def _worker(item: StreamItem[int, str]) -> dict[str, int]:
        with lock:
            worker_threads.add(threading.get_ident())
        if item.payload <= 4:
            barrier.wait()
        return {"val": item.payload * 10}

    items = [
        StreamItem(item_id=f"id-{i}", payload=i, metadata=f"m{i}", estimated_bytes=100)
        for i in range(1, 9)
    ]

    res = execute_streams(
        items,
        _worker,
        max_streams=4,
        enable_http2=True,
        max_inflight_bytes=500,
        on_success=lambda _it, _out: callback_threads.add(threading.get_ident()),
    )

    assert res.succeeded_count == 8
    assert res.failed_count == 0
    assert [meta for meta, _ in res.succeeded] == [f"m{i}" for i in range(1, 9)]
    assert [out["val"] for _, out in res.succeeded] == [i * 10 for i in range(1, 9)]
    # Callbacks ALWAYS run on the calling thread; workers ran across pool threads
    assert callback_threads == {caller_thread_id}
    assert len(worker_threads) >= 4


def test_execute_streams_no_http2_falls_back_to_sequential_inline_execution() -> None:
    caller_thread_id = threading.get_ident()
    seen_threads: list[int] = []
    in_flight = 0
    max_observed = 0

    def _worker(item: StreamItem[int, str]) -> int:
        nonlocal in_flight, max_observed
        in_flight += 1
        max_observed = max(max_observed, in_flight)
        seen_threads.append(threading.get_ident())
        time.sleep(0.001)
        in_flight -= 1
        return item.payload

    items = [StreamItem(item_id=str(i), payload=i, metadata=f"m{i}") for i in range(5)]

    res = execute_streams(
        items,
        _worker,
        max_streams=50,
        enable_http2=False,
    )

    assert res.succeeded_count == 5
    assert max_observed == 1
    assert set(seen_threads) == {caller_thread_id}
    assert [meta for meta, _ in res.succeeded] == ["m0", "m1", "m2", "m3", "m4"]


def test_execute_streams_isolates_item_errors_and_propagates_fatal_errors() -> None:
    assert is_fatal_api_error(ApiError("unauth", status_code=401)) is True
    assert is_fatal_api_error(ApiError("denied", status_code=403, reason="forbidden")) is True
    assert (
        is_fatal_api_error(ApiError("throttled", status_code=403, reason="userRateLimitExceeded"))
        is False
    )
    assert is_fatal_api_error(ApiError("bad", status_code=400)) is False

    def _mixed_worker(item: StreamItem[str, str]) -> str:
        if item.payload == "bad":
            raise ApiError("Malformed MIME", status_code=400, reason="invalidArgument")
        return f"ok:{item.payload}"

    permanent_errors: list[tuple[str, int | None]] = []
    items = [
        StreamItem(item_id="1", payload="good1", metadata="g1"),
        StreamItem(item_id="2", payload="bad", metadata="bad1"),
        StreamItem(item_id="3", payload="good2", metadata="g2"),
    ]

    res = execute_streams(
        items,
        _mixed_worker,
        max_streams=4,
        enable_http2=True,
        on_permanent_error=lambda it, err: permanent_errors.append((it.metadata, err.status_code)),
    )
    assert res.succeeded == [("g1", "ok:good1"), ("g2", "ok:good2")]
    assert len(res.failed) == 1
    assert res.failed[0][0] == "bad1"
    assert permanent_errors == [("bad1", 400)]

    # Single-item inline path error & success + empty input
    assert execute_streams([], _mixed_worker, max_streams=10).succeeded_count == 0
    single_ok = execute_streams([items[0]], _mixed_worker, max_streams=10)
    assert single_ok.succeeded == [("g1", "ok:good1")]
    single_fail = execute_streams([items[1]], _mixed_worker, max_streams=10)
    assert single_fail.failed_count == 1

    # collect_results=False tracks counts without populating lists
    stream_only = execute_streams(items, _mixed_worker, max_streams=2, collect_results=False)
    assert stream_only.succeeded_count == 2
    assert stream_only.failed_count == 1
    assert stream_only.succeeded == []
    assert stream_only.failed == []

    # Fatal 401 and TransportError propagate immediately in both concurrent and sequential modes
    for h2 in (True, False):
        with pytest.raises(ApiError) as auth_exc:
            execute_streams(
                items,
                lambda _it: (_ for _ in ()).throw(ApiError("unauth", status_code=401)),
                max_streams=4,
                enable_http2=h2,
            )
        assert auth_exc.value.status_code == 401

        with pytest.raises(TransportError):
            execute_streams(
                items,
                lambda _it: (_ for _ in ()).throw(TransportError("socket lost")),
                max_streams=4,
                enable_http2=h2,
            )

    # Validation guards
    with pytest.raises(ValueError, match="max_streams"):
        execute_streams([], _mixed_worker, max_streams=0)
    with pytest.raises(ValueError, match="max_streams"):
        execute_streams([], _mixed_worker, max_streams=MAX_CONCURRENT_STREAMS + 1)
    with pytest.raises(ValueError, match="max_inflight_bytes"):
        execute_streams([], _mixed_worker, max_inflight_bytes=-1)
