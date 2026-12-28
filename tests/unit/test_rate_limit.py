"""Unit tests for GYB 2.0 zero-thread AIMD rate limiter, Retry-After, and retry middleware."""

from __future__ import annotations

import json
import random
import ssl
from typing import Any

import googleapiclient.errors
import modern_httplib2
import pytest

from gyb.api.rate_limit import (
    AdaptiveRateLimiter,
    execute_with_retry,
    extract_http_error_info,
    is_throttle_error,
    is_transient_http_error,
    parse_retry_after,
)
from gyb.exceptions import ApiError, PayloadTooLargeError, TransportError


class FakeClock:
    """Deterministic monotonic + wall clock paired with a zero-delay sleeper."""

    def __init__(self, start_mono: float = 100.0, start_wall: float = 1_700_000_000.0) -> None:
        self.mono = start_mono
        self.wall = start_wall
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
    message: str = "error",
    retry_after: str | None = None,
    details: list[dict[str, Any]] | None = None,
    raw_body: bytes | None = None,
) -> googleapiclient.errors.HttpError:
    headers: dict[str, str] = {"status": str(status)}
    if retry_after is not None:
        headers["Retry-After"] = retry_after

    resp = modern_httplib2.Response(headers)
    if raw_body is not None:
        content = raw_body
    else:
        err_obj: dict[str, Any] = {"code": status, "message": message}
        if reason is not None:
            err_obj["errors"] = [{"reason": reason, "message": message}]
        if details is not None:
            err_obj["details"] = details
        content = json.dumps({"error": err_obj}).encode("utf-8")
    return googleapiclient.errors.HttpError(resp, content)


def test_parse_retry_after_delta_and_http_date() -> None:
    assert parse_retry_after(None) is None
    assert parse_retry_after("   ") is None
    assert parse_retry_after("-5") is None
    assert parse_retry_after("not-a-date") is None

    assert parse_retry_after("7") == 7.0
    assert parse_retry_after("2.5") == 2.5
    assert parse_retry_after("120", max_backoff=60.0) == 60.0

    # RFC 9110 HTTP-date (Thu, 14 Nov 2023 22:13:30 GMT == 1700000010)
    # Using exact known epoch: 2023-11-14T22:13:20Z == 1700000000
    assert parse_retry_after("Tue, 14 Nov 2023 22:13:35 GMT", now_wall=1_700_000_000.0) == 15.0
    # Past date clamps to 0.0
    assert parse_retry_after("Tue, 14 Nov 2023 22:13:00 GMT", now_wall=1_700_000_000.0) == 0.0
    # Far future date clamps to max_backoff
    assert (
        parse_retry_after(
            "Tue, 14 Nov 2023 22:30:00 GMT", now_wall=1_700_000_000.0, max_backoff=30.0
        )
        == 30.0
    )


def test_aimd_pacing_and_lock_released_during_sleep() -> None:
    clock = FakeClock()
    lock_held_in_sleep: list[bool] = []

    def checking_sleeper(seconds: float) -> None:
        # Lock MUST NOT be held while sleeping!
        limiter_any: Any = limiter
        lock: Any = limiter_any._lock
        acquired = bool(lock.acquire(blocking=False))
        if acquired:
            lock.release()
        lock_held_in_sleep.append(not acquired)
        clock.sleep(seconds)

    limiter = AdaptiveRateLimiter(
        initial_rate=10.0,
        min_rate=1.0,
        max_rate=50.0,
        clock=clock.monotonic,
        wall_clock=clock.time,
        sleeper=checking_sleeper,
        rng=random.Random(42),
    )

    # First acquire executes immediately at t=100.0, schedules next at 100.1
    limiter.acquire(weight=1.0)
    assert clock.sleeps == []

    # Second acquire immediately after waits 0.1s
    limiter.acquire(weight=1.0)
    assert len(clock.sleeps) == 1
    assert clock.sleeps[0] == pytest.approx(0.1)
    assert lock_held_in_sleep == [False]


def test_aimd_additive_increase_and_multiplicative_decrease() -> None:
    clock = FakeClock()
    limiter = AdaptiveRateLimiter(
        initial_rate=20.0,
        min_rate=2.0,
        max_rate=25.0,
        additive_alpha=2.0,
        multiplicative_beta=0.5,
        clock=clock.monotonic,
        wall_clock=clock.time,
        sleeper=clock.sleep,
        rng=random.Random(7),
    )

    limiter.record_success()
    assert limiter.rate == pytest.approx(20.1)

    wait_s = limiter.record_throttle(attempt=0, retry_after_header="5")
    assert wait_s == 5.0
    assert limiter.rate == pytest.approx(10.05)
    assert limiter.cooldown_until == pytest.approx(clock.mono + 5.0)

    # Next acquire waits out shared cooldown
    limiter.acquire()
    assert clock.sleeps == [5.0]

    # Repeated throttles floor at min_rate
    for _ in range(10):
        limiter.record_throttle(attempt=0, retry_after_header="1")
    assert limiter.rate == 2.0


def test_acquire_upload_gate_enforces_max_bytes_preflight() -> None:
    clock = FakeClock()
    limiter = AdaptiveRateLimiter(
        initial_rate=10.0,
        clock=clock.monotonic,
        wall_clock=clock.time,
        sleeper=clock.sleep,
        rng=random.Random(1),
    )

    # Oversized payload raises PayloadTooLargeError before waiting or sending
    with pytest.raises(PayloadTooLargeError) as exc_info:
        limiter.acquire_upload_gate(26 * 1024 * 1024, max_bytes=25 * 1024 * 1024)
    assert exc_info.value.payload_bytes == 26 * 1024 * 1024
    assert exc_info.value.max_bytes == 25 * 1024 * 1024
    assert clock.sleeps == []

    # Active cooldown delays upload gate; weight scales with payload MiB
    limiter.record_throttle(attempt=0, retry_after_header="3")
    limiter.acquire_upload_gate(4 * 1024 * 1024, max_bytes=25 * 1024 * 1024)
    assert clock.sleeps == [3.0]


def test_extract_http_error_info_formats() -> None:
    err1 = make_http_error(
        403, reason="userRateLimitExceeded", message="Slow down", retry_after="4"
    )
    info1 = extract_http_error_info(err1)
    assert info1.status_code == 403
    assert info1.reason == "userRateLimitExceeded"
    assert info1.retry_after == "4"
    assert is_throttle_error(info1) is True

    err2 = make_http_error(
        503,
        message="Backend failed",
        details=[{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "backendError"}],
    )
    info2 = extract_http_error_info(err2)
    assert info2.reason == "backendError"
    assert is_transient_http_error(info2) is True

    err3 = make_http_error(502, raw_body=b"Bad Gateway")
    info3 = extract_http_error_info(err3)
    assert info3.status_code == 502
    assert info3.message == "Bad Gateway"
    assert is_transient_http_error(info3) is True


def test_execute_with_retry_handles_throttle_transient_and_network() -> None:
    clock = FakeClock()
    limiter = AdaptiveRateLimiter(
        initial_rate=25.0,
        clock=clock.monotonic,
        wall_clock=clock.time,
        sleeper=clock.sleep,
        rng=random.Random(123),
    )

    attempts = 0

    def flaky_op() -> str:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise make_http_error(429, reason="rateLimitExceeded", retry_after="2")
        if attempts == 2:
            raise make_http_error(403, reason="userRateLimitExceeded")
        if attempts == 3:
            raise make_http_error(503, reason="backendError")
        if attempts == 4:
            raise ssl.SSLEOFError("EOF occurred")
        if attempts == 5:
            raise modern_httplib2.ServerNotFoundError("dns blip")
        return "ok"

    result = execute_with_retry(flaky_op, limiter=limiter, max_retries=10)
    assert result == "ok"
    assert attempts == 6
    # Rate decreased twice (429 + 403 rateLimit) then increased once on success
    assert limiter.rate < 25.0
    assert any(s == 2.0 for s in clock.sleeps)


def test_execute_with_retry_fails_fast_on_non_retryable_client_errors() -> None:
    clock = FakeClock()
    limiter = AdaptiveRateLimiter(
        clock=clock.monotonic,
        wall_clock=clock.time,
        sleeper=clock.sleep,
        rng=random.Random(1),
    )

    for status, reason in (
        (400, "invalidArgument"),
        (401, "authError"),
        (403, "insufficientPermissions"),
        (404, "notFound"),
    ):
        calls = 0

        def fail_once(s: int = status, r: str = reason) -> str:
            nonlocal calls
            calls += 1
            raise make_http_error(s, reason=r, message=f"fail {s}")

        with pytest.raises(ApiError) as exc_info:
            execute_with_retry(fail_once, limiter=limiter, max_retries=5)
        assert calls == 1
        assert exc_info.value.status_code == status
        assert exc_info.value.reason == reason

    # soft_errors=True returns None instead of raising
    assert (
        execute_with_retry(
            lambda: (_ for _ in ()).throw(make_http_error(400, reason="invalid")),
            limiter=limiter,
            soft_errors=True,
        )
        is None
    )


def test_execute_with_retry_exhausts_network_error_to_transport_error() -> None:
    clock = FakeClock()
    limiter = AdaptiveRateLimiter(
        clock=clock.monotonic,
        wall_clock=clock.time,
        sleeper=clock.sleep,
        rng=random.Random(1),
    )

    with pytest.raises(TransportError, match="3 attempts"):
        execute_with_retry(
            lambda: (_ for _ in ()).throw(TimeoutError("timed out")),
            limiter=limiter,
            max_retries=2,
        )


def test_execute_with_retry_throw_reasons_media_size_and_validation() -> None:
    clock = FakeClock()
    limiter = AdaptiveRateLimiter(
        clock=clock.monotonic,
        wall_clock=clock.time,
        sleeper=clock.sleep,
        rng=random.Random(1),
    )

    # Validation guards
    with pytest.raises(ValueError, match="min_rate"):
        AdaptiveRateLimiter(min_rate=0.0)
    with pytest.raises(ValueError, match="max_rate"):
        AdaptiveRateLimiter(min_rate=10.0, max_rate=5.0)
    with pytest.raises(ValueError, match="initial_rate"):
        AdaptiveRateLimiter(initial_rate=200.0, max_rate=100.0)
    with pytest.raises(ValueError, match="multiplicative_beta"):
        AdaptiveRateLimiter(multiplicative_beta=1.0)
    with pytest.raises(ValueError, match="payload_bytes"):
        limiter.acquire_upload_gate(-1)

    # throw_reasons bypasses retry & soft_errors
    with pytest.raises(ApiError) as exc_info:
        execute_with_retry(
            lambda: (_ for _ in ()).throw(make_http_error(503, reason="failedPrecondition")),
            limiter=limiter,
            soft_errors=True,
            throw_reasons=("failedPrecondition",),
        )
    assert exc_info.value.reason == "failedPrecondition"

    # MediaUploadSizeError -> PayloadTooLargeError (or None under soft_errors)
    def raise_media_size() -> str:
        raise googleapiclient.errors.MediaUploadSizeError("too large")

    with pytest.raises(PayloadTooLargeError):
        execute_with_retry(raise_media_size, limiter=limiter)
    assert execute_with_retry(raise_media_size, limiter=limiter, soft_errors=True) is None

    # Exhausted 429 throttle raises ApiError (or returns None with soft_errors)
    with pytest.raises(ApiError) as throttle_exc:
        execute_with_retry(
            lambda: (_ for _ in ()).throw(make_http_error(429, reason="rateLimitExceeded")),
            limiter=limiter,
            max_retries=1,
        )
    assert throttle_exc.value.status_code == 429
    assert (
        execute_with_retry(
            lambda: (_ for _ in ()).throw(make_http_error(429, reason="rateLimitExceeded")),
            limiter=limiter,
            max_retries=0,
            soft_errors=True,
        )
        is None
    )
