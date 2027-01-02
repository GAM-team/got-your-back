"""Unit tests for GYB 2.0 zero-thread AIMD rate limiter and retry middleware."""

from __future__ import annotations

import http.client
import json
import random
import ssl
from typing import Any

import googleapiclient.errors
import modern_httplib2
import pytest

from gyb.api.rate_limit import (
    AdaptiveRateLimiter,
    diagnose_network_error,
    execute_with_retry,
    extract_http_error_info,
    is_throttle_error,
    is_transient_http_error,
)
from gyb.exceptions import ApiError, PayloadTooLargeError, TransportError


class FakeClock:
    """Deterministic monotonic clock paired with a zero-delay sleeper."""

    def __init__(self, start_mono: float = 100.0) -> None:
        self.mono = start_mono
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.mono

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.mono += seconds


def make_http_error(
    status: int,
    *,
    reason: str | None = None,
    message: str = "error",
    details: list[dict[str, Any]] | None = None,
    raw_body: bytes | None = None,
) -> googleapiclient.errors.HttpError:
    resp = modern_httplib2.Response({"status": str(status)})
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
        base_backoff=2.0,
        max_backoff=60.0,
        clock=clock.monotonic,
        sleeper=clock.sleep,
        rng=random.Random(7),
    )

    limiter.record_success()
    assert limiter.rate == pytest.approx(20.1)

    wait_s = limiter.record_throttle(attempt=0)
    assert 1.0 <= wait_s <= 2.0
    assert limiter.rate == pytest.approx(10.05)
    assert limiter.cooldown_until == pytest.approx(clock.mono + wait_s)

    # Next acquire waits out shared cooldown
    limiter.acquire()
    assert clock.sleeps == [pytest.approx(wait_s)]

    # Repeated throttles floor at min_rate
    for _ in range(10):
        limiter.record_throttle(attempt=0)
    assert limiter.rate == 2.0


def test_acquire_upload_gate_enforces_max_bytes_preflight() -> None:
    clock = FakeClock()
    limiter = AdaptiveRateLimiter(
        initial_rate=10.0,
        clock=clock.monotonic,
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
    wait_s = limiter.record_throttle(attempt=0)
    limiter.acquire_upload_gate(4 * 1024 * 1024, max_bytes=25 * 1024 * 1024)
    assert clock.sleeps == [pytest.approx(wait_s)]


def test_extract_http_error_info_formats() -> None:
    err1 = make_http_error(403, reason="userRateLimitExceeded", message="Slow down")
    info1 = extract_http_error_info(err1)
    assert info1.status_code == 403
    assert info1.reason == "userRateLimitExceeded"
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

    err4 = make_http_error(
        400,
        reason="failedPrecondition",
        message="Precondition check failed.",
    )
    info4 = extract_http_error_info(err4)
    assert is_transient_http_error(info4) is True

    err5 = make_http_error(
        400,
        reason="failedPrecondition",
        message="Mail service not enabled",
    )
    info5 = extract_http_error_info(err5)
    assert is_transient_http_error(info5) is False


def test_execute_with_retry_handles_throttle_transient_and_network() -> None:
    clock = FakeClock()
    limiter = AdaptiveRateLimiter(
        initial_rate=25.0,
        clock=clock.monotonic,
        sleeper=clock.sleep,
        rng=random.Random(123),
    )

    attempts = 0

    def flaky_op() -> str:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise make_http_error(429, reason="rateLimitExceeded")
        if attempts == 2:
            raise make_http_error(403, reason="userRateLimitExceeded")
        if attempts == 3:
            raise make_http_error(503, reason="backendError")
        if attempts == 4:
            raise ssl.SSLEOFError("EOF occurred")
        if attempts == 5:
            raise modern_httplib2.ServerNotFoundError("dns blip")
        if attempts == 6:
            raise http.client.RemoteDisconnected("GOAWAY stream reset")
        return "ok"

    result = execute_with_retry(flaky_op, limiter=limiter, max_retries=10)
    assert result == "ok"
    assert attempts == 7
    # Rate decreased twice (429 + 403 rateLimit) then increased once on success
    assert limiter.rate < 25.0
    assert len(clock.sleeps) >= 5


def test_execute_with_retry_fails_fast_on_non_retryable_client_errors() -> None:
    clock = FakeClock()
    limiter = AdaptiveRateLimiter(
        clock=clock.monotonic,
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


def test_aimd_coalesces_rate_cut_across_concurrent_inflight_generation() -> None:
    clock = FakeClock()
    limiter = AdaptiveRateLimiter(
        initial_rate=40.0,
        min_rate=1.0,
        max_rate=50.0,
        multiplicative_beta=0.5,
        base_backoff=2.0,
        clock=clock.monotonic,
        sleeper=clock.sleep,
        rng=random.Random(5),
    )

    gen0 = limiter.throttle_generation
    # Simulate 8 concurrent in-flight HTTP/2 streams that all read gen0 before hitting 403/429
    waits = [limiter.record_throttle(attempt=0, seen_generation=gen0) for _ in range(8)]
    # Rate cut ONCE (40.0 -> 20.0), NOT 40.0 * 0.5^8!
    assert limiter.rate == pytest.approx(20.0)
    assert limiter.throttle_generation == gen0 + 1
    assert all(w >= 1.0 for w in waits)

    # Even if a new-generation stream hits 403 BEFORE cooldown expires, it does not cut again!
    gen1 = limiter.throttle_generation
    _ = limiter.record_throttle(attempt=0, seen_generation=gen1)
    assert limiter.rate == pytest.approx(20.0)

    # Once cooldown has elapsed, a fresh congestion event cuts rate again (20.0 -> 10.0)
    clock.sleep(max(waits) + 1.0)
    w_next = limiter.record_throttle(attempt=1, seen_generation=gen1)
    assert limiter.rate == pytest.approx(10.0)
    assert w_next >= 2.0


def test_acquire_repaces_streams_when_throttle_occurs_mid_sleep() -> None:
    """Streams sleeping in acquire() must honor a cooldown set while they slept."""
    clock = FakeClock()
    triggered = False
    limiter: AdaptiveRateLimiter | None = None

    def _sleep_with_mid_flight_throttle(sec: float) -> None:
        nonlocal triggered
        clock.sleep(sec)
        if not triggered and limiter is not None:
            triggered = True
            # Another concurrent stream hits 403 right as this sleep finishes
            limiter.record_throttle(attempt=0)

    limiter = AdaptiveRateLimiter(
        initial_rate=10.0,
        min_rate=1.0,
        max_rate=20.0,
        base_backoff=2.0,
        clock=clock.monotonic,
        sleeper=_sleep_with_mid_flight_throttle,
        rng=random.Random(3),
    )

    # First slot is immediate (0s), second slot sleeps 0.1s and encounters mid-sleep throttle
    limiter.acquire(weight=1.0)
    limiter.acquire(weight=1.0)
    assert triggered is True
    assert clock.mono >= limiter.cooldown_until
    assert len(clock.sleeps) == 2


def test_execute_with_retry_throttle_status_codes_triggers_aimd_cut() -> None:
    # Default: 503 is retried as transient without cutting AIMD rate
    clock_default = FakeClock()
    lim_default = AdaptiveRateLimiter(
        initial_rate=10.0,
        min_rate=0.25,
        max_rate=40.0,
        clock=clock_default.monotonic,
        sleeper=clock_default.sleep,
        rng=random.Random(1),
    )
    calls1 = 0

    def _flaky_503_a() -> str:
        nonlocal calls1
        calls1 += 1
        if calls1 == 1:
            raise make_http_error(503, reason="backendError")
        return "ok"

    assert execute_with_retry(_flaky_503_a, limiter=lim_default, max_retries=3) == "ok"
    assert lim_default.rate >= 10.0

    # With throttle_status_codes=(503,): 503 halves AIMD rate (Groups throttling #571)
    clock_grp = FakeClock()
    lim_grp = AdaptiveRateLimiter(
        initial_rate=10.0,
        min_rate=0.25,
        max_rate=40.0,
        clock=clock_grp.monotonic,
        sleeper=clock_grp.sleep,
        rng=random.Random(1),
    )
    calls2 = 0

    def _flaky_503_b() -> str:
        nonlocal calls2
        calls2 += 1
        if calls2 == 1:
            raise make_http_error(503, reason="backendError")
        return "ok"

    assert (
        execute_with_retry(
            _flaky_503_b,
            limiter=lim_grp,
            max_retries=3,
            throttle_status_codes=(503,),
        )
        == "ok"
    )
    assert lim_grp.rate < 6.0


def test_network_error_diagnosis_and_recovery_notices(
    capsys: pytest.CaptureFixture[str],
) -> None:
    import socket

    # 1. Plain-English diagnoses cover DNS, TLS, connection reset, timeout, refused (#583)
    assert "DNS resolution failed" in diagnose_network_error(
        modern_httplib2.ServerNotFoundError("Unable to find the server")
    )
    assert "DNS resolution failed" in diagnose_network_error(
        socket.gaierror("nodename nor servname provided")
    )
    assert "TLS certificate verification failed" in diagnose_network_error(
        ssl.SSLCertVerificationError("certificate verify failed")
    )
    assert "TLS/SSL connection dropped" in diagnose_network_error(ssl.SSLEOFError("EOF"))
    assert "unexpectedly closed" in diagnose_network_error(
        ConnectionResetError("An existing connection was forcibly closed by the remote host")
    )
    assert "timed out" in diagnose_network_error(TimeoutError("The read operation timed out"))
    assert "offline or blocked" in diagnose_network_error(ConnectionRefusedError("refused"))

    # 2. Recovery emits interruption notice (rate-limited) + single recovery notice
    clock = FakeClock()
    limiter = AdaptiveRateLimiter(
        clock=clock.monotonic,
        sleeper=clock.sleep,
        rng=random.Random(9),
    )
    attempts = 0

    def _flaky_wifi() -> str:
        nonlocal attempts
        attempts += 1
        if attempts <= 2:
            raise ConnectionResetError("WiFi dropped")
        return "recovered"

    assert execute_with_retry(_flaky_wifi, limiter=limiter, max_retries=5) == "recovered"
    err = capsys.readouterr().err
    assert "Network interruption (ConnectionResetError: WiFi dropped)" in err
    assert "Network connection recovered; resuming." in err

    # 3. Exhausted outage raises TransportError with actionable diagnosis and resume guidance
    def _always_dns_fail() -> str:
        raise modern_httplib2.ServerNotFoundError("Unable to find gmail.googleapis.com")

    with pytest.raises(TransportError) as exc_info:
        execute_with_retry(_always_dns_fail, limiter=limiter, max_retries=1)
    msg = str(exc_info.value)
    assert "DNS resolution failed" in msg
    assert "re-run GYB to resume" in msg


def test_execute_with_retry_handles_google_auth_transport_and_refresh_errors() -> None:
    """Reproduces #588 item 3: network/transient errors during token renewal must retry."""
    import socket

    import google.auth.exceptions

    from gyb.exceptions import AuthError, TokenRefreshError

    clock = FakeClock()
    limiter = AdaptiveRateLimiter(
        clock=clock.monotonic,
        sleeper=clock.sleep,
        rng=random.Random(21),
    )

    # 1. google.auth.exceptions.TransportError + retryable RefreshError both retry and recover
    attempts = 0
    ga_transport_cls: Any = google.auth.exceptions.TransportError
    ga_refresh_cls: Any = google.auth.exceptions.RefreshError

    def _flaky_token_renewal() -> str:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            cause = ConnectionResetError("Connection reset during /token POST")
            err = ga_transport_cls(cause)
            err.__cause__ = cause
            raise err
        if attempts == 2:
            raise ga_refresh_cls("503 backend unavailable", retryable=True)
        return "token-renewed-ok"

    assert execute_with_retry(_flaky_token_renewal, limiter=limiter, max_retries=5) == (
        "token-renewed-ok"
    )
    assert attempts == 3
    assert len(clock.sleeps) == 2

    # 2. Exhausted google.auth.exceptions.TransportError unwraps __cause__ for diagnosis
    def _always_auth_dns_fail() -> str:
        cause = socket.gaierror("nodename nor servname provided")
        err = ga_transport_cls(cause)
        err.__cause__ = cause
        raise err

    with pytest.raises(TransportError) as transport_exc:
        execute_with_retry(_always_auth_dns_fail, limiter=limiter, max_retries=1)
    assert "DNS resolution failed" in str(transport_exc.value)

    # 3. Permanent IAM signBlob 403 fails fast as AuthError (exit 9) without retrying
    iam_calls = 0

    def _iam_denied() -> str:
        nonlocal iam_calls
        iam_calls += 1
        raise ga_transport_cls(
            "Error calling the IAM signBlob API: "
            "IAM_PERMISSION_DENIED on iam.serviceAccounts.signBlob"
        )

    with pytest.raises(AuthError) as auth_exc:
        execute_with_retry(_iam_denied, limiter=limiter, max_retries=5)
    assert auth_exc.value.exit_code == 9
    assert iam_calls == 1

    # 4. Non-retryable RefreshError fails fast as TokenRefreshError (exit 18)
    revoked_calls = 0

    def _revoked_token() -> str:
        nonlocal revoked_calls
        revoked_calls += 1
        raise ga_refresh_cls("invalid_grant: Token has been expired or revoked.", retryable=False)

    with pytest.raises(TokenRefreshError) as refresh_exc:
        execute_with_retry(_revoked_token, limiter=limiter, max_retries=5)
    assert refresh_exc.value.exit_code == 18
    assert revoked_calls == 1


def test_rate_limiter_wakes_immediately_on_shutdown_and_never_retries() -> None:
    import threading
    import time

    from gyb.api.rate_limit import (
        OperationCancelledError,
        clear_shutdown,
        request_shutdown,
    )

    clear_shutdown()
    try:
        # 1. Real sleeper wakes from a 30s wait in < 0.2s when request_shutdown() fires
        limiter = AdaptiveRateLimiter(initial_rate=1.0, min_rate=1.0, max_rate=1.0)
        # First acquire consumes slot 0 and advances next_slot_at by 30s
        limiter.acquire(weight=30.0)

        caught: list[BaseException] = []
        started = threading.Event()

        def _parked_worker() -> None:
            started.set()
            try:
                execute_with_retry(lambda: "never", limiter=limiter, weight=1.0, max_retries=5)
            except BaseException as exc:
                caught.append(exc)

        t = threading.Thread(target=_parked_worker)
        t.start()
        assert started.wait(timeout=1.0)
        time.sleep(0.05)

        t0 = time.monotonic()
        request_shutdown()
        t.join(timeout=1.0)
        elapsed = time.monotonic() - t0

        assert not t.is_alive()
        assert elapsed < 0.5
        assert len(caught) == 1
        assert isinstance(caught[0], OperationCancelledError)

        # 2. limiter.sleep() also aborts immediately when cancelled
        with pytest.raises(OperationCancelledError):
            limiter.sleep(30.0)
    finally:
        clear_shutdown()


def test_burst_capacity_allows_startup_burst_then_steady_pacing_and_idle_refill() -> None:
    clock = FakeClock()
    # 6,000/min project: 90 u/s steady rate, 3,600 u burst (60 raw msgs at 60u each)
    limiter = AdaptiveRateLimiter(
        initial_rate=90.0,
        min_rate=15.0,
        max_rate=90.0,
        burst_capacity=3600.0,
        clock=clock.monotonic,
        sleeper=clock.sleep,
        rng=random.Random(1),
    )

    # First 60 raw messages (3,600 units) fire with zero sleep
    for _ in range(60):
        limiter.acquire(weight=60.0)
    assert clock.sleeps == []
    assert clock.mono == 100.0

    # Message 61-62 transition into steady-state pacing (~0.667s per raw message = 90 msgs/min)
    limiter.acquire(weight=60.0)
    limiter.acquire(weight=60.0)
    assert sum(clock.sleeps) == pytest.approx(60.0 / 90.0, rel=1e-3)
    assert clock.sleeps[-1] == pytest.approx(60.0 / 90.0, rel=1e-3)

    # After sitting idle for 40s, the burst bucket refills cleanly up to burst_capacity
    clock.mono += 40.0
    before_sleeps = len(clock.sleeps)
    for _ in range(60):
        limiter.acquire(weight=60.0)
    assert len(clock.sleeps) == before_sleeps


def test_rate_tracker_rolling_window_formatting() -> None:
    from gyb.cli.output import RateTracker, format_eta

    # Compact relative ETA formatting across all time scales
    assert format_eta(20.0) == "< 1m left"
    assert format_eta(14 * 60.0) == "~14m left"
    assert format_eta(2 * 3600.0) == "~2h left"
    assert format_eta(2 * 3600.0 + 25 * 60.0) == "~2h 25m left"
    assert format_eta(24 * 3600.0) == "~1d left"
    assert format_eta(3 * 86400.0 + 10 * 3600.0) == "~3d 10h left"

    now = 100.0
    tracker = RateTracker(
        min_elapsed_seconds=1.0,
        clock=lambda: now,
    )

    # First item or too-short span returns empty string (avoids wild startup spikes)
    assert tracker.record(remaining=1000) == ""
    now += 0.2
    assert tracker.record(remaining=999) == ""

    # First minute (< 60s): shows single /min rate + ETA (no msgs/s)
    out = ""
    for _ in range(15):
        now += 2.0  # 30s elapsed, 17 items total -> ~34/min
        out = tracker.record(remaining=340)
    assert "msgs/s" not in out
    assert "/min" in out
    assert "1m:" not in out
    assert "~10m left)" in out

    # After 1 minute (>= 60s): shows both 1m and 30m averages + ETA based on 30m rate
    for _ in range(90):
        now += 1.0  # 90s more at 60/min -> total elapsed ~120s
        out = tracker.record(remaining=1200)
    assert "1m: 60/min" in out
    assert "30m:" in out
    assert "left)" in out

    # Without remaining count (e.g., streaming mbox): omits ETA
    out_no_eta = tracker.record()
    assert "1m:" in out_no_eta
    assert "30m:" in out_no_eta
    assert "left" not in out_no_eta


def test_rate_tracker_all_metrics_and_progress_reporter_modes() -> None:
    import datetime as dt
    import io

    from gyb.cli.output import ProgressReporter, RateTracker, format_eta_time

    base_wall = dt.datetime(2026, 12, 31, 10, 0, tzinfo=dt.UTC)
    assert format_eta_time(3600.0, now_wall=base_wall) == "done ~11:00"
    assert format_eta_time(36 * 3600.0, now_wall=base_wall) == "done ~Fri 22:00"
    assert format_eta_time(10 * 86400.0, now_wall=base_wall) == "done ~Jan 10 10:00"

    # All 7 tokens rendered in configured order
    now = 0.0
    tracker = RateTracker(
        metrics=("rate_1s", "rate_1m", "rate_30m", "rate_1h", "rate_total", "eta", "eta_time"),
        clock=lambda: now,
        wall_clock=lambda: base_wall,
    )
    out = ""
    for _ in range(90):
        now += 1.0
        out = tracker.record(remaining=3600)
    assert "1.0/s" in out
    assert "1m: 60/min" in out
    assert "30m: 60/min" in out
    assert "1h: 60/min" in out
    assert "avg: 60/min" in out
    assert "~1h left" in out
    assert "done ~11:00" in out

    # Empty metrics disables stats completely
    silent_tracker = RateTracker(metrics=(), clock=lambda: now)
    assert silent_tracker.record(remaining=100) == ""

    # ProgressReporter mode="newline" + interval_seconds throttling flushes final pending line
    buf = io.StringIO()
    t_now = [0.0]
    rep = ProgressReporter(
        stream=buf,
        is_tty=True,
        mode="newline",
        interval_seconds=60.0,
        clock=lambda: t_now[0],
    )
    assert rep.is_tty is False
    rep.update("step 1")  # emitted at t=0
    t_now[0] = 10.0
    rep.update("step 2")  # throttled
    t_now[0] = 30.0
    rep.update("step 3")  # throttled (replaces pending)
    t_now[0] = 65.0
    rep.update("step 4")  # emitted at t=65
    t_now[0] = 70.0
    rep.update("step 5")  # throttled, flushed on finish()
    rep.finish()
    assert "\r" not in buf.getvalue()
    assert buf.getvalue().splitlines() == ["step 1", "step 4", "step 5"]

    # ProgressReporter mode="inline" forces \r even on non-TTY stream
    buf_inline = io.StringIO()
    rep_inline = ProgressReporter(stream=buf_inline, is_tty=False, mode="inline")
    assert rep_inline.is_tty is True
    rep_inline.update("hello")
    rep_inline.finish()
    assert buf_inline.getvalue().startswith("\rhello")
