"""Zero-thread AIMD adaptive rate limiter and Google API retry middleware."""

from __future__ import annotations

import errno
import http.client
import json
import logging
import random
import socket
import ssl
import sys
import threading
import time
import weakref
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from typing import Any, Literal, TextIO, TypeVar, cast, overload

import google.auth.exceptions
import googleapiclient.errors
import modern_httplib2

from gyb.exceptions import (
    ApiError,
    AuthError,
    PayloadTooLargeError,
    TokenRefreshError,
    TransportError,
)

logger = logging.getLogger("gyb.api.rate_limit")

T = TypeVar("T")


class OperationCancelledError(BaseException):
    """Raised inside worker threads when process shutdown (Ctrl-C) is requested.

    Inherits from ``BaseException`` (not ``Exception``) so retry loops and network
    error handlers immediately unwind without retrying.
    """


_SHUTDOWN_EVENT = threading.Event()
_ACTIVE_LIMITERS_LOCK = threading.Lock()
_ACTIVE_LIMITERS: weakref.WeakSet[AdaptiveRateLimiter] = weakref.WeakSet()


def request_shutdown() -> None:
    """Signal all active rate limiters to wake immediately and cancel pending waits."""
    _SHUTDOWN_EVENT.set()
    with _ACTIVE_LIMITERS_LOCK:
        limiters = list(_ACTIVE_LIMITERS)
    for limiter in limiters:
        limiter.cancel()


def clear_shutdown() -> None:
    """Clear the process-wide shutdown signal and reset active rate limiters."""
    _SHUTDOWN_EVENT.clear()
    with _ACTIVE_LIMITERS_LOCK:
        limiters = list(_ACTIVE_LIMITERS)
    for limiter in limiters:
        limiter.reset_cancel()


def is_shutdown_requested() -> bool:
    """Return True if process shutdown (Ctrl-C) has been requested."""
    return _SHUTDOWN_EVENT.is_set()


THROTTLE_REASONS: frozenset[str] = frozenset(
    {
        "rateLimitExceeded",
        "userRateLimitExceeded",
        "quotaExceeded",
    }
)

TRANSIENT_REASONS: frozenset[str] = frozenset(
    {
        "backendError",
        "internalError",
    }
)

TRANSIENT_STATUS_CODES: frozenset[int] = frozenset({500, 502, 503, 504})

_RETRYABLE_NETWORK_ERRORS: tuple[type[BaseException], ...] = (
    OSError,
    http.client.HTTPException,
    ssl.SSLEOFError,
    TimeoutError,
    modern_httplib2.ServerNotFoundError,
    modern_httplib2.HttpLib2Error,
    google.auth.exceptions.TransportError,
)


def _is_iam_signblob_permission_error(exc: BaseException) -> bool:
    msg = str(exc)
    return "iam.serviceAccounts.signBlob" in msg or "IAM_PERMISSION_DENIED" in msg


def diagnose_network_error(exc: BaseException) -> str:
    """Return a concise, actionable plain-English diagnosis for a transport failure."""
    if isinstance(exc, google.auth.exceptions.TransportError) and exc.__cause__ is not None:
        exc = exc.__cause__
    msg_lower = str(exc).lower()
    if isinstance(exc, (modern_httplib2.ServerNotFoundError, socket.gaierror)) or (
        "name or service not known" in msg_lower
        or "nodename nor servname" in msg_lower
        or "getaddrinfo" in msg_lower
        or "temporary failure in name resolution" in msg_lower
    ):
        return (
            "DNS resolution failed — check your internet connection, WiFi/hotspot, "
            "VPN, or DNS server settings."
        )

    if isinstance(exc, ssl.SSLCertVerificationError) or "certificate verify failed" in msg_lower:
        return (
            "TLS certificate verification failed — check your system clock, corporate proxy, "
            "or antivirus HTTPS inspection (pass --ca-file for custom enterprise CA bundles)."
        )

    if isinstance(exc, (ssl.SSLEOFError, ssl.SSLError)):
        return (
            "TLS/SSL connection dropped mid-stream — common on unstable WiFi/hotspots, VPNs, "
            "or firewalls inspecting HTTPS traffic. Try re-running (or pass --no-http2)."
        )

    if isinstance(exc, (TimeoutError, socket.timeout)) or "timed out" in msg_lower:
        return (
            "Network connection timed out — your link appears stalled or heavily congested. "
            "Check connectivity and re-run GYB to resume automatically."
        )

    if isinstance(
        exc,
        (ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected),
    ) or (
        "forcibly closed" in msg_lower
        or "connection reset" in msg_lower
        or "goaway" in msg_lower
        or "broken pipe" in msg_lower
    ):
        return (
            "Connection was unexpectedly closed by the remote host or local network — "
            "common with unstable WiFi, hotspots, VPNs, or sleep/wake. "
            "Try re-running (or pass --no-http2 if HTTP/2 streams keep resetting)."
        )

    err_no = getattr(exc, "errno", None)
    if isinstance(exc, ConnectionRefusedError) or err_no in {
        errno.ENETUNREACH,
        errno.EHOSTUNREACH,
        errno.ENETDOWN,
        errno.ECONNREFUSED,
    }:
        return (
            "Could not reach Google API servers — network appears offline or blocked by a "
            "firewall or proxy."
        )

    return (
        "Transient network error interrupted the connection — check WiFi/internet stability "
        "and re-run GYB to resume automatically."
    )


class AdaptiveRateLimiter:
    """Thread-safe, zero-thread monotonic AIMD rate limiter with equal-jitter backoff."""

    def __init__(
        self,
        *,
        initial_rate: float = 25.0,
        min_rate: float = 1.0,
        max_rate: float = 100.0,
        additive_alpha: float = 2.0,
        multiplicative_beta: float = 0.5,
        base_backoff: float = 1.0,
        max_backoff: float = 60.0,
        burst_capacity: float = 0.0,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
        rng: random.Random | None = None,
    ) -> None:
        if min_rate <= 0.0:
            raise ValueError("min_rate must be positive")
        if max_rate < min_rate:
            raise ValueError("max_rate must be >= min_rate")
        if not (min_rate <= initial_rate <= max_rate):
            raise ValueError("initial_rate must lie within [min_rate, max_rate]")
        if additive_alpha < 0.0:
            raise ValueError("additive_alpha must be non-negative")
        if not (0.0 < multiplicative_beta < 1.0):
            raise ValueError("multiplicative_beta must lie within (0, 1)")
        if base_backoff <= 0.0 or max_backoff < base_backoff:
            raise ValueError("Invalid backoff bounds")
        if burst_capacity < 0.0:
            raise ValueError("burst_capacity must be non-negative")

        self._lock = threading.Lock()
        self._rate: float = initial_rate
        self._min_rate: float = min_rate
        self._max_rate: float = max_rate
        self._additive_alpha: float = additive_alpha
        self._multiplicative_beta: float = multiplicative_beta
        self._base_backoff: float = base_backoff
        self._max_backoff: float = max_backoff
        self._burst_capacity: float = burst_capacity
        self._clock = clock
        self._sleeper = sleeper
        self._rng = rng if rng is not None else random.Random()
        initial_burst_seconds = burst_capacity / initial_rate if burst_capacity > 0.0 else 0.0
        self._next_slot_at: float = self._clock() - initial_burst_seconds
        self._cooldown_until: float = 0.0
        self._throttle_generation: int = 0
        self._network_degraded: bool = False
        self._last_network_notice_at: float = -1e9
        self._network_notice_interval: float = 10.0
        self._cancel_event = threading.Event()
        if _SHUTDOWN_EVENT.is_set():
            self._cancel_event.set()
        with _ACTIVE_LIMITERS_LOCK:
            _ACTIVE_LIMITERS.add(self)

    def cancel(self) -> None:
        """Wake all threads sleeping in this limiter and abort future waits."""
        self._cancel_event.set()

    def reset_cancel(self) -> None:
        """Clear cancellation state on this limiter."""
        self._cancel_event.clear()

    @property
    def is_cancelled(self) -> bool:
        """Return True if this limiter has been cancelled."""
        return self._cancel_event.is_set()

    def _sleep_interruptible(self, seconds: float) -> None:
        if self._cancel_event.is_set():
            raise OperationCancelledError("Operation cancelled")
        if seconds <= 0.0:
            return
        if self._sleeper is time.sleep:
            if self._cancel_event.wait(timeout=seconds):
                raise OperationCancelledError("Operation cancelled")
        else:
            self._sleeper(seconds)
            if self._cancel_event.is_set():
                raise OperationCancelledError("Operation cancelled")

    @property
    def rate(self) -> float:
        """Current AIMD target rate in operations per second."""
        with self._lock:
            return self._rate

    @property
    def cooldown_until(self) -> float:
        """Monotonic timestamp until which shared throttle cooldown is active."""
        with self._lock:
            return self._cooldown_until

    @property
    def throttle_generation(self) -> int:
        """Monotonic counter incremented once per distinct throttle congestion event."""
        with self._lock:
            return self._throttle_generation

    def acquire(self, weight: float = 1.0) -> None:
        """Reserve the next monotonic execution slot and sleep outside the lock if needed.

        If another concurrent stream records a throttle cooldown while this stream is
        sleeping on a pre-reserved slot, re-reserves a post-cooldown paced slot so
        sleeping streams never fire into an active cooldown or stampede at cooldown end.
        """
        effective_weight = max(weight, 0.0)
        while True:
            if self._cancel_event.is_set():
                raise OperationCancelledError("Operation cancelled")
            with self._lock:
                now = self._clock()
                burst_seconds = (
                    self._burst_capacity / self._rate if self._burst_capacity > 0.0 else 0.0
                )
                earliest = max(self._cooldown_until, now - burst_seconds)
                slot = max(earliest, self._next_slot_at)
                interval = effective_weight / self._rate
                self._next_slot_at = slot + interval
                wait_seconds = slot - now
            if wait_seconds > 0.0:
                self._sleep_interruptible(wait_seconds)
            with self._lock:
                if self._clock() >= self._cooldown_until:
                    return

    def acquire_upload_gate(self, payload_bytes: int, max_bytes: int | None = None) -> None:
        """Validate upload size pre-flight and pace proportionally to payload megabytes."""
        if payload_bytes < 0:
            raise ValueError("payload_bytes must be non-negative")
        if max_bytes is not None and payload_bytes > max_bytes:
            raise PayloadTooLargeError(
                f"Upload payload ({payload_bytes} bytes) exceeds API maximum ({max_bytes} bytes).",
                payload_bytes=payload_bytes,
                max_bytes=max_bytes,
            )
        upload_weight = max(1.0, payload_bytes / (1024 * 1024))
        self.acquire(weight=upload_weight)

    def record_success(self) -> None:
        """Apply AIMD additive increase after a successful request."""
        with self._lock:
            self._rate = min(self._max_rate, self._rate + self._additive_alpha / self._rate)

    def _compute_backoff_locked(self, attempt: int) -> float:
        exponent = max(0, attempt)
        cap = min(self._max_backoff, self._base_backoff * (2.0**exponent))
        half = 0.5 * cap
        return half + self._rng.uniform(0.0, half)

    def compute_backoff(self, attempt: int) -> float:
        """Compute equal-jitter exponential backoff without cutting target rate."""
        with self._lock:
            return self._compute_backoff_locked(attempt)

    def record_throttle(
        self,
        attempt: int,
        *,
        seen_generation: int | None = None,
    ) -> float:
        """Apply multiplicative decrease, advance shared cooldown, and return retry wait.

        When ``seen_generation`` is passed by concurrent in-flight streams, only the
        first stream observing that generation outside an active cooldown cuts ``_rate``;
        sibling streams share/extend ``_cooldown_until`` without cutting ``_rate``
        repeatedly ($0.5^N$).
        """
        with self._lock:
            now = self._clock()
            should_cut = seen_generation is None or (
                seen_generation == self._throttle_generation and now >= self._cooldown_until
            )
            if should_cut:
                self._rate = max(self._min_rate, self._rate * self._multiplicative_beta)
                self._throttle_generation += 1
            wait_s = self._compute_backoff_locked(attempt)
            target_until = max(self._cooldown_until, now + wait_s)
            self._cooldown_until = target_until
            self._next_slot_at = max(self._next_slot_at, target_until)
            return max(0.0, target_until - now)

    def notify_network_interruption(
        self,
        exc: BaseException,
        *,
        attempt: int,
        max_retries: int,
        wait_seconds: float,
        stream: TextIO | None = None,
    ) -> None:
        """Emit a rate-limited user-visible notice when GYB is waiting for network recovery."""
        with self._lock:
            now = self._clock()
            self._network_degraded = True
            should_emit = (now - self._last_network_notice_at) >= self._network_notice_interval
            if should_emit:
                self._last_network_notice_at = now
        if should_emit:
            target = sys.stderr if stream is None else stream
            target.write(
                f"Network interruption ({type(exc).__name__}: {exc}); "
                f"waiting {wait_seconds:.1f}s for recovery (retry {attempt + 1}/{max_retries})...\n"
            )
            target.flush()

    def notify_network_recovered(self, *, stream: TextIO | None = None) -> None:
        """Emit a single recovery notice when connectivity returns after an outage."""
        with self._lock:
            if not self._network_degraded:
                return
            self._network_degraded = False
            self._last_network_notice_at = -1e9
        target = sys.stderr if stream is None else stream
        target.write("Network connection recovered; resuming.\n")
        target.flush()

    def sleep(self, seconds: float) -> None:
        """Sleep via the configured sleeper (interruptible on Ctrl-C shutdown)."""
        self._sleep_interruptible(seconds)


@dataclass(slots=True, frozen=True)
class HttpErrorInfo:
    """Normalized metadata parsed from a Google API ``HttpError``."""

    status_code: int
    reason: str | None
    message: str


def _extract_status_from_resp(resp: Any) -> int:
    status = getattr(resp, "status", None)
    if isinstance(status, int):
        return status
    if isinstance(status, str) and status.isdigit():
        return int(status)
    if isinstance(resp, Mapping):
        mapping_resp = cast(Mapping[object, object], resp)
        raw_status = mapping_resp.get("status")
        if isinstance(raw_status, int):
            return raw_status
        if isinstance(raw_status, str) and raw_status.isdigit():
            return int(raw_status)
    return 0


def extract_http_error_info(exc: googleapiclient.errors.HttpError) -> HttpErrorInfo:
    """Parse HTTP status, Google error ``reason``, and message from an ``HttpError``."""
    status_code = _extract_status_from_resp(getattr(exc, "resp", None))
    reason: str | None = None
    message = str(exc)

    raw_content = getattr(exc, "content", b"")
    text_content = (
        raw_content.decode("utf-8", errors="replace")
        if isinstance(raw_content, (bytes, bytearray))
        else str(raw_content)
    )

    try:
        payload = json.loads(text_content)
    except (json.JSONDecodeError, TypeError, ValueError):
        payload = None

    if isinstance(payload, dict):
        payload_dict = cast(dict[str, Any], payload)
        err_obj = payload_dict.get("error")
        if isinstance(err_obj, dict):
            err_dict = cast(dict[str, Any], err_obj)
            code_val = err_dict.get("code")
            if isinstance(code_val, int):
                status_code = code_val
            elif isinstance(code_val, str) and code_val.isdigit():
                status_code = int(code_val)

            err_message = err_dict.get("message")
            if isinstance(err_message, str) and err_message:
                message = err_message

            errors_list = err_dict.get("errors")
            if isinstance(errors_list, list) and errors_list:
                typed_errors = cast(list[object], errors_list)
                first_err = typed_errors[0]
                if isinstance(first_err, dict):
                    first_dict = cast(dict[str, Any], first_err)
                    first_reason = first_dict.get("reason")
                    if isinstance(first_reason, str) and first_reason:
                        reason = first_reason
                    first_msg = first_dict.get("message")
                    if isinstance(first_msg, str) and first_msg:
                        message = first_msg

            if reason is None:
                details = err_dict.get("details")
                if isinstance(details, list):
                    typed_details = cast(list[object], details)
                    for detail in typed_details:
                        if not isinstance(detail, dict):
                            continue
                        detail_dict = cast(dict[str, Any], detail)
                        det_reason = detail_dict.get("reason")
                        if isinstance(det_reason, str) and det_reason:
                            reason = det_reason
                            break
                        violations = detail_dict.get("violations")
                        if isinstance(violations, list) and violations:
                            typed_violations = cast(list[object], violations)
                            first_v = typed_violations[0]
                            if isinstance(first_v, dict):
                                v_dict = cast(dict[str, Any], first_v)
                                v_type = v_dict.get("type") or v_dict.get("subject")
                                if isinstance(v_type, str) and v_type:
                                    reason = v_type
                                    break

            if reason is None:
                err_status = err_dict.get("status")
                if isinstance(err_status, str) and err_status:
                    reason = err_status
    elif text_content.strip():
        message = text_content.strip()

    return HttpErrorInfo(
        status_code=status_code,
        reason=reason,
        message=message,
    )


def is_throttle_error(info: HttpErrorInfo) -> bool:
    """Return True when the error represents Google API quota/rate throttling."""
    return info.status_code == 429 or (info.status_code == 403 and info.reason in THROTTLE_REASONS)


def is_transient_http_error(info: HttpErrorInfo) -> bool:
    """Return True when the error represents a transient Google server/backend failure."""
    if info.status_code in TRANSIENT_STATUS_CODES or info.reason in TRANSIENT_REASONS:
        return True
    return (
        info.status_code == 400
        and info.reason == "failedPrecondition"
        and "precondition check failed" in info.message.lower()
    )


@overload
def execute_with_retry(
    operation: Callable[[], T],
    *,
    limiter: AdaptiveRateLimiter,
    weight: float = 1.0,
    max_retries: int = 10,
    soft_errors: Literal[False] = False,
    retry_status_codes: Collection[int] = (),
    retry_reasons: Collection[str] = (),
    throttle_status_codes: Collection[int] = (),
    throw_reasons: Collection[str] = (),
) -> T: ...


@overload
def execute_with_retry(
    operation: Callable[[], T],
    *,
    limiter: AdaptiveRateLimiter,
    weight: float = 1.0,
    max_retries: int = 10,
    soft_errors: Literal[True],
    retry_status_codes: Collection[int] = (),
    retry_reasons: Collection[str] = (),
    throttle_status_codes: Collection[int] = (),
    throw_reasons: Collection[str] = (),
) -> T | None: ...


@overload
def execute_with_retry(
    operation: Callable[[], T],
    *,
    limiter: AdaptiveRateLimiter,
    weight: float = 1.0,
    max_retries: int = 10,
    soft_errors: bool,
    retry_status_codes: Collection[int] = (),
    retry_reasons: Collection[str] = (),
    throttle_status_codes: Collection[int] = (),
    throw_reasons: Collection[str] = (),
) -> T | None: ...


def execute_with_retry(
    operation: Callable[[], T],
    *,
    limiter: AdaptiveRateLimiter,
    weight: float = 1.0,
    max_retries: int = 10,
    soft_errors: bool = False,
    retry_status_codes: Collection[int] = (),
    retry_reasons: Collection[str] = (),
    throttle_status_codes: Collection[int] = (),
    throw_reasons: Collection[str] = (),
) -> T | None:
    """Execute a Google API callable with AIMD pacing and equal-jitter exponential backoff."""
    for attempt in range(max_retries + 1):
        limiter.acquire(weight=weight)
        seen_gen = limiter.throttle_generation
        try:
            result = operation()
        except PayloadTooLargeError:
            raise
        except googleapiclient.errors.MediaUploadSizeError as exc:
            if soft_errors:
                return None
            raise PayloadTooLargeError(str(exc)) from exc
        except googleapiclient.errors.HttpError as exc:
            info = extract_http_error_info(exc)
            if info.reason is not None and info.reason in throw_reasons:
                raise ApiError(
                    info.message,
                    status_code=info.status_code,
                    reason=info.reason,
                ) from exc

            if is_throttle_error(info) or info.status_code in throttle_status_codes:
                if attempt < max_retries:
                    rate_before = limiter.rate
                    wait_s = limiter.record_throttle(
                        attempt,
                        seen_generation=seen_gen,
                    )
                    logger.debug(
                        "HTTP %d throttle (reason=%s, attempt=%d/%d): "
                        "AIMD rate %.2f -> %.2f req/s, sleeping %.2fs",
                        info.status_code,
                        info.reason or "none",
                        attempt + 1,
                        max_retries,
                        rate_before,
                        limiter.rate,
                        wait_s,
                    )
                    limiter.sleep(wait_s)
                    continue
                if soft_errors:
                    return None
                raise ApiError(
                    info.message,
                    status_code=info.status_code,
                    reason=info.reason,
                ) from exc

            is_retryable = (
                is_transient_http_error(info)
                or info.status_code in retry_status_codes
                or (info.reason is not None and info.reason in retry_reasons)
            )
            if is_retryable and attempt < max_retries:
                wait_s = limiter.compute_backoff(attempt)
                logger.debug(
                    "HTTP %d transient error (reason=%s, attempt=%d/%d): retrying in %.2fs",
                    info.status_code,
                    info.reason or "none",
                    attempt + 1,
                    max_retries,
                    wait_s,
                )
                limiter.sleep(wait_s)
                continue

            if soft_errors:
                return None
            raise ApiError(
                info.message,
                status_code=info.status_code,
                reason=info.reason,
            ) from exc
        except google.auth.exceptions.RefreshError as exc:
            if bool(getattr(exc, "retryable", False)) and attempt < max_retries:
                wait_s = limiter.compute_backoff(attempt)
                logger.debug(
                    "Transient token RefreshError (attempt=%d/%d): %s — retrying in %.2fs",
                    attempt + 1,
                    max_retries,
                    exc,
                    wait_s,
                )
                limiter.sleep(wait_s)
                continue
            if soft_errors:
                return None
            raise TokenRefreshError(f"Failed to refresh access token: {exc}") from exc
        except _RETRYABLE_NETWORK_ERRORS as exc:
            if isinstance(
                exc, google.auth.exceptions.TransportError
            ) and _is_iam_signblob_permission_error(exc):
                raise AuthError(
                    f"IAM permission 'iam.serviceAccounts.signBlob' was denied while "
                    f"refreshing Domain-Wide Delegation credentials: {exc}"
                ) from exc
            if attempt < max_retries:
                wait_s = limiter.compute_backoff(attempt)
                logger.debug(
                    "Network error %s (attempt=%d/%d): %s — retrying in %.2fs",
                    type(exc).__name__,
                    attempt + 1,
                    max_retries,
                    exc,
                    wait_s,
                )
                limiter.notify_network_interruption(
                    exc,
                    attempt=attempt,
                    max_retries=max_retries,
                    wait_seconds=wait_s,
                )
                limiter.sleep(wait_s)
                continue
            if soft_errors:
                return None
            diagnosis = diagnose_network_error(exc)
            raise TransportError(
                f"Network request failed after {max_retries + 1} attempts "
                f"({type(exc).__name__}: {exc}). {diagnosis} "
                "Any progress already saved is preserved; re-run GYB to resume."
            ) from exc

        limiter.notify_network_recovered()
        limiter.record_success()
        return result

    return None  # pragma: no cover


__all__ = [
    "THROTTLE_REASONS",
    "TRANSIENT_REASONS",
    "TRANSIENT_STATUS_CODES",
    "AdaptiveRateLimiter",
    "HttpErrorInfo",
    "OperationCancelledError",
    "PayloadTooLargeError",
    "clear_shutdown",
    "diagnose_network_error",
    "execute_with_retry",
    "extract_http_error_info",
    "is_shutdown_requested",
    "is_throttle_error",
    "is_transient_http_error",
    "request_shutdown",
]
