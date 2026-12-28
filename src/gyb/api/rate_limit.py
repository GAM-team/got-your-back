"""Zero-thread AIMD adaptive rate limiter, Retry-After parser, and retry middleware."""

from __future__ import annotations

import email.utils
import json
import math
import random
import ssl
import threading
import time
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from datetime import UTC
from typing import Any, Literal, TypeVar, cast, overload

import googleapiclient.errors
import modern_httplib2

from gyb.exceptions import ApiError, PayloadTooLargeError, TransportError

T = TypeVar("T")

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
    ssl.SSLEOFError,
    TimeoutError,
    modern_httplib2.ServerNotFoundError,
    modern_httplib2.HttpLib2Error,
)


def parse_retry_after(
    header_value: str | None,
    *,
    now_wall: float | None = None,
    max_backoff: float = 60.0,
) -> float | None:
    """Parse an HTTP ``Retry-After`` header (delta-seconds or RFC 9110 HTTP-date).

    Returns a float clamped to ``[0.0, max_backoff]``, or ``None`` if absent/invalid.
    """
    if header_value is None:
        return None
    stripped = header_value.strip()
    if not stripped:
        return None

    try:
        seconds = float(stripped)
    except ValueError:
        seconds = math.nan

    if math.isfinite(seconds):
        if seconds < 0.0:
            return None
        return min(seconds, max_backoff)

    try:
        parsed_dt = email.utils.parsedate_to_datetime(stripped)
    except (TypeError, ValueError, OverflowError):
        return None

    if parsed_dt.tzinfo is None:
        parsed_dt = parsed_dt.replace(tzinfo=UTC)

    current = time.time() if now_wall is None else now_wall
    delta = parsed_dt.timestamp() - current
    return max(0.0, min(delta, max_backoff))


class AdaptiveRateLimiter:
    """Thread-safe, zero-thread monotonic AIMD rate limiter with Retry-After support."""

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
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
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

        self._lock = threading.Lock()
        self._rate: float = initial_rate
        self._min_rate: float = min_rate
        self._max_rate: float = max_rate
        self._additive_alpha: float = additive_alpha
        self._multiplicative_beta: float = multiplicative_beta
        self._base_backoff: float = base_backoff
        self._max_backoff: float = max_backoff
        self._clock = clock
        self._wall_clock = wall_clock
        self._sleeper = sleeper
        self._rng = rng if rng is not None else random.Random()
        self._next_slot_at: float = self._clock()
        self._cooldown_until: float = 0.0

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

    def acquire(self, weight: float = 1.0) -> None:
        """Reserve the next monotonic execution slot and sleep outside the lock if needed."""
        effective_weight = max(weight, 0.0)
        with self._lock:
            now = self._clock()
            slot = max(now, self._cooldown_until, self._next_slot_at)
            interval = effective_weight / self._rate
            self._next_slot_at = slot + interval
            wait_seconds = slot - now
        if wait_seconds > 0.0:
            self._sleeper(wait_seconds)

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
        """Apply AIMD additive increase after a successful request or batch."""
        with self._lock:
            self._rate = min(self._max_rate, self._rate + self._additive_alpha / self._rate)

    def _compute_backoff_locked(
        self,
        attempt: int,
        retry_after_header: str | None = None,
    ) -> float:
        parsed = parse_retry_after(
            retry_after_header,
            now_wall=self._wall_clock(),
            max_backoff=self._max_backoff,
        )
        if parsed is not None:
            return parsed
        exponent = max(0, attempt)
        cap = min(self._max_backoff, self._base_backoff * (2.0**exponent))
        return self._rng.uniform(0.0, cap)

    def compute_backoff(self, attempt: int, retry_after_header: str | None = None) -> float:
        """Compute full-jitter exponential backoff (or ``Retry-After``) without cutting rate."""
        with self._lock:
            return self._compute_backoff_locked(attempt, retry_after_header)

    def record_throttle(self, attempt: int, retry_after_header: str | None = None) -> float:
        """Apply multiplicative decrease, advance shared cooldown, and return retry wait."""
        with self._lock:
            self._rate = max(self._min_rate, self._rate * self._multiplicative_beta)
            wait_s = self._compute_backoff_locked(attempt, retry_after_header)
            now = self._clock()
            self._cooldown_until = max(self._cooldown_until, now + wait_s)
            return wait_s

    def sleep(self, seconds: float) -> None:
        """Sleep via the configured sleeper when ``seconds > 0``."""
        if seconds > 0.0:
            self._sleeper(seconds)


@dataclass(slots=True, frozen=True)
class HttpErrorInfo:
    """Normalized metadata parsed from a Google API ``HttpError``."""

    status_code: int
    reason: str | None
    message: str
    retry_after: str | None


def _get_header_ci(resp: Any, header_name: str) -> str | None:
    target = header_name.lower()
    if isinstance(resp, Mapping):
        mapping_resp = cast(Mapping[object, object], resp)
        for key, value in mapping_resp.items():
            if isinstance(key, str) and key.lower() == target and value is not None:
                return str(value)
    getter: Any = getattr(cast(object, resp), "get", None)
    if callable(getter):
        val = getter(target) or getter(header_name)
        if val is not None:
            return str(val)
    return None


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
    """Parse HTTP status, Google error ``reason``, message, and ``Retry-After``."""
    resp_status = _extract_status_from_resp(getattr(exc, "resp", None))
    retry_after = _get_header_ci(getattr(exc, "resp", None), "retry-after")

    status_code = resp_status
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
        retry_after=retry_after,
    )


def is_throttle_error(info: HttpErrorInfo) -> bool:
    """Return True when the error represents Google API quota/rate throttling."""
    return info.status_code == 429 or (info.status_code == 403 and info.reason in THROTTLE_REASONS)


def is_transient_http_error(info: HttpErrorInfo) -> bool:
    """Return True when the error represents a transient Google server/backend failure."""
    return info.status_code in TRANSIENT_STATUS_CODES or info.reason in TRANSIENT_REASONS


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
    throw_reasons: Collection[str] = (),
) -> T | None:
    """Execute a Google API callable with AIMD pacing, Retry-After, and full-jitter backoff."""
    for attempt in range(max_retries + 1):
        limiter.acquire(weight=weight)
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

            if is_throttle_error(info):
                if attempt < max_retries:
                    wait_s = limiter.record_throttle(attempt, info.retry_after)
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
                wait_s = limiter.compute_backoff(attempt, info.retry_after)
                limiter.sleep(wait_s)
                continue

            if soft_errors:
                return None
            raise ApiError(
                info.message,
                status_code=info.status_code,
                reason=info.reason,
            ) from exc
        except _RETRYABLE_NETWORK_ERRORS as exc:
            if attempt < max_retries:
                wait_s = limiter.compute_backoff(attempt)
                limiter.sleep(wait_s)
                continue
            if soft_errors:
                return None
            raise TransportError(f"Request failed after {max_retries + 1} attempts: {exc}") from exc

        limiter.record_success()
        return result

    return None  # pragma: no cover


__all__ = [
    "THROTTLE_REASONS",
    "TRANSIENT_REASONS",
    "TRANSIENT_STATUS_CODES",
    "AdaptiveRateLimiter",
    "HttpErrorInfo",
    "PayloadTooLargeError",
    "execute_with_retry",
    "extract_http_error_info",
    "is_throttle_error",
    "is_transient_http_error",
    "parse_retry_after",
]
