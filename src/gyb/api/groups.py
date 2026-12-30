"""Typed Google Workspace Groups Migration API v1 client wrapper."""

from __future__ import annotations

import re
from collections.abc import Mapping
from io import BytesIO
from pathlib import Path
from typing import Any, cast

import googleapiclient.http

from gyb.api.rate_limit import AdaptiveRateLimiter, execute_with_retry
from gyb.api.transport import (
    GybHttp,
    ThreadSafeAuthorizedHttp,
    build_google_service,
    create_http,
)
from gyb.config.settings import load_extra_api_args
from gyb.exceptions import PayloadTooLargeError
from gyb.formatting import format_bytes

GROUPS_API_NAME = "groupsmigration"
GROUPS_API_VERSION = "v1"
GROUPS_DEFAULT_MAX_BYTES = 25 * 1024 * 1024  # 25 MiB (26,214,400 bytes)
GROUPS_RESUMABLE_CHUNK_BYTES = 4 * 1024 * 1024  # 4 MiB
GROUPS_DEFAULT_INITIAL_RATE = 5.0
GROUPS_DEFAULT_MIN_RATE = 0.25
GROUPS_DEFAULT_MAX_RATE = 10.0

_SIZE_RE = re.compile(r"^\s*(\d+)\s*([a-zA-Z]*)\s*$")
_UNIT_MULTIPLIERS: dict[str, int] = {
    "": 1,
    "b": 1,
    "k": 1024,
    "kb": 1024,
    "kib": 1024,
    "m": 1024 * 1024,
    "mb": 1024 * 1024,
    "mib": 1024 * 1024,
    "g": 1024 * 1024 * 1024,
    "gb": 1024 * 1024 * 1024,
    "gib": 1024 * 1024 * 1024,
    "t": 1024**4,
    "tb": 1024**4,
    "tib": 1024**4,
    "p": 1024**5,
    "pb": 1024**5,
    "pib": 1024**5,
}


def parse_discovery_size(
    size_value: str | int | None,
    *,
    default: int = GROUPS_DEFAULT_MAX_BYTES,
) -> int:
    """Parse a Google discovery ``mediaUpload.maxSize`` value (e.g. ``'25MB'``) into bytes."""
    if isinstance(size_value, int) and size_value > 0:
        return size_value
    if not isinstance(size_value, str):
        return default
    match = _SIZE_RE.match(size_value)
    if match is None:
        return default
    quantity = int(match.group(1))
    unit = match.group(2).lower()
    multiplier = _UNIT_MULTIPLIERS.get(unit)
    if multiplier is None or quantity <= 0:
        return default
    return quantity * multiplier


class GroupsMigrationClient:
    """Wrapper for ``groupsmigration`` v1 ``archive.insert`` with pre-flight upload gating."""

    def __init__(
        self,
        service: Any,
        *,
        limiter: AdaptiveRateLimiter,
        extra_args: Mapping[str, str | bool] | None = None,
        max_retries: int = 10,
    ) -> None:
        self._service = service
        self._limiter = limiter
        self._extra_args: dict[str, str | bool] = dict(extra_args) if extra_args else {}
        self._max_retries = max_retries

    @classmethod
    def from_credentials(
        cls,
        credentials: Any,
        *,
        http: GybHttp | None = None,
        limiter: AdaptiveRateLimiter | None = None,
        config_dir: Path | None = None,
        debug: bool = False,
        max_retries: int = 10,
    ) -> GroupsMigrationClient:
        """Build a ``GroupsMigrationClient`` from Google credentials."""
        base_http = http if http is not None else create_http()
        authorized_http = ThreadSafeAuthorizedHttp(credentials, http=base_http)
        service = build_google_service(
            GROUPS_API_NAME,
            GROUPS_API_VERSION,
            http=authorized_http,
            config_dir=config_dir,
        )
        extra_args = (
            load_extra_api_args(config_dir, debug=debug)
            if config_dir is not None
            else {"prettyPrint": debug}
        )
        return cls(
            service,
            limiter=limiter
            if limiter is not None
            else AdaptiveRateLimiter(
                initial_rate=GROUPS_DEFAULT_INITIAL_RATE,
                min_rate=GROUPS_DEFAULT_MIN_RATE,
                max_rate=GROUPS_DEFAULT_MAX_RATE,
            ),
            extra_args=extra_args,
            max_retries=max_retries,
        )

    def get_max_message_bytes(self) -> int:
        """Return ``archive.insert`` ``mediaUpload.maxSize`` from discovery, or 25 MiB."""
        root_desc: Any = getattr(self._service, "_rootDesc", None)
        if not isinstance(root_desc, dict):
            return GROUPS_DEFAULT_MAX_BYTES

        current: Any = cast(dict[str, Any], root_desc)
        for key in ("resources", "archive", "methods", "insert", "mediaUpload", "maxSize"):
            if not isinstance(current, dict):
                return GROUPS_DEFAULT_MAX_BYTES
            current = cast(dict[str, Any], current).get(key)

        if isinstance(current, (str, int)):
            return parse_discovery_size(current, default=GROUPS_DEFAULT_MAX_BYTES)
        return GROUPS_DEFAULT_MAX_BYTES

    def insert_message(
        self,
        group_id: str,
        raw_bytes: bytes,
    ) -> dict[str, Any]:
        """Upload an RFC 822 message into a Workspace Group archive (1-RTT <4 MiB)."""
        raw_len = len(raw_bytes)
        max_bytes = self.get_max_message_bytes()
        if raw_len > max_bytes:
            raise PayloadTooLargeError(
                f"Message ({format_bytes(raw_len)}; {raw_len:,} bytes) exceeds Groups Migration "
                f"limit of {format_bytes(max_bytes)} ({max_bytes:,} bytes).",
                payload_bytes=raw_len,
                max_bytes=max_bytes,
            )

        use_resumable = raw_len >= GROUPS_RESUMABLE_CHUNK_BYTES
        upload_weight = max(1.0, raw_len / (1024 * 1024))

        def _upload() -> dict[str, Any]:
            media = googleapiclient.http.MediaIoBaseUpload(
                BytesIO(raw_bytes),
                mimetype="message/rfc822",
                chunksize=GROUPS_RESUMABLE_CHUNK_BYTES if use_resumable else -1,
                resumable=use_resumable,
            )
            params: dict[str, Any] = dict(self._extra_args)
            params["groupId"] = group_id
            params["media_body"] = media
            return cast(dict[str, Any], self._service.archive().insert(**params).execute())

        return execute_with_retry(
            _upload,
            limiter=self._limiter,
            weight=upload_weight,
            max_retries=self._max_retries,
            # Groups Migration frequently signals rate limits with HTTP 503.
            throttle_status_codes=(503,),
        )


__all__ = [
    "GROUPS_API_NAME",
    "GROUPS_API_VERSION",
    "GROUPS_DEFAULT_MAX_BYTES",
    "GROUPS_RESUMABLE_CHUNK_BYTES",
    "GroupsMigrationClient",
    "parse_discovery_size",
]
