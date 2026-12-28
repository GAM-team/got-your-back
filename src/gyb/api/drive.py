"""Typed Google Drive v2 storage quota wrapper."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from gyb.api.rate_limit import AdaptiveRateLimiter, execute_with_retry
from gyb.api.transport import (
    GybHttp,
    ThreadSafeAuthorizedHttp,
    build_google_service,
    create_http,
)
from gyb.config.settings import load_extra_api_args

DRIVE_API_NAME = "drive"
DRIVE_API_VERSION = "v2"
DRIVE_QUOTA_FIELDS = (
    "quotaBytesTotal,quotaBytesUsedInTrash,quotaBytesUsedAggregate,quotaBytesByService,quotaType"
)


@dataclass(slots=True, frozen=True)
class ServiceQuotaUsage:
    """Storage bytes consumed by a single Google service (e.g., GMAIL, DRIVE, PHOTOS)."""

    service_name: str
    bytes_used: int


@dataclass(slots=True, frozen=True)
class QuotaReport:
    """Typed storage quota summary returned by ``DriveQuotaClient.get_storage_quota()``."""

    quota_type: str | None
    bytes_total: int | None
    bytes_used_in_trash: int
    bytes_used_aggregate: int
    services: tuple[ServiceQuotaUsage, ...]


def _parse_int(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.isdigit():
            return int(stripped)
    return None


class DriveQuotaClient:
    """Wrapper around Drive v2 ``about.get`` for ``gyb quota``."""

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
    ) -> DriveQuotaClient:
        """Build a ``DriveQuotaClient`` from Google credentials."""
        base_http = http if http is not None else create_http()
        authorized_http = ThreadSafeAuthorizedHttp(credentials, http=base_http)
        service = build_google_service(
            DRIVE_API_NAME,
            DRIVE_API_VERSION,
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
            limiter=limiter if limiter is not None else AdaptiveRateLimiter(),
            extra_args=extra_args,
            max_retries=max_retries,
        )

    @property
    def service(self) -> Any:
        return self._service

    def get_storage_quota(self) -> QuotaReport:
        """Query Drive v2 ``about.get`` and return a typed ``QuotaReport``."""
        params: dict[str, Any] = dict(self._extra_args)
        params["fields"] = DRIVE_QUOTA_FIELDS

        def _do_get() -> dict[str, Any]:
            return cast(dict[str, Any], self._service.about().get(**params).execute())

        raw = execute_with_retry(
            _do_get,
            limiter=self._limiter,
            max_retries=self._max_retries,
        )

        services: list[ServiceQuotaUsage] = []
        raw_services = raw.get("quotaBytesByService")
        if isinstance(raw_services, list):
            for item in cast(list[object], raw_services):
                if not isinstance(item, dict):
                    continue
                entry = cast(dict[str, Any], item)
                name = str(entry.get("serviceName", "")).strip()
                used = _parse_int(entry.get("bytesUsed")) or 0
                if name:
                    services.append(ServiceQuotaUsage(service_name=name, bytes_used=used))

        quota_type_raw = raw.get("quotaType")
        quota_type = str(quota_type_raw) if isinstance(quota_type_raw, str) else None

        return QuotaReport(
            quota_type=quota_type,
            bytes_total=_parse_int(raw.get("quotaBytesTotal")),
            bytes_used_in_trash=_parse_int(raw.get("quotaBytesUsedInTrash")) or 0,
            bytes_used_aggregate=_parse_int(raw.get("quotaBytesUsedAggregate")) or 0,
            services=tuple(services),
        )


__all__ = [
    "DRIVE_API_NAME",
    "DRIVE_API_VERSION",
    "DRIVE_QUOTA_FIELDS",
    "DriveQuotaClient",
    "QuotaReport",
    "ServiceQuotaUsage",
]
