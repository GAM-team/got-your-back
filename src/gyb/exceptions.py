"""Typed GYB exception hierarchy with deterministic exit codes."""

from __future__ import annotations


class GybError(Exception):
    """Base exception for all GYB errors with a deterministic process exit code."""

    exit_code: int = 1

    def __init__(self, message: str = "", *, exit_code: int | None = None) -> None:
        super().__init__(message)
        if exit_code is not None:
            self.exit_code = exit_code


class ConfigError(GybError):
    """Invalid configuration, CLI arguments, or file paths."""

    exit_code: int = 3


class AuthError(GybError):
    """Base error for OAuth 2.0 and ADC authentication failures."""

    exit_code: int = 9


class MissingClientSecretsError(AuthError):
    """Required OAuth client_secrets.json file is missing or unreadable."""

    exit_code: int = 14


class TokenRefreshError(AuthError):
    """Stored OAuth token could not be refreshed."""

    exit_code: int = 18


class DelegationCheckFailedError(AuthError):
    """Domain-Wide Delegation check failed for one or more required scopes."""

    exit_code: int = 3


class TransportError(GybError):
    """Network, TLS, or HTTP transport error."""

    exit_code: int = 4


class StorageError(GybError):
    """Backup repository, SQLite database, or filesystem storage error."""

    exit_code: int = 8


class IntegrityError(StorageError):
    """Stored message file failed SHA-256 integrity verification against ``msg-db.sqlite``."""

    exit_code: int = 8

    def __init__(
        self,
        message: str = "",
        *,
        expected_sha256: str = "",
        actual_sha256: str = "",
        expected_bytes: int | None = None,
        actual_bytes: int | None = None,
        exit_code: int | None = None,
    ) -> None:
        super().__init__(message, exit_code=exit_code)
        self.expected_sha256 = expected_sha256
        self.actual_sha256 = actual_sha256
        self.expected_bytes = expected_bytes
        self.actual_bytes = actual_bytes


class PartialFailureError(GybError):
    """Operation completed with one or more per-item failures, skips, or integrity errors."""

    exit_code: int = 7


class AccountMismatchError(StorageError):
    """Backup database belongs to a different Gmail account than requested."""

    exit_code: int = 5


class SchemaVersionError(StorageError):
    """Backup database schema version is unsupported or corrupt."""

    exit_code: int = 4


class ApiError(GybError):
    """Google API request error."""

    exit_code: int = 1

    def __init__(
        self,
        message: str = "",
        *,
        status_code: int | None = None,
        reason: str | None = None,
        exit_code: int | None = None,
    ) -> None:
        super().__init__(message, exit_code=exit_code)
        self.status_code = status_code
        self.reason = reason


class PayloadTooLargeError(ApiError):
    """Upload payload exceeds the target Google API maximum allowed byte size."""

    exit_code: int = 1

    def __init__(
        self,
        message: str = "",
        *,
        payload_bytes: int | None = None,
        max_bytes: int | None = None,
        exit_code: int | None = None,
    ) -> None:
        super().__init__(
            message,
            status_code=413,
            reason="payloadTooLarge",
            exit_code=exit_code,
        )
        self.payload_bytes = payload_bytes
        self.max_bytes = max_bytes


__all__ = [
    "AccountMismatchError",
    "ApiError",
    "AuthError",
    "ConfigError",
    "DelegationCheckFailedError",
    "GybError",
    "IntegrityError",
    "MissingClientSecretsError",
    "PartialFailureError",
    "PayloadTooLargeError",
    "SchemaVersionError",
    "StorageError",
    "TokenRefreshError",
    "TransportError",
]
