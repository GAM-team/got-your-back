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


class LegacyServiceAccountFileError(AuthError):
    """Legacy oauth2service.json detected instead of ADC credentials."""

    exit_code: int = 6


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


__all__ = [
    "AccountMismatchError",
    "ApiError",
    "AuthError",
    "ConfigError",
    "DelegationCheckFailedError",
    "GybError",
    "LegacyServiceAccountFileError",
    "MissingClientSecretsError",
    "SchemaVersionError",
    "StorageError",
    "TokenRefreshError",
    "TransportError",
]
