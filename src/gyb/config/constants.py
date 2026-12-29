"""Core enums and constant label sets for GYB 2.0."""

from __future__ import annotations

from enum import StrEnum


class TlsVersion(StrEnum):
    """Supported TLS protocol bounds."""

    TLSv1_2 = "TLSv1_2"
    TLSv1_3 = "TLSv1_3"


class AuthMode(StrEnum):
    """Authentication mode selection."""

    AUTO = "auto"
    OAUTH = "oauth"
    ADC = "adc"


class LabelType(StrEnum):
    """Gmail label classification."""

    SYSTEM = "system"
    USER = "user"


class ImportMode(StrEnum):
    """Gmail ``users.messages.import`` transport framing strategy."""

    AUTO = "auto"
    JSON = "json"
    MULTIPART = "multipart"
    RESUMABLE = "resumable"


class UploadCompression(StrEnum):
    """Request body ``Content-Encoding: gzip`` policy for Gmail imports."""

    AUTO = "auto"
    ON = "on"
    OFF = "off"


RESERVED_LABELS: frozenset[str] = frozenset(
    {
        "inbox",
        "spam",
        "trash",
        "unread",
        "starred",
        "important",
        "sent",
        "draft",
        "chat",
        "chats",
        "migrated",
        "todo",
        "todos",
        "buzz",
        "bin",
        "allmail",
        "drafts",
        "archive",
        "archived",
        "archiviert",
        "archivados",
        "archivés",
        "archiviati",
        "gearchiveerd",
        "arquivados",
        "muted",
        "snoozed",
        "scheduled",
    }
)

SYSTEM_LABELS: frozenset[str] = frozenset(
    {
        "INBOX",
        "SPAM",
        "TRASH",
        "UNREAD",
        "STARRED",
        "IMPORTANT",
        "SENT",
        "DRAFT",
        "CATEGORY_PERSONAL",
        "CATEGORY_SOCIAL",
        "CATEGORY_PROMOTIONS",
        "CATEGORY_UPDATES",
        "CATEGORY_FORUMS",
    }
)

MBOX_EXTENSIONS: frozenset[str] = frozenset({".mbx", ".mbox", ".eml"})

GITHUB_LATEST_RELEASE_URL = "https://api.github.com/repos/GAM-team/got-your-back/releases/latest"
UPDATE_CHECK_INTERVAL_SECONDS = 604_800  # 7 days
UPDATE_CHECK_TIMEOUT_SECONDS = 2.0

__all__ = [
    "GITHUB_LATEST_RELEASE_URL",
    "MBOX_EXTENSIONS",
    "RESERVED_LABELS",
    "SYSTEM_LABELS",
    "UPDATE_CHECK_INTERVAL_SECONDS",
    "UPDATE_CHECK_TIMEOUT_SECONDS",
    "AuthMode",
    "ImportMode",
    "LabelType",
    "TlsVersion",
    "UploadCompression",
]
