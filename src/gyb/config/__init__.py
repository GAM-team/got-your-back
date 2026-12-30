"""GYB configuration constants, paths, and runtime settings."""

from __future__ import annotations

from gyb.config.constants import (
    GITHUB_LATEST_RELEASE_URL,
    MBOX_EXTENSIONS,
    RESERVED_LABELS,
    SYSTEM_LABELS,
    UPDATE_CHECK_INTERVAL_SECONDS,
    UPDATE_CHECK_TIMEOUT_SECONDS,
    AuthMode,
    LabelType,
    TlsVersion,
)
from gyb.config.paths import (
    default_backup_folder,
    get_executable_dir,
    is_frozen,
    resolve_ca_bundle,
    resolve_config_dir,
)
from gyb.config.settings import (
    CONFIG_FILENAME,
    EXTRA_ARGS_FILENAME,
    MIN_GMAIL_QUOTA_PER_MINUTE,
    GlobalOptions,
    GmailQuotaSetting,
    ProjectConfig,
    load_extra_api_args,
    load_project_config,
    parse_gmail_quota_setting,
    resolve_explicit_gmail_quota_per_minute,
    save_project_config,
)

__all__ = [
    "CONFIG_FILENAME",
    "EXTRA_ARGS_FILENAME",
    "GITHUB_LATEST_RELEASE_URL",
    "MBOX_EXTENSIONS",
    "MIN_GMAIL_QUOTA_PER_MINUTE",
    "RESERVED_LABELS",
    "SYSTEM_LABELS",
    "UPDATE_CHECK_INTERVAL_SECONDS",
    "UPDATE_CHECK_TIMEOUT_SECONDS",
    "AuthMode",
    "GlobalOptions",
    "GmailQuotaSetting",
    "LabelType",
    "ProjectConfig",
    "TlsVersion",
    "default_backup_folder",
    "get_executable_dir",
    "is_frozen",
    "load_extra_api_args",
    "load_project_config",
    "parse_gmail_quota_setting",
    "resolve_ca_bundle",
    "resolve_config_dir",
    "resolve_explicit_gmail_quota_per_minute",
    "save_project_config",
]
