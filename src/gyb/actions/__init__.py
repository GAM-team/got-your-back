"""GYB 2.0 end-user actions and shared auth/client resolution facade."""

from __future__ import annotations

from gyb.actions._common import (
    build_drive_quota_client,
    build_gmail_client,
    create_action_http,
    default_backup_folder,
    is_readonly_scope_enabled,
    reject_use_admin,
    require_email,
    resolve_credentials,
)

__all__ = [
    "build_drive_quota_client",
    "build_gmail_client",
    "create_action_http",
    "default_backup_folder",
    "is_readonly_scope_enabled",
    "reject_use_admin",
    "require_email",
    "resolve_credentials",
]
