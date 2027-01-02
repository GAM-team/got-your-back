"""Shared credential resolution and API client factory helpers for GYB actions."""

from __future__ import annotations

import os
from collections.abc import Sequence
from typing import Any

from gyb.api.drive import DriveQuotaClient
from gyb.api.gmail import GmailClient
from gyb.api.rate_limit import AdaptiveRateLimiter
from gyb.api.transport import GybHttp, create_http
from gyb.auth.adc import get_adc_credentials
from gyb.auth.oauth import CLIENT_SECRETS_FILENAME, get_oauth_credentials
from gyb.auth.scopes import (
    READONLY_GMAIL_COMMANDS,
    SCOPE_GMAIL_FULL,
    SCOPE_GMAIL_READONLY,
    canonicalize_adc_scopes,
    normalize_scope,
    scopes_for_command,
)
from gyb.auth.store import legacy_cfg_path, token_file_path
from gyb.config.constants import AuthMode
from gyb.config.paths import default_backup_folder
from gyb.config.settings import (
    GlobalOptions,
    load_project_config,
    resolve_explicit_gmail_quota_per_minute,
)
from gyb.exceptions import AuthError, ConfigError, TokenRefreshError

_ADMIN_DWD_URL = "https://admin.google.com/ac/owl/domainwidedelegation"


def require_email(opts: GlobalOptions, *, command_name: str = "this command") -> str:
    """Return ``opts.email`` or raise ``ConfigError`` when ``--email`` was omitted."""
    if opts.email is None or not opts.email.strip():
        raise ConfigError(f"Missing required option '--email' (-e) for '{command_name}'.")
    return opts.email.strip()


def reject_use_admin(opts: GlobalOptions, *, command_name: str) -> None:
    """Reject ``--use-admin`` on commands that do not support admin-actor delegation."""
    if opts.use_admin is None or not opts.use_admin.strip():
        return
    if command_name == "backup":
        raise ConfigError(
            "--use-admin is only supported for 'gyb restore-group'. "
            "Google does not provide an API to back up Google Groups; "
            "export the group via Google Takeout or Google Vault instead."
        )
    raise ConfigError(
        f"--use-admin is only supported for 'gyb restore-group' (and 'gyb auth revoke'), "
        f"not '{command_name}'."
    )


def create_action_http(opts: GlobalOptions, *, max_streams: int = 16) -> GybHttp:
    """Construct a configured ``GybHttp`` instance from ``GlobalOptions``."""
    pool_maxsize = 1 if not opts.enable_http2 else max(16, min(max_streams, 64))
    return create_http(
        tls_min_version=opts.tls_min_version,
        tls_max_version=opts.tls_max_version,
        ca_file=opts.ca_file,
        enable_http2=opts.enable_http2,
        pool_maxsize=pool_maxsize,
    )


def is_readonly_scope_enabled(opts: GlobalOptions) -> bool:
    """Return True when ``--readonly-scope`` or ``[auth].adc_readonly`` is enabled."""
    if opts.readonly_scope:
        return True
    try:
        return load_project_config(opts.config_dir).adc_readonly
    except ConfigError:
        return False


def _should_use_adc(opts: GlobalOptions, actor_email: str) -> bool:
    if opts.auth_mode == AuthMode.ADC:
        return True
    if opts.auth_mode == AuthMode.OAUTH:
        return False
    # AuthMode.AUTO: prefer ADC when explicitly hinted, else 3LO when token/secrets exist.
    if opts.service_account_email:
        return True
    has_oauth_token = (
        token_file_path(opts.config_dir, actor_email).is_file()
        or legacy_cfg_path(opts.config_dir, actor_email) is not None
    )
    if has_oauth_token or (opts.config_dir / CLIENT_SECRETS_FILENAME).is_file():
        return False
    if os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip():
        return True
    try:
        return bool(load_project_config(opts.config_dir).service_account_email)
    except ConfigError:
        return False


def _format_rw_scope_conflict_message(client_id: str | None) -> str:
    id_note = f" (Client ID {client_id})" if client_id else ""
    return (
        f"GYB cannot run in read-only mode because this service account{id_note} has the "
        f"full read/write Gmail scope ({SCOPE_GMAIL_FULL}) authorized in Domain-Wide Delegation.\n"
        "Choose one of the following:\n"
        "  1. Remove --readonly-scope (and [auth].adc_readonly = true from config.toml if set) "
        "to continue using this full-access service account, or use a separate dedicated "
        "read-only service account.\n"
        f"  2. Remove {SCOPE_GMAIL_FULL} from this service account in Google Workspace Admin "
        "Console (WARNING: this will break any existing restore/purge jobs sharing this "
        "service account):\n"
        f"       {_ADMIN_DWD_URL}"
    )


def resolve_credentials(
    opts: GlobalOptions,
    scopes: Sequence[str],
    *,
    target_email: str,
    actor_email: str | None = None,
    http: GybHttp | None = None,
    interactive: bool = True,
) -> Any:
    """Resolve Google credentials (ADC DwD or 3LO PKCE OAuth) for an action."""
    http_obj = http if http is not None else create_action_http(opts)
    effective_actor = actor_email or target_email
    readonly_mode = is_readonly_scope_enabled(opts)

    if _should_use_adc(opts, effective_actor):
        req_scopes = canonicalize_adc_scopes(scopes, readonly=readonly_mode)
        if readonly_mode:
            creds: Any = None
            ro_error: TokenRefreshError | None = None
            try:
                creds = get_adc_credentials(
                    effective_actor,
                    req_scopes,
                    config_dir=opts.config_dir,
                    service_account_email=opts.service_account_email,
                    http=http_obj,
                )
            except TokenRefreshError as exc:
                ro_error = exc

            if SCOPE_GMAIL_READONLY in req_scopes:
                rw_creds: Any = None
                try:
                    rw_creds = get_adc_credentials(
                        effective_actor,
                        (SCOPE_GMAIL_FULL,),
                        config_dir=opts.config_dir,
                        service_account_email=opts.service_account_email,
                        http=http_obj,
                    )
                except TokenRefreshError:
                    rw_creds = None
                if rw_creds is not None:
                    client_id = None
                    try:
                        client_id = load_project_config(opts.config_dir).service_account_client_id
                    except ConfigError:
                        client_id = None
                    raise AuthError(_format_rw_scope_conflict_message(client_id)) from ro_error

            if ro_error is not None:
                raise ro_error
            return creds

        try:
            return get_adc_credentials(
                effective_actor,
                req_scopes,
                config_dir=opts.config_dir,
                service_account_email=opts.service_account_email,
                http=http_obj,
            )
        except TokenRefreshError:
            normalized_input = tuple(normalize_scope(s) for s in scopes if s.strip())
            if (
                normalized_input
                and all(s == SCOPE_GMAIL_READONLY for s in normalized_input)
                and SCOPE_GMAIL_FULL in req_scopes
            ):
                try:
                    return get_adc_credentials(
                        effective_actor,
                        (SCOPE_GMAIL_READONLY,),
                        config_dir=opts.config_dir,
                        service_account_email=opts.service_account_email,
                        http=http_obj,
                    )
                except TokenRefreshError:
                    pass
            raise

    return get_oauth_credentials(
        effective_actor,
        scopes,
        config_dir=opts.config_dir,
        http=http_obj,
        headless=opts.headless,
        interactive=interactive,
    )


def build_gmail_client(
    opts: GlobalOptions,
    *,
    command_name: str,
    target_email: str,
    limiter: AdaptiveRateLimiter | None = None,
    max_streams: int = 16,
) -> GmailClient:
    """Resolve least-privilege Gmail credentials and construct a ``GmailClient``."""
    reject_use_admin(opts, command_name=command_name)
    if (
        is_readonly_scope_enabled(opts)
        and command_name.strip().lower() not in READONLY_GMAIL_COMMANDS
    ):
        raise ConfigError(
            f"Command '{command_name}' requires write access and cannot run with "
            "--readonly-scope / [auth].adc_readonly."
        )
    http = create_action_http(opts, max_streams=max_streams)
    scopes = scopes_for_command(command_name)
    creds = resolve_credentials(opts, scopes, target_email=target_email, http=http)
    return GmailClient.from_credentials(
        creds,
        http=http,
        limiter=limiter,
        config_dir=opts.config_dir,
        debug=opts.debug,
        enable_http2=opts.enable_http2,
        quota_per_minute=resolve_explicit_gmail_quota_per_minute(opts),
    )


def build_drive_quota_client(
    opts: GlobalOptions,
    *,
    target_email: str,
    limiter: AdaptiveRateLimiter | None = None,
) -> DriveQuotaClient:
    """Resolve ``drive.appdata`` credentials and construct a ``DriveQuotaClient``."""
    reject_use_admin(opts, command_name="quota")
    http = create_action_http(opts)
    scopes = scopes_for_command("quota")
    creds = resolve_credentials(opts, scopes, target_email=target_email, http=http)
    return DriveQuotaClient.from_credentials(
        creds,
        http=http,
        limiter=limiter,
        config_dir=opts.config_dir,
        debug=opts.debug,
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
