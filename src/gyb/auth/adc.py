"""Keyless ADC + IAM signJwt Domain-Wide Delegation and legacy oauth2service.json advisor."""

from __future__ import annotations

import json
import os
from collections.abc import Sequence
from pathlib import Path
from typing import Any, cast

import google.auth
import google.auth.credentials
import google.auth.exceptions
import google.auth.iam
import google_auth_httplib2
from google.oauth2 import service_account

from gyb.api.transport import GybHttp, create_http, is_mtls_enabled
from gyb.auth.scopes import SCOPE_CLOUD_PLATFORM, SCOPE_IAM
from gyb.auth.store import DEFAULT_OAUTH_TOKEN_URI, MTLS_OAUTH_TOKEN_URI
from gyb.config.paths import get_executable_dir
from gyb.config.settings import load_project_config
from gyb.exceptions import (
    AuthError,
    LegacyServiceAccountFileError,
    TokenRefreshError,
    TransportError,
)

LEGACY_SA_FILENAME = "oauth2service.json"
ADC_IAM_SCOPES: tuple[str, ...] = (SCOPE_CLOUD_PLATFORM, SCOPE_IAM)


def detect_legacy_service_account_file(
    config_dir: Path,
    *,
    cwd: Path | None = None,
    exe_dir: Path | None = None,
) -> tuple[Path, str | None] | None:
    """Search for a legacy GYB 1.9x ``oauth2service.json`` file and extract ``client_email``."""
    search_dirs: list[Path] = [config_dir]
    effective_cwd = cwd if cwd is not None else Path.cwd()
    if effective_cwd not in search_dirs:
        search_dirs.append(effective_cwd)
    effective_exe = exe_dir if exe_dir is not None else get_executable_dir()
    if effective_exe is not None and effective_exe not in search_dirs:
        search_dirs.append(effective_exe)

    for directory in search_dirs:
        candidate = directory / LEGACY_SA_FILENAME
        if not candidate.is_file():
            continue
        client_email: str | None = None
        try:
            raw = json.loads(candidate.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                val = cast(dict[str, Any], raw).get("client_email")
                if isinstance(val, str) and val.strip():
                    client_email = val.strip()
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            client_email = None
        return (candidate.resolve(), client_email)

    return None


def format_legacy_migration_message(
    legacy_path: Path,
    client_email: str | None,
    *,
    is_windows: bool | None = None,
) -> str:
    """Build copy-pasteable OS-aware migration instructions away from ``oauth2service.json``."""
    windows = (os.name == "nt") if is_windows is None else is_windows
    sa_placeholder = (
        client_email if client_email else "<service-account@project.iam.gserviceaccount.com>"
    )
    abs_path = str(legacy_path)

    if windows:
        env_cmd = f'$env:GOOGLE_APPLICATION_CREDENTIALS="{abs_path}"'
    else:
        env_cmd = f'export GOOGLE_APPLICATION_CREDENTIALS="{abs_path}"'

    impersonate_cmd = (
        f"gcloud auth application-default login --impersonate-service-account={sa_placeholder}"
    )
    return (
        f"GYB 2.0 no longer loads '{LEGACY_SA_FILENAME}' automatically (found at {abs_path}).\n"
        "Migrate to Google Application Default Credentials (ADC) using one of these options:\n\n"
        "  1. Keyless ADC impersonation (recommended — no static JSON key needed):\n"
        f"     {impersonate_cmd}\n\n"
        "  2. Direct ADC file migration (temporary compatibility with your existing key file):\n"
        f"     {env_cmd}\n"
    )


def refresh_adc_credentials(credentials: Any, auth_request: Any) -> None:
    """Refresh ADC credentials, wrapping google-auth errors into GYB exceptions."""
    try:
        credentials.refresh(auth_request)
    except google.auth.exceptions.RefreshError as exc:
        raise TokenRefreshError(f"Failed to refresh ADC credentials: {exc}") from exc
    except google.auth.exceptions.TransportError as exc:
        raise TransportError(f"Network error while refreshing ADC credentials: {exc}") from exc


def resolve_service_account_email(
    source_creds: Any,
    *,
    explicit_sa_email: str | None,
    config_dir: Path,
    auth_request: Any,
    allow_refresh: bool = True,
) -> str | None:
    """Resolve the service account email from CLI override, ADC credentials, or ``config.toml``."""
    if explicit_sa_email and explicit_sa_email.strip():
        return explicit_sa_email.strip()

    raw_sa = getattr(source_creds, "service_account_email", None)
    if isinstance(raw_sa, str):
        stripped = raw_sa.strip()
        if stripped and stripped.lower() != "default":
            return stripped
        if stripped.lower() == "default" and allow_refresh:
            # GCE / Cloud Run metadata credentials populate the actual email upon refresh.
            refresh_adc_credentials(source_creds, auth_request)
            refreshed_sa = getattr(source_creds, "service_account_email", None)
            if (
                isinstance(refreshed_sa, str)
                and refreshed_sa.strip()
                and refreshed_sa.strip().lower() != "default"
            ):
                return refreshed_sa.strip()

    project_cfg = load_project_config(config_dir)
    if project_cfg.service_account_email:
        return project_cfg.service_account_email

    return None


def create_delegated_credentials(
    source_creds: Any,
    *,
    sa_email: str | None,
    target_email: str,
    scopes: Sequence[str],
    auth_request: Any,
) -> service_account.Credentials:
    """Create and refresh Domain-Wide Delegation credentials from ADC ``source_creds``."""
    scope_list = list(scopes)
    # Case A: Native service account JSON (e.g. GOOGLE_APPLICATION_CREDENTIALS)
    if isinstance(source_creds, service_account.Credentials):
        sa_any: Any = source_creds
        delegated = cast(
            service_account.Credentials,
            sa_any.with_scopes(scope_list).with_subject(target_email),
        )
        refresh_adc_credentials(delegated, auth_request)
        return delegated

    # Case B: Keyless WIF (external_account), GCE/Cloud Run metadata, Impersonated, or User ADC
    if not sa_email:
        raise AuthError(
            "Application Default Credentials do not include a service account email. "
            "Specify --service-account-email <sa@project.iam.gserviceaccount.com> "
            "or set GYB_SERVICE_ACCOUNT_EMAIL (or configure [project].service_account_email "
            "in config.toml)."
        )

    if not getattr(source_creds, "valid", False) or not getattr(source_creds, "token", None):
        refresh_adc_credentials(source_creds, auth_request)

    signer_cls: Any = google.auth.iam.Signer
    iam_signer = signer_cls(
        request=auth_request,
        credentials=source_creds,
        service_account_email=sa_email,
    )
    token_uri = MTLS_OAUTH_TOKEN_URI if is_mtls_enabled() else DEFAULT_OAUTH_TOKEN_URI
    sa_cls: Any = service_account.Credentials
    delegated = cast(
        service_account.Credentials,
        sa_cls(
            signer=iam_signer,
            service_account_email=sa_email,
            token_uri=token_uri,
            scopes=scope_list,
            subject=target_email,
        ),
    )
    refresh_adc_credentials(delegated, auth_request)
    return delegated


def load_adc_source_credentials(
    scopes: Sequence[str],
    *,
    auth_request: Any,
) -> Any:
    """Load ADC source credentials routing WIF/file requests through ``auth_request``.

    When ``GOOGLE_APPLICATION_CREDENTIALS`` points to a file (such as a GitHub
    Actions OIDC Workload Identity Federation ``external_account`` config),
    ``google.auth.default()`` internally drops ``request`` and attempts to import
    ``google.auth.transport.requests`` unless ``load_credentials_from_file(...,
    request=auth_request)`` is invoked directly.
    """
    auth_mod: Any = google.auth
    creds_mod: Any = google.auth.credentials
    gac_raw = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
    if gac_raw:
        gac_path = Path(gac_raw).expanduser()
        if not gac_path.is_file():
            err_cls: Any = google.auth.exceptions.DefaultCredentialsError
            raise err_cls(f"File {gac_path} was not found.")
        try:
            raw_info = json.loads(gac_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            err_cls = google.auth.exceptions.DefaultCredentialsError
            raise err_cls(f"Failed to parse {gac_path}: {exc}") from exc
        if not isinstance(raw_info, dict):
            err_cls = google.auth.exceptions.DefaultCredentialsError
            raise err_cls(f"Invalid JSON object in {gac_path}.")

        info = cast(dict[str, Any], raw_info)
        cred_type = info.get("type")
        if cred_type == "service_account":
            sa_cls: Any = service_account.Credentials
            return sa_cls.from_service_account_info(info, scopes=list(scopes))
        if cred_type == "external_account":
            from google.auth import _default as google_auth_default

            default_mod: Any = google_auth_default
            ext_creds, _proj = cast(
                tuple[Any, str | None],
                default_mod._get_external_account_credentials(
                    info,
                    str(gac_path),
                    scopes=None,
                    request=auth_request,
                ),
            )
            return creds_mod.with_scopes_if_required(ext_creds, list(scopes))

        default_from_info: Any = getattr(google.auth, "_default", None)
        if default_from_info is not None:
            loaded_creds, _proj = cast(
                tuple[Any, str | None],
                default_from_info._load_credentials_from_info(
                    str(gac_path),
                    info,
                    list(scopes),
                    None,
                    None,
                    auth_request,
                ),
            )
            return loaded_creds

    source_creds, _project_id = cast(
        tuple[Any, str | None],
        auth_mod.default(
            scopes=list(scopes),
            request=auth_request,
        ),
    )
    return source_creds


def get_adc_credentials(
    target_email: str,
    scopes: Sequence[str],
    *,
    config_dir: Path,
    service_account_email: str | None = None,
    http: GybHttp | None = None,
    cwd: Path | None = None,
    exe_dir: Path | None = None,
) -> service_account.Credentials:
    """Resolve Domain-Wide Delegation credentials via ADC (native SA or keyless IAM signJwt)."""
    http_obj = http if http is not None else create_http()
    auth_request = google_auth_httplib2.Request(http_obj)

    try:
        source_creds = load_adc_source_credentials(
            ADC_IAM_SCOPES,
            auth_request=auth_request,
        )
    except google.auth.exceptions.DefaultCredentialsError as exc:
        legacy = detect_legacy_service_account_file(config_dir, cwd=cwd, exe_dir=exe_dir)
        if legacy is not None:
            legacy_path, client_email = legacy
            raise LegacyServiceAccountFileError(
                format_legacy_migration_message(legacy_path, client_email)
            ) from exc
        raise AuthError(
            "No Application Default Credentials (ADC) found. Configure ADC via "
            "'gcloud auth application-default login --impersonate-service-account=<sa@...>', "
            "Workload Identity Federation, GOOGLE_APPLICATION_CREDENTIALS, or 'gyb project create'."
        ) from exc

    sa_email = (
        None
        if isinstance(source_creds, service_account.Credentials)
        else resolve_service_account_email(
            source_creds,
            explicit_sa_email=service_account_email,
            config_dir=config_dir,
            auth_request=auth_request,
        )
    )
    if not isinstance(source_creds, service_account.Credentials) and sa_email is None:
        legacy = detect_legacy_service_account_file(config_dir, cwd=cwd, exe_dir=exe_dir)
        if legacy is not None:
            legacy_path, client_email = legacy
            raise LegacyServiceAccountFileError(
                format_legacy_migration_message(legacy_path, client_email)
            )
    return create_delegated_credentials(
        source_creds,
        sa_email=sa_email,
        target_email=target_email,
        scopes=scopes,
        auth_request=auth_request,
    )


__all__ = [
    "ADC_IAM_SCOPES",
    "LEGACY_SA_FILENAME",
    "create_delegated_credentials",
    "detect_legacy_service_account_file",
    "format_legacy_migration_message",
    "get_adc_credentials",
    "load_adc_source_credentials",
    "refresh_adc_credentials",
    "resolve_service_account_email",
]
