"""Keyless Application Default Credentials (ADC) + IAM signJwt Domain-Wide Delegation."""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, cast

import google.auth
import google.auth.credentials
import google.auth.exceptions
import google.auth.iam
import google.auth.impersonated_credentials
from google.oauth2 import service_account

from gyb.api.transport import GybAuthRequest, GybHttp, create_http, is_mtls_enabled
from gyb.auth.scopes import SCOPE_CLOUD_PLATFORM, SCOPE_IAM
from gyb.auth.store import DEFAULT_OAUTH_TOKEN_URI, MTLS_OAUTH_TOKEN_URI
from gyb.config.settings import load_project_config
from gyb.exceptions import (
    AuthError,
    TokenRefreshError,
    TransportError,
)

ADC_IAM_SCOPES: tuple[str, ...] = (SCOPE_CLOUD_PLATFORM, SCOPE_IAM)


def refresh_adc_credentials(
    credentials: Any,
    auth_request: Any,
    *,
    sa_email: str | None = None,
    max_retries: int = 4,
    sleeper: Callable[[float], None] = time.sleep,
) -> None:
    """Refresh ADC credentials with bounded retry on transient network/token errors."""
    for attempt in range(max_retries + 1):
        try:
            credentials.refresh(auth_request)
            return
        except google.auth.exceptions.RefreshError as exc:
            if bool(getattr(exc, "retryable", False)) and attempt < max_retries:
                sleeper(min(8.0, 0.5 * (2**attempt)))
                continue
            raise TokenRefreshError(f"Failed to refresh ADC credentials: {exc}") from exc
        except google.auth.exceptions.TransportError as exc:
            msg = str(exc)
            if "iam.serviceAccounts.signBlob" in msg or "IAM_PERMISSION_DENIED" in msg:
                sa_hint = sa_email or "<service-account-email>"
                raise AuthError(
                    f"IAM permission 'iam.serviceAccounts.signBlob' was denied when signing "
                    f"Domain-Wide Delegation JWTs for {sa_hint}. Grant the "
                    "'roles/iam.serviceAccountTokenCreator' role on that service account to your "
                    "active ADC principal (or run:\n"
                    f"  gcloud iam service-accounts add-iam-policy-binding {sa_hint} "
                    "--member=<user:you@domain.com|serviceAccount:...> "
                    "--role=roles/iam.serviceAccountTokenCreator)."
                ) from exc
            if attempt < max_retries:
                sleeper(min(8.0, 0.5 * (2**attempt)))
                continue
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

    # When ADC comes from `gcloud auth application-default login --impersonate-service-account=SA`,
    # `source_creds` is an `impersonated_credentials.Credentials` already impersonating `SA`.
    # Calling IAM `:signBlob` with the impersonated SA token requires SA self-impersonation,
    # whereas the underlying `_source_credentials` (the admin user) already holds
    # `roles/iam.serviceAccountTokenCreator` on `SA`. Use `_source_credentials` directly for
    # `:signBlob` when there are no intermediate delegates and target matches `sa_email`.
    signer_creds: Any = source_creds
    source_any: Any = source_creds
    inner_creds: Any = getattr(source_any, "_source_credentials", None)
    if (
        isinstance(source_creds, google.auth.impersonated_credentials.Credentials)
        and not getattr(source_any, "_delegates", None)
        and inner_creds is not None
        and getattr(source_any, "_target_principal", None) == sa_email
    ):
        signer_creds = inner_creds

    if not getattr(signer_creds, "valid", False) or not getattr(signer_creds, "token", None):
        refresh_adc_credentials(signer_creds, auth_request, sa_email=sa_email)

    signer_cls: Any = google.auth.iam.Signer
    iam_signer = signer_cls(
        request=auth_request,
        credentials=signer_creds,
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
    refresh_adc_credentials(delegated, auth_request, sa_email=sa_email)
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
) -> service_account.Credentials:
    """Resolve Domain-Wide Delegation credentials via ADC (native SA or keyless IAM signJwt)."""
    http_obj = http if http is not None else create_http()
    auth_request = GybAuthRequest(http_obj)

    try:
        source_creds = load_adc_source_credentials(
            ADC_IAM_SCOPES,
            auth_request=auth_request,
        )
    except google.auth.exceptions.DefaultCredentialsError as exc:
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
    return create_delegated_credentials(
        source_creds,
        sa_email=sa_email,
        target_email=target_email,
        scopes=scopes,
        auth_request=auth_request,
    )


__all__ = [
    "ADC_IAM_SCOPES",
    "create_delegated_credentials",
    "get_adc_credentials",
    "load_adc_source_credentials",
    "refresh_adc_credentials",
    "resolve_service_account_email",
]
