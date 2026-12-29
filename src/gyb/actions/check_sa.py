"""Authentication actions: ``login``, ``revoke``, ``check-service-account``, and ``status``."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import click
import google.auth.exceptions
import google_auth_httplib2
from google.oauth2 import service_account
from google.oauth2.credentials import Credentials

from gyb.actions import create_action_http, is_readonly_scope_enabled, require_email
from gyb.api.rate_limit import AdaptiveRateLimiter, execute_with_retry
from gyb.api.transport import GybHttp, build_google_service
from gyb.auth.adc import (
    ADC_IAM_SCOPES,
    create_delegated_credentials,
    detect_legacy_service_account_file,
    format_legacy_migration_message,
    load_adc_source_credentials,
    resolve_service_account_email,
)
from gyb.auth.oauth import (
    CLIENT_SECRETS_FILENAME,
    get_oauth_credentials,
    load_client_secrets,
    revoke_oauth_token,
    run_pkce_oauth_flow,
)
from gyb.auth.scopes import (
    DWD_CHECK_SCOPES,
    DWD_READONLY_CHECK_SCOPES,
    SCOPE_EMAIL,
    SCOPE_GMAIL_FULL,
    normalize_scope,
    scopes_for_preset,
)
from gyb.auth.store import (
    legacy_cfg_path,
    load_token,
    token_file_path,
)
from gyb.config.constants import AuthMode
from gyb.config.settings import GlobalOptions, load_project_config
from gyb.exceptions import (
    ApiError,
    AuthError,
    DelegationCheckFailedError,
    LegacyServiceAccountFileError,
    TokenRefreshError,
)

ADMIN_DWD_BASE_URL = "https://admin.google.com/ac/owl/domainwidedelegation"


@dataclass(slots=True, frozen=True)
class AuthLoginOptions:
    """Options controlling ``gyb auth login``."""

    headless: bool = False
    scopes_preset: str = "modify"
    include_groups: bool = False
    include_quota: bool = True
    force: bool = False


@dataclass(slots=True, frozen=True)
class AuthLoginReport:
    """Result summary of ``gyb auth login``."""

    email: str
    token_path: Path
    granted_scopes: tuple[str, ...]
    reauthenticated: bool


@dataclass(slots=True, frozen=True)
class AuthRevokeReport:
    """Result summary of ``gyb auth revoke`` / ``gyb revoke``."""

    email: str
    revoked: bool


@dataclass(slots=True, frozen=True)
class ScopeCheckResult:
    """Per-scope Domain-Wide Delegation verification outcome."""

    scope: str
    passed: bool
    detail: str | None = None


@dataclass(slots=True, frozen=True)
class CheckServiceAccountReport:
    """Aggregate result of ``gyb auth check-service-account``."""

    email: str
    service_account_email: str | None
    client_id: str
    results: tuple[ScopeCheckResult, ...]
    all_passed: bool


@dataclass(slots=True, frozen=True)
class AuthStatusReport:
    """Diagnostic report produced by ``gyb auth status``."""

    config_dir: Path
    client_secrets_present: bool
    client_secrets_project_id: str | None
    email: str | None
    token_path: Path | None
    token_present: bool
    token_valid: bool | None
    token_has_refresh: bool | None
    token_scopes: tuple[str, ...]
    adc_type: str
    service_account_email: str | None
    project_id: str | None
    service_account_client_id: str | None
    legacy_cfg_files: tuple[Path, ...]
    legacy_sa_path: Path | None
    legacy_sa_email: str | None


def build_dwd_admin_url(
    client_id: str,
    scopes: tuple[str, ...],
    *,
    overwrite: bool = False,
) -> str:
    """Build the pre-populated Google Workspace Admin Console DwD authorization URL.

    Defaults to ``overwrite=False`` so clicking the link never silently wipes
    existing Domain-Wide Delegation scopes on an already-configured Client ID.
    """
    joined_scopes = ",".join(scopes)
    url = f"{ADMIN_DWD_BASE_URL}?clientScopeToAdd={joined_scopes}&clientIdToAdd={client_id}"
    if overwrite:
        url += "&overwriteClientId=true"
    return url


def run_auth_login(
    opts: GlobalOptions,
    login_opts: AuthLoginOptions | None = None,
    *,
    http: GybHttp | None = None,
    browser_opener: Callable[[str], bool] | None = None,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = click.echo,
) -> AuthLoginReport:
    """Run S256 PKCE 3LO OAuth login and save ``<config_dir>/tokens/<email>.json``."""
    effective_opts = login_opts if login_opts is not None else AuthLoginOptions()
    email = require_email(opts, command_name="auth login")
    http_obj = http if http is not None else create_action_http(opts)

    required_scopes = scopes_for_preset(
        effective_opts.scopes_preset,
        include_groups=effective_opts.include_groups,
        include_quota=effective_opts.include_quota,
        include_email=True,
    )

    flow_kwargs: dict[str, Any] = {
        "config_dir": opts.config_dir,
        "http": http_obj,
        "headless": effective_opts.headless or opts.headless,
        "input_fn": input_fn,
        "output_fn": output_fn,
    }
    if browser_opener is not None:
        flow_kwargs["browser_opener"] = browser_opener

    existed_before = token_file_path(opts.config_dir, email).is_file()
    if effective_opts.force:
        creds = run_pkce_oauth_flow(email, required_scopes, **flow_kwargs)
        reauthenticated = True
    else:
        creds = get_oauth_credentials(
            email,
            required_scopes,
            interactive=True,
            **flow_kwargs,
        )
        reauthenticated = not existed_before

    creds_any: Any = creds
    raw_scopes = creds_any.scopes
    if isinstance(raw_scopes, (list, tuple)):
        granted = tuple(str(s) for s in cast(list[object] | tuple[object, ...], raw_scopes))
    else:
        granted = required_scopes

    tok_path = token_file_path(opts.config_dir, email)
    if not opts.quiet:
        output_fn(f"Authenticated {email}")
        output_fn(f"Token saved to: {tok_path}")
        output_fn("Granted scopes:")
        for scope in granted:
            output_fn(f"  - {scope}")

    return AuthLoginReport(
        email=email,
        token_path=tok_path,
        granted_scopes=granted,
        reauthenticated=reauthenticated,
    )


def run_auth_revoke(
    opts: GlobalOptions,
    *,
    http: GybHttp | None = None,
    output_fn: Callable[[str], None] = click.echo,
) -> AuthRevokeReport:
    """Revoke stored 3LO OAuth token and remove local token & legacy ``.cfg`` files."""
    if opts.auth_mode == AuthMode.ADC:
        raise AuthError(
            "Cannot revoke credentials when using --service-account / --auth-mode adc. "
            "Service account and ADC tokens are short-lived and are not revoked via 3LO revoke.",
            exit_code=5,
        )

    actor_email = (
        opts.use_admin.strip()
        if opts.use_admin and opts.use_admin.strip()
        else require_email(opts, command_name="auth revoke")
    )
    http_obj = http if http is not None else create_action_http(opts)
    revoked = revoke_oauth_token(actor_email, opts.config_dir, http=http_obj)

    if not opts.quiet:
        if revoked:
            output_fn(f"Revoked OAuth token for {actor_email} and removed local token file(s).")
        else:
            output_fn(f"No stored OAuth token found for {actor_email}.")

    return AuthRevokeReport(email=actor_email, revoked=revoked)


def _read_gac_client_id() -> str | None:
    gac_path_raw = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
    if not gac_path_raw:
        return None
    gac_path = Path(gac_path_raw).expanduser()
    if not gac_path.is_file():
        return None
    try:
        raw = json.loads(gac_path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            cid = cast(dict[str, Any], raw).get("client_id")
            if isinstance(cid, str) and cid.strip():
                return cid.strip()
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return None


def _resolve_sa_client_id(
    source_creds: Any,
    *,
    sa_email: str | None,
    config_dir: Path,
    http: GybHttp,
    iam_service: Any | None = None,
) -> str:
    """Resolve numeric service account ``client_id`` (``uniqueId``) with layered fallbacks."""
    # 1. Direct attribute on native service_account.Credentials or GOOGLE_APPLICATION_CREDENTIALS
    for attr in ("_ServiceAccount__client_id", "client_id"):
        val = getattr(source_creds, attr, None)
        if isinstance(val, str) and val.strip():
            return val.strip()

    if isinstance(source_creds, service_account.Credentials):
        gac_cid = _read_gac_client_id()
        if gac_cid is not None:
            return gac_cid

    # 2. IAM v1 projects/-/serviceAccounts/{sa_email} -> uniqueId
    if sa_email:
        try:
            iam_svc = iam_service
            if iam_svc is None:
                auth_http = google_auth_httplib2.AuthorizedHttp(source_creds, http=http)
                iam_svc = build_google_service(
                    "iam",
                    "v1",
                    http=auth_http,
                    config_dir=config_dir,
                )
            resource = f"projects/-/serviceAccounts/{sa_email}"
            resp = cast(
                dict[str, Any],
                iam_svc.projects().serviceAccounts().get(name=resource).execute(),
            )
            unique_id = resp.get("uniqueId")
            if isinstance(unique_id, str) and unique_id.strip():
                return unique_id.strip()
        except Exception:
            pass

    # 3. Persisted config.toml service_account_client_id
    project_cfg = load_project_config(config_dir)
    if project_cfg.service_account_client_id:
        return project_cfg.service_account_client_id

    # 4. Fallback to service account email
    if sa_email:
        return sa_email
    return "unknown-service-account"


def _probe_dwd_scope(
    source_creds: Any,
    *,
    sa_email: str | None,
    target_email: str,
    scope: str,
    auth_request: Any,
    oa2: Any,
    rate_limiter: AdaptiveRateLimiter,
) -> tuple[bool, str | None]:
    """Verify whether a single DwD scope can be minted and confirmed via tokeninfo."""
    req_scopes = [scope] if scope == SCOPE_EMAIL else [scope, SCOPE_EMAIL]
    try:
        delegated = create_delegated_credentials(
            source_creds,
            sa_email=sa_email,
            target_email=target_email,
            scopes=req_scopes,
            auth_request=auth_request,
        )
        delegated_any: Any = delegated
        access_token = str(delegated_any.token or "")

        def _call_tokeninfo(tok: str = access_token) -> dict[str, Any]:
            return cast(dict[str, Any], oa2.tokeninfo(access_token=tok).execute())

        token_info = execute_with_retry(
            _call_tokeninfo,
            limiter=rate_limiter,
            max_retries=3,
        )
        raw_scope_str = str(token_info.get("scope", ""))
        granted_scopes = {normalize_scope(s) for s in raw_scope_str.split() if s.strip()}
        token_email = str(token_info.get("email", "")).strip().lower()
        if normalize_scope(scope) in granted_scopes and token_email == target_email.lower():
            return True, None
        return (
            False,
            f"tokeninfo mismatch (email={token_email!r}, scopes={sorted(granted_scopes)})",
        )
    except (TokenRefreshError, google.auth.exceptions.RefreshError, ApiError) as exc:
        return False, str(exc)


def run_check_service_account(
    opts: GlobalOptions,
    *,
    readonly: bool = False,
    http: GybHttp | None = None,
    oauth2_service: Any | None = None,
    iam_service: Any | None = None,
    limiter: AdaptiveRateLimiter | None = None,
    cwd: Path | None = None,
    exe_dir: Path | None = None,
    output_fn: Callable[[str], None] = click.echo,
) -> CheckServiceAccountReport:
    """Verify Workspace Domain-Wide Delegation for ``--email`` across required scopes."""
    target_email = require_email(opts, command_name="check-service-account")
    http_obj = http if http is not None else create_action_http(opts)
    auth_request = google_auth_httplib2.Request(http_obj)
    rate_limiter = limiter if limiter is not None else AdaptiveRateLimiter()

    use_readonly = readonly or is_readonly_scope_enabled(opts)
    scope_map = DWD_READONLY_CHECK_SCOPES if use_readonly else DWD_CHECK_SCOPES
    all_scopes = tuple(sorted(set(scope_map.values())))

    try:
        source_creds = load_adc_source_credentials(
            ADC_IAM_SCOPES,
            auth_request=auth_request,
        )
    except google.auth.exceptions.DefaultCredentialsError as exc:
        legacy = detect_legacy_service_account_file(opts.config_dir, cwd=cwd, exe_dir=exe_dir)
        if legacy is not None:
            legacy_path, client_email = legacy
            raise LegacyServiceAccountFileError(
                format_legacy_migration_message(legacy_path, client_email)
            ) from exc
        project_cfg = load_project_config(opts.config_dir)
        sa_hint = opts.service_account_email or project_cfg.service_account_email or "<sa@...>"
        msg_lines = [
            "No Application Default Credentials (ADC) found. Configure ADC via:",
            f"  gcloud auth application-default login --impersonate-service-account={sa_hint}",
            "(or Workload Identity Federation, GOOGLE_APPLICATION_CREDENTIALS, or "
            "'gyb project create').",
        ]
        if project_cfg.service_account_client_id:
            dwd_url = build_dwd_admin_url(project_cfg.service_account_client_id, all_scopes)
            msg_lines.extend(
                [
                    "",
                    "You can also authorize Domain-Wide Delegation in Google Workspace Admin now:",
                    f"  {dwd_url}",
                ]
            )
        raise AuthError("\n".join(msg_lines)) from exc

    sa_email = resolve_service_account_email(
        source_creds,
        explicit_sa_email=opts.service_account_email,
        config_dir=opts.config_dir,
        auth_request=auth_request,
    )
    if not isinstance(source_creds, service_account.Credentials) and sa_email is None:
        legacy = detect_legacy_service_account_file(opts.config_dir, cwd=cwd, exe_dir=exe_dir)
        if legacy is not None:
            legacy_path, client_email = legacy
            raise LegacyServiceAccountFileError(
                format_legacy_migration_message(legacy_path, client_email)
            )
        raise AuthError(
            "Application Default Credentials do not include a service account email. "
            "Specify --service-account-email <sa@project.iam.gserviceaccount.com> "
            "or set GYB_SERVICE_ACCOUNT_EMAIL (or configure [project].service_account_email "
            "in config.toml)."
        )

    client_id = _resolve_sa_client_id(
        source_creds,
        sa_email=sa_email,
        config_dir=opts.config_dir,
        http=http_obj,
        iam_service=iam_service,
    )

    oa2 = (
        oauth2_service
        if oauth2_service is not None
        else build_google_service("oauth2", "v2", http=http_obj, config_dir=opts.config_dir)
    )

    mode_note = " (read-only scopes)" if use_readonly else ""
    output_fn(f"Checking service account DwD for {target_email}{mode_note}...")

    results: list[ScopeCheckResult] = []
    all_passed = True

    for scope in all_scopes:
        passed, detail = _probe_dwd_scope(
            source_creds,
            sa_email=sa_email,
            target_email=target_email,
            scope=scope,
            auth_request=auth_request,
            oa2=oa2,
            rate_limiter=rate_limiter,
        )
        if not passed:
            all_passed = False

        results.append(ScopeCheckResult(scope=scope, passed=passed, detail=detail))
        status_label = "PASS" if passed else "FAIL"
        output_fn(f" Scope: {scope:<60} {status_label}")

    if use_readonly:
        rw_present, _rw_detail = _probe_dwd_scope(
            source_creds,
            sa_email=sa_email,
            target_email=target_email,
            scope=SCOPE_GMAIL_FULL,
            auth_request=auth_request,
            oa2=oa2,
            rate_limiter=rate_limiter,
        )
        if rw_present:
            output_fn(f" Scope: {SCOPE_GMAIL_FULL:<60} PRESENT (read/write)")
            ro_scope_lines = "\n".join(f"    {s}" for s in all_scopes)
            output_fn(
                f"\nWARNING: Service account {client_id} has the full read/write Gmail scope "
                f"({SCOPE_GMAIL_FULL}) authorized in Domain-Wide Delegation.\n"
                f"GYB cannot be read-only as long as {SCOPE_GMAIL_FULL} is set on this "
                "service account.\n\n"
                "Choose one of the following:\n"
                "  1. Keep using this full-access service account: remove --readonly / "
                "--readonly-scope (and remove [auth].adc_readonly = true from config.toml if "
                "set), or create a separate dedicated service account for read-only backups.\n"
                f"  2. Remove {SCOPE_GMAIL_FULL} from Client ID {client_id} in Google "
                "Workspace Admin Console (WARNING: this will break any existing restore/purge "
                "jobs sharing this service account):\n\n"
                f"       {ADMIN_DWD_BASE_URL}\n\n"
                f"     Find Client ID {client_id}, click 'Edit', remove {SCOPE_GMAIL_FULL}, "
                "and ensure only the read-only scopes are listed:\n"
                f"{ro_scope_lines}"
            )
            raise DelegationCheckFailedError(
                f"Read-only DwD check failed for {target_email}: service account {client_id} "
                f"still has full read/write scope ({SCOPE_GMAIL_FULL}) authorized."
            )

    if all_passed:
        if use_readonly:
            output_fn(
                f"\nAll read-only scopes passed (and {SCOPE_GMAIL_FULL} is not authorized)! "
                f"Service account {client_id} is authorized for read-only access."
            )
        else:
            output_fn(f"\nAll scopes passed! Service account {client_id} is fully authorized.")
        return CheckServiceAccountReport(
            email=target_email,
            service_account_email=sa_email,
            client_id=client_id,
            results=tuple(results),
            all_passed=True,
        )

    any_passed = any(r.passed for r in results)
    missing_scopes = tuple(r.scope for r in results if not r.passed)
    if any_passed:
        missing_lines = "\n".join(f"  {s}" for s in missing_scopes)
        output_fn(
            f"\nSome scopes failed, while other scopes on Client ID {client_id} already passed.\n"
            "To avoid overwriting existing Domain-Wide Delegation scopes, open Google Workspace "
            "Admin Console:\n\n"
            f"  {ADMIN_DWD_BASE_URL}\n\n"
            f"Find Client ID {client_id}, click 'Edit', and add the missing scope(s):\n"
            f"{missing_lines}\n\n"
            "Click 'Authorize', wait a few minutes for propagation, and re-run "
            "'gyb auth check-service-account'."
        )
    else:
        dwd_url = build_dwd_admin_url(client_id, all_scopes)
        output_fn(
            "\nSome scopes failed! To authorize Domain-Wide Delegation in Google Workspace "
            "Admin:\n\n"
            f"  {dwd_url}\n\n"
            "You will be redirected to the Google Workspace Admin Console with the Client ID and "
            "API scopes pre-populated. Click 'Authorize', wait a few minutes for propagation, and "
            "re-run 'gyb auth check-service-account'."
        )
    raise DelegationCheckFailedError(
        f"Domain-Wide Delegation check failed for {target_email} (service account {client_id})."
    )


def _classify_adc_credentials(source_creds: Any) -> str:
    if isinstance(source_creds, service_account.Credentials):
        return "service_account (GOOGLE_APPLICATION_CREDENTIALS)"
    if isinstance(source_creds, Credentials):
        return "user_adc (authorized_user)"

    mod_name = type(source_creds).__module__.lower()
    cls_name = type(source_creds).__name__.lower()
    if "external_account" in mod_name or "identitypool" in cls_name or "aws" in cls_name:
        return "external_account (WIF)"
    if "impersonated_credentials" in mod_name or "impersonated" in cls_name:
        return "impersonated_credentials"
    if "compute_engine" in mod_name:
        return "compute_engine"
    return f"{type(source_creds).__module__}.{type(source_creds).__name__}"


def run_auth_status(
    opts: GlobalOptions,
    *,
    cwd: Path | None = None,
    exe_dir: Path | None = None,
    output_fn: Callable[[str], None] = click.echo,
) -> AuthStatusReport:
    """Report resolved config dir, 3LO token state, active ADC type, and legacy file status."""
    config_dir = opts.config_dir
    project_cfg = load_project_config(config_dir)

    secrets_path = config_dir / CLIENT_SECRETS_FILENAME
    secrets_present = secrets_path.is_file()
    secrets_project_id: str | None = None
    if secrets_present:
        try:
            secrets_project_id = load_client_secrets(config_dir).project_id
        except Exception:
            secrets_project_id = None

    email = opts.email.strip() if opts.email and opts.email.strip() else None
    tok_path: Path | None = None
    tok_present = False
    tok_valid: bool | None = None
    tok_has_refresh: bool | None = None
    tok_scopes: tuple[str, ...] = ()

    if email is not None:
        tok_path = token_file_path(config_dir, email)
        stored = load_token(config_dir, email, auto_import_legacy=False)
        if stored is not None:
            tok_present = True
            stored_any: Any = stored
            tok_valid = bool(stored.valid and not stored.expired)
            tok_has_refresh = bool(stored_any.refresh_token)
            raw_scopes = stored_any.scopes
            if isinstance(raw_scopes, (list, tuple)):
                tok_scopes = tuple(
                    str(s) for s in cast(list[object] | tuple[object, ...], raw_scopes)
                )

    adc_type = "unconfigured"
    adc_sa_email: str | None = None
    status_http = create_action_http(opts)
    status_auth_req = google_auth_httplib2.Request(status_http)
    try:
        source_creds = load_adc_source_credentials(
            ADC_IAM_SCOPES,
            auth_request=status_auth_req,
        )
        adc_type = _classify_adc_credentials(source_creds)
        adc_sa_email = resolve_service_account_email(
            source_creds,
            explicit_sa_email=opts.service_account_email,
            config_dir=config_dir,
            auth_request=status_auth_req,
            allow_refresh=False,
        )
    except google.auth.exceptions.DefaultCredentialsError:
        adc_sa_email = opts.service_account_email or project_cfg.service_account_email

    resolved_sa_email = (
        opts.service_account_email or adc_sa_email or project_cfg.service_account_email
    )

    legacy_cfgs: list[Path] = []
    if config_dir.is_dir():
        legacy_cfgs = sorted(p for p in config_dir.glob("*.cfg") if p.is_file())
    if email is not None:
        specific_legacy = legacy_cfg_path(config_dir, email)
        if specific_legacy is not None and specific_legacy not in legacy_cfgs:
            legacy_cfgs.append(specific_legacy)

    legacy_sa = detect_legacy_service_account_file(config_dir, cwd=cwd, exe_dir=exe_dir)
    legacy_sa_path = legacy_sa[0] if legacy_sa is not None else None
    legacy_sa_email = legacy_sa[1] if legacy_sa is not None else None

    output_fn(f"Config Directory: {config_dir}")
    active_project_id = project_cfg.project_id or secrets_project_id
    if active_project_id:
        output_fn(f"Active GCP Project ID: {active_project_id}")
        if (
            project_cfg.project_id
            and secrets_project_id
            and project_cfg.project_id != secrets_project_id
        ):
            output_fn(
                f"  WARNING: config.toml project ({project_cfg.project_id}) differs from "
                f"client_secrets.json project ({secrets_project_id})."
            )
    secrets_state = "present" if secrets_present else "missing"
    if secrets_present and secrets_project_id:
        secrets_state = f"present (project: {secrets_project_id})"
    output_fn(f"OAuth client_secrets.json: {secrets_state}")

    if email is not None:
        if tok_present:
            validity = "valid" if tok_valid else "expired/refreshable"
            refresh_note = "yes" if tok_has_refresh else "no"
            source_note = (
                str(tok_path) if tok_path and tok_path.is_file() else "legacy .cfg (not imported)"
            )
            output_fn(
                f"3LO Token ({email}): present ({validity}, refresh_token={refresh_note}) "
                f"[{source_note}]"
            )
            if tok_scopes:
                output_fn(f"  Scopes: {', '.join(tok_scopes)}")
        else:
            output_fn(f"3LO Token ({email}): missing")

    output_fn(f"Active ADC Credential Type: {adc_type}")
    output_fn(f"Resolved Service Account Email: {resolved_sa_email or 'not configured'}")
    if project_cfg.project_id:
        output_fn(f"Configured Project ID: {project_cfg.project_id}")
    if project_cfg.service_account_client_id:
        output_fn(f"Configured Service Account Client ID: {project_cfg.service_account_client_id}")

    if legacy_cfgs:
        names = ", ".join(p.name for p in legacy_cfgs)
        output_fn(f"Legacy 1.9x .cfg token files detected: {names}")
    if legacy_sa_path is not None:
        output_fn("\nWARNING: Unmigrated legacy oauth2service.json detected!")
        output_fn(format_legacy_migration_message(legacy_sa_path, legacy_sa_email))

    return AuthStatusReport(
        config_dir=config_dir,
        client_secrets_present=secrets_present,
        client_secrets_project_id=secrets_project_id,
        email=email,
        token_path=tok_path,
        token_present=tok_present,
        token_valid=tok_valid,
        token_has_refresh=tok_has_refresh,
        token_scopes=tok_scopes,
        adc_type=adc_type,
        service_account_email=resolved_sa_email,
        project_id=project_cfg.project_id,
        service_account_client_id=project_cfg.service_account_client_id,
        legacy_cfg_files=tuple(legacy_cfgs),
        legacy_sa_path=legacy_sa_path,
        legacy_sa_email=legacy_sa_email,
    )


__all__ = [
    "ADMIN_DWD_BASE_URL",
    "AuthLoginOptions",
    "AuthLoginReport",
    "AuthRevokeReport",
    "AuthStatusReport",
    "CheckServiceAccountReport",
    "ScopeCheckResult",
    "build_dwd_admin_url",
    "run_auth_login",
    "run_auth_revoke",
    "run_auth_status",
    "run_check_service_account",
]
