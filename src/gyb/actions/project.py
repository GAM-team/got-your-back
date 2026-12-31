"""GCP project bootstrap and cleanup actions (``gyb project create`` / ``delete``).

Uses the embedded GYB bootstrap OAuth client **exclusively** inside this module
to solve the chicken-and-egg problem before the user has a GCP project. Never
generates static service account JSON keys—instead configures keyless ADC
impersonation via ``roles/iam.serviceAccountTokenCreator``.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import string
import sys
import tempfile
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import click

from gyb.actions import create_action_http
from gyb.api.cloud_setup import (
    CONSUMER_PROJECT_APIS,
    REQUIRED_PROJECT_APIS,
    CloudSetupClient,
    GmailProjectQuotaInfo,
    ServiceAccountInfo,
)
from gyb.api.transport import GybHttp, is_mtls_enabled
from gyb.auth.oauth import (
    CLIENT_SECRETS_FILENAME,
    GOOGLE_AUTH_URI,
    ClientSecrets,
    load_client_secrets,
    run_pkce_oauth_flow,
)
from gyb.auth.scopes import SCOPE_CLOUD_PLATFORM, SCOPE_EMAIL
from gyb.auth.store import DEFAULT_OAUTH_TOKEN_URI, MTLS_OAUTH_TOKEN_URI
from gyb.cli.output import print_error
from gyb.config.settings import (
    GlobalOptions,
    GmailQuotaSetting,
    ProjectConfig,
    load_project_config,
    save_project_config,
)
from gyb.exceptions import (
    ApiError,
    ConfigError,
    MissingClientSecretsError,
    TokenRefreshError,
    TransportError,
)

# Embedded bootstrap OAuth client strictly restricted to `gyb project create` / `delete`
BOOTSTRAP_OAUTH_CLIENT_ID = (
    "297408095146-fug707qsjv4ikron0hugpevbrjhkmsk7.apps.googleusercontent.com"
)
BOOTSTRAP_OAUTH_CLIENT_SECRET = "qM3dP8f_4qedwzWQE1VR4zzU"

# Bundled list of required GCP APIs (single source of truth in gyb.api.cloud_setup)
PROJECT_CONSUMER_APIS: tuple[str, ...] = CONSUMER_PROJECT_APIS
PROJECT_REQUIRED_APIS: tuple[str, ...] = REQUIRED_PROJECT_APIS
GOOGLE_USERINFO_URI = "https://www.googleapis.com/oauth2/v3/userinfo"
GOOGLE_GMAIL_QUOTAS_DOC_URL = (
    "https://developers.google.com/workspace/gmail/api/guides/quotas#gmail-api-quotas"
)
SCOPE_OPENID = "openid"

SERVICE_ACCOUNT_ID = "gyb-sa"
PROJECT_ID_PATTERN = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
ORG_PROJECT_CREATOR_ROLE = "roles/resourcemanager.projectCreator"

_NO_ORG_PERM_MSG = "No permission to create project in organization"
_TOS_VIOLATION_DESC = "Callers must accept Terms of Service"
_PROJECT_ID_ALPHABET = string.ascii_lowercase + string.digits
_IAM_GRANT_BACKOFF_SECONDS: tuple[float, ...] = (2.0, 4.0, 8.0, 16.0, 30.0, 30.0, 30.0)


@dataclass(slots=True, frozen=True)
class ProjectCreateOptions:
    """Options controlling ``gyb project create``."""

    force: bool = False
    headless: bool = False
    project_id: str | None = None


@dataclass(slots=True, frozen=True)
class ProjectCreateReport:
    """Result summary of ``gyb project create``."""

    project_id: str
    admin_email: str
    service_account: ServiceAccountInfo | None
    enabled_apis: tuple[str, ...]
    config_path: Path
    client_secrets_path: Path
    detected_gmail_quota: GmailQuotaSetting | None = None


@dataclass(slots=True, frozen=True)
class ProjectGetQuotaOptions:
    """Options controlling ``gyb get-quota`` / ``gyb project get-quota``."""

    project_id: str | None = None
    save: bool = True
    headless: bool = False


@dataclass(slots=True, frozen=True)
class ProjectGetQuotaReport:
    """Result summary of ``gyb get-quota`` / ``gyb project get-quota``."""

    project_id: str
    admin_email: str
    quota_info: GmailProjectQuotaInfo
    saved_config_path: Path | None = None


@dataclass(slots=True, frozen=True)
class ProjectDeleteOptions:
    """Options controlling ``gyb project delete``."""

    project_filter: str = "current"
    yes: bool = False
    headless: bool = False


@dataclass(slots=True, frozen=True)
class ProjectDeleteReport:
    """Result summary of ``gyb project delete``."""

    admin_email: str
    matched_project_ids: tuple[str, ...]
    deleted_project_ids: tuple[str, ...]
    failed_project_ids: tuple[str, ...] = ()
    aborted: bool = False


def _stdin_is_tty() -> bool:
    isatty_fn = getattr(sys.stdin, "isatty", None)
    return bool(isatty_fn()) if callable(isatty_fn) else False


def generate_project_id() -> str:
    """Generate a short random GYB GCP project ID ``gyb-<4>``."""
    suffix = "".join(secrets.choice(_PROJECT_ID_ALPHABET) for _ in range(4))
    return f"gyb-{suffix}"


def _resolve_admin_email(
    opts: GlobalOptions,
    *,
    is_tty: bool,
    input_fn: Callable[[str], str],
    command_name: str,
) -> str:
    raw = opts.email.strip() if opts.email and opts.email.strip() else ""
    if not raw and is_tty:
        raw = input_fn("Enter your Google Workspace / Gmail admin email address: ").strip()
    if not raw or "@" not in raw:
        raise ConfigError(f"A valid email address (--email) is required for '{command_name}'.")
    return raw


def _extract_hd_from_id_token(id_token_jwt: Any) -> str | None:
    """Extract the ``hd`` (Hosted Domain) claim from an already-verified OIDC ID token."""
    if not isinstance(id_token_jwt, str):
        return None
    parts = id_token_jwt.split(".")
    if len(parts) < 2:
        return None
    payload_b64 = parts[1]
    padding = "=" * (-len(payload_b64) % 4)
    try:
        decoded = base64.urlsafe_b64decode(payload_b64 + padding)
        claims = json.loads(decoded.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if isinstance(claims, dict):
        claims_dict = cast(dict[str, Any], claims)
        hd = claims_dict.get("hd")
        if isinstance(hd, str) and hd.strip():
            return hd.strip()
    return None


def detect_hosted_domain(credentials: Any, *, http: GybHttp) -> str | None:
    """Detect whether the authenticated Google account belongs to a Workspace domain (``hd``).

    Checks the verified OIDC ``id_token`` first and falls back to the OAuth2
    ``userinfo`` endpoint using the online access token. Returns the Workspace
    hosted domain string (e.g. ``"example.com"``) or ``None`` for consumer
    Google accounts.
    """
    hd_from_id_token = _extract_hd_from_id_token(getattr(credentials, "id_token", None))
    if hd_from_id_token:
        return hd_from_id_token

    access_token = getattr(credentials, "token", None)
    if not isinstance(access_token, str) or not access_token.strip():
        return None
    try:
        resp, content = http.request(
            GOOGLE_USERINFO_URI,
            method="GET",
            headers={"Authorization": f"Bearer {access_token}"},
        )
    except Exception:
        return None
    status = getattr(resp, "status", None)
    if status is None and isinstance(resp, dict):
        status = cast(dict[str, Any], resp).get("status")
    try:
        status_code = int(status) if status is not None else 0
    except (TypeError, ValueError):
        status_code = 0
    if status_code < 200 or status_code >= 300:
        return None
    try:
        payload = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if isinstance(payload, dict):
        payload_dict = cast(dict[str, Any], payload)
        hd = payload_dict.get("hd")
        if isinstance(hd, str) and hd.strip():
            return hd.strip()
    return None


def _authenticate_bootstrap_client(
    admin_email: str,
    opts: GlobalOptions,
    *,
    http: GybHttp,
    headless: bool,
    browser_opener: Callable[[str], bool] | None,
    input_fn: Callable[[str], str],
    output_fn: Callable[[str], None],
) -> CloudSetupClient:
    bootstrap_secrets = ClientSecrets(
        client_id=BOOTSTRAP_OAUTH_CLIENT_ID,
        client_secret=BOOTSTRAP_OAUTH_CLIENT_SECRET,
    )
    flow_kwargs: dict[str, Any] = {
        "config_dir": opts.config_dir,
        "http": http,
        "headless": headless,
        "client_secrets": bootstrap_secrets,
        "access_type": "online",
        "save": False,
        "verify_email": True,
        "input_fn": input_fn,
        "output_fn": output_fn,
    }
    if browser_opener is not None:
        flow_kwargs["browser_opener"] = browser_opener

    creds = run_pkce_oauth_flow(
        admin_email,
        (SCOPE_OPENID, SCOPE_EMAIL, SCOPE_CLOUD_PLATFORM),
        **flow_kwargs,
    )
    hosted_domain = detect_hosted_domain(creds, http=http)
    return CloudSetupClient.from_credentials(
        creds,
        http=http,
        config_dir=opts.config_dir,
        hosted_domain=hosted_domain or "",
    )


def _revoke_bootstrap_token(
    client: CloudSetupClient,
    *,
    output_fn: Callable[[str], None] = click.echo,
) -> bool:
    """Best-effort revocation of the temporary ``cloud-platform`` access token."""
    revoke_fn = getattr(client, "revoke_access_token", None)
    if not callable(revoke_fn):
        return False
    try:
        revoked = bool(revoke_fn())
    except (TransportError, OSError) as exc:
        output_fn(f"Warning: Failed to revoke temporary cloud-platform access token: {exc}")
        return False
    if revoked:
        output_fn("Revoked temporary cloud-platform access token.")
    return revoked


def _format_quota_value(value: int | str | None) -> str:
    if value is None:
        return "unknown"
    if value == "unlimited":
        return "Unlimited"
    if isinstance(value, int):
        return f"{value:,}"
    return str(value)


LIMITED_QUOTA_WARNING_THRESHOLD = 20_000


def _emit_limited_quota_warning(
    quota_value: GmailQuotaSetting | None,
    *,
    output_fn: Callable[[str], None] = click.echo,
) -> None:
    """Warn when a project has a limited per-user Gmail API quota (< 20,000 units/min)."""
    if not isinstance(quota_value, int) or quota_value >= LIMITED_QUOTA_WARNING_THRESHOLD:
        return
    # Raw messages.get costs 60 units; 60 units * 60 seconds = 3,600 units/min per msg/sec.
    msgs_per_sec = quota_value / 3600.0
    output_fn(
        f"WARNING: This project has a limited Gmail API quota "
        f"({quota_value:,} units/min per user), which restricts Gmail backups "
        f"to about {msgs_per_sec:.1f} messages/second.\n"
        f"  See: {GOOGLE_GMAIL_QUOTAS_DOC_URL}"
    )


def _is_tos_violation(error_obj: dict[str, Any]) -> bool:
    details = error_obj.get("details")
    if isinstance(details, list):
        for entry in cast(list[object], details):
            if not isinstance(entry, dict):
                continue
            violations = cast(dict[str, Any], entry).get("violations")
            if isinstance(violations, list):
                for violation in cast(list[object], violations):
                    if isinstance(violation, dict):
                        desc = str(cast(dict[str, Any], violation).get("description", ""))
                        if _TOS_VIOLATION_DESC in desc:
                            return True
    return _TOS_VIOLATION_DESC in str(error_obj.get("message", ""))


def _grant_org_project_creator(
    client: CloudSetupClient,
    admin_email: str,
    *,
    output_fn: Callable[[str], None],
) -> None:
    domain = admin_email.split("@", 1)[1]
    output_fn("Hmm... Looks like you do not yet have project creation rights in your GCP Org.")
    output_fn(f"Searching for Google Cloud Organization matching domain '{domain}'...")
    orgs = client.search_organizations(domain)
    if not orgs or not isinstance(orgs[0].get("name"), str):
        raise ConfigError(
            "You do not have permission to create projects in your Google Cloud Organization "
            "and do not appear to be an Organization Super Admin.",
            exit_code=3,
        )

    org_name = str(orgs[0]["name"])
    output_fn(f"Found organization: {org_name}")
    policy = client.get_organization_iam_policy(org_name)

    raw_bindings = policy.get("bindings")
    bindings: list[dict[str, Any]] = []
    if isinstance(raw_bindings, list):
        bindings = [
            cast(dict[str, Any], b) for b in cast(list[object], raw_bindings) if isinstance(b, dict)
        ]

    member = f"user:{admin_email}"
    target_binding: dict[str, Any] | None = None
    for binding in bindings:
        if binding.get("role") == ORG_PROJECT_CREATOR_ROLE:
            target_binding = binding
            break

    if target_binding is None:
        bindings.append({"role": ORG_PROJECT_CREATOR_ROLE, "members": [member]})
    else:
        members_raw = target_binding.get("members")
        members = (
            [str(m) for m in cast(list[object], members_raw)]
            if isinstance(members_raw, list)
            else []
        )
        if member not in members:
            members.append(member)
        target_binding["members"] = members

    updated_policy = dict(policy)
    updated_policy["bindings"] = bindings
    output_fn(f"Granting {admin_email} role {ORG_PROJECT_CREATOR_ROLE} on {org_name}...")
    client.set_organization_iam_policy(org_name, updated_policy)


def _is_project_id_collision_error(exc: ApiError) -> bool:
    if exc.status_code == 409:
        return True
    reason = (exc.reason or "").lower()
    if reason in {"alreadyexists", "already_exists"}:
        return True
    msg = str(exc).lower()
    return "already exists" in msg or "already in use" in msg


def _is_project_id_collision_op_error(error_obj: dict[str, Any]) -> bool:
    code = error_obj.get("code")
    msg = str(error_obj.get("message", "")).lower()
    return code == 6 or "already exists" in msg or "already in use" in msg


def _is_transient_iam_grant_error(exc: ApiError) -> bool:
    return exc.status_code in {404, 409} or (
        exc.status_code == 400 and "does not exist" in str(exc).lower()
    )


def _grant_token_creator_with_retry(
    client: CloudSetupClient,
    sa_resource_name: str,
    member: str,
    *,
    extra_members: tuple[str, ...] = (),
    sleeper: Callable[[float], None],
    output_fn: Callable[[str], None],
    backoff_seconds: tuple[float, ...] = _IAM_GRANT_BACKOFF_SECONDS,
) -> None:
    """Grant ``serviceAccountTokenCreator`` with exponential backoff for IAM propagation."""
    attempt = 0
    while True:
        try:
            if extra_members:
                client.grant_service_account_token_creator(
                    sa_resource_name,
                    member,
                    extra_members=extra_members,
                )
            else:
                client.grant_service_account_token_creator(sa_resource_name, member)
            return
        except ApiError as exc:
            if not _is_transient_iam_grant_error(exc) or attempt >= len(backoff_seconds):
                raise
            delay = backoff_seconds[attempt]
            attempt += 1
            output_fn(
                f"IAM propagation pending ({exc}); retrying in {int(delay)}s "
                f"(attempt {attempt}/{len(backoff_seconds)})..."
            )
            sleeper(delay)


def _create_project_with_recovery(
    client: CloudSetupClient,
    project_id: str,
    admin_email: str,
    *,
    sleeper: Callable[[float], None],
    input_fn: Callable[[str], str],
    output_fn: Callable[[str], None],
    allow_regenerate_id: bool = False,
    max_attempts: int = 6,
) -> str:
    current_project_id = project_id
    for _attempt in range(max_attempts):
        output_fn(f'Creating project "{current_project_id}"...')
        try:
            operation = client.create_project(current_project_id, name="Got Your Back Project")
        except ApiError as exc:
            if allow_regenerate_id and _is_project_id_collision_error(exc):
                new_id = generate_project_id()
                output_fn(
                    f'Project ID "{current_project_id}" is already in use; '
                    f'retrying with "{new_id}"...'
                )
                current_project_id = new_id
                continue
            raise

        op_name = str(operation.get("name", ""))
        if not op_name:
            raise ApiError(f"Cloud Resource Manager did not return an operation name: {operation}")

        sleeper(5.0)
        retry_create = False
        last_status: dict[str, Any] = {}

        for poll_idx in range(1, 6):
            output_fn("Checking project creation status...")
            status = client.get_operation(op_name)
            last_status = status

            error_raw = status.get("error")
            if isinstance(error_raw, dict):
                error_obj = cast(dict[str, Any], error_raw)
                err_msg = str(error_obj.get("message", ""))
                if allow_regenerate_id and _is_project_id_collision_op_error(error_obj):
                    new_id = generate_project_id()
                    output_fn(
                        f'Project ID "{current_project_id}" is already in use; '
                        f'retrying with "{new_id}"...'
                    )
                    current_project_id = new_id
                    retry_create = True
                    break
                if err_msg == _NO_ORG_PERM_MSG:
                    _grant_org_project_creator(client, admin_email, output_fn=output_fn)
                    retry_create = True
                    break
                if _is_tos_violation(error_obj):
                    output_fn(
                        "\nPlease open:\n"
                        "  https://console.cloud.google.com/start\n"
                        "and accept the Google Cloud Terms of Service (ToS)."
                    )
                    input_fn("Press Enter once you have accepted the Terms of Service: ")
                    retry_create = True
                    break
                raise ApiError(f"Failed to create project {current_project_id}: {error_obj}")

            if status.get("done"):
                return current_project_id

            delay = float(poll_idx**2)
            output_fn(f"Project still being created. Waiting {int(delay)}s...")
            sleeper(delay)

        if retry_create:
            continue

        raise ApiError(
            f"Timed out waiting for project {current_project_id} creation: {last_status}"
        )

    raise ApiError(f"Exceeded maximum attempts creating GCP project {current_project_id}.")


def validate_oauth_client_credentials(
    client_id: str,
    client_secret: str,
    *,
    http: GybHttp,
    token_uri: str | None = None,
    output_fn: Callable[[str], None] = click.echo,
) -> bool:
    """Validate a Desktop OAuth client_id/client_secret pair via ``invalid_grant`` check."""
    url = (
        token_uri
        if token_uri is not None
        else (MTLS_OAUTH_TOKEN_URI if is_mtls_enabled() else DEFAULT_OAUTH_TOKEN_URI)
    )
    post_data = {
        "client_id": client_id,
        "client_secret": client_secret,
        "code": "ThisIsAnInvalidCodeOnlyBeingUsedToTestIfClientAndSecretAreValid",
        "redirect_uri": "http://127.0.0.1",
        "grant_type": "authorization_code",
    }
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    try:
        _resp, content = http.request(
            url,
            method="POST",
            body=urllib.parse.urlencode(post_data),
            headers=headers,
        )
    except Exception as exc:
        raise TransportError(f"Failed to validate OAuth client credentials: {exc}") from exc

    try:
        payload = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        output_fn(f"Unexpected response while validating OAuth client: {content!r}")
        return False

    if not isinstance(payload, dict):
        output_fn(f"Unexpected response while validating OAuth client: {payload!r}")
        return False

    payload_dict = cast(dict[str, Any], payload)
    error_code = str(payload_dict.get("error", ""))
    error_desc = str(payload_dict.get("error_description", ""))

    if error_code == "invalid_grant":
        return True
    if error_desc == "The OAuth client was not found.":
        output_fn(
            f"Invalid Client ID: {client_id!r} was not found. "
            "Check that you copied the full Client ID with no extra whitespace."
        )
        return False
    if error_desc == "Unauthorized" or error_code == "invalid_client":
        output_fn(
            "Invalid Client Secret (or Client ID/Secret mismatch). "
            "Check that you copied the Client Secret accurately."
        )
        return False

    output_fn(f"OAuth client validation failed ({error_code}): {error_desc}")
    return False


def write_client_secrets_file(
    config_dir: Path,
    *,
    project_id: str,
    client_id: str,
    client_secret: str,
) -> Path:
    """Atomically write ``<config_dir>/client_secrets.json`` with ``0600`` permissions."""
    config_dir.mkdir(parents=True, exist_ok=True)
    target_path = config_dir / CLIENT_SECRETS_FILENAME
    payload = {
        "installed": {
            "client_id": client_id,
            "project_id": project_id,
            "auth_uri": GOOGLE_AUTH_URI,
            "token_uri": DEFAULT_OAUTH_TOKEN_URI,
            "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
            "client_secret": client_secret,
            "redirect_uris": ["http://127.0.0.1", "http://localhost"],
        }
    }
    serialized = json.dumps(payload, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".client_secrets-", suffix=".json.tmp", dir=config_dir)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name != "nt":
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, target_path)
    except OSError as exc:
        tmp_path.unlink(missing_ok=True)
        raise ConfigError(f"Failed to write {target_path}: {exc}") from exc
    return target_path


def _prompt_nonempty(prompt: str, input_fn: Callable[[str], str]) -> str:
    value = input_fn(prompt).strip()
    if not value:
        # Preserve 1.97 Firefox copy-paste leading-newline resilience
        value = input_fn("").strip()
    return value


def _ensure_config_dir_writable(config_dir: Path) -> None:
    """Validate that ``config_dir`` can be created and written to before touching GCP."""
    try:
        config_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".gyb-write-check-", dir=config_dir)
        os.close(fd)
        Path(tmp_name).unlink(missing_ok=True)
    except OSError as exc:
        raise ConfigError(f"Config directory '{config_dir}' is not writable: {exc}") from exc


def _is_consumer_gmail_address(email_addr: str) -> bool:
    return email_addr.strip().lower().endswith(("@gmail.com", "@googlemail.com"))


def _prompt_and_write_client_secrets(
    config_dir: Path,
    project_id: str,
    *,
    admin_email: str = "",
    needs_external_audience_setup: bool = False,
    http: GybHttp,
    token_uri: str | None,
    input_fn: Callable[[str], str],
    output_fn: Callable[[str], None],
    max_attempts: int = 5,
) -> Path:
    audience_url = f"https://console.cloud.google.com/auth/audience?project={project_id}"
    console_url = f"https://console.cloud.google.com/auth/clients?project={project_id}"
    if needs_external_audience_setup:
        email_hint = admin_email or "your Gmail address"
        output_fn(
            "\nIMPORTANT (Personal @gmail.com / External OAuth Consent Screen):\n"
            "  Step A — Configure Google Auth Platform (first time on this project):\n"
            f"    Open: {audience_url}\n"
            "    If you see \"Google Auth Platform not configured yet\", click 'Get started':\n"
            f"      1. App Information: enter App name 'GYB', select User support email "
            f"({email_hint}), click 'Next'.\n"
            "      2. Audience: choose 'External', click 'Next'.\n"
            f"      3. Contact Information: enter {email_hint}, click 'Next'.\n"
            "      4. Finish: agree to the Google API Services User Data Policy, click\n"
            "         'Continue', then 'Create'.\n\n"
            "  Step B — Add yourself as a Test User:\n"
            f"    Open: {audience_url}\n"
            f"    Under 'Test users', click '+ Add users', add {email_hint}, and click 'Save'.\n"
            "    (Skipping this causes 'Error 403: access_denied — GYB has not completed\n"
            "    the Google verification process'.)\n"
            "    Note: While an External app is in Testing mode, Google expires refresh tokens\n"
            "    after 7 days unless you publish the app or re-run 'gyb auth login'.\n"
        )
    for _attempt in range(max_attempts):
        output_fn(
            "\nCreate your Desktop OAuth client credentials in Google Cloud Console:\n\n"
            f"  {console_url}\n\n"
            "  1. Click '+ Create client'.\n"
            "  2. Choose 'Desktop app' as the Application type (do NOT choose 'Web application',\n"
            "     which causes 'Error 400: redirect_uri_mismatch').\n"
            "  3. Enter a name (e.g. 'GYB') and click 'Create'.\n"
            "  4. Copy the Client ID and Client Secret below.\n"
        )
        client_id = _prompt_nonempty("Enter your Client ID: ", input_fn)
        client_secret = _prompt_nonempty("Enter your Client Secret: ", input_fn)
        if not client_id or not client_secret:
            output_fn("Both Client ID and Client Secret are required.")
            continue
        if validate_oauth_client_credentials(
            client_id,
            client_secret,
            http=http,
            token_uri=token_uri,
            output_fn=output_fn,
        ):
            return write_client_secrets_file(
                config_dir,
                project_id=project_id,
                client_id=client_id,
                client_secret=client_secret,
            )

    raise ConfigError("Failed to validate OAuth Client ID and Client Secret.")


def run_project_create(
    opts: GlobalOptions,
    create_opts: ProjectCreateOptions | None = None,
    *,
    cloud_client: CloudSetupClient | None = None,
    http: GybHttp | None = None,
    project_id: str | None = None,
    token_validation_uri: str | None = None,
    is_workspace_account: bool | None = None,
    is_tty: bool | None = None,
    sleeper: Callable[[float], None] = time.sleep,
    browser_opener: Callable[[str], bool] | None = None,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = click.echo,
) -> ProjectCreateReport:
    """Create or configure a GYB GCP project with keyless service account & Desktop OAuth."""
    effective_opts = create_opts if create_opts is not None else ProjectCreateOptions()
    secrets_path = opts.config_dir / CLIENT_SECRETS_FILENAME
    if secrets_path.is_file() and not effective_opts.force:
        raise ConfigError(
            f"File {secrets_path} already exists. Delete or rename it, or pass --force "
            "before creating another project.",
            exit_code=5,
        )

    explicit_existing_project = (
        effective_opts.project_id.strip()
        if effective_opts.project_id and effective_opts.project_id.strip()
        else None
    )
    if explicit_existing_project is not None and not PROJECT_ID_PATTERN.match(
        explicit_existing_project
    ):
        raise ConfigError(
            f"Invalid --project-id {explicit_existing_project!r}. "
            "GCP project IDs must be 6-30 lowercase letters, digits, or hyphens."
        )

    # Validate config_dir writability upfront before creating any GCP resources (#506).
    _ensure_config_dir_writable(opts.config_dir)

    interactive = _stdin_is_tty() if is_tty is None else is_tty
    admin_email = _resolve_admin_email(
        opts,
        is_tty=interactive,
        input_fn=input_fn,
        command_name="project create",
    )
    http_obj = http if http is not None else create_action_http(opts)

    client = (
        cloud_client
        if cloud_client is not None
        else _authenticate_bootstrap_client(
            admin_email,
            opts,
            http=http_obj,
            headless=effective_opts.headless or opts.headless,
            browser_opener=browser_opener,
            input_fn=input_fn,
            output_fn=output_fn,
        )
    )

    try:
        hosted_domain_attr = getattr(client, "hosted_domain", None)
        hosted_domain = hosted_domain_attr if isinstance(hosted_domain_attr, str) else None
        if is_workspace_account is not None:
            is_workspace = is_workspace_account
        elif hosted_domain is not None:
            is_workspace = bool(hosted_domain)
        elif cloud_client is not None:
            is_workspace = not _is_consumer_gmail_address(admin_email)
        else:
            is_workspace = False

        if is_workspace:
            if hosted_domain:
                output_fn(f"Google Workspace account detected (domain: {hosted_domain}).")
        else:
            output_fn(
                "Personal Google account detected (no Workspace domain); "
                "skipping Workspace service account setup."
            )

        if explicit_existing_project is not None:
            target_project_id = explicit_existing_project
            output_fn(f"Configuring existing GCP project '{target_project_id}'...")
        else:
            # Warn if active GYB projects already exist to prevent duplicate project sprawl.
            try:
                existing_gyb = [
                    str(p["projectId"])
                    for p in client.list_projects("id:gyb-*")
                    if isinstance(p.get("projectId"), str)
                    and p["projectId"]
                    and p.get("lifecycleState") != "DELETE_REQUESTED"
                ]
            except ApiError:
                existing_gyb = []
            if existing_gyb:
                joined = ", ".join(existing_gyb)
                output_fn(
                    f"Note: Found {len(existing_gyb)} existing GYB GCP project(s): {joined}\n"
                    "  (Tip: pass --project-id <id> to reuse one, or run "
                    "'gyb project delete --filter gyb' to remove unused projects.)"
                )

            auto_generated = project_id is None
            target_project_id = project_id if project_id is not None else generate_project_id()

            # 1. Create GCP project (with collision retry, org IAM self-grant & ToS recovery)
            target_project_id = _create_project_with_recovery(
                client,
                target_project_id,
                admin_email,
                sleeper=sleeper,
                input_fn=input_fn,
                output_fn=output_fn,
                allow_regenerate_id=auto_generated,
            )

        # 2. Enable required APIs (Workspace: IAM/Groups/Vault/IAP; consumer: Gmail+Drive)
        apis_to_enable = PROJECT_REQUIRED_APIS if is_workspace else PROJECT_CONSUMER_APIS
        enabled_apis: list[str] = []
        for api_name in apis_to_enable:
            while True:
                output_fn(f"Enabling API {api_name}...")
                try:
                    client.enable_service(target_project_id, api_name)
                    enabled_apis.append(api_name)
                    break
                except ApiError as exc:
                    if interactive and exc.reason == "failedPrecondition":
                        output_fn(f"\nError enabling {api_name}: {exc}")
                        input_fn("Press Enter once resolved to retry enabling the API: ")
                        continue
                    raise

        sa_info: ServiceAccountInfo | None = None
        if is_workspace:
            # 3. Create (or reuse) keyless Service Account (NO keys.create call!)
            output_fn(f"Creating Service Account '{SERVICE_ACCOUNT_ID}'...")
            try:
                sa_info = client.create_service_account(
                    target_project_id,
                    account_id=SERVICE_ACCOUNT_ID,
                    display_name="GYB Project Service Account",
                )
            except ApiError as exc:
                is_exists = exc.status_code == 409 or (
                    exc.reason is not None
                    and exc.reason.lower() in {"alreadyexists", "already_exists"}
                )
                if not is_exists:
                    raise
                sa_email_existing = (
                    f"{SERVICE_ACCOUNT_ID}@{target_project_id}.iam.gserviceaccount.com"
                )
                output_fn(f"Service Account '{sa_email_existing}' already exists; reusing it...")
                sa_info = client.get_service_account(target_project_id, sa_email_existing)

            # 4. Grant admin user (+ SA self-sign for GCE/Cloud Run/WIF) tokenCreator
            output_fn(
                f"Granting roles/iam.serviceAccountTokenCreator to user:{admin_email} "
                f"on {sa_info.email}..."
            )
            self_member = (f"serviceAccount:{sa_info.email}",) if sa_info.email else ()
            _grant_token_creator_with_retry(
                client,
                sa_info.name,
                f"user:{admin_email}",
                extra_members=self_member,
                sleeper=sleeper,
                output_fn=output_fn,
            )

        # 5. Detect Gmail API per-user quota via Cloud Quotas API v1 (best-effort)
        detected_gmail_quota: GmailQuotaSetting | None = None
        get_quota_fn = getattr(client, "get_gmail_quota_info", None)
        if callable(get_quota_fn):
            output_fn("Detecting Gmail API quota via Cloud Quotas API...")
            try:
                quota_info = get_quota_fn(target_project_id)
                if isinstance(quota_info, GmailProjectQuotaInfo):
                    detected_gmail_quota = quota_info.units_per_minute_per_user
                    if detected_gmail_quota == "unlimited":
                        output_fn(
                            "Detected Gmail API per-user quota: Unlimited "
                            "(legacy quota still applies)."
                        )
                    elif isinstance(detected_gmail_quota, int):
                        output_fn(
                            f"Detected Gmail API per-user quota: "
                            f"{detected_gmail_quota:,} units/min."
                        )
                        _emit_limited_quota_warning(detected_gmail_quota, output_fn=output_fn)
            except (ApiError, TransportError, TokenRefreshError) as exc:
                if opts.debug:
                    output_fn(
                        f"Note: Could not auto-detect Gmail API quota ({exc}); "
                        "run 'gyb get-quota' later to detect it."
                    )

        # 6. Persist project_id, detected quota, and Workspace SA metadata to config.toml
        existing_project_cfg = load_project_config(opts.config_dir)
        preserved_quota = (
            existing_project_cfg.gmail_quota_per_minute
            if explicit_existing_project is not None
            or existing_project_cfg.project_id == target_project_id
            else None
        )
        effective_quota = (
            detected_gmail_quota if detected_gmail_quota is not None else preserved_quota
        )
        config_path = save_project_config(
            opts.config_dir,
            ProjectConfig(
                project_id=target_project_id,
                service_account_email=sa_info.email if sa_info and sa_info.email else None,
                service_account_client_id=(
                    sa_info.unique_id if sa_info and sa_info.unique_id else None
                ),
                gmail_quota_per_minute=effective_quota,
                adc_readonly=existing_project_cfg.adc_readonly,
                progress=existing_project_cfg.progress,
            ),
        )

        # 7. Attempt internal IAP OAuth consent brand creation for Workspace accounts only
        iap_brand_failed_400 = False
        if is_workspace:
            output_fn("Configuring OAuth consent screen...")
            try:
                client.create_oauth_brand(
                    target_project_id,
                    support_email=admin_email,
                    application_title="GYB",
                )
            except ApiError as exc:
                if exc.status_code in {400, 409} or (
                    exc.reason is not None and exc.reason.lower() in {"badrequest", "alreadyexists"}
                ):
                    if exc.status_code == 400 or (
                        exc.reason is not None and exc.reason.lower() == "badrequest"
                    ):
                        iap_brand_failed_400 = True
                    if opts.debug:
                        output_fn(
                            "Skipping consent brand creation "
                            f"(already exists or not applicable): {exc}"
                        )
                else:
                    raise
    finally:
        # Revoke temporary cloud-platform access token immediately after GCP API calls finish
        # (before waiting on interactive client_secrets prompts, and even on error/Ctrl-C).
        _revoke_bootstrap_token(client, output_fn=output_fn)

    # 8. Guide user through Desktop OAuth client creation, validate, and write client_secrets.json
    written_secrets_path = _prompt_and_write_client_secrets(
        opts.config_dir,
        target_project_id,
        admin_email=admin_email,
        needs_external_audience_setup=(not is_workspace) or iap_brand_failed_400,
        http=http_obj,
        token_uri=token_validation_uri,
        input_fn=input_fn,
        output_fn=output_fn,
    )

    if is_workspace and sa_info is not None:
        sa_email = sa_info.email
        output_fn(
            f"\nGYB project '{target_project_id}' is created and ready to use!\n"
            f"  Config saved to: {config_path}\n"
            f"  OAuth client saved to: {written_secrets_path}\n"
            f"  Service Account: {sa_email}\n\n"
            "For keyless Workspace Domain-Wide Delegation, run:\n"
            f"  gcloud auth application-default login --impersonate-service-account={sa_email}\n"
            f"  gyb auth check-service-account --email {admin_email} --service-account"
        )
    else:
        output_fn(
            f"\nGYB project '{target_project_id}' is created and ready to use!\n"
            f"  Config saved to: {config_path}\n"
            f"  OAuth client saved to: {written_secrets_path}\n\n"
            f"Next step — sign in to Gmail:\n  gyb auth login --email {admin_email}"
        )

    return ProjectCreateReport(
        project_id=target_project_id,
        admin_email=admin_email,
        service_account=sa_info,
        enabled_apis=tuple(enabled_apis),
        config_path=config_path,
        client_secrets_path=written_secrets_path,
        detected_gmail_quota=detected_gmail_quota,
    )


def _resolve_current_project_id(config_dir: Path) -> str:
    secrets_path = config_dir / CLIENT_SECRETS_FILENAME
    if secrets_path.is_file():
        secrets_obj = load_client_secrets(config_dir)
        if secrets_obj.project_id:
            return secrets_obj.project_id

    project_cfg = load_project_config(config_dir)
    if project_cfg.project_id:
        return project_cfg.project_id

    if not secrets_path.is_file():
        raise MissingClientSecretsError(
            f"Neither {secrets_path} nor config.toml specifies a current project_id."
        )
    raise ConfigError(f"No 'project_id' found in {secrets_path} or config.toml.")


def _parse_project_filter(raw_filter: str) -> tuple[str, str | None]:
    """Return ``(mode, crm_filter)`` where ``mode`` is ``'current'`` or ``'query'``."""
    cleaned = raw_filter.strip()
    if not cleaned or cleaned.lower() == "current":
        return ("current", None)
    if cleaned.lower() == "all":
        return ("query", None)
    if cleaned.lower() == "gyb":
        return ("query", "id:gyb-*")
    if PROJECT_ID_PATTERN.match(cleaned):
        return ("query", f"id:{cleaned}")
    raise ConfigError(
        f"Invalid project filter {raw_filter!r}. Expected 'current', 'gyb', 'all', "
        "or a valid GCP project ID."
    )


def run_project_delete(
    opts: GlobalOptions,
    delete_opts: ProjectDeleteOptions | None = None,
    *,
    cloud_client: CloudSetupClient | None = None,
    http: GybHttp | None = None,
    is_tty: bool | None = None,
    confirm_fn: Callable[[str], bool] | None = None,
    browser_opener: Callable[[str], bool] | None = None,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = click.echo,
) -> ProjectDeleteReport:
    """List matching GCP projects and delete them via Cloud Resource Manager v1."""
    effective_opts = delete_opts if delete_opts is not None else ProjectDeleteOptions()
    mode, crm_filter = _parse_project_filter(effective_opts.project_filter)

    interactive = _stdin_is_tty() if is_tty is None else is_tty
    admin_email = _resolve_admin_email(
        opts,
        is_tty=interactive,
        input_fn=input_fn,
        command_name="project delete",
    )

    current_project_id: str | None = None
    if mode == "current":
        current_project_id = _resolve_current_project_id(opts.config_dir)

    http_obj = http if http is not None else create_action_http(opts)
    client = (
        cloud_client
        if cloud_client is not None
        else _authenticate_bootstrap_client(
            admin_email,
            opts,
            http=http_obj,
            headless=effective_opts.headless,
            browser_opener=browser_opener,
            input_fn=input_fn,
            output_fn=output_fn,
        )
    )

    try:
        if current_project_id is not None:
            matched_ids = [current_project_id]
        else:
            raw_projects = client.list_projects(crm_filter)
            matched_ids = [
                str(proj["projectId"])
                for proj in raw_projects
                if isinstance(proj.get("projectId"), str)
                and proj["projectId"]
                and proj.get("lifecycleState") != "DELETE_REQUESTED"
            ]

        if not matched_ids:
            output_fn(
                f"No matching GCP projects found for filter {effective_opts.project_filter!r}."
            )
            return ProjectDeleteReport(
                admin_email=admin_email,
                matched_project_ids=(),
                deleted_project_ids=(),
                aborted=False,
            )

        output_fn(f"User: {admin_email}, Matching Projects ({len(matched_ids)}):")
        for pid in matched_ids:
            output_fn(f"  - {pid}")

        if not effective_opts.yes:
            if not interactive:
                raise ConfigError(
                    f"Refusing destructive 'project delete' of {len(matched_ids)} GCP project(s) "
                    "in non-interactive mode without --yes (-y)."
                )
            prompt = f"Delete {len(matched_ids)} GCP project(s)?"
            confirmed = (
                confirm_fn(prompt)
                if confirm_fn is not None
                else click.confirm(prompt, default=False)
            )
            if not confirmed:
                output_fn("Project deletion cancelled.")
                return ProjectDeleteReport(
                    admin_email=admin_email,
                    matched_project_ids=tuple(matched_ids),
                    deleted_project_ids=(),
                    aborted=True,
                )

        deleted_ids: list[str] = []
        failed_ids: list[str] = []
        total = len(matched_ids)
        for idx, pid in enumerate(matched_ids, start=1):
            res = client.delete_project(pid, soft_errors=True)
            if res is None:
                failed_ids.append(pid)
                print_error(f"Failed to delete project {pid} ({idx}/{total})")
            else:
                deleted_ids.append(pid)
                output_fn(f"  Project: {pid} Deleted ({idx}/{total})")

        return ProjectDeleteReport(
            admin_email=admin_email,
            matched_project_ids=tuple(matched_ids),
            deleted_project_ids=tuple(deleted_ids),
            failed_project_ids=tuple(failed_ids),
            aborted=False,
        )
    finally:
        _revoke_bootstrap_token(client, output_fn=output_fn)


def run_project_get_quota(
    opts: GlobalOptions,
    quota_opts: ProjectGetQuotaOptions | None = None,
    *,
    cloud_client: CloudSetupClient | None = None,
    http: GybHttp | None = None,
    is_tty: bool | None = None,
    browser_opener: Callable[[str], bool] | None = None,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = click.echo,
) -> ProjectGetQuotaReport:
    """Query Gmail API quotas via Cloud Quotas API v1 using an online-only token and revoke it."""
    effective_opts = quota_opts if quota_opts is not None else ProjectGetQuotaOptions()

    explicit_project_id = (
        effective_opts.project_id.strip()
        if effective_opts.project_id and effective_opts.project_id.strip()
        else None
    )
    if explicit_project_id is not None and not PROJECT_ID_PATTERN.match(explicit_project_id):
        raise ConfigError(
            f"Invalid --project-id {explicit_project_id!r}. "
            "GCP project IDs must be 6-30 lowercase letters, digits, or hyphens."
        )

    target_project_id = (
        explicit_project_id
        if explicit_project_id is not None
        else _resolve_current_project_id(opts.config_dir)
    )

    interactive = _stdin_is_tty() if is_tty is None else is_tty
    admin_email = _resolve_admin_email(
        opts,
        is_tty=interactive,
        input_fn=input_fn,
        command_name="get-quota",
    )

    http_obj = http if http is not None else create_action_http(opts)
    client = (
        cloud_client
        if cloud_client is not None
        else _authenticate_bootstrap_client(
            admin_email,
            opts,
            http=http_obj,
            headless=effective_opts.headless or opts.headless,
            browser_opener=browser_opener,
            input_fn=input_fn,
            output_fn=output_fn,
        )
    )

    try:
        quota_info = client.get_gmail_quota_info(target_project_id)
    finally:
        _revoke_bootstrap_token(client, output_fn=output_fn)

    output_fn(f"\nGCP Project: {target_project_id}")
    per_user_val = _format_quota_value(quota_info.units_per_minute_per_user)
    if quota_info.units_per_minute_per_user == "unlimited":
        per_user_val = "Unlimited (legacy quota still applies)"
    output_fn(f"Gmail API Quota (Units per minute per user): {per_user_val}")
    _emit_limited_quota_warning(quota_info.units_per_minute_per_user, output_fn=output_fn)

    saved_config_path: Path | None = None
    if effective_opts.save and quota_info.units_per_minute_per_user is not None:
        existing_cfg = load_project_config(opts.config_dir)
        saved_config_path = save_project_config(
            opts.config_dir,
            ProjectConfig(
                project_id=existing_cfg.project_id or target_project_id,
                service_account_email=existing_cfg.service_account_email,
                service_account_client_id=existing_cfg.service_account_client_id,
                gmail_quota_per_minute=quota_info.units_per_minute_per_user,
                adc_readonly=existing_cfg.adc_readonly,
                progress=existing_cfg.progress,
            ),
        )
        toml_val = (
            '"unlimited"'
            if quota_info.units_per_minute_per_user == "unlimited"
            else str(quota_info.units_per_minute_per_user)
        )
        output_fn(f"Saved gmail_quota_per_minute_per_user = {toml_val} to {saved_config_path}")

    return ProjectGetQuotaReport(
        project_id=target_project_id,
        admin_email=admin_email,
        quota_info=quota_info,
        saved_config_path=saved_config_path,
    )


__all__ = [
    "BOOTSTRAP_OAUTH_CLIENT_ID",
    "BOOTSTRAP_OAUTH_CLIENT_SECRET",
    "ORG_PROJECT_CREATOR_ROLE",
    "PROJECT_ID_PATTERN",
    "PROJECT_REQUIRED_APIS",
    "SERVICE_ACCOUNT_ID",
    "ProjectCreateOptions",
    "ProjectCreateReport",
    "ProjectDeleteOptions",
    "ProjectDeleteReport",
    "ProjectGetQuotaOptions",
    "ProjectGetQuotaReport",
    "generate_project_id",
    "run_project_create",
    "run_project_delete",
    "run_project_get_quota",
    "validate_oauth_client_credentials",
    "write_client_secrets_file",
]
