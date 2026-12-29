"""GCP project bootstrap and cleanup actions (``gyb project create`` / ``delete``).

Uses the embedded GYB bootstrap OAuth client **exclusively** inside this module
to solve the chicken-and-egg problem before the user has a GCP project. Never
generates static service account JSON keys—instead configures keyless ADC
impersonation via ``roles/iam.serviceAccountTokenCreator``.
"""

from __future__ import annotations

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
from gyb.api.cloud_setup import REQUIRED_PROJECT_APIS, CloudSetupClient, ServiceAccountInfo
from gyb.api.transport import GybHttp, is_mtls_enabled
from gyb.auth.oauth import (
    CLIENT_SECRETS_FILENAME,
    GOOGLE_AUTH_URI,
    ClientSecrets,
    load_client_secrets,
    run_pkce_oauth_flow,
)
from gyb.auth.scopes import SCOPE_CLOUD_PLATFORM
from gyb.auth.store import DEFAULT_OAUTH_TOKEN_URI, MTLS_OAUTH_TOKEN_URI
from gyb.cli.output import print_error
from gyb.config.settings import (
    GlobalOptions,
    ProjectConfig,
    load_project_config,
    save_project_config,
)
from gyb.exceptions import ApiError, ConfigError, MissingClientSecretsError, TransportError

# Embedded bootstrap OAuth client strictly restricted to `gyb project create` / `delete`
BOOTSTRAP_OAUTH_CLIENT_ID = (
    "297408095146-fug707qsjv4ikron0hugpevbrjhkmsk7.apps.googleusercontent.com"
)
BOOTSTRAP_OAUTH_CLIENT_SECRET = "qM3dP8f_4qedwzWQE1VR4zzU"

# Bundled list of required GCP APIs (single source of truth in gyb.api.cloud_setup)
PROJECT_REQUIRED_APIS: tuple[str, ...] = REQUIRED_PROJECT_APIS

SERVICE_ACCOUNT_ID = "gyb-sa"
PROJECT_ID_PATTERN = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
ORG_PROJECT_CREATOR_ROLE = "roles/resourcemanager.projectCreator"

_NO_ORG_PERM_MSG = "No permission to create project in organization"
_TOS_VIOLATION_DESC = "Callers must accept Terms of Service"
_PROJECT_ID_ALPHABET = string.ascii_lowercase + string.digits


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
    service_account: ServiceAccountInfo
    enabled_apis: tuple[str, ...]
    config_path: Path
    client_secrets_path: Path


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
    """Generate a random GYB GCP project ID ``gyb-project-<3>-<3>-<3>``."""
    groups = ["".join(secrets.choice(_PROJECT_ID_ALPHABET) for _ in range(3)) for _ in range(3)]
    return f"gyb-project-{'-'.join(groups)}"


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
        "verify_email": False,
        "input_fn": input_fn,
        "output_fn": output_fn,
    }
    if browser_opener is not None:
        flow_kwargs["browser_opener"] = browser_opener

    creds = run_pkce_oauth_flow(
        admin_email,
        (SCOPE_CLOUD_PLATFORM,),
        **flow_kwargs,
    )
    return CloudSetupClient.from_credentials(
        creds,
        http=http,
        config_dir=opts.config_dir,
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


def _create_project_with_recovery(
    client: CloudSetupClient,
    project_id: str,
    admin_email: str,
    *,
    sleeper: Callable[[float], None],
    input_fn: Callable[[str], str],
    output_fn: Callable[[str], None],
    max_attempts: int = 4,
) -> None:
    for _attempt in range(max_attempts):
        output_fn(f'Creating project "{project_id}"...')
        operation = client.create_project(project_id, name="Got Your Back Project")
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
                raise ApiError(f"Failed to create project {project_id}: {error_obj}")

            if status.get("done"):
                return

            delay = float(poll_idx**2)
            output_fn(f"Project still being created. Waiting {int(delay)}s...")
            sleeper(delay)

        if retry_create:
            continue

        raise ApiError(f"Timed out waiting for project {project_id} creation: {last_status}")

    raise ApiError(f"Exceeded maximum attempts creating GCP project {project_id}.")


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
    console_url = (
        f"https://console.cloud.google.com/apis/credentials/oauthclient?project={project_id}"
    )
    if needs_external_audience_setup:
        email_hint = admin_email or "your Gmail address"
        output_fn(
            "\nIMPORTANT (Personal @gmail.com / External OAuth Consent Screen):\n"
            f"  Open: {audience_url}\n"
            "  1. Under Google Auth Platform -> Audience, configure User Type as 'External'\n"
            "     (if not already configured).\n"
            f"  2. Under 'Test users', click '+ Add users' and add {email_hint}.\n"
            "     (Skipping this causes 'Error 403: access_denied — GYB has not completed\n"
            "     the Google verification process'.)\n"
            "  Note: While an External app is in Testing mode, Google expires refresh tokens\n"
            "  after 7 days unless you publish the app or re-run 'gyb auth login'.\n"
        )
    for _attempt in range(max_attempts):
        output_fn(
            "\nCreate your Desktop OAuth client credentials in Google Cloud Console:\n\n"
            f"  {console_url}\n\n"
            "  1. Choose 'Desktop app' as the Application type (do NOT choose 'Web application',\n"
            "     which causes 'Error 400: redirect_uri_mismatch').\n"
            "  2. Enter a name (e.g. 'GYB') and click 'Create'.\n"
            "  3. Copy the Client ID and Client Secret below.\n"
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

    if explicit_existing_project is not None:
        target_project_id = explicit_existing_project
        output_fn(f"Configuring existing GCP project '{target_project_id}'...")
    else:
        # Warn if active GYB projects already exist to prevent duplicate project sprawl.
        try:
            existing_gyb = [
                str(p["projectId"])
                for p in client.list_projects("id:gyb-project-*")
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

        target_project_id = project_id if project_id is not None else generate_project_id()

        # 1. Create GCP project (with org IAM self-grant & ToS recovery)
        _create_project_with_recovery(
            client,
            target_project_id,
            admin_email,
            sleeper=sleeper,
            input_fn=input_fn,
            output_fn=output_fn,
        )

    # 2. Enable bundled required APIs (including iam.googleapis.com & iamcredentials.googleapis.com)
    enabled_apis: list[str] = []
    for api_name in PROJECT_REQUIRED_APIS:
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

    # 3. Create (or reuse on existing project) keyless Service Account (NO keys.create call!)
    output_fn(f"Creating keyless Service Account '{SERVICE_ACCOUNT_ID}'...")
    try:
        sa_info = client.create_service_account(
            target_project_id,
            account_id=SERVICE_ACCOUNT_ID,
            display_name="GYB Project Service Account",
        )
    except ApiError as exc:
        is_exists = exc.status_code == 409 or (
            exc.reason is not None and exc.reason.lower() in {"alreadyexists", "already_exists"}
        )
        if not is_exists:
            raise
        sa_email = f"{SERVICE_ACCOUNT_ID}@{target_project_id}.iam.gserviceaccount.com"
        output_fn(f"Service Account '{sa_email}' already exists; reusing it...")
        sa_info = client.get_service_account(target_project_id, sa_email)

    # 4. Grant admin user roles/iam.serviceAccountTokenCreator on the new SA
    output_fn(
        f"Granting roles/iam.serviceAccountTokenCreator to user:{admin_email} on {sa_info.email}..."
    )
    client.grant_service_account_token_creator(sa_info.name, f"user:{admin_email}")

    # 5. Persist project_id, service_account_email, and service_account_client_id to config.toml
    existing_project_cfg = load_project_config(opts.config_dir)
    config_path = save_project_config(
        opts.config_dir,
        ProjectConfig(
            project_id=target_project_id,
            service_account_email=sa_info.email or None,
            service_account_client_id=sa_info.unique_id or None,
            adc_readonly=existing_project_cfg.adc_readonly,
        ),
    )

    # 6. Attempt internal IAP OAuth consent brand creation (softly ignore 400 / alreadyExists)
    output_fn("Configuring OAuth consent screen...")
    iap_brand_failed_400 = False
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
                    f"Skipping consent brand creation (already exists or not applicable): {exc}"
                )
        else:
            raise

    # 7. Guide user through Desktop OAuth client creation, validate, and write client_secrets.json
    written_secrets_path = _prompt_and_write_client_secrets(
        opts.config_dir,
        target_project_id,
        admin_email=admin_email,
        needs_external_audience_setup=_is_consumer_gmail_address(admin_email)
        or iap_brand_failed_400,
        http=http_obj,
        token_uri=token_validation_uri,
        input_fn=input_fn,
        output_fn=output_fn,
    )

    output_fn(
        f"\nGYB project '{target_project_id}' is created and ready to use!\n"
        f"  Config saved to: {config_path}\n"
        f"  OAuth client saved to: {written_secrets_path}\n"
        f"  Keyless Service Account: {sa_info.email}\n\n"
        "For keyless Workspace Domain-Wide Delegation, run:\n"
        f"  gcloud auth application-default login --impersonate-service-account={sa_info.email}\n"
        f"  gyb auth check-service-account -e {admin_email} -s"
    )

    return ProjectCreateReport(
        project_id=target_project_id,
        admin_email=admin_email,
        service_account=sa_info,
        enabled_apis=tuple(enabled_apis),
        config_path=config_path,
        client_secrets_path=written_secrets_path,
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
        return ("query", "id:gyb-project-*")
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
        output_fn(f"No matching GCP projects found for filter {effective_opts.project_filter!r}.")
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
            confirm_fn(prompt) if confirm_fn is not None else click.confirm(prompt, default=False)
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
    "generate_project_id",
    "run_project_create",
    "run_project_delete",
    "validate_oauth_client_credentials",
    "write_client_secrets_file",
]
