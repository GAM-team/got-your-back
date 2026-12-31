"""GCP project bootstrap client (CRM, Service Usage, IAM, IAP) for ``gyb project``."""

from __future__ import annotations

import contextlib
import json
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, cast

from googleapiclient.errors import HttpError

from gyb.api.rate_limit import AdaptiveRateLimiter, execute_with_retry
from gyb.api.transport import (
    GybHttp,
    ThreadSafeAuthorizedHttp,
    build_google_service,
    create_http,
)
from gyb.auth.oauth import revoke_raw_token
from gyb.config.settings import MIN_GMAIL_QUOTA_PER_MINUTE, GmailQuotaSetting
from gyb.exceptions import ApiError

CLOUD_QUOTAS_API_BASE = "https://cloudquotas.googleapis.com/v1"

CONSUMER_PROJECT_APIS: tuple[str, ...] = (
    "drive.googleapis.com",
    "gmail.googleapis.com",
)

REQUIRED_PROJECT_APIS: tuple[str, ...] = (
    "drive.googleapis.com",
    "gmail.googleapis.com",
    "groupsmigration.googleapis.com",
    "iam.googleapis.com",
    "iamcredentials.googleapis.com",
    "iap.googleapis.com",
    "vault.googleapis.com",
)

SERVICE_ACCOUNT_TOKEN_CREATOR_ROLE = "roles/iam.serviceAccountTokenCreator"


@dataclass(slots=True, frozen=True)
class ServiceAccountInfo:
    """Metadata for a GCP IAM service account (no static key generated)."""

    name: str
    email: str
    unique_id: str
    project_id: str


@dataclass(slots=True, frozen=True)
class GmailProjectQuotaInfo:
    """Gmail API per-user and per-project quota limits from Cloud Quotas API v1."""

    project_id: str
    units_per_minute_per_user: GmailQuotaSetting | None = None
    previous_units_per_minute_per_user: int | None = None
    units_per_minute_per_project: int | Literal["unlimited"] | None = None
    previous_units_per_minute_per_project: int | None = None


def _parse_quota_dimension_value(
    info: Mapping[str, Any],
) -> int | Literal["unlimited"] | None:
    """Extract the first dimension's integer or ``-1`` (unlimited) quota value."""
    dims = info.get("dimensionsInfos")
    if not isinstance(dims, list) or not dims:
        return None
    first: object = cast(list[object], dims)[0]
    if not isinstance(first, Mapping):
        return None
    details = cast(Mapping[str, Any], first).get("details")
    if not isinstance(details, Mapping):
        return None
    raw_val = cast(Mapping[str, Any], details).get("value")
    if isinstance(raw_val, bool) or raw_val is None:
        return None
    try:
        parsed = int(str(raw_val).strip())
    except ValueError:
        return None
    if parsed == -1:
        return "unlimited"
    if parsed >= 0:
        return parsed
    return None


def parse_cloud_quotas_gmail_response(
    project_id: str,
    payload: Mapping[str, Any],
) -> GmailProjectQuotaInfo:
    """Parse a Cloud Quotas API v1 ``quotaInfos`` response for ``gmail.googleapis.com``."""
    raw_infos = payload.get("quotaInfos")
    if not isinstance(raw_infos, list):
        return GmailProjectQuotaInfo(project_id=project_id)

    per_user: GmailQuotaSetting | None = None
    prev_per_user: int | None = None
    per_project: int | Literal["unlimited"] | None = None
    prev_per_project: int | None = None

    for item in cast(list[object], raw_infos):
        if not isinstance(item, Mapping):
            continue
        info = cast(Mapping[str, Any], item)
        quota_id = str(info.get("quotaId", "")).strip()
        value = _parse_quota_dimension_value(info)
        if value is None:
            continue
        if quota_id == "totalQueryCostPerMinutePerUser":
            if value == "unlimited" or value >= MIN_GMAIL_QUOTA_PER_MINUTE:
                per_user = value
        elif quota_id == "defaultPerMinutePerUser":
            if isinstance(value, int) and value > 0:
                prev_per_user = value
        elif quota_id == "totalQueryCostPerMinutePerProject":
            per_project = value
        elif quota_id == "defaultPerMinutePerProject" and isinstance(value, int) and value > 0:
            prev_per_project = value

    return GmailProjectQuotaInfo(
        project_id=project_id,
        units_per_minute_per_user=per_user,
        previous_units_per_minute_per_user=prev_per_user,
        units_per_minute_per_project=per_project,
        previous_units_per_minute_per_project=prev_per_project,
    )


class CloudSetupClient:
    """Encapsulates CRM v1, Service Usage v1, IAM v1, IAP v1, and Cloud Quotas v1 calls."""

    def __init__(
        self,
        *,
        crm_service: Any,
        serviceusage_service: Any | None = None,
        iam_service: Any | None = None,
        iap_service: Any | None = None,
        authorized_http: Any | None = None,
        credentials: Any | None = None,
        base_http: GybHttp | None = None,
        config_dir: Path | None = None,
        limiter: AdaptiveRateLimiter | None = None,
        max_retries: int = 10,
        hosted_domain: str | None = None,
    ) -> None:
        self._crm = crm_service
        self._serviceusage = serviceusage_service
        self._iam = iam_service
        self._iap = iap_service
        self._authorized_http = authorized_http
        self._credentials = credentials
        self._base_http = base_http
        self._config_dir = config_dir
        self._limiter = limiter if limiter is not None else AdaptiveRateLimiter()
        self._max_retries = max_retries
        self.hosted_domain: str | None = hosted_domain

    @classmethod
    def from_credentials(
        cls,
        credentials: Any,
        *,
        http: GybHttp | None = None,
        config_dir: Path | None = None,
        limiter: AdaptiveRateLimiter | None = None,
        max_retries: int = 10,
        hosted_domain: str | None = None,
    ) -> CloudSetupClient:
        """Build a ``CloudSetupClient`` bound to bootstrap user credentials."""
        base_http = http if http is not None else create_http()
        authorized_http = ThreadSafeAuthorizedHttp(credentials, http=base_http)
        crm = build_google_service(
            "cloudresourcemanager",
            "v1",
            http=authorized_http,
            config_dir=config_dir,
        )
        return cls(
            crm_service=crm,
            authorized_http=authorized_http,
            credentials=credentials,
            base_http=base_http,
            config_dir=config_dir,
            limiter=limiter,
            max_retries=max_retries,
            hosted_domain=hosted_domain,
        )

    def revoke_access_token(self) -> bool:
        """Revoke the short-lived ``cloud-platform`` access token held by this client."""
        if self._credentials is None:
            return False
        token = getattr(self._credentials, "token", None)
        if not isinstance(token, str) or not token.strip():
            return False
        revoked = revoke_raw_token(token.strip(), http=self._base_http)
        with contextlib.suppress(AttributeError, TypeError):
            self._credentials.token = None
        return revoked

    def _get_serviceusage(self) -> Any:
        if self._serviceusage is None:
            self._serviceusage = build_google_service(
                "serviceusage",
                "v1",
                http=self._authorized_http,
                config_dir=self._config_dir,
            )
        return self._serviceusage

    def _get_iam(self) -> Any:
        if self._iam is None:
            self._iam = build_google_service(
                "iam",
                "v1",
                http=self._authorized_http,
                config_dir=self._config_dir,
            )
        return self._iam

    def _get_iap(self) -> Any:
        if self._iap is None:
            self._iap = build_google_service(
                "iap",
                "v1",
                http=self._authorized_http,
                config_dir=self._config_dir,
            )
        return self._iap

    # --- Cloud Resource Manager v1 ---

    def create_project(self, project_id: str, *, name: str = "GYB Project") -> dict[str, Any]:
        """Initiate creation of a new GCP project and return the long-running operation."""
        body = {"projectId": project_id, "name": name}
        return cast(
            dict[str, Any],
            execute_with_retry(
                lambda: self._crm.projects().create(body=body).execute(),
                limiter=self._limiter,
                max_retries=self._max_retries,
            ),
        )

    def get_operation(self, operation_name: str) -> dict[str, Any]:
        """Fetch status of a Cloud Resource Manager long-running operation."""
        return cast(
            dict[str, Any],
            execute_with_retry(
                lambda: self._crm.operations().get(name=operation_name).execute(),
                limiter=self._limiter,
                max_retries=self._max_retries,
            ),
        )

    def list_projects(self, project_filter: str | None = None) -> list[dict[str, Any]]:
        """List GCP projects visible to the authenticated user."""
        projects: list[dict[str, Any]] = []
        page_token: str | None = None
        while True:
            kwargs: dict[str, Any] = {}
            if project_filter:
                kwargs["filter"] = project_filter
            if page_token:
                kwargs["pageToken"] = page_token

            def _do_list(kw: dict[str, Any] = kwargs) -> dict[str, Any]:
                return cast(dict[str, Any], self._crm.projects().list(**kw).execute())

            response = execute_with_retry(
                _do_list,
                limiter=self._limiter,
                max_retries=self._max_retries,
            )
            page_items = response.get("projects")
            if isinstance(page_items, list):
                for item in cast(list[object], page_items):
                    if isinstance(item, dict):
                        projects.append(cast(dict[str, Any], item))
            next_token = response.get("nextPageToken")
            if not isinstance(next_token, str) or not next_token:
                break
            page_token = next_token
        return projects

    def delete_project(
        self,
        project_id: str,
        *,
        soft_errors: bool = True,
    ) -> dict[str, Any] | None:
        """Delete a GCP project by ID."""
        return cast(
            dict[str, Any] | None,
            execute_with_retry(
                lambda: self._crm.projects().delete(projectId=project_id).execute(),
                limiter=self._limiter,
                max_retries=self._max_retries,
                soft_errors=soft_errors,
            ),
        )

    def search_organizations(self, domain: str) -> list[dict[str, Any]]:
        """Search Cloud Organizations by Workspace domain."""
        response = cast(
            dict[str, Any],
            execute_with_retry(
                lambda: (
                    self._crm.organizations().search(body={"filter": f"domain:{domain}"}).execute()
                ),
                limiter=self._limiter,
                max_retries=self._max_retries,
            ),
        )
        orgs = response.get("organizations")
        if not isinstance(orgs, list):
            return []
        return [
            cast(dict[str, Any], item)
            for item in cast(list[object], orgs)
            if isinstance(item, dict)
        ]

    def get_organization_iam_policy(self, organization_name: str) -> dict[str, Any]:
        """Fetch IAM policy for a Cloud Organization."""
        return cast(
            dict[str, Any],
            execute_with_retry(
                lambda: (
                    self._crm.organizations()
                    .getIamPolicy(resource=organization_name, body={})
                    .execute()
                ),
                limiter=self._limiter,
                max_retries=self._max_retries,
            ),
        )

    def set_organization_iam_policy(
        self,
        organization_name: str,
        policy: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Update IAM policy for a Cloud Organization."""
        return cast(
            dict[str, Any],
            execute_with_retry(
                lambda: (
                    self._crm.organizations()
                    .setIamPolicy(resource=organization_name, body={"policy": dict(policy)})
                    .execute()
                ),
                limiter=self._limiter,
                max_retries=self._max_retries,
            ),
        )

    # --- Service Usage v1 ---

    def enable_service(self, project_id: str, api_name: str) -> dict[str, Any]:
        """Enable a Google API service on ``project_id``."""
        su = self._get_serviceusage()
        service_resource = f"projects/{project_id}/services/{api_name}"
        return cast(
            dict[str, Any],
            execute_with_retry(
                lambda: su.services().enable(name=service_resource).execute(),
                limiter=self._limiter,
                max_retries=self._max_retries,
                throw_reasons=("failedPrecondition",),
            ),
        )

    # --- IAM v1 (Keyless Service Account) ---

    def create_service_account(
        self,
        project_id: str,
        account_id: str,
        *,
        display_name: str = "GYB Project Service Account",
    ) -> ServiceAccountInfo:
        """Create a GCP service account without generating any static JSON key file."""
        iam = self._get_iam()
        body = {
            "accountId": account_id,
            "serviceAccount": {"displayName": display_name},
        }
        response = cast(
            dict[str, Any],
            execute_with_retry(
                lambda: (
                    iam.projects()
                    .serviceAccounts()
                    .create(name=f"projects/{project_id}", body=body)
                    .execute()
                ),
                limiter=self._limiter,
                max_retries=self._max_retries,
            ),
        )
        return ServiceAccountInfo(
            name=str(response.get("name", "")),
            email=str(response.get("email", "")),
            unique_id=str(response.get("uniqueId", "")),
            project_id=str(response.get("projectId", project_id)),
        )

    def get_service_account(
        self,
        project_id: str,
        service_account_email: str,
    ) -> ServiceAccountInfo:
        """Retrieve metadata (including ``uniqueId`` / client ID) for a service account."""
        iam = self._get_iam()
        resource = f"projects/{project_id}/serviceAccounts/{service_account_email}"
        response = cast(
            dict[str, Any],
            execute_with_retry(
                lambda: iam.projects().serviceAccounts().get(name=resource).execute(),
                limiter=self._limiter,
                max_retries=self._max_retries,
            ),
        )
        return ServiceAccountInfo(
            name=str(response.get("name", resource)),
            email=str(response.get("email", service_account_email)),
            unique_id=str(response.get("uniqueId", "")),
            project_id=str(response.get("projectId", project_id)),
        )

    def grant_service_account_token_creator(
        self,
        sa_resource_name: str,
        member: str,
        *,
        extra_members: Sequence[str] = (),
    ) -> dict[str, Any]:
        """Grant ``roles/iam.serviceAccountTokenCreator`` on ``sa_resource_name``."""
        iam = self._get_iam()
        policy = cast(
            dict[str, Any],
            execute_with_retry(
                lambda: (
                    iam.projects()
                    .serviceAccounts()
                    .getIamPolicy(resource=sa_resource_name)
                    .execute()
                ),
                limiter=self._limiter,
                max_retries=self._max_retries,
                retry_status_codes=(404,),
            ),
        )
        raw_bindings = policy.get("bindings")
        bindings: list[dict[str, Any]] = []
        if isinstance(raw_bindings, list):
            bindings = [
                cast(dict[str, Any], b)
                for b in cast(list[object], raw_bindings)
                if isinstance(b, dict)
            ]

        all_members = list(dict.fromkeys([member, *extra_members]))
        target_binding: dict[str, Any] | None = None
        for binding in bindings:
            if binding.get("role") == SERVICE_ACCOUNT_TOKEN_CREATOR_ROLE:
                target_binding = binding
                break

        if target_binding is None:
            bindings.append({"role": SERVICE_ACCOUNT_TOKEN_CREATOR_ROLE, "members": all_members})
        else:
            existing_members = target_binding.get("members")
            member_list: list[str] = []
            if isinstance(existing_members, list):
                member_list = [str(m) for m in cast(list[object], existing_members)]
            for m in all_members:
                if m not in member_list:
                    member_list.append(m)
            target_binding["members"] = member_list

        updated_policy = dict(policy)
        updated_policy["bindings"] = bindings
        return cast(
            dict[str, Any],
            execute_with_retry(
                lambda: (
                    iam.projects()
                    .serviceAccounts()
                    .setIamPolicy(resource=sa_resource_name, body={"policy": updated_policy})
                    .execute()
                ),
                limiter=self._limiter,
                max_retries=self._max_retries,
            ),
        )

    # --- IAP v1 (OAuth Consent Brand) ---

    def create_oauth_brand(
        self,
        project_id: str,
        *,
        support_email: str,
        application_title: str = "GYB",
    ) -> dict[str, Any] | None:
        """Configure the internal OAuth consent screen brand for ``project_id``."""
        iap = self._get_iap()
        body = {
            "applicationTitle": application_title,
            "supportEmail": support_email,
        }

        def _do_brand() -> dict[str, Any]:
            req = iap.projects().brands().create(parent=f"projects/{project_id}", body=body)
            return cast(dict[str, Any], req.execute())

        return execute_with_retry(
            _do_brand,
            limiter=self._limiter,
            max_retries=self._max_retries,
            throw_reasons=("badRequest",),
        )

    # --- Cloud Quotas v1 (Gmail API Quota Inspection) ---

    def get_gmail_quota_info(self, project_id: str) -> GmailProjectQuotaInfo:
        """Query Cloud Quotas API v1 for ``gmail.googleapis.com`` quota limits on ``project_id``."""
        authorized_http = self._authorized_http
        if authorized_http is None:
            raise ApiError("Cloud Quotas API requires an authenticated HTTP transport.")

        encoded_project = urllib.parse.quote(project_id, safe="")
        url = (
            f"{CLOUD_QUOTAS_API_BASE}/projects/{encoded_project}/locations/global/"
            "services/gmail.googleapis.com/quotaInfos"
        )

        def _do_get() -> dict[str, Any]:
            resp, content = authorized_http.request(
                url,
                method="GET",
                headers={"Accept": "application/json"},
            )
            status_raw = getattr(resp, "status", None)
            if status_raw is None and isinstance(resp, Mapping):
                status_raw = cast(Mapping[str, Any], resp).get("status")
            try:
                status_code = int(status_raw) if status_raw is not None else 0
            except (TypeError, ValueError):
                status_code = 0
            if status_code < 200 or status_code >= 300:
                content_bytes = (
                    content if isinstance(content, bytes) else str(content).encode("utf-8")
                )
                raise HttpError(cast(Any, resp), content_bytes, uri=url)
            try:
                parsed = json.loads(
                    content.decode("utf-8") if isinstance(content, bytes) else str(content)
                )
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ApiError(f"Invalid JSON from Cloud Quotas API: {exc}") from exc
            if not isinstance(parsed, dict):
                raise ApiError("Unexpected response format from Cloud Quotas API.")
            return cast(dict[str, Any], parsed)

        payload = execute_with_retry(
            _do_get,
            limiter=self._limiter,
            max_retries=self._max_retries,
        )
        return parse_cloud_quotas_gmail_response(project_id, payload)


__all__ = [
    "CLOUD_QUOTAS_API_BASE",
    "CONSUMER_PROJECT_APIS",
    "REQUIRED_PROJECT_APIS",
    "SERVICE_ACCOUNT_TOKEN_CREATOR_ROLE",
    "CloudSetupClient",
    "GmailProjectQuotaInfo",
    "ServiceAccountInfo",
    "parse_cloud_quotas_gmail_response",
]
