"""GCP project bootstrap client (CRM, Service Usage, IAM, IAP) for ``gyb project``."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from gyb.api.rate_limit import AdaptiveRateLimiter, execute_with_retry
from gyb.api.transport import (
    GybHttp,
    ThreadSafeAuthorizedHttp,
    build_google_service,
    create_http,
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

# Embedded bootstrap OAuth client used solely for `gyb project create` / `delete`
BOOTSTRAP_CLIENT_ID = "297408095146-fug707qsjv4ikron0hugpevbrjhkmsk7.apps.googleusercontent.com"
BOOTSTRAP_CLIENT_SECRET = "qM3dP8f_4qedwzWQE1VR4zzU"

SERVICE_ACCOUNT_TOKEN_CREATOR_ROLE = "roles/iam.serviceAccountTokenCreator"


@dataclass(slots=True, frozen=True)
class ServiceAccountInfo:
    """Metadata for a GCP IAM service account (no static key generated)."""

    name: str
    email: str
    unique_id: str
    project_id: str


class CloudSetupClient:
    """Encapsulates CRM v1, Service Usage v1, IAM v1, and IAP v1 calls for project setup."""

    def __init__(
        self,
        *,
        crm_service: Any,
        serviceusage_service: Any | None = None,
        iam_service: Any | None = None,
        iap_service: Any | None = None,
        authorized_http: Any | None = None,
        config_dir: Path | None = None,
        limiter: AdaptiveRateLimiter | None = None,
        max_retries: int = 10,
    ) -> None:
        self._crm = crm_service
        self._serviceusage = serviceusage_service
        self._iam = iam_service
        self._iap = iap_service
        self._authorized_http = authorized_http
        self._config_dir = config_dir
        self._limiter = limiter if limiter is not None else AdaptiveRateLimiter()
        self._max_retries = max_retries

    @classmethod
    def from_credentials(
        cls,
        credentials: Any,
        *,
        http: GybHttp | None = None,
        config_dir: Path | None = None,
        limiter: AdaptiveRateLimiter | None = None,
        max_retries: int = 10,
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
            config_dir=config_dir,
            limiter=limiter,
            max_retries=max_retries,
        )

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

    def list_enabled_services(self, project_id: str) -> list[str]:
        """List short service names (e.g. ``'gmail.googleapis.com'``) enabled on a project."""
        su = self._get_serviceusage()
        parent = f"projects/{project_id}"
        enabled: list[str] = []
        page_token: str | None = None

        while True:
            kwargs: dict[str, Any] = {
                "parent": parent,
                "filter": "state:ENABLED",
                "fields": "nextPageToken,services(name)",
            }
            if page_token:
                kwargs["pageToken"] = page_token

            def _do_list_su(kw: dict[str, Any] = kwargs) -> dict[str, Any]:
                return cast(dict[str, Any], su.services().list(**kw).execute())

            response = execute_with_retry(
                _do_list_su,
                limiter=self._limiter,
                max_retries=self._max_retries,
            )
            services = response.get("services")
            if isinstance(services, list):
                for entry in cast(list[object], services):
                    if isinstance(entry, dict):
                        full_name = str(cast(dict[str, Any], entry).get("name", ""))
                        short = full_name.rsplit("/", 1)[-1]
                        if short:
                            enabled.append(short)
            next_token = response.get("nextPageToken")
            if not isinstance(next_token, str) or not next_token:
                break
            page_token = next_token

        return enabled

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
    ) -> dict[str, Any]:
        """Grant ``roles/iam.serviceAccountTokenCreator`` on ``sa_resource_name`` to ``member``."""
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

        target_binding: dict[str, Any] | None = None
        for binding in bindings:
            if binding.get("role") == SERVICE_ACCOUNT_TOKEN_CREATOR_ROLE:
                target_binding = binding
                break

        if target_binding is None:
            bindings.append({"role": SERVICE_ACCOUNT_TOKEN_CREATOR_ROLE, "members": [member]})
        else:
            existing_members = target_binding.get("members")
            member_list: list[str] = []
            if isinstance(existing_members, list):
                member_list = [str(m) for m in cast(list[object], existing_members)]
            if member not in member_list:
                member_list.append(member)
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


__all__ = [
    "BOOTSTRAP_CLIENT_ID",
    "BOOTSTRAP_CLIENT_SECRET",
    "REQUIRED_PROJECT_APIS",
    "SERVICE_ACCOUNT_TOKEN_CREATOR_ROLE",
    "CloudSetupClient",
    "ServiceAccountInfo",
]
