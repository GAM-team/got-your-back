"""End-to-end integration tests for WP-06 auth & project commands against MockGoogleServer.

Exercises real ``modern-httplib2`` HTTP connections, ``googleapiclient`` discovery
(CRM v1, Service Usage v1, IAM v1, IAP v1, OAuth2 v2), keyless ADC ``iam.Signer``
delegation, token revocation, legacy ``oauth2service.json`` advisor, and keyless
GCP project creation/deletion.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any, cast

import google.auth
import google.auth.exceptions
import google.auth.iam
import pytest
from click.testing import CliRunner
from google.oauth2.credentials import Credentials

from gyb.actions.project import PROJECT_REQUIRED_APIS
from gyb.auth.scopes import DWD_CHECK_SCOPES
from gyb.auth.store import save_token, token_file_path
from gyb.cli.main import cli
from gyb.config.settings import load_project_config
from tests.integration.mock_google_server import MockGoogleServer

TARGET_EMAIL = "alice@workspace.example.com"
ADMIN_EMAIL = "admin@workspace.example.com"
SA_EMAIL = "gyb-sa@gyb-demo-proj.iam.gserviceaccount.com"
SA_CLIENT_ID = "108877665544332211009"


class _FakeWifCredentials:
    """Minimal keyless WIF credential stub compatible with google.auth.iam.Signer."""

    service_account_email = SA_EMAIL
    universe_domain = "googleapis.com"
    valid = True
    token = "mock-wif-source-token"

    def refresh(self, request: Any) -> None:
        self.valid = True
        self.token = "mock-wif-source-token"

    def before_request(self, request: Any, method: str, url: str, headers: dict[str, str]) -> None:
        headers["Authorization"] = f"Bearer {self.token}"


@pytest.fixture
def mock_server(monkeypatch: pytest.MonkeyPatch) -> Iterator[MockGoogleServer]:
    """Start a local MockGoogleServer and redirect discovery + OAuth/IAM endpoints to it."""
    with MockGoogleServer(userinfo_email=TARGET_EMAIL) as server:
        server.patch_discovery(monkeypatch)
        monkeypatch.setattr(
            google.auth.iam,
            "_IAM_SIGN_ENDPOINT",
            f"{server.base_url}/v1/projects/-/serviceAccounts/{{}}:signBlob",
        )
        monkeypatch.setattr(
            "gyb.auth.adc.DEFAULT_OAUTH_TOKEN_URI",
            f"{server.base_url}/token",
        )
        monkeypatch.setattr(
            "gyb.auth.oauth.GOOGLE_REVOKE_URI",
            f"{server.base_url}/revoke",
        )
        monkeypatch.setattr(
            "gyb.actions.project.DEFAULT_OAUTH_TOKEN_URI",
            f"{server.base_url}/token",
        )
        monkeypatch.setattr(
            "gyb.api.cloud_setup.CLOUD_QUOTAS_API_BASE",
            f"{server.base_url}/v1",
        )
        yield server


class TestE2ECheckServiceAccountAndAuth:
    """E2E tests for check-service-account (PASS & FAIL), auth status, and revoke."""

    def test_e2e_check_service_account_keyless_adc_pass_and_fail(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        mock_server: MockGoogleServer,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # Register the SA in mock IAM v1 so projects/-/serviceAccounts/{sa_email} returns uniqueId
        mock_server.service_accounts[SA_EMAIL] = {
            "name": f"projects/gyb-demo-proj/serviceAccounts/{SA_EMAIL}",
            "projectId": "gyb-demo-proj",
            "uniqueId": SA_CLIENT_ID,
            "email": SA_EMAIL,
        }

        def _fake_default(**_kw: Any) -> tuple[Any, str]:
            return (_FakeWifCredentials(), "gyb-demo-proj")

        monkeypatch.setattr(google.auth, "default", _fake_default)

        # 1. All 4 DwD scopes authorized -> PASS (exit 0)
        mock_server.dwd_authorized_scopes = set(DWD_CHECK_SCOPES.values())
        res_pass = cli_runner.invoke(
            cli,
            ["check-service-account", "-e", TARGET_EMAIL, "--no-update-check"],
        )
        assert res_pass.exit_code == 0, res_pass.output
        assert (
            f"All scopes passed! Service account {SA_CLIENT_ID} is fully authorized."
            in res_pass.output
        )
        assert res_pass.output.count("PASS") == 4
        # Verify real IAM Signer HTTP calls occurred against the local mock server!
        assert len(mock_server.signed_blobs) == 4
        assert all(b["service_account"] == SA_EMAIL for b in mock_server.signed_blobs)

        # 2. Remove mail.google.com from authorized DwD scopes -> partial PASS + FAIL (exit 3)
        #    Directs admin to Edit existing Client ID safely without overwriteClientId=true
        mock_server.dwd_authorized_scopes = set(DWD_CHECK_SCOPES.values()) - {
            "https://mail.google.com/"
        }
        res_fail = cli_runner.invoke(
            cli,
            ["auth", "check-service-account", "-e", TARGET_EMAIL, "--no-update-check"],
        )
        assert res_fail.exit_code == 3, res_fail.output
        assert "FAIL" in res_fail.output
        assert "PASS" in res_fail.output
        assert "https://admin.google.com/ac/owl/domainwidedelegation" in res_fail.output
        assert SA_CLIENT_ID in res_fail.output
        assert "https://mail.google.com/" in res_fail.output
        assert "overwriteClientId=true" not in res_fail.output

        # 3. Zero scopes authorized (brand-new SA) -> pre-populated DwD URL (no overwriteClientId)
        mock_server.dwd_authorized_scopes = set()
        res_fresh = cli_runner.invoke(
            cli,
            ["auth", "check-service-account", "-e", TARGET_EMAIL, "--no-update-check"],
        )
        assert res_fresh.exit_code == 3, res_fresh.output
        assert "https://admin.google.com/ac/owl/domainwidedelegation?" in res_fresh.output
        assert f"clientIdToAdd={SA_CLIENT_ID}" in res_fresh.output
        assert "clientScopeToAdd=" in res_fresh.output
        assert "overwriteClientId" not in res_fresh.output

    def test_e2e_auth_status_and_unconfigured_adc_error(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # Even if an old oauth2service.json sits in config_dir, GYB 2 honors ADC only
        (isolated_env / "oauth2service.json").write_text(
            json.dumps({"client_email": "legacy-sa@old-proj.iam.gserviceaccount.com"}),
            encoding="utf-8",
        )

        def no_adc(**kw: Any) -> Any:
            err_cls: Any = google.auth.exceptions.DefaultCredentialsError
            raise err_cls("No ADC configured")

        monkeypatch.setattr(google.auth, "default", no_adc)

        # 1. gyb auth status displays unconfigured ADC
        status_res = cli_runner.invoke(
            cli,
            ["auth", "status", "-e", TARGET_EMAIL, "--no-update-check"],
        )
        assert status_res.exit_code == 0, status_res.output
        assert "Active ADC Credential Type: unconfigured" in status_res.output

        # 2. gyb check-service-account raises AuthError (exit 9) with ADC setup guidance
        check_res = cli_runner.invoke(
            cli,
            ["check-service-account", "-e", TARGET_EMAIL, "--no-update-check"],
        )
        assert check_res.exit_code == 9, check_res.output
        assert (
            "gcloud auth application-default login --impersonate-service-account="
            in check_res.output
        )

    def test_e2e_revoke_deletes_json_and_legacy_cfg_over_http(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        mock_server: MockGoogleServer,
    ) -> None:
        creds_ctor: Any = Credentials
        creds = creds_ctor(
            token="mock-access-1",
            refresh_token="mock-refresh-to-revoke",
            token_uri=f"{mock_server.base_url}/token",
            client_id="cid",
            client_secret="csec",
            scopes=["https://mail.google.com/"],
        )
        tok_path = save_token(isolated_env, TARGET_EMAIL, creds)
        legacy_cfg = isolated_env / f"{TARGET_EMAIL}.cfg"
        legacy_cfg.write_text(json.dumps({"refresh_token": "old-tok"}), encoding="utf-8")

        res = cli_runner.invoke(cli, ["revoke", "-e", TARGET_EMAIL, "--no-update-check"])
        assert res.exit_code == 0, res.output
        assert "mock-refresh-to-revoke" in mock_server.revoked_tokens
        assert not tok_path.exists()
        assert not legacy_cfg.exists()
        assert not token_file_path(isolated_env, TARGET_EMAIL).exists()


class TestE2EProjectCreateAndDelete:
    """E2E tests for gyb project create / delete over real local HTTP discovery."""

    def test_e2e_project_create_and_delete_keyless(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        mock_server: MockGoogleServer,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # Stub bootstrap PKCE OAuth flow to return mock online Workspace credentials (with hd claim)
        def fake_bootstrap_pkce(actor_email: str, scopes: Any, **kwargs: Any) -> Credentials:
            assert list(scopes) == [
                "openid",
                "https://www.googleapis.com/auth/userinfo.email",
                "https://www.googleapis.com/auth/cloud-platform",
            ]
            assert kwargs.get("access_type") == "online"
            assert kwargs.get("save") is False
            assert kwargs.get("verify_email") is True
            hdr = base64.urlsafe_b64encode(b'{"alg":"RS256"}').rstrip(b"=").decode()
            claims_raw = json.dumps({"email": actor_email, "hd": "example.com"}).encode()
            body = base64.urlsafe_b64encode(claims_raw).rstrip(b"=").decode()
            creds_ctor: Any = Credentials
            return cast(
                Credentials,
                creds_ctor(token="mock-bootstrap-crm-token", id_token=f"{hdr}.{body}.sig"),
            )

        def _noop_sleep(_seconds: float) -> None:
            return None

        monkeypatch.setattr("gyb.actions.project.run_pkce_oauth_flow", fake_bootstrap_pkce)
        monkeypatch.setattr("gyb.actions.project.time.sleep", _noop_sleep)
        monkeypatch.setattr(
            "gyb.actions.project.generate_project_id",
            lambda: "gyb-project-e2e-001-xyz",
        )

        # Configure mock OAuth validation to accept our test client_id / client_secret
        desktop_cid = "123456-desktop.apps.googleusercontent.com"
        desktop_csec = "GOCSPX-test-secret"
        mock_server.valid_oauth_clients = {(desktop_cid, desktop_csec)}

        # Run `gyb create-project` (legacy alias for `gyb project create`)
        create_res = cli_runner.invoke(
            cli,
            ["create-project", "-e", ADMIN_EMAIL, "--no-update-check"],
            input=f"{desktop_cid}\n{desktop_csec}\n",
        )
        assert create_res.exit_code == 0, create_res.output

        pid = "gyb-project-e2e-001-xyz"
        sa_email = f"gyb-sa@{pid}.iam.gserviceaccount.com"
        sa_resource = f"projects/{pid}/serviceAccounts/{sa_email}"

        # 1. Project created in mock CRM
        assert pid in mock_server.gcp_projects

        # 2. All bundled required APIs enabled (including iamcredentials.googleapis.com!)
        assert set(mock_server.enabled_services[pid]) == set(PROJECT_REQUIRED_APIS)
        assert "iamcredentials.googleapis.com" in mock_server.enabled_services[pid]

        # 3. Keyless Service Account created WITHOUT calling keys.create
        assert sa_email in mock_server.service_accounts
        assert mock_server.service_account_keys_created == []

        # 4. roles/iam.serviceAccountTokenCreator bound to user:<admin_email>
        sa_policy = mock_server.sa_iam_policies[sa_resource]
        assert any(
            b.get("role") == "roles/iam.serviceAccountTokenCreator"
            and f"user:{ADMIN_EMAIL}" in b.get("members", [])
            for b in sa_policy.get("bindings", [])
        )

        # 5. IAP OAuth consent brand created
        assert pid in mock_server.oauth_brands

        # 6. config.toml and client_secrets.json written accurately
        cfg = load_project_config(isolated_env)
        assert cfg.project_id == pid
        assert cfg.service_account_email == sa_email
        assert cfg.service_account_client_id == mock_server.service_accounts[sa_email]["uniqueId"]

        secrets_file = isolated_env / "client_secrets.json"
        assert secrets_file.is_file()
        secrets_json = json.loads(secrets_file.read_text(encoding="utf-8"))
        assert secrets_json["installed"]["client_id"] == desktop_cid
        assert secrets_json["installed"]["client_secret"] == desktop_csec
        assert secrets_json["installed"]["project_id"] == pid

        # 7. Running `gyb project create` again without --force fails with exit 5
        dup_res = cli_runner.invoke(
            cli,
            ["project", "create", "-e", ADMIN_EMAIL, "--no-update-check"],
        )
        assert dup_res.exit_code == 5

        # 8. Delete the created project via `gyb delete-projects --filter current --yes`
        del_res = cli_runner.invoke(
            cli,
            [
                "delete-projects",
                "-e",
                ADMIN_EMAIL,
                "--filter",
                "current",
                "--yes",
                "--no-update-check",
            ],
        )
        assert del_res.exit_code == 0, del_res.output
        assert pid in mock_server.deleted_projects
