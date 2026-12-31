"""Unit tests for WP-06 auth/project actions, CLI commands/aliases, and --version TLS probe."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any, cast
from unittest.mock import MagicMock

import google.auth
import google.auth.exceptions
import google.auth.iam
import pytest
from click.testing import CliRunner
from google.oauth2 import service_account
from google.oauth2.credentials import Credentials

from gyb.actions.check_sa import (
    AuthLoginOptions,
    build_dwd_admin_url,
    run_auth_login,
    run_auth_revoke,
    run_auth_status,
    run_check_service_account,
)
from gyb.actions.project import (
    BOOTSTRAP_OAUTH_CLIENT_ID,
    BOOTSTRAP_OAUTH_CLIENT_SECRET,
    ORG_PROJECT_CREATOR_ROLE,
    PROJECT_REQUIRED_APIS,
    SERVICE_ACCOUNT_ID,
    ProjectCreateOptions,
    ProjectDeleteOptions,
    generate_project_id,
    run_project_create,
    run_project_delete,
    validate_oauth_client_credentials,
    write_client_secrets_file,
)
from gyb.api.cloud_setup import REQUIRED_PROJECT_APIS, CloudSetupClient, ServiceAccountInfo
from gyb.api.transport import TlsProbeResult
from gyb.auth.scopes import DWD_CHECK_SCOPES, SCOPE_DRIVE_APPDATA, SCOPE_EMAIL, SCOPE_GMAIL_MODIFY
from gyb.auth.store import save_token, token_file_path
from gyb.cli.main import cli
from gyb.config.constants import AuthMode
from gyb.config.settings import (
    GlobalOptions,
    ProjectConfig,
    load_project_config,
    save_project_config,
)
from gyb.exceptions import (
    ApiError,
    AuthError,
    ConfigError,
    DelegationCheckFailedError,
    MissingClientSecretsError,
    TokenRefreshError,
    TransportError,
)


def _make_fake_creds(
    email_scopes: list[str] | None = None,
    *,
    token: str = "tok-123",
    refresh_token: str | None = "ref-456",
) -> Credentials:
    creds_ctor: Any = Credentials
    return cast(
        Credentials,
        creds_ctor(
            token=token,
            refresh_token=refresh_token,
            token_uri="https://oauth2.googleapis.com/token",
            client_id="cid-1",
            client_secret="csec-1",
            scopes=email_scopes or [SCOPE_EMAIL, SCOPE_GMAIL_MODIFY, SCOPE_DRIVE_APPDATA],
        ),
    )


class TestAuthLoginAndRevoke:
    """Unit tests for gyb auth login and gyb auth revoke / gyb revoke."""

    def test_auth_login_force_and_scope_flags(
        self,
        isolated_env: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        captured: dict[str, Any] = {}

        def fake_pkce(email: str, scopes: Any, **kwargs: Any) -> Credentials:
            captured["email"] = email
            captured["scopes"] = tuple(scopes)
            captured["headless"] = kwargs.get("headless")
            creds = _make_fake_creds(list(scopes))
            save_token(isolated_env, email, creds)
            return creds

        monkeypatch.setattr("gyb.actions.check_sa.run_pkce_oauth_flow", fake_pkce)
        lines: list[str] = []
        opts = GlobalOptions(email="alice@example.com", config_dir=isolated_env)

        report = run_auth_login(
            opts,
            AuthLoginOptions(
                headless=True,
                scopes_preset="full",
                include_groups=True,
                include_quota=False,
                force=True,
            ),
            http=MagicMock(),
            output_fn=lines.append,
        )

        assert report.email == "alice@example.com"
        assert report.reauthenticated is True
        assert report.token_path == token_file_path(isolated_env, "alice@example.com")
        assert "https://mail.google.com/" in captured["scopes"]
        assert "https://www.googleapis.com/auth/apps.groups.migration" in captured["scopes"]
        assert SCOPE_DRIVE_APPDATA not in captured["scopes"]
        assert captured["headless"] is True
        assert any("Token saved to:" in line for line in lines)

    def test_auth_revoke_rejects_adc_with_exit_5(self, isolated_env: Path) -> None:
        opts = GlobalOptions(
            email="alice@example.com",
            auth_mode=AuthMode.ADC,
            config_dir=isolated_env,
        )
        with pytest.raises(AuthError) as exc_info:
            run_auth_revoke(opts)
        assert exc_info.value.exit_code == 5

    def test_auth_revoke_removes_json_and_legacy_cfg_immediately(
        self,
        isolated_env: Path,
        cli_runner: CliRunner,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        email = "bob@example.com"
        save_token(isolated_env, email, _make_fake_creds())
        legacy_cfg = isolated_env / f"{email}.cfg"
        legacy_cfg.write_text(json.dumps({"refresh_token": "old-ref"}), encoding="utf-8")

        revoked_calls: list[tuple[str, str]] = []
        fake_http = MagicMock()

        def fake_request(uri: str, method: str = "GET", body: str = "", **kwargs: Any) -> Any:
            revoked_calls.append((method, uri))
            return (MagicMock(status=200), b"{}")

        def _fake_http_factory(_opts: Any) -> Any:
            return fake_http

        fake_http.request.side_effect = fake_request
        monkeypatch.setattr("gyb.actions.check_sa.create_action_http", _fake_http_factory)

        res = cli_runner.invoke(cli, ["revoke", "-e", email, "--no-update-check"])
        assert res.exit_code == 0, res.output
        assert "Revoked OAuth token for bob@example.com" in res.output
        assert not token_file_path(isolated_env, email).exists()
        assert not legacy_cfg.exists()
        assert len(revoked_calls) == 1
        assert revoked_calls[0][1] == "https://oauth2.googleapis.com/revoke"

        # Second revoke when no token exists is a clean no-op
        res2 = cli_runner.invoke(cli, ["auth", "revoke", "-e", email, "--no-update-check"])
        assert res2.exit_code == 0
        assert "No stored OAuth token found" in res2.output

        # Top-level revoke with -s exits 5
        res_sa = cli_runner.invoke(cli, ["revoke", "-s", "-e", email, "--no-update-check"])
        assert res_sa.exit_code == 5


class TestCheckServiceAccountAndStatus:
    """Unit tests for gyb auth check-service-account and gyb auth status."""

    def test_check_service_account_keyless_adc_pass_and_iam_client_id(
        self,
        isolated_env: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        class FakeWifCreds:
            service_account_email = "gyb-sa@demo-proj.iam.gserviceaccount.com"
            valid = True
            token = "wif-tok"

        def _fake_default(**_kw: Any) -> tuple[Any, str]:
            return (FakeWifCreds(), "demo-proj")

        def _fake_signer(**_kw: Any) -> Any:
            return MagicMock()

        monkeypatch.setattr(google.auth, "default", _fake_default)
        monkeypatch.setattr(google.auth.iam, "Signer", _fake_signer)

        real_sa_cls = service_account.Credentials

        class _FakeDelegatedSA:
            def __new__(cls, **kwargs: Any) -> Any:
                m = MagicMock(spec=real_sa_cls)
                m.token = f"delegated:{' '.join(kwargs['scopes'])}"
                m.refresh.return_value = None
                return m

        monkeypatch.setattr(service_account, "Credentials", _FakeDelegatedSA)

        iam_svc = MagicMock()
        iam_get = iam_svc.projects.return_value.serviceAccounts.return_value.get
        iam_get.return_value.execute.return_value = {"uniqueId": "109876543210987654321"}

        oa2_svc = MagicMock()

        def fake_tokeninfo(*, access_token: str) -> Any:
            scopes_str = access_token.split(":", 1)[1]
            req = MagicMock()
            req.execute.return_value = {
                "email": "user@example.com",
                "scope": scopes_str,
            }
            return req

        oa2_svc.tokeninfo.side_effect = fake_tokeninfo

        lines: list[str] = []
        opts = GlobalOptions(email="user@example.com", config_dir=isolated_env)
        report = run_check_service_account(
            opts,
            http=MagicMock(),
            oauth2_service=oa2_svc,
            iam_service=iam_svc,
            output_fn=lines.append,
        )

        assert report.all_passed is True
        assert report.client_id == "109876543210987654321"
        assert len(report.results) == 4
        assert all(r.passed for r in report.results)
        assert any(
            "All scopes passed! Service account 109876543210987654321 is fully authorized." in line
            for line in lines
        )

    def test_check_service_account_partial_fail_prints_dwd_url_and_exits_3(
        self,
        isolated_env: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        save_project_config(
            isolated_env,
            ProjectConfig(
                project_id="demo-proj",
                service_account_email="gyb-sa@demo-proj.iam.gserviceaccount.com",
                service_account_client_id="555444333222111",
            ),
        )

        class FakeUserAdc:
            valid = True
            token = "user-tok"

        def _fake_default(**_kw: Any) -> tuple[Any, str]:
            return (FakeUserAdc(), "demo-proj")

        def _fake_signer(**_kw: Any) -> Any:
            return MagicMock()

        monkeypatch.setattr(google.auth, "default", _fake_default)
        monkeypatch.setattr(google.auth.iam, "Signer", _fake_signer)

        real_sa_cls = service_account.Credentials

        class _FakeDelegatedSA:
            def __new__(cls, **kwargs: Any) -> Any:
                m = MagicMock(spec=real_sa_cls)
                req_scopes = kwargs["scopes"]
                if "https://mail.google.com/" in req_scopes:
                    err_cls: Any = google.auth.exceptions.RefreshError
                    m.refresh.side_effect = err_cls("unauthorized_client")
                else:
                    m.token = f"delegated:{' '.join(req_scopes)}"
                return m

        monkeypatch.setattr(service_account, "Credentials", _FakeDelegatedSA)

        # IAM read fails -> must fall back to config.toml service_account_client_id
        iam_svc = MagicMock()
        iam_get = iam_svc.projects.return_value.serviceAccounts.return_value.get
        iam_get.return_value.execute.side_effect = RuntimeError("permission denied")

        def _fake_tokeninfo(*, access_token: str) -> Any:
            return MagicMock(
                execute=MagicMock(
                    return_value={
                        "email": "user@example.com",
                        "scope": access_token.split(":", 1)[1],
                    }
                )
            )

        oa2_svc = MagicMock()
        oa2_svc.tokeninfo.side_effect = _fake_tokeninfo

        lines: list[str] = []
        opts = GlobalOptions(email="user@example.com", config_dir=isolated_env)
        with pytest.raises(DelegationCheckFailedError) as exc_info:
            run_check_service_account(
                opts,
                http=MagicMock(),
                oauth2_service=oa2_svc,
                iam_service=iam_svc,
                output_fn=lines.append,
            )

        assert exc_info.value.exit_code == 3
        combined = "\n".join(lines)
        assert "FAIL" in combined
        assert "PASS" in combined
        assert "https://admin.google.com/ac/owl/domainwidedelegation" in combined
        assert "555444333222111" in combined
        assert "overwriteClientId=true" not in combined

        # Brand-new SA (0 scopes passed) emits pre-populated add URL without overwriteClientId=true
        expected_url = build_dwd_admin_url(
            "555444333222111",
            tuple(sorted(set(DWD_CHECK_SCOPES.values()))),
        )
        assert "clientIdToAdd=555444333222111" in expected_url
        assert "clientScopeToAdd=" in expected_url
        assert "overwriteClientId" not in expected_url
        assert "overwriteClientId=true" in build_dwd_admin_url(
            "555444333222111",
            tuple(sorted(set(DWD_CHECK_SCOPES.values()))),
            overwrite=True,
        )

    def test_check_service_account_requires_adc_and_ignores_oauth2service_json(
        self,
        isolated_env: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        (isolated_env / "oauth2service.json").write_text(
            json.dumps({"client_email": "old-sa@proj.iam.gserviceaccount.com"}),
            encoding="utf-8",
        )

        def raise_no_adc(**kw: Any) -> Any:
            err_cls: Any = google.auth.exceptions.DefaultCredentialsError
            raise err_cls("no adc")

        monkeypatch.setattr(google.auth, "default", raise_no_adc)

        opts = GlobalOptions(email="user@example.com", config_dir=isolated_env)
        with pytest.raises(AuthError) as exc_info:
            run_check_service_account(opts, http=MagicMock())

        assert exc_info.value.exit_code == 9
        assert "gcloud auth application-default login" in str(exc_info.value)

    def test_auth_status_reports_tokens_adc_and_legacy_cfg_files(
        self,
        isolated_env: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        write_client_secrets_file(
            isolated_env,
            project_id="gyb-project-abc-def-ghi",
            client_id="cid-99",
            client_secret="csec-99",
        )
        save_project_config(
            isolated_env,
            ProjectConfig(
                project_id="gyb-project-abc-def-ghi",
                service_account_email="gyb-sa@gyb-project-abc-def-ghi.iam.gserviceaccount.com",
                service_account_client_id="1234567890",
            ),
        )
        save_token(isolated_env, "alice@example.com", _make_fake_creds())
        (isolated_env / "legacy@example.com.cfg").write_text("{}", encoding="utf-8")

        def raise_no_adc(**kw: Any) -> Any:
            err_cls: Any = google.auth.exceptions.DefaultCredentialsError
            raise err_cls("no adc")

        monkeypatch.setattr(google.auth, "default", raise_no_adc)

        lines: list[str] = []
        opts = GlobalOptions(email="alice@example.com", config_dir=isolated_env)
        report = run_auth_status(opts, output_fn=lines.append)

        assert report.client_secrets_present is True
        assert report.token_present is True
        assert report.adc_type == "unconfigured"
        assert (
            report.service_account_email == "gyb-sa@gyb-project-abc-def-ghi.iam.gserviceaccount.com"
        )
        assert len(report.legacy_cfg_files) == 1

        output = "\n".join(lines)
        assert f"Config Directory: {isolated_env}" in output
        assert "OAuth client_secrets.json: present" in output
        assert "3LO Token (alice@example.com): present" in output
        assert "Active ADC Credential Type: unconfigured" in output
        assert "legacy@example.com.cfg" in output


class TestProjectCreateAndDelete:
    """Unit tests for gyb project create / delete and top-level aliases."""

    def test_generate_project_id_format(self) -> None:
        pid = generate_project_id()
        assert pid.startswith("gyb-")
        assert len(pid) == 8
        suffix = pid.removeprefix("gyb-")
        assert len(suffix) == 4
        assert suffix.isalnum()
        assert suffix == suffix.lower()

    def test_project_create_guard_existing_client_secrets_exits_5(
        self,
        isolated_env: Path,
    ) -> None:
        (isolated_env / "client_secrets.json").write_text("{}", encoding="utf-8")
        opts = GlobalOptions(email="admin@example.com", config_dir=isolated_env)
        with pytest.raises(ConfigError) as exc_info:
            run_project_create(opts, ProjectCreateOptions(force=False))
        assert exc_info.value.exit_code == 5

    def test_project_create_full_flow_with_org_iam_and_tos_recovery_keyless(
        self,
        isolated_env: Path,
    ) -> None:
        client = MagicMock(spec=CloudSetupClient)
        client.create_project.return_value = {"name": "operations/pc.gyb-project-111-222-333"}
        # 1st attempt: No org perm -> auto-grants roles/resourcemanager.projectCreator
        # 2nd attempt: ToS violation -> prompts user
        # 3rd attempt: succeeds!
        client.get_operation.side_effect = [
            {"done": True, "error": {"message": "No permission to create project in organization"}},
            {
                "done": True,
                "error": {
                    "details": [
                        {"violations": [{"description": "Callers must accept Terms of Service"}]}
                    ]
                },
            },
            {"done": False},
            {"done": True},
        ]
        client.search_organizations.return_value = [{"name": "organizations/999"}]
        client.get_organization_iam_policy.return_value = {"bindings": []}
        client.create_service_account.return_value = ServiceAccountInfo(
            name="projects/gyb-project-111-222-333/serviceAccounts/gyb-sa@gyb-project-111-222-333.iam.gserviceaccount.com",
            email="gyb-sa@gyb-project-111-222-333.iam.gserviceaccount.com",
            unique_id="98765432109876543210",
            project_id="gyb-project-111-222-333",
        )
        # IAP brand 400 ignored softly
        client.create_oauth_brand.side_effect = ApiError(
            "brand exists", status_code=400, reason="badRequest"
        )

        # Fake HTTP for OAuth client validation: 1st invalid, 2nd invalid_grant (valid!)
        fake_http = MagicMock()
        fake_http.request.side_effect = [
            (
                MagicMock(status=401),
                json.dumps(
                    {"error": "invalid_client", "error_description": "Unauthorized"}
                ).encode(),
            ),
            (
                MagicMock(status=400),
                json.dumps(
                    {"error": "invalid_grant", "error_description": "Malformed auth code."}
                ).encode(),
            ),
        ]

        # Inputs: ToS press enter, bad creds, then good client id (w/ leading blank) & secret
        inputs = iter(
            [
                "",
                "bad-id",
                "bad-sec",
                "",
                "good-client-id.apps.googleusercontent.com",
                "good-secret",
            ]
        )
        lines: list[str] = []
        opts = GlobalOptions(email="admin@example.com", config_dir=isolated_env)

        report = run_project_create(
            opts,
            ProjectCreateOptions(force=False),
            cloud_client=client,
            http=fake_http,
            project_id="gyb-project-111-222-333",
            is_tty=True,
            sleeper=lambda _s: None,
            input_fn=lambda _p: next(inputs),
            output_fn=lines.append,
        )

        assert report.project_id == "gyb-project-111-222-333"
        assert report.enabled_apis == PROJECT_REQUIRED_APIS
        assert "iam.googleapis.com" in report.enabled_apis
        assert "iamcredentials.googleapis.com" in report.enabled_apis

        # Org IAM self-grant happened
        client.set_organization_iam_policy.assert_called_once()
        org_policy_arg = client.set_organization_iam_policy.call_args.args[1]
        assert org_policy_arg["bindings"][0]["role"] == ORG_PROJECT_CREATOR_ROLE
        assert "user:admin@example.com" in org_policy_arg["bindings"][0]["members"]

        # Keyless SA created with account_id="gyb-sa" and tokenCreator granted
        assert report.service_account is not None
        client.create_service_account.assert_called_once_with(
            "gyb-project-111-222-333",
            account_id=SERVICE_ACCOUNT_ID,
            display_name="GYB Project Service Account",
        )
        client.grant_service_account_token_creator.assert_called_once_with(
            report.service_account.name,
            "user:admin@example.com",
            extra_members=(
                "serviceAccount:gyb-sa@gyb-project-111-222-333.iam.gserviceaccount.com",
            ),
        )

        # config.toml persisted cleanly
        saved_cfg = load_project_config(isolated_env)
        assert saved_cfg.project_id == "gyb-project-111-222-333"
        assert (
            saved_cfg.service_account_email
            == "gyb-sa@gyb-project-111-222-333.iam.gserviceaccount.com"
        )
        assert saved_cfg.service_account_client_id == "98765432109876543210"

        # client_secrets.json written with 0600 permissions
        secrets_data = json.loads(report.client_secrets_path.read_text(encoding="utf-8"))
        assert secrets_data["installed"]["client_id"] == "good-client-id.apps.googleusercontent.com"
        assert secrets_data["installed"]["client_secret"] == "good-secret"
        assert secrets_data["installed"]["project_id"] == "gyb-project-111-222-333"
        if os.name != "nt":
            mode = stat.S_IMODE(report.client_secrets_path.stat().st_mode)
            assert mode == 0o600

    def test_bootstrap_oauth_client_constants(self) -> None:
        assert BOOTSTRAP_OAUTH_CLIENT_ID.startswith("297408095146-")
        assert len(BOOTSTRAP_OAUTH_CLIENT_SECRET) > 10

    def test_validate_oauth_client_credentials_variants(self) -> None:
        http = MagicMock()
        http.request.return_value = (
            MagicMock(status=400),
            json.dumps({"error": "invalid_grant", "error_description": "Bad code"}).encode(),
        )
        assert validate_oauth_client_credentials("cid", "sec", http=http) is True

        http.request.return_value = (
            MagicMock(status=401),
            json.dumps(
                {
                    "error": "invalid_client",
                    "error_description": "The OAuth client was not found.",
                }
            ).encode(),
        )
        msgs: list[str] = []
        assert (
            validate_oauth_client_credentials("bad", "sec", http=http, output_fn=msgs.append)
            is False
        )
        assert any("Invalid Client ID" in m for m in msgs)

    def test_project_delete_filters_confirm_and_current(self, isolated_env: Path) -> None:
        write_client_secrets_file(
            isolated_env,
            project_id="gyb-project-aaa-bbb-ccc",
            client_id="cid",
            client_secret="sec",
        )
        client = MagicMock(spec=CloudSetupClient)
        opts = GlobalOptions(email="admin@example.com", config_dir=isolated_env)

        # 1. Declining confirmation aborts without calling delete_project
        aborted = run_project_delete(
            opts,
            ProjectDeleteOptions(project_filter="current", yes=False),
            cloud_client=client,
            is_tty=True,
            confirm_fn=lambda _p: False,
            output_fn=lambda _s: None,
        )
        assert aborted.aborted is True
        assert aborted.deleted_project_ids == ()
        client.delete_project.assert_not_called()

        # 2. --yes deletes current project
        deleted = run_project_delete(
            opts,
            ProjectDeleteOptions(project_filter="current", yes=True),
            cloud_client=client,
            is_tty=True,
            output_fn=lambda _s: None,
        )
        assert deleted.deleted_project_ids == ("gyb-project-aaa-bbb-ccc",)
        client.delete_project.assert_called_once_with("gyb-project-aaa-bbb-ccc", soft_errors=True)

        # 3. Filter 'gyb' queries id:gyb-* and skips DELETE_REQUESTED
        client.reset_mock()
        client.list_projects.return_value = [
            {"projectId": "gyb-a1b2", "lifecycleState": "ACTIVE"},
            {"projectId": "gyb-project-111-111-111", "lifecycleState": "ACTIVE"},
            {"projectId": "gyb-project-222-222-222", "lifecycleState": "DELETE_REQUESTED"},
        ]
        res_gyb = run_project_delete(
            opts,
            ProjectDeleteOptions(project_filter="gyb", yes=True),
            cloud_client=client,
            is_tty=False,
            output_fn=lambda _s: None,
        )
        client.list_projects.assert_called_once_with("id:gyb-*")
        assert res_gyb.deleted_project_ids == ("gyb-a1b2", "gyb-project-111-111-111")

        # 4. Invalid filter raises ConfigError (exit 3)
        with pytest.raises(ConfigError) as exc_info:
            run_project_delete(
                opts,
                ProjectDeleteOptions(project_filter="INVALID PROJECT!", yes=True),
                cloud_client=client,
            )
        assert exc_info.value.exit_code == 3

        # 5. Missing client_secrets.json and config.toml on 'current' -> exit 14
        (isolated_env / "client_secrets.json").unlink()
        with pytest.raises(MissingClientSecretsError) as miss_exc:
            run_project_delete(
                opts,
                ProjectDeleteOptions(project_filter="current", yes=True),
                cloud_client=client,
            )
        assert miss_exc.value.exit_code == 14

    def test_required_project_apis_unified_single_source_of_truth(self) -> None:
        assert PROJECT_REQUIRED_APIS == REQUIRED_PROJECT_APIS

    def test_project_create_retries_transient_iam_grant_and_collision(
        self,
        isolated_env: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        generated = iter(["gyb-coll", "gyb-ok99"])
        monkeypatch.setattr("gyb.actions.project.generate_project_id", lambda: next(generated))

        client = MagicMock(spec=CloudSetupClient)
        client.list_projects.return_value = []
        # 1st create_project collides (409); 2nd succeeds with regenerated gyb-ok99
        client.create_project.side_effect = [
            ApiError("Requested entity already exists", status_code=409, reason="alreadyExists"),
            {"name": "operations/pc.gyb-ok99"},
        ]
        client.get_operation.return_value = {"done": True}
        client.create_service_account.return_value = ServiceAccountInfo(
            name="projects/gyb-ok99/serviceAccounts/gyb-sa@gyb-ok99.iam.gserviceaccount.com",
            email="gyb-sa@gyb-ok99.iam.gserviceaccount.com",
            unique_id="12345678901234567890",
            project_id="gyb-ok99",
        )
        # Transient IAM propagation failures: 400 "does not exist", 404, 409, then success
        client.grant_service_account_token_creator.side_effect = [
            ApiError("User admin@pdl.jaylee.us does not exist.", status_code=400),
            ApiError("Service account not found", status_code=404),
            ApiError("Concurrent policy change", status_code=409),
            {"bindings": []},
        ]
        client.create_oauth_brand.side_effect = ApiError(
            "bad request", status_code=400, reason="badRequest"
        )

        fake_http = MagicMock()
        fake_http.request.return_value = (
            MagicMock(status=400),
            json.dumps({"error": "invalid_grant", "error_description": "Malformed code"}).encode(),
        )
        inputs = iter(["cid.apps.googleusercontent.com", "secret-val"])
        sleeps: list[float] = []
        lines: list[str] = []
        client.hosted_domain = "pdl.jaylee.us"
        opts = GlobalOptions(email="admin@pdl.jaylee.us", config_dir=isolated_env)

        report = run_project_create(
            opts,
            ProjectCreateOptions(force=False),
            cloud_client=client,
            http=fake_http,
            is_tty=True,
            sleeper=sleeps.append,
            input_fn=lambda _p: next(inputs),
            output_fn=lines.append,
        )

        assert report.project_id == "gyb-ok99"
        assert client.create_project.call_count == 2
        assert client.grant_service_account_token_creator.call_count == 4
        # 5.0s for project LRO poll, then 2.0, 4.0, 8.0s for IAM grant exponential backoff
        assert sleeps == [5.0, 2.0, 4.0, 8.0]
        assert any("gyb-coll" in line and "gyb-ok99" in line for line in lines)
        assert any("IAM propagation pending" in line for line in lines)
        assert any(
            "gyb auth check-service-account --email admin@pdl.jaylee.us --service-account" in line
            for line in lines
        )

    def test_project_create_iam_grant_non_retryable_and_exhaustion(
        self,
        isolated_env: Path,
    ) -> None:
        client = MagicMock(spec=CloudSetupClient)
        client.list_projects.return_value = []
        client.create_project.return_value = {"name": "operations/pc.gyb-fail"}
        client.get_operation.return_value = {"done": True}
        client.create_service_account.return_value = ServiceAccountInfo(
            name="projects/gyb-fail/serviceAccounts/gyb-sa@gyb-fail.iam.gserviceaccount.com",
            email="gyb-sa@gyb-fail.iam.gserviceaccount.com",
            unique_id="1234567890",
            project_id="gyb-fail",
        )
        # Non-retryable 403 fails immediately without IAM backoff sleeps
        client.grant_service_account_token_creator.side_effect = ApiError(
            "Permission denied", status_code=403
        )
        sleeps: list[float] = []
        opts = GlobalOptions(email="admin@example.com", config_dir=isolated_env)
        with pytest.raises(ApiError) as exc_403:
            run_project_create(
                opts,
                ProjectCreateOptions(force=False),
                cloud_client=client,
                project_id="gyb-fail",
                is_tty=False,
                sleeper=sleeps.append,
                output_fn=lambda _s: None,
            )
        assert exc_403.value.status_code == 403
        assert sleeps == [5.0]

        # Exhausting all 7 exponential backoff retries (~120s total) re-raises the 400
        client.grant_service_account_token_creator.reset_mock()
        client.grant_service_account_token_creator.side_effect = ApiError(
            "User ghost@gmail.com does not exist.", status_code=400
        )
        sleeps.clear()
        with pytest.raises(ApiError) as exc_400:
            run_project_create(
                opts,
                ProjectCreateOptions(force=False),
                cloud_client=client,
                project_id="gyb-fail",
                is_tty=False,
                sleeper=sleeps.append,
                output_fn=lambda _s: None,
            )
        assert exc_400.value.status_code == 400
        assert client.grant_service_account_token_creator.call_count == 8
        assert sleeps == [5.0, 2.0, 4.0, 8.0, 16.0, 30.0, 30.0, 30.0]
        assert "gmail.googleapis.com" in REQUIRED_PROJECT_APIS
        assert "iamcredentials.googleapis.com" in REQUIRED_PROJECT_APIS
        assert "groupsmigration.googleapis.com" in REQUIRED_PROJECT_APIS
        assert "drive.googleapis.com" in REQUIRED_PROJECT_APIS
        assert len(REQUIRED_PROJECT_APIS) == 7

    def test_project_delete_tracks_failures_and_cli_exits_nonzero(
        self,
        isolated_env: Path,
        cli_runner: CliRunner,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        client = MagicMock(spec=CloudSetupClient)
        client.list_projects.return_value = [
            {"projectId": "gyb-project-aaa-111-111", "lifecycleState": "ACTIVE"},
            {"projectId": "gyb-project-bbb-222-222", "lifecycleState": "ACTIVE"},
        ]

        # Partial failure: first succeeds, second returns None (soft API failure)
        client.delete_project.side_effect = [{}, None]
        lines: list[str] = []
        opts = GlobalOptions(email="admin@example.com", config_dir=isolated_env)
        rep = run_project_delete(
            opts,
            ProjectDeleteOptions(project_filter="gyb", yes=True),
            cloud_client=client,
            is_tty=False,
            output_fn=lines.append,
        )
        assert rep.deleted_project_ids == ("gyb-project-aaa-111-111",)
        assert rep.failed_project_ids == ("gyb-project-bbb-222-222",)
        assert any("gyb-project-aaa-111-111 Deleted" in line for line in lines)
        assert not any("gyb-project-bbb-222-222 Deleted" in line for line in lines)
        assert "Failed to delete project gyb-project-bbb-222-222" in capsys.readouterr().err

        # CLI partial failure -> exit 7; total failure -> exit 1
        def _fake_auth_bootstrap(*_a: Any, **_kw: Any) -> Any:
            return client

        monkeypatch.setattr(
            "gyb.actions.project._authenticate_bootstrap_client",
            _fake_auth_bootstrap,
        )
        delete_args = [
            "project",
            "delete",
            "-e",
            "admin@example.com",
            "--filter",
            "gyb",
            "-y",
            "--no-update-check",
        ]
        client.delete_project.side_effect = [{}, None]
        res_partial = cli_runner.invoke(cli, delete_args)
        assert res_partial.exit_code == 7, res_partial.output
        assert "gyb-project-bbb-222-222" in res_partial.output

        client.delete_project.side_effect = [None, None]
        res_all_fail = cli_runner.invoke(cli, delete_args)
        assert res_all_fail.exit_code == 1, res_all_fail.output
        assert "Failed to delete GCP project(s)" in res_all_fail.output

    def test_project_create_reuse_project_id_existing_sa_and_consumer_skips_sa(
        self,
        isolated_env: Path,
        tmp_path: Path,
    ) -> None:
        # 1. Workspace account reusing --project-id with an existing gyb-sa
        ws_client = MagicMock(spec=CloudSetupClient)
        ws_client.hosted_domain = "pdl.jaylee.us"
        ws_client.create_service_account.side_effect = ApiError(
            "Service account gyb-sa already exists",
            status_code=409,
            reason="alreadyExists",
        )
        ws_client.get_service_account.return_value = ServiceAccountInfo(
            name="projects/my-existing-proj/serviceAccounts/gyb-sa@my-existing-proj.iam.gserviceaccount.com",
            email="gyb-sa@my-existing-proj.iam.gserviceaccount.com",
            unique_id="12345678901234567890",
            project_id="my-existing-proj",
        )
        ws_client.create_oauth_brand.side_effect = ApiError(
            "brand exists",
            status_code=409,
            reason="alreadyExists",
        )
        fake_http = MagicMock()
        fake_http.request.return_value = (
            MagicMock(status=400),
            json.dumps({"error": "invalid_grant"}).encode(),
        )
        inputs = iter(["cid.apps.googleusercontent.com", "csec"])
        ws_lines: list[str] = []
        ws_opts = GlobalOptions(email="admin@pdl.jaylee.us", config_dir=isolated_env)

        ws_report = run_project_create(
            ws_opts,
            ProjectCreateOptions(project_id="my-existing-proj"),
            cloud_client=ws_client,
            http=fake_http,
            is_tty=True,
            sleeper=lambda _s: None,
            input_fn=lambda _p: next(inputs),
            output_fn=ws_lines.append,
        )
        assert ws_report.project_id == "my-existing-proj"
        assert ws_report.service_account is not None
        ws_client.create_project.assert_not_called()
        ws_client.get_service_account.assert_called_once_with(
            "my-existing-proj",
            "gyb-sa@my-existing-proj.iam.gserviceaccount.com",
        )
        ws_joined = "\n".join(ws_lines)
        assert "Configuring existing GCP project 'my-existing-proj'" in ws_joined
        assert "Google Workspace account detected (domain: pdl.jaylee.us)." in ws_joined

        # 2. Consumer account (no hd claim) skips SA, IAM grant, and IAP brand
        consumer_dir = tmp_path / "consumer-cfg"
        consumer_client = MagicMock(spec=CloudSetupClient)
        consumer_client.hosted_domain = ""
        consumer_inputs = iter(["cid2.apps.googleusercontent.com", "csec2"])
        consumer_lines: list[str] = []
        consumer_opts = GlobalOptions(email="consumer-nocal@gmail.com", config_dir=consumer_dir)

        consumer_report = run_project_create(
            consumer_opts,
            ProjectCreateOptions(project_id="gyb-c123"),
            cloud_client=consumer_client,
            http=fake_http,
            is_tty=True,
            sleeper=lambda _s: None,
            input_fn=lambda _p: next(consumer_inputs),
            output_fn=consumer_lines.append,
        )
        assert consumer_report.project_id == "gyb-c123"
        assert consumer_report.service_account is None
        assert consumer_report.enabled_apis == ("drive.googleapis.com", "gmail.googleapis.com")
        consumer_client.create_service_account.assert_not_called()
        consumer_client.grant_service_account_token_creator.assert_not_called()
        consumer_client.create_oauth_brand.assert_not_called()
        saved_consumer_cfg = load_project_config(consumer_dir)
        assert saved_consumer_cfg.project_id == "gyb-c123"
        assert saved_consumer_cfg.service_account_email is None
        consumer_joined = "\n".join(consumer_lines)
        assert "Personal Google account detected" in consumer_joined
        assert "Google Auth Platform" in consumer_joined
        assert "External" in consumer_joined
        assert "Test users" in consumer_joined
        assert "Desktop app" in consumer_joined
        assert "gyb auth login --email consumer-nocal@gmail.com" in consumer_joined

    def test_detect_hosted_domain_id_token_and_userinfo_fallback(
        self,
        isolated_env: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        import base64
        from types import SimpleNamespace

        from gyb.actions.project import detect_hosted_domain

        def _make_jwt(claims: dict[str, Any]) -> str:
            hdr = base64.urlsafe_b64encode(b'{"alg":"RS256"}').rstrip(b"=").decode()
            body = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
            return f"{hdr}.{body}.sig"

        http = MagicMock()
        # 1. Workspace account with hd in verified id_token -> zero extra HTTP calls
        ws_creds = SimpleNamespace(
            id_token=_make_jwt({"email": "admin@pdl.jaylee.us", "hd": "pdl.jaylee.us"}),
            token="tok-ws",
        )
        assert detect_hosted_domain(ws_creds, http=http) == "pdl.jaylee.us"
        http.request.assert_not_called()

        # 2. Consumer account (no hd in id_token and no hd in userinfo) -> None
        http.request.return_value = (
            MagicMock(status=200),
            json.dumps({"email": "consumer-nocal@gmail.com"}).encode(),
        )
        consumer_creds = SimpleNamespace(
            id_token=_make_jwt({"email": "consumer-nocal@gmail.com"}),
            token="tok-consumer",
        )
        assert detect_hosted_domain(consumer_creds, http=http) is None
        http.request.assert_called_once()

        # 3. Missing id_token falls back to userinfo hd claim
        http.reset_mock()
        http.request.return_value = (
            MagicMock(status=200),
            json.dumps({"email": "admin@corp.example", "hd": "corp.example"}).encode(),
        )
        fallback_creds = SimpleNamespace(id_token=None, token="tok-fb")
        assert detect_hosted_domain(fallback_creds, http=http) == "corp.example"

        # 4. Bootstrap auth requests online-only (no refresh token), openid + email + cloud-platform
        captured: dict[str, Any] = {}

        def _fake_pkce(email: str, scopes: Any, **kwargs: Any) -> Any:
            captured["email"] = email
            captured["scopes"] = tuple(scopes)
            captured["kwargs"] = kwargs
            return ws_creds

        fake_client = MagicMock(spec=CloudSetupClient)
        fake_client.list_projects.return_value = []

        def _fake_from_creds(_c: Any, **kw: Any) -> Any:
            fake_client.hosted_domain = kw.get("hosted_domain")
            return fake_client

        monkeypatch.setattr("gyb.actions.project.run_pkce_oauth_flow", _fake_pkce)
        monkeypatch.setattr(
            "gyb.actions.project.CloudSetupClient.from_credentials", _fake_from_creds
        )
        run_project_delete(
            GlobalOptions(email="admin@pdl.jaylee.us", config_dir=isolated_env),
            ProjectDeleteOptions(project_filter="gyb", yes=True),
            http=http,
            is_tty=False,
            output_fn=lambda _s: None,
        )
        assert captured["kwargs"]["access_type"] == "online"
        assert captured["kwargs"]["save"] is False
        assert captured["kwargs"]["verify_email"] is True
        assert "openid" in captured["scopes"]
        assert "https://www.googleapis.com/auth/userinfo.email" in captured["scopes"]
        assert "https://www.googleapis.com/auth/cloud-platform" in captured["scopes"]
        assert fake_client.hosted_domain == "pdl.jaylee.us"

    def test_project_create_warns_existing_gyb_projects_and_checks_config_dir_writable(
        self,
        isolated_env: Path,
        tmp_path: Path,
    ) -> None:
        # 1. Config dir pointing to an existing regular file fails upfront before any GCP call
        not_a_dir = tmp_path / "regular-file"
        not_a_dir.write_text("x", encoding="utf-8")
        client = MagicMock(spec=CloudSetupClient)
        with pytest.raises(ConfigError, match="not writable"):
            run_project_create(
                GlobalOptions(email="admin@example.com", config_dir=not_a_dir),
                cloud_client=client,
            )
        client.create_project.assert_not_called()

        # 2. Existing active gyb-project-* emits reuse warning (#572)
        client.list_projects.return_value = [
            {"projectId": "gyb-project-old-111-222", "lifecycleState": "ACTIVE"}
        ]
        client.create_project.return_value = {"name": "operations/pc.gyb-project-new-111-222"}
        client.get_operation.return_value = {"done": True}
        client.create_service_account.return_value = ServiceAccountInfo(
            name="projects/gyb-project-new-111-222/serviceAccounts/gyb-sa@gyb-project-new-111-222.iam.gserviceaccount.com",
            email="gyb-sa@gyb-project-new-111-222.iam.gserviceaccount.com",
            unique_id="111",
            project_id="gyb-project-new-111-222",
        )
        fake_http = MagicMock()
        fake_http.request.return_value = (
            MagicMock(status=400),
            json.dumps({"error": "invalid_grant"}).encode(),
        )
        inputs = iter(["cid.apps.googleusercontent.com", "csec"])
        lines: list[str] = []
        run_project_create(
            GlobalOptions(email="admin@example.com", config_dir=isolated_env),
            cloud_client=client,
            http=fake_http,
            project_id="gyb-project-new-111-222",
            is_tty=True,
            sleeper=lambda _s: None,
            input_fn=lambda _p: next(inputs),
            output_fn=lines.append,
        )
        joined = "\n".join(lines)
        assert "Found 1 existing GYB GCP project(s): gyb-project-old-111-222" in joined
        assert "--project-id" in joined

    def test_auth_status_displays_active_project_id_and_mismatch_warning(
        self,
        isolated_env: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        save_project_config(isolated_env, ProjectConfig(project_id="proj-from-toml"))
        write_client_secrets_file(
            isolated_env,
            project_id="proj-from-secrets",
            client_id="cid",
            client_secret="csec",
        )

        def _no_adc(*_a: Any, **_kw: Any) -> Any:
            err_cls: Any = google.auth.exceptions.DefaultCredentialsError
            raise err_cls("none")

        monkeypatch.setattr("gyb.actions.check_sa.load_adc_source_credentials", _no_adc)
        lines: list[str] = []
        run_auth_status(
            GlobalOptions(config_dir=isolated_env),
            output_fn=lines.append,
        )
        text = "\n".join(lines)
        assert "Active GCP Project ID: proj-from-toml" in text
        assert "differs from client_secrets.json project (proj-from-secrets)" in text

    def test_project_delete_non_tty_requires_yes(self, isolated_env: Path) -> None:
        # Regression (#577): destructive project delete in non-TTY without --yes raises ConfigError
        write_client_secrets_file(
            isolated_env,
            project_id="gyb-project-aaa-bbb-ccc",
            client_id="cid",
            client_secret="sec",
        )
        client = MagicMock(spec=CloudSetupClient)
        opts = GlobalOptions(email="admin@example.com", config_dir=isolated_env)
        with pytest.raises(ConfigError, match="non-interactive mode without --yes"):
            run_project_delete(
                opts,
                ProjectDeleteOptions(project_filter="current", yes=False),
                cloud_client=client,
                is_tty=False,
                output_fn=lambda _s: None,
            )
        client.delete_project.assert_not_called()

    def test_readonly_scope_adc_dwd_config_and_write_guard(
        self,
        isolated_env: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from gyb.actions._common import (
            _should_use_adc,  # pyright: ignore[reportPrivateUsage]
            build_gmail_client,
        )
        from gyb.auth.scopes import (
            DWD_READONLY_CHECK_SCOPES,
            SCOPE_GMAIL_INSERT,
            SCOPE_GMAIL_READONLY,
            canonicalize_adc_scopes,
        )

        # 1. canonicalize_adc_scopes preserves gmail.readonly when readonly=True
        assert canonicalize_adc_scopes([SCOPE_GMAIL_READONLY], readonly=True) == (
            SCOPE_GMAIL_READONLY,
        )
        with pytest.raises(ConfigError, match="requires write access"):
            canonicalize_adc_scopes([SCOPE_GMAIL_INSERT], readonly=True)

        # 2. [auth].adc_readonly persists in config.toml and blocks write commands (#576)
        save_project_config(
            isolated_env,
            ProjectConfig(
                project_id="ro-proj",
                service_account_email="gyb-sa@ro-proj.iam.gserviceaccount.com",
                adc_readonly=True,
            ),
        )
        loaded = load_project_config(isolated_env)
        assert loaded.adc_readonly is True

        opts = GlobalOptions(email="user@example.com", config_dir=isolated_env)
        # AuthMode.AUTO detects keyless ADC when config.toml has service_account_email
        assert _should_use_adc(opts, "user@example.com") is True

        with pytest.raises(ConfigError, match="--readonly-scope"):
            build_gmail_client(opts, command_name="restore", target_email="user@example.com")

        # 3. check-service-account --readonly passes when ONLY read-only scopes are authorized
        #    (and https://mail.google.com/ is NOT authorized)
        fake_sa = MagicMock()
        fake_sa.service_account_email = "gyb-sa@ro-proj.iam.gserviceaccount.com"
        fake_sa.client_id = "999888777"
        authorized_scopes: set[str] = set(DWD_READONLY_CHECK_SCOPES.values())

        def _fake_load_adc(*_a: Any, **_kw: Any) -> Any:
            return fake_sa

        def _fake_delegated(_src: Any, **kw: Any) -> Any:
            req = set(kw["scopes"])
            if not req.issubset(authorized_scopes):
                raise TokenRefreshError("unauthorized_client")
            m = MagicMock()
            m.token = "tok:" + ",".join(kw["scopes"])
            return m

        oa2 = MagicMock()

        def _tokeninfo(access_token: str) -> Any:
            scopes_part = access_token.split(":", 1)[1].replace(",", " ")
            req = MagicMock()
            req.execute.return_value = {"email": "user@example.com", "scope": scopes_part}
            return req

        oa2.tokeninfo.side_effect = _tokeninfo
        monkeypatch.setattr("gyb.actions.check_sa.load_adc_source_credentials", _fake_load_adc)
        monkeypatch.setattr("gyb.actions.check_sa.create_delegated_credentials", _fake_delegated)

        lines: list[str] = []
        rep = run_check_service_account(
            GlobalOptions(email="user@example.com", config_dir=isolated_env, readonly_scope=True),
            readonly=True,
            oauth2_service=oa2,
            output_fn=lines.append,
        )
        assert rep.all_passed is True
        assert {r.scope for r in rep.results} == set(DWD_READONLY_CHECK_SCOPES.values())
        assert any("read-only scopes" in line for line in lines)

        # 4. If https://mail.google.com/ IS authorized on the SA, --readonly detects RW scope,
        #    warns clearly, gives Admin Console URL, never emits overwriteClientId=true, and fails.
        from gyb.auth.scopes import SCOPE_GMAIL_FULL

        authorized_scopes.add(SCOPE_GMAIL_FULL)
        rw_lines: list[str] = []
        with pytest.raises(DelegationCheckFailedError, match="full read/write scope"):
            run_check_service_account(
                GlobalOptions(
                    email="user@example.com", config_dir=isolated_env, readonly_scope=True
                ),
                readonly=True,
                oauth2_service=oa2,
                output_fn=rw_lines.append,
            )
        rw_out = "\n".join(rw_lines)
        assert "PRESENT (read/write)" in rw_out
        assert "cannot be read-only" in rw_out
        assert "https://admin.google.com/ac/owl/domainwidedelegation" in rw_out
        assert "overwriteClientId=true" not in rw_out


class TestVersionTlsDiagnostics:
    """Unit tests for full --version output, BoringSSL/OpenSSL lines, and TLS probe."""

    def test_version_with_mocked_tls_probe_and_custom_config_dir(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        custom_dir = tmp_path / "custom-gyb-cfg"

        def _fake_probe(**_kw: Any) -> TlsProbeResult:
            return TlsProbeResult(
                host="gmail.googleapis.com",
                port=443,
                tls_version="TLSv1.3",
                cipher_name="TLS_AES_256_GCM_SHA384",
                cipher_bits=256,
                mtls_enabled=False,
            )

        monkeypatch.setattr("gyb.cli.main.probe_tls_connection", _fake_probe)
        res = cli_runner.invoke(cli, ["--config-dir", str(custom_dir), "--version"])
        assert res.exit_code == 0, res.output
        assert f"ConfigDir: {custom_dir}" in res.output
        assert "Platform: " in res.output
        assert "gmail.googleapis.com connects using TLSv1.3 TLS_AES_256_GCM_SHA384" in res.output

    def test_version_handles_offline_tls_probe_gracefully_and_no_probe(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def fail_probe(**kw: Any) -> Any:
            raise TransportError("DNS lookup failed")

        monkeypatch.setattr("gyb.cli.main.probe_tls_connection", fail_probe)
        res_offline = cli_runner.invoke(cli, ["--version"])
        assert res_offline.exit_code == 0
        assert "TLS probe unavailable" in res_offline.output

        # --no-probe must not call probe_tls_connection at all
        called: list[bool] = []

        def _spy_probe(**_kw: Any) -> None:
            called.append(True)

        monkeypatch.setattr("gyb.cli.main.probe_tls_connection", _spy_probe)
        res_no_probe = cli_runner.invoke(cli, ["--version", "--no-probe"])
        assert res_no_probe.exit_code == 0
        assert called == []
        assert "connects using" not in res_no_probe.output


class TestCloudQuotasAndTokenRevocation:
    """Unit tests for Cloud Quotas API v1 detection, ``get-quota``, and token revocation."""

    def test_parse_cloud_quotas_new_legacy_and_custom_payloads(self) -> None:
        from gyb.api.cloud_setup import parse_cloud_quotas_gmail_response

        new_payload = {
            "quotaInfos": [
                {
                    "quotaId": "defaultPerMinutePerProject",
                    "dimensionsInfos": [{"details": {"value": "1200000"}}],
                },
                {
                    "quotaId": "defaultPerMinutePerUser",
                    "dimensionsInfos": [{"details": {"value": "15000"}}],
                },
                {
                    "quotaId": "totalQueryCostPerMinutePerProject",
                    "dimensionsInfos": [{"details": {"value": "1200000"}}],
                },
                {
                    "quotaId": "totalQueryCostPerMinutePerUser",
                    "dimensionsInfos": [{"details": {"value": "6000"}}],
                },
            ]
        }
        parsed_new = parse_cloud_quotas_gmail_response("gyb-we80", new_payload)
        assert parsed_new.units_per_minute_per_user == 6000
        assert parsed_new.previous_units_per_minute_per_user == 15000
        assert parsed_new.units_per_minute_per_project == 1200000
        assert parsed_new.previous_units_per_minute_per_project == 1200000

        legacy_payload = {
            "quotaInfos": [
                {
                    "quotaId": "defaultPerMinutePerProject",
                    "dimensionsInfos": [{"details": {"value": "1200000"}}],
                },
                {
                    "quotaId": "defaultPerMinutePerUser",
                    "dimensionsInfos": [{"details": {"value": "15000"}}],
                },
                {
                    "quotaId": "totalQueryCostPerMinutePerProject",
                    "dimensionsInfos": [{"details": {"value": "-1"}}],
                },
                {
                    "quotaId": "totalQueryCostPerMinutePerUser",
                    "dimensionsInfos": [{"details": {"value": "-1"}}],
                },
            ]
        }
        parsed_legacy = parse_cloud_quotas_gmail_response("gyb-project-cp6-xqa-vk3", legacy_payload)
        assert parsed_legacy.units_per_minute_per_user == "unlimited"
        assert parsed_legacy.previous_units_per_minute_per_user == 15000
        assert parsed_legacy.units_per_minute_per_project == "unlimited"
        assert parsed_legacy.previous_units_per_minute_per_project == 1200000

        custom_payload = {
            "quotaInfos": [
                {
                    "quotaId": "totalQueryCostPerMinutePerUser",
                    "dimensionsInfos": [{"details": {"value": "20000"}}],
                },
            ]
        }
        parsed_custom = parse_cloud_quotas_gmail_response("gyb-custom", custom_payload)
        assert parsed_custom.units_per_minute_per_user == 20000

        # Malformed or empty payloads degrade gracefully to None
        assert parse_cloud_quotas_gmail_response("gyb-empty", {}).units_per_minute_per_user is None
        malformed: dict[str, Any] = {
            "quotaInfos": [
                "not-a-dict",
                {"quotaId": "totalQueryCostPerMinutePerUser", "dimensionsInfos": []},
                {"quotaId": "totalQueryCostPerMinutePerUser", "dimensionsInfos": ["bad"]},
                {
                    "quotaId": "totalQueryCostPerMinutePerUser",
                    "dimensionsInfos": [{"details": "bad"}],
                },
                {
                    "quotaId": "totalQueryCostPerMinutePerUser",
                    "dimensionsInfos": [{"details": {"value": "not-an-int"}}],
                },
                {
                    "quotaId": "totalQueryCostPerMinutePerUser",
                    "dimensionsInfos": [{"details": {"value": "-5"}}],
                },
            ]
        }
        assert (
            parse_cloud_quotas_gmail_response("gyb-bad", malformed).units_per_minute_per_user
            is None
        )

    def test_cloud_setup_get_gmail_quota_info_error_paths(self) -> None:
        # Missing authorized_http -> ApiError
        no_http_client = CloudSetupClient(crm_service=MagicMock())
        with pytest.raises(ApiError, match="authenticated HTTP transport"):
            no_http_client.get_gmail_quota_info("gyb-we80")
        assert no_http_client.revoke_access_token() is False

        # Non-200 HTTP response -> ApiError
        err_http = MagicMock()
        err_http.request.return_value = (
            MagicMock(status=403),
            json.dumps({"error": {"code": 403, "message": "Forbidden"}}).encode("utf-8"),
        )
        err_client = CloudSetupClient(crm_service=MagicMock(), authorized_http=err_http)
        with pytest.raises(ApiError) as exc_info:
            err_client.get_gmail_quota_info("gyb-we80")
        assert exc_info.value.status_code == 403

        # Invalid JSON / non-dict response -> ApiError
        bad_json_http = MagicMock()
        bad_json_http.request.return_value = (MagicMock(status=200), b"not-json")
        with pytest.raises(ApiError, match="Invalid JSON"):
            CloudSetupClient(
                crm_service=MagicMock(), authorized_http=bad_json_http
            ).get_gmail_quota_info("gyb-we80")

        list_json_http = MagicMock()
        list_json_http.request.return_value = (MagicMock(status=200), b"[]")
        with pytest.raises(ApiError, match="Unexpected response format"):
            CloudSetupClient(
                crm_service=MagicMock(), authorized_http=list_json_http
            ).get_gmail_quota_info("gyb-we80")

    def test_cloud_setup_get_gmail_quota_info_and_revoke_access_token(self) -> None:
        from gyb.auth.oauth import GOOGLE_REVOKE_URI

        auth_http = MagicMock()
        auth_http.request.return_value = (
            MagicMock(status=200),
            json.dumps(
                {
                    "quotaInfos": [
                        {
                            "quotaId": "totalQueryCostPerMinutePerUser",
                            "dimensionsInfos": [{"details": {"value": "-1"}}],
                        },
                        {
                            "quotaId": "defaultPerMinutePerUser",
                            "dimensionsInfos": [{"details": {"value": "15000"}}],
                        },
                    ]
                }
            ).encode("utf-8"),
        )
        base_http = MagicMock()
        base_http.request.return_value = (MagicMock(status=200), b"{}")
        creds = MagicMock()
        creds.token = "ya29.short-lived-cloud-token"

        client = CloudSetupClient(
            crm_service=MagicMock(),
            authorized_http=auth_http,
            credentials=creds,
            base_http=base_http,
        )
        info = client.get_gmail_quota_info("gyb-project-cp6-xqa-vk3")
        assert info.units_per_minute_per_user == "unlimited"
        assert info.previous_units_per_minute_per_user == 15000
        req_url = auth_http.request.call_args.args[0]
        assert (
            req_url == "https://cloudquotas.googleapis.com/v1/projects/"
            "gyb-project-cp6-xqa-vk3/locations/global/services/gmail.googleapis.com/quotaInfos"
        )

        # Revoke posts token to Google revocation endpoint and clears in-memory token
        assert client.revoke_access_token() is True
        base_http.request.assert_called_once()
        rev_args, rev_kwargs = base_http.request.call_args
        assert rev_args[0] == GOOGLE_REVOKE_URI
        assert rev_kwargs["method"] == "POST"
        assert "token=ya29.short-lived-cloud-token" in rev_kwargs["body"]
        assert creds.token is None
        # Second call is a safe idempotent no-op
        assert client.revoke_access_token() is False
        assert base_http.request.call_count == 1

    def test_project_get_quota_saves_config_and_revokes_even_on_error(
        self,
        isolated_env: Path,
        cli_runner: CliRunner,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from gyb.actions.project import ProjectGetQuotaOptions, run_project_get_quota
        from gyb.api.cloud_setup import GmailProjectQuotaInfo

        write_client_secrets_file(
            isolated_env,
            project_id="gyb-legacy-123",
            client_id="cid",
            client_secret="sec",
        )
        client = MagicMock(spec=CloudSetupClient)
        client.get_gmail_quota_info.return_value = GmailProjectQuotaInfo(
            project_id="gyb-legacy-123",
            units_per_minute_per_user="unlimited",
            previous_units_per_minute_per_user=15000,
            units_per_minute_per_project="unlimited",
            previous_units_per_minute_per_project=1200000,
        )
        client.revoke_access_token.return_value = True

        opts = GlobalOptions(email="admin@example.com", config_dir=isolated_env)
        lines: list[str] = []
        report = run_project_get_quota(
            opts,
            ProjectGetQuotaOptions(save=True),
            cloud_client=client,
            is_tty=False,
            output_fn=lines.append,
        )
        assert report.project_id == "gyb-legacy-123"
        assert report.quota_info.units_per_minute_per_user == "unlimited"
        assert report.saved_config_path == isolated_env / "config.toml"
        assert load_project_config(isolated_env).gmail_quota_per_minute == "unlimited"
        client.revoke_access_token.assert_called_once()
        assert any("Revoked temporary cloud-platform access token." in ln for ln in lines)
        assert not any("restricts Gmail backups" in ln for ln in lines)

        # --no-save does not overwrite config.toml
        client.reset_mock()
        client.get_gmail_quota_info.return_value = GmailProjectQuotaInfo(
            project_id="gyb-we80",
            units_per_minute_per_user=6000,
            previous_units_per_minute_per_user=15000,
            units_per_minute_per_project=1200000,
            previous_units_per_minute_per_project=1200000,
        )
        client.revoke_access_token.return_value = True
        limited_lines: list[str] = []
        report_nosave = run_project_get_quota(
            opts,
            ProjectGetQuotaOptions(project_id="gyb-we80", save=False),
            cloud_client=client,
            is_tty=False,
            output_fn=limited_lines.append,
        )
        assert report_nosave.saved_config_path is None
        assert load_project_config(isolated_env).gmail_quota_per_minute == "unlimited"
        client.revoke_access_token.assert_called_once()
        assert any(
            "WARNING:" in ln
            and "restricts Gmail backups to about 1.7 messages/second" in ln
            and "developers.google.com/workspace/gmail/api/guides/quotas#gmail-api-quotas" in ln
            for ln in limited_lines
        )

        # Dynamic calculation for other limited quotas (< 20,000), silent at >= 20,000
        client.reset_mock()
        client.get_gmail_quota_info.return_value = GmailProjectQuotaInfo(
            project_id="gyb-7k",
            units_per_minute_per_user=7000,
        )
        client.revoke_access_token.return_value = True
        lines_7k: list[str] = []
        run_project_get_quota(
            opts,
            ProjectGetQuotaOptions(project_id="gyb-7k", save=False),
            cloud_client=client,
            is_tty=False,
            output_fn=lines_7k.append,
        )
        assert any("about 1.9 messages/second" in ln for ln in lines_7k)

        client.reset_mock()
        client.get_gmail_quota_info.return_value = GmailProjectQuotaInfo(
            project_id="gyb-20k",
            units_per_minute_per_user=20000,
        )
        client.revoke_access_token.return_value = True
        lines_20k: list[str] = []
        run_project_get_quota(
            opts,
            ProjectGetQuotaOptions(project_id="gyb-20k", save=False),
            cloud_client=client,
            is_tty=False,
            output_fn=lines_20k.append,
        )
        assert not any("restricts Gmail backups" in ln for ln in lines_20k)

        # Error during Cloud Quotas API call STILL revokes the temporary access token
        client.reset_mock()
        client.get_gmail_quota_info.side_effect = ApiError("Forbidden", status_code=403)
        client.revoke_access_token.return_value = True
        with pytest.raises(ApiError):
            run_project_get_quota(
                opts,
                ProjectGetQuotaOptions(project_id="gyb-we80"),
                cloud_client=client,
                is_tty=False,
                output_fn=lambda _s: None,
            )
        client.revoke_access_token.assert_called_once()

        # Invalid --project-id raises ConfigError before auth
        with pytest.raises(ConfigError, match="Invalid --project-id"):
            run_project_get_quota(
                opts,
                ProjectGetQuotaOptions(project_id="BAD PROJECT!"),
                cloud_client=client,
                is_tty=False,
                output_fn=lambda _s: None,
            )

        # Revocation TransportError emits warning instead of crashing
        client.reset_mock()
        client.get_gmail_quota_info.side_effect = None
        client.get_gmail_quota_info.return_value = GmailProjectQuotaInfo(
            project_id="gyb-we80",
            units_per_minute_per_user=6000,
        )
        client.revoke_access_token.side_effect = TransportError("offline")
        warn_lines: list[str] = []
        run_project_get_quota(
            opts,
            ProjectGetQuotaOptions(project_id="gyb-we80", save=False),
            cloud_client=client,
            is_tty=False,
            output_fn=warn_lines.append,
        )
        assert any(
            "Failed to revoke temporary cloud-platform access token" in ln for ln in warn_lines
        )

        # CLI wiring: both `gyb get-quota` and `gyb project get-quota` work
        called_opts: list[ProjectGetQuotaOptions] = []

        def _fake_run(
            _opts: GlobalOptions,
            q_opts: ProjectGetQuotaOptions | None = None,
            **_kw: Any,
        ) -> Any:
            assert q_opts is not None
            called_opts.append(q_opts)
            return report_nosave

        monkeypatch.setattr("gyb.cli.project_cmd.run_project_get_quota", _fake_run)
        r1 = cli_runner.invoke(
            cli,
            ["get-quota", "--email", "admin@example.com", "--project-id", "gyb-we80", "--no-save"],
        )
        assert r1.exit_code == 0, r1.output
        r2 = cli_runner.invoke(
            cli,
            ["project", "get-quota", "--email", "admin@example.com"],
        )
        assert r2.exit_code == 0, r2.output
        assert called_opts[0].project_id == "gyb-we80"
        assert called_opts[0].save is False
        assert called_opts[1].save is True

    def test_project_create_detects_quota_and_revokes_token_on_success_and_error(
        self,
        isolated_env: Path,
    ) -> None:
        from gyb.api.cloud_setup import GmailProjectQuotaInfo

        client = MagicMock(spec=CloudSetupClient)
        client.hosted_domain = ""
        client.list_projects.return_value = []
        client.create_project.return_value = {"name": "operations/pc.gyb-q123"}
        client.get_operation.return_value = {"done": True}
        client.get_gmail_quota_info.return_value = GmailProjectQuotaInfo(
            project_id="gyb-q123",
            units_per_minute_per_user=6000,
            previous_units_per_minute_per_user=15000,
        )
        client.revoke_access_token.return_value = True

        fake_http = MagicMock()
        fake_http.request.return_value = (
            MagicMock(status=400),
            json.dumps({"error": "invalid_grant"}).encode(),
        )
        inputs = iter(["cid.apps.googleusercontent.com", "secret-val"])
        lines: list[str] = []
        report = run_project_create(
            GlobalOptions(email="consumer@gmail.com", config_dir=isolated_env),
            ProjectCreateOptions(force=True),
            cloud_client=client,
            http=fake_http,
            project_id="gyb-q123",
            is_workspace_account=False,
            is_tty=True,
            sleeper=lambda _s: None,
            input_fn=lambda _p: next(inputs),
            output_fn=lines.append,
        )
        assert report.detected_gmail_quota == 6000
        assert load_project_config(isolated_env).gmail_quota_per_minute == 6000
        client.revoke_access_token.assert_called_once()
        assert any("Revoked temporary cloud-platform access token." in ln for ln in lines)
        assert any("restricts Gmail backups to about 1.7 messages/second" in ln for ln in lines)

        # Error during enable_service still revokes the access token
        client_err = MagicMock(spec=CloudSetupClient)
        client_err.hosted_domain = ""
        client_err.enable_service.side_effect = ApiError("Service failure", status_code=500)
        client_err.revoke_access_token.return_value = True
        with pytest.raises(ApiError):
            run_project_create(
                GlobalOptions(email="consumer@gmail.com", config_dir=isolated_env),
                ProjectCreateOptions(force=True, project_id="gyb-q123"),
                cloud_client=client_err,
                http=fake_http,
                is_workspace_account=False,
                is_tty=False,
                sleeper=lambda _s: None,
                output_fn=lambda _s: None,
            )
        client_err.revoke_access_token.assert_called_once()
