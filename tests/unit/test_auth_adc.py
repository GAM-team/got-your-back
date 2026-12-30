"""Unit tests for Keyless ADC + IAM signJwt Domain-Wide Delegation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import google.auth
import google.auth.exceptions
import google.auth.iam
import pytest
from google.oauth2 import service_account

from gyb.auth.adc import (
    ADC_IAM_SCOPES,
    get_adc_credentials,
    load_adc_source_credentials,
)
from gyb.auth.scopes import SCOPE_GMAIL_READONLY
from gyb.config.settings import ProjectConfig, save_project_config
from gyb.exceptions import AuthError, TokenRefreshError


def test_adc_case_a_native_service_account_credentials(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    native_sa = MagicMock(spec=service_account.Credentials)
    scoped_sa = MagicMock(spec=service_account.Credentials)
    delegated_sa = MagicMock(spec=service_account.Credentials)
    native_sa.with_scopes.return_value = scoped_sa
    scoped_sa.with_subject.return_value = delegated_sa

    captured_default_scopes: list[list[str]] = []

    def fake_default(scopes: list[str] | None = None, request: Any = None) -> tuple[Any, str]:
        captured_default_scopes.append(list(scopes or []))
        return (native_sa, "my-proj")

    monkeypatch.setattr(google.auth, "default", fake_default)

    creds = get_adc_credentials(
        "user@example.com",
        [SCOPE_GMAIL_READONLY],
        config_dir=isolated_env,
        http=MagicMock(),
    )

    assert creds is delegated_sa
    assert captured_default_scopes == [list(ADC_IAM_SCOPES)]
    native_sa.with_scopes.assert_called_once_with([SCOPE_GMAIL_READONLY])
    scoped_sa.with_subject.assert_called_once_with("user@example.com")
    delegated_sa.refresh.assert_called_once()


def test_adc_case_b_keyless_wif_uses_iam_signer_signjwt(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeWifCreds:
        service_account_email = "gyb-wif@my-proj.iam.gserviceaccount.com"
        valid = False
        token: str | None = None

        def __init__(self) -> None:
            self.refreshed = 0

        def refresh(self, request: Any) -> None:
            self.refreshed += 1
            self.valid = True
            self.token = "wif-access-token"

    wif_creds = FakeWifCreds()

    def _default_wif(scopes: Any = None, request: Any = None) -> tuple[Any, str]:
        return (wif_creds, "p")

    monkeypatch.setattr(google.auth, "default", _default_wif)

    signer_calls: list[dict[str, Any]] = []
    fake_signer = MagicMock()

    def fake_iam_signer(*, request: Any, credentials: Any, service_account_email: str) -> Any:
        signer_calls.append(
            {
                "request": request,
                "credentials": credentials,
                "service_account_email": service_account_email,
            }
        )
        return fake_signer

    monkeypatch.setattr(google.auth.iam, "Signer", fake_iam_signer)

    created_sa_kwargs: list[dict[str, Any]] = []
    fake_delegated = MagicMock(spec=service_account.Credentials)

    class FakeDelegatedSAClass:
        def __new__(cls, **kwargs: Any) -> Any:
            created_sa_kwargs.append(kwargs)
            return fake_delegated

    monkeypatch.setattr(service_account, "Credentials", FakeDelegatedSAClass)

    result = get_adc_credentials(
        "target@example.com",
        [SCOPE_GMAIL_READONLY],
        config_dir=isolated_env,
        http=MagicMock(),
    )

    assert result is fake_delegated
    assert wif_creds.refreshed == 1
    assert len(signer_calls) == 1
    assert signer_calls[0]["service_account_email"] == "gyb-wif@my-proj.iam.gserviceaccount.com"
    assert created_sa_kwargs[0]["signer"] is fake_signer
    assert (
        created_sa_kwargs[0]["service_account_email"] == "gyb-wif@my-proj.iam.gserviceaccount.com"
    )
    assert created_sa_kwargs[0]["subject"] == "target@example.com"
    assert created_sa_kwargs[0]["scopes"] == [SCOPE_GMAIL_READONLY]
    fake_delegated.refresh.assert_called_once()


def test_adc_case_b_gce_default_sa_and_config_toml_fallback(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. GCE metadata creds start with service_account_email == "default", resolved on refresh
    class FakeMetadataCreds:
        service_account_email = "default"
        valid = False
        token: str | None = None

        def refresh(self, request: Any) -> None:
            self.service_account_email = "compute@proj.iam.gserviceaccount.com"
            self.valid = True
            self.token = "meta-tok"

    def _default_meta(scopes: Any = None, request: Any = None) -> tuple[Any, str]:
        return (FakeMetadataCreds(), "proj")

    def _fake_signer(**kw: Any) -> Any:
        return kw["service_account_email"]

    monkeypatch.setattr(google.auth, "default", _default_meta)
    monkeypatch.setattr(google.auth.iam, "Signer", _fake_signer)

    captured_sa: list[str] = []

    class FakeDelegatedSAClass:
        def __new__(cls, **kw: Any) -> Any:
            captured_sa.append(kw["service_account_email"])
            return MagicMock()

    monkeypatch.setattr(service_account, "Credentials", FakeDelegatedSAClass)

    get_adc_credentials(
        "u@example.com", [SCOPE_GMAIL_READONLY], config_dir=isolated_env, http=MagicMock()
    )
    assert captured_sa == ["compute@proj.iam.gserviceaccount.com"]

    # 2. Plain user ADC with no .service_account_email falls back to config.toml
    class FakeUserAdc:
        valid = True
        token = "user-adc-tok"

    save_project_config(
        isolated_env,
        ProjectConfig(service_account_email="from-toml@proj.iam.gserviceaccount.com"),
    )

    def _default_user(scopes: Any = None, request: Any = None) -> tuple[Any, str]:
        return (FakeUserAdc(), "proj")

    monkeypatch.setattr(google.auth, "default", _default_user)
    get_adc_credentials(
        "u@example.com", [SCOPE_GMAIL_READONLY], config_dir=isolated_env, http=MagicMock()
    )
    assert captured_sa[-1] == "from-toml@proj.iam.gserviceaccount.com"

    # 3. Explicit --service-account-email overrides config.toml
    get_adc_credentials(
        "u@example.com",
        [SCOPE_GMAIL_READONLY],
        config_dir=isolated_env,
        service_account_email="explicit@proj.iam.gserviceaccount.com",
        http=MagicMock(),
    )
    assert captured_sa[-1] == "explicit@proj.iam.gserviceaccount.com"


def test_adc_case_b_user_adc_without_sa_email_raises_actionable_error(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeUserAdc:
        valid = True
        token = "tok"

    def _default_user(scopes: Any = None, request: Any = None) -> tuple[Any, str]:
        return (FakeUserAdc(), "proj")

    monkeypatch.setattr(google.auth, "default", _default_user)

    with pytest.raises(AuthError) as exc_info:
        get_adc_credentials(
            "u@example.com",
            [SCOPE_GMAIL_READONLY],
            config_dir=isolated_env,
            http=MagicMock(),
        )
    msg = str(exc_info.value)
    assert "--service-account-email" in msg
    assert "GYB_SERVICE_ACCOUNT_EMAIL" in msg


def test_adc_missing_credentials_raises_auth_error_even_if_oauth2service_present(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # GYB 2 honors ADC only and ignores any oauth2service.json sitting in config_dir
    (isolated_env / "oauth2service.json").write_text(
        json.dumps({"client_email": "legacy-sa@my-proj.iam.gserviceaccount.com"}),
        encoding="utf-8",
    )

    def raise_no_adc(scopes: Any = None, request: Any = None) -> Any:
        err_cls: Any = google.auth.exceptions.DefaultCredentialsError
        raise err_cls("no adc")

    monkeypatch.setattr(google.auth, "default", raise_no_adc)

    with pytest.raises(AuthError) as auth_exc:
        get_adc_credentials(
            "u@example.com",
            [SCOPE_GMAIL_READONLY],
            config_dir=isolated_env,
            http=MagicMock(),
        )
    assert auth_exc.value.exit_code == 9
    assert "gcloud auth application-default login" in str(auth_exc.value)


def test_adc_refresh_failure_raises_token_refresh_error(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    native_sa = MagicMock(spec=service_account.Credentials)
    delegated_sa = MagicMock(spec=service_account.Credentials)
    err_cls: Any = google.auth.exceptions.RefreshError
    delegated_sa.refresh.side_effect = err_cls("unauthorized_client")
    native_sa.with_scopes.return_value.with_subject.return_value = delegated_sa

    def _default_native(scopes: Any = None, request: Any = None) -> tuple[Any, str]:
        return (native_sa, "p")

    monkeypatch.setattr(google.auth, "default", _default_native)

    with pytest.raises(TokenRefreshError, match="unauthorized_client"):
        get_adc_credentials(
            "u@example.com",
            [SCOPE_GMAIL_READONLY],
            config_dir=isolated_env,
            http=MagicMock(),
        )


def test_load_adc_source_credentials_wif_file_never_imports_requests(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys

    wif_doc = {
        "universe_domain": "googleapis.com",
        "type": "external_account",
        "audience": (
            "//iam.googleapis.com/projects/123/locations/global/"
            "workloadIdentityPools/p/providers/pr"
        ),
        "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
        "token_url": "https://sts.googleapis.com/v1/token",
        "service_account_impersonation_url": (
            "https://iamcredentials.googleapis.com/v1/projects/-/"
            "serviceAccounts/wif-sa@proj.iam.gserviceaccount.com:generateAccessToken"
        ),
        "credential_source": {"file": str(tmp_path / "oidc-token.txt")},
    }
    wif_file = tmp_path / "wif.json"
    wif_file.write_text(json.dumps(wif_doc), encoding="utf-8")
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(wif_file))
    # Simulate frozen PyInstaller environment where requests is blocked/absent
    monkeypatch.setitem(sys.modules, "google.auth.transport.requests", None)

    creds = load_adc_source_credentials(ADC_IAM_SCOPES, auth_request=MagicMock())
    assert getattr(creds, "service_account_email", None) == "wif-sa@proj.iam.gserviceaccount.com"
    assert list(getattr(creds, "scopes", ())) == list(ADC_IAM_SCOPES)


def test_impersonated_adc_uses_source_credentials_for_iam_signer_and_maps_signblob_403(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from google.auth import (
        exceptions as ga_exceptions,
    )
    from google.auth import (
        iam as ga_iam,
    )
    from google.auth import (
        impersonated_credentials as ga_imp,
    )
    from google.oauth2 import credentials as oauth2_creds

    from gyb.auth.adc import create_delegated_credentials, refresh_adc_credentials

    sa_email = "gyb-sa@gyb-v5na.iam.gserviceaccount.com"
    user_creds_cls: Any = oauth2_creds.Credentials
    base_user: Any = user_creds_cls(token="admin-user-token")
    imp_creds_cls: Any = ga_imp.Credentials
    imp_creds: Any = imp_creds_cls(
        source_credentials=base_user,
        target_principal=sa_email,
        target_scopes=list(ADC_IAM_SCOPES),
    )

    signer_calls: list[dict[str, Any]] = []

    class FakeSigner:
        def __init__(self, *, request: Any, credentials: Any, service_account_email: str) -> None:
            signer_calls.append(
                {
                    "credentials": credentials,
                    "service_account_email": service_account_email,
                }
            )

    class FakeServiceAccountCredentials:
        def __init__(self, **_kw: Any) -> None:
            self.refreshed = False

        def refresh(self, _req: Any) -> None:
            self.refreshed = True

    monkeypatch.setattr(ga_iam, "Signer", FakeSigner)
    monkeypatch.setattr(service_account, "Credentials", FakeServiceAccountCredentials)

    create_delegated_credentials(
        imp_creds,
        sa_email=sa_email,
        target_email="admin@pdl.jaylee.us",
        scopes=[SCOPE_GMAIL_READONLY],
        auth_request=MagicMock(),
    )
    assert len(signer_calls) == 1
    assert signer_calls[0]["service_account_email"] == sa_email
    # Signer receives the underlying user credentials, NOT the impersonated SA wrapper!
    assert isinstance(signer_calls[0]["credentials"], oauth2_creds.Credentials)
    assert getattr(signer_calls[0]["credentials"], "token", None) == "admin-user-token"

    # IAM signBlob 403 TransportError maps to actionable AuthError (exit 9), not TransportError
    bad_creds = MagicMock()
    t_err_cls: Any = ga_exceptions.TransportError
    bad_creds.refresh.side_effect = t_err_cls(
        "Error calling the IAM signBlob API: Permission 'iam.serviceAccounts.signBlob' denied"
    )
    with pytest.raises(AuthError) as exc_info:
        refresh_adc_credentials(bad_creds, MagicMock(), sa_email=sa_email)
    assert exc_info.value.exit_code == 9
    assert "roles/iam.serviceAccountTokenCreator" in str(exc_info.value)
    assert sa_email in str(exc_info.value)

    # Transient network error during startup ADC refresh retries and succeeds (#588 item 3)
    flaky_calls = 0
    sleeps: list[float] = []

    class FlakyAdcCreds:
        def refresh(self, _req: Any) -> None:
            nonlocal flaky_calls
            flaky_calls += 1
            if flaky_calls < 3:
                raise t_err_cls("Connection reset by peer")

    refresh_adc_credentials(
        FlakyAdcCreds(),
        MagicMock(),
        max_retries=4,
        sleeper=sleeps.append,
    )
    assert flaky_calls == 3
    assert len(sleeps) == 2
