"""Unit tests for 3LO OAuth 2.0 with mandatory S256 PKCE, loopback, headless, and revoke."""

from __future__ import annotations

import base64
import hashlib
import json
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import google.oauth2.id_token
import pytest
from google.oauth2.credentials import Credentials

from gyb.auth.oauth import (
    CLIENT_SECRETS_FILENAME,
    GOOGLE_AUTH_URI,
    GOOGLE_REVOKE_URI,
    NOBROWSER_FILENAME,
    build_authorization_url,
    generate_pkce_pair,
    get_oauth_credentials,
    is_headless_environment,
    load_client_secrets,
    parse_authorization_input,
    revoke_oauth_token,
    run_pkce_oauth_flow,
)
from gyb.auth.scopes import (
    SCOPE_EMAIL,
    SCOPE_GMAIL_FULL,
    SCOPE_GMAIL_MODIFY,
    SCOPE_GMAIL_READONLY,
)
from gyb.auth.store import load_token, save_token, token_file_path
from gyb.exceptions import AuthError, ConfigError, MissingClientSecretsError


def _write_client_secrets(
    config_dir: Path,
    *,
    section: str = "installed",
    client_secret: str | None = "secret-xyz",
) -> Path:
    inner: dict[str, Any] = {
        "client_id": "12345.apps.googleusercontent.com",
        "auth_uri": "https://accounts.google.com/o/oauth2/auth",
        "token_uri": "https://oauth2.googleapis.com/token",
        "project_id": "gyb-proj",
    }
    if client_secret is not None:
        inner["client_secret"] = client_secret
    path = config_dir / CLIENT_SECRETS_FILENAME
    path.write_text(json.dumps({section: inner}), encoding="utf-8")
    return path


def test_load_client_secrets_installed_web_public_and_errors(isolated_env: Path) -> None:
    with pytest.raises(MissingClientSecretsError):
        load_client_secrets(isolated_env)

    # Installed with client_secret
    _write_client_secrets(isolated_env, section="installed", client_secret="sec")
    cs = load_client_secrets(isolated_env)
    assert cs.client_id == "12345.apps.googleusercontent.com"
    assert cs.client_secret == "sec"
    assert cs.auth_uri == GOOGLE_AUTH_URI

    # Web public PKCE client without client_secret
    _write_client_secrets(isolated_env, section="web", client_secret=None)
    pub = load_client_secrets(isolated_env)
    assert pub.client_secret is None

    # Invalid JSON -> ConfigError
    (isolated_env / CLIENT_SECRETS_FILENAME).write_text("not-json", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_client_secrets(isolated_env)


def test_pkce_s256_pair_and_direct_authorization_url() -> None:
    verifier, challenge = generate_pkce_pair()
    assert 43 <= len(verifier) <= 128
    expected = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    assert challenge == expected
    assert "=" not in challenge

    url = build_authorization_url(
        client_id="cid",
        redirect_uri="http://127.0.0.1:8080/",
        scopes=[SCOPE_EMAIL, SCOPE_GMAIL_READONLY],
        state="state-abc",
        code_challenge=challenge,
        login_hint="alice@example.com",
    )
    assert url.startswith(GOOGLE_AUTH_URI + "?")
    assert "gyb-shortn" not in url
    qs = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
    assert qs["code_challenge"] == [challenge]
    assert qs["code_challenge_method"] == ["S256"]
    assert qs["state"] == ["state-abc"]
    assert qs["login_hint"] == ["alice@example.com"]


def test_parse_authorization_input_url_code_and_csrf_protection() -> None:
    assert (
        parse_authorization_input(
            "http://127.0.0.1:54321/?code=auth-code-1&state=expected-state",
            expected_state="expected-state",
        )
        == "auth-code-1"
    )
    assert (
        parse_authorization_input("raw-auth-code", expected_state="expected-state")
        == "raw-auth-code"
    )

    with pytest.raises(AuthError, match="state mismatch"):
        parse_authorization_input(
            "http://127.0.0.1:54321/?code=auth-code-1&state=wrong-state",
            expected_state="expected-state",
        )

    with pytest.raises(AuthError, match="access_denied"):
        parse_authorization_input(
            "http://127.0.0.1:54321/?error=access_denied&state=expected-state",
            expected_state="expected-state",
        )


def test_headless_environment_detection(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SSH_TTY", raising=False)
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    assert is_headless_environment(isolated_env) is False
    assert is_headless_environment(isolated_env, headless_flag=True) is True

    # nobrowser.txt sentinel
    nb = isolated_env / NOBROWSER_FILENAME
    nb.write_text("", encoding="utf-8")
    assert is_headless_environment(isolated_env) is True
    nb.unlink()

    # SSH_TTY without GUI on Linux
    monkeypatch.setenv("SSH_TTY", "/dev/pts/0")
    monkeypatch.setattr("sys.platform", "linux")
    assert is_headless_environment(isolated_env) is True
    monkeypatch.setenv("DISPLAY", ":0")
    assert is_headless_environment(isolated_env) is False


def test_loopback_pkce_flow_end_to_end_verifies_email_and_saves_token(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _write_client_secrets(isolated_env)
    monkeypatch.delenv("SSH_TTY", raising=False)

    token_requests: list[dict[str, Any]] = []

    class FakeHttp:
        def request(
            self,
            uri: str,
            method: str = "GET",
            body: str | None = None,
            headers: dict[str, str] | None = None,
        ) -> tuple[dict[str, str], bytes]:
            token_requests.append({"uri": uri, "method": method, "body": body or ""})
            resp_json = {
                "access_token": "fresh-access",
                "refresh_token": "fresh-refresh",
                "id_token": "fake-jwt",
                "expires_in": 3600,
                "scope": f"{SCOPE_EMAIL} {SCOPE_GMAIL_READONLY}",
            }
            return ({"status": "200"}, json.dumps(resp_json).encode("utf-8"))

    def _verify_alice(
        tok: Any,
        req: Any,
        audience: Any = None,
        clock_skew_in_seconds: int = 10,
    ) -> dict[str, str]:
        return {
            "iss": "https://accounts.google.com",
            "email": "alice@example.com",
        }

    monkeypatch.setattr(google.oauth2.id_token, "verify_oauth2_token", _verify_alice)

    def simulate_browser(auth_url: str) -> bool:
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(auth_url).query)
        redirect_uri = qs["redirect_uri"][0]
        state = qs["state"][0]
        callback_url = f"{redirect_uri}?code=loopback-code-42&state={state}"

        def _hit() -> None:
            with urllib.request.urlopen(callback_url, timeout=5) as resp:
                assert resp.status == 200

        threading.Thread(target=_hit, daemon=True).start()
        return True

    printed: list[str] = []
    creds = run_pkce_oauth_flow(
        "alice@example.com",
        [SCOPE_GMAIL_READONLY],
        config_dir=isolated_env,
        http=FakeHttp(),  # type: ignore[arg-type]
        browser_opener=simulate_browser,
        output_fn=printed.append,
    )

    creds_any: Any = creds
    assert creds_any.token == "fresh-access"
    assert creds_any.refresh_token == "fresh-refresh"
    assert len(token_requests) == 1
    form = urllib.parse.parse_qs(token_requests[0]["body"])
    assert form["code"] == ["loopback-code-42"]
    assert "code_verifier" in form
    assert len(form["code_verifier"][0]) >= 43
    assert token_file_path(isolated_env, "alice@example.com").is_file()


def test_headless_pkce_flow_rejects_mismatched_email_and_bad_issuer(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _write_client_secrets(isolated_env, client_secret=None)  # public PKCE client

    class FakeHttp:
        def request(self, uri: str, **kwargs: Any) -> tuple[dict[str, str], bytes]:
            return (
                {"status": "200"},
                json.dumps(
                    {
                        "access_token": "tok",
                        "refresh_token": "ref",
                        "id_token": "jwt",
                        "expires_in": 3600,
                    }
                ).encode("utf-8"),
            )

    def _verify_wrong(*a: Any, **kw: Any) -> dict[str, str]:
        return {"iss": "accounts.google.com", "email": "wrong@example.com"}

    def _verify_evil(*a: Any, **kw: Any) -> dict[str, str]:
        return {"iss": "https://evil.example", "email": "expected@example.com"}

    # 1. Wrong authorized email -> AuthError and token NOT saved
    monkeypatch.setattr(google.oauth2.id_token, "verify_oauth2_token", _verify_wrong)
    with pytest.raises(AuthError, match="does not match expected account"):
        run_pkce_oauth_flow(
            "expected@example.com",
            [SCOPE_GMAIL_READONLY],
            config_dir=isolated_env,
            http=FakeHttp(),  # type: ignore[arg-type]
            headless=True,
            input_fn=lambda _prompt: "pasted-raw-code",
            output_fn=lambda _s: None,
        )
    assert not token_file_path(isolated_env, "expected@example.com").is_file()

    # 2. Invalid issuer -> AuthError and token NOT saved
    monkeypatch.setattr(google.oauth2.id_token, "verify_oauth2_token", _verify_evil)
    with pytest.raises(AuthError, match=r"Invalid OAuth 2\.0 token issuer"):
        run_pkce_oauth_flow(
            "expected@example.com",
            [SCOPE_GMAIL_READONLY],
            config_dir=isolated_env,
            http=FakeHttp(),  # type: ignore[arg-type]
            headless=True,
            input_fn=lambda _prompt: "pasted-raw-code",
            output_fn=lambda _s: None,
        )
    assert not token_file_path(isolated_env, "expected@example.com").is_file()


def test_get_oauth_credentials_reuses_superset_scope_without_reauth(
    isolated_env: Path,
) -> None:
    # Stored token already has broader gmail.modify -> requesting backup (gmail.readonly) reuses it!
    creds_cls: Any = Credentials
    existing: Credentials = creds_cls(
        token="valid-tok",
        refresh_token="ref-tok",
        token_uri="https://oauth2.googleapis.com/token",
        client_id="cid",
        client_secret="csec",
        scopes=[SCOPE_EMAIL, SCOPE_GMAIL_MODIFY],
        expiry=datetime(2099, 1, 1, 0, 0, 0),
    )
    save_token(isolated_env, "alice@example.com", existing)

    reused: Any = get_oauth_credentials(
        "alice@example.com",
        [SCOPE_GMAIL_READONLY],
        config_dir=isolated_env,
        http=MagicMock(),
        interactive=False,
    )
    assert reused.token == "valid-tok"

    # Requesting purge (mail.google.com) when stored token only has gmail.modify requires re-auth
    with pytest.raises(AuthError, match="No valid OAuth token"):
        get_oauth_credentials(
            "alice@example.com",
            [SCOPE_GMAIL_FULL],
            config_dir=isolated_env,
            http=MagicMock(),
            interactive=False,
        )

    # Expired token with refresh_token refreshes in place and saves updated token
    expired: Credentials = creds_cls(
        token="stale-tok",
        refresh_token="ref-tok",
        token_uri="https://oauth2.googleapis.com/token",
        client_id="cid",
        client_secret="csec",
        scopes=[SCOPE_EMAIL, SCOPE_GMAIL_READONLY],
        expiry=datetime(2000, 1, 1, 0, 0, 0),
    )
    save_token(isolated_env, "expired@example.com", expired)

    class RefreshingHttp:
        def request(self, uri: str, **kwargs: Any) -> tuple[Any, bytes]:
            import modern_httplib2

            return (
                modern_httplib2.Response({"status": "200"}),
                json.dumps({"access_token": "refreshed-tok", "expires_in": 3600}).encode("utf-8"),
            )

    refreshed: Any = get_oauth_credentials(
        "expired@example.com",
        [SCOPE_GMAIL_READONLY],
        config_dir=isolated_env,
        http=RefreshingHttp(),  # type: ignore[arg-type]
        interactive=False,
    )
    assert refreshed.token == "refreshed-tok"
    reloaded: Any = load_token(isolated_env, "expired@example.com")
    assert reloaded is not None
    assert reloaded.token == "refreshed-tok"


def test_revoke_oauth_token_posts_and_deletes_without_sleep(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    creds_cls: Any = Credentials
    creds: Credentials = creds_cls(
        token="tok",
        refresh_token="refresh-to-revoke",
        token_uri="https://oauth2.googleapis.com/token",
        client_id="cid",
        scopes=[SCOPE_GMAIL_READONLY],
        expiry=datetime(2099, 1, 1, 0, 0, 0),
    )
    saved = save_token(isolated_env, "alice@example.com", creds)
    legacy = isolated_env / "alice@example.com.cfg"
    legacy.write_text("{}", encoding="utf-8")

    # Ensure time.sleep is NEVER called during revocation
    def forbid_sleep(_s: float) -> None:
        raise AssertionError("revoke_oauth_token must not call time.sleep")

    monkeypatch.setattr(time, "sleep", forbid_sleep)

    http_calls: list[tuple[str, str, str]] = []

    class FakeHttp:
        def request(
            self,
            uri: str,
            method: str = "GET",
            body: str = "",
            headers: dict[str, str] | None = None,
        ) -> tuple[dict[str, str], bytes]:
            http_calls.append((uri, method, body))
            return ({"status": "200"}, b"")

    revoked = revoke_oauth_token("alice@example.com", isolated_env, http=FakeHttp())  # type: ignore[arg-type]
    assert revoked is True
    assert http_calls == [(GOOGLE_REVOKE_URI, "POST", "token=refresh-to-revoke")]
    assert not saved.is_file()
    assert not legacy.is_file()
    assert load_token(isolated_env, "alice@example.com") is None

    # Revoking when no token exists returns False
    assert revoke_oauth_token("alice@example.com", isolated_env, http=FakeHttp()) is False  # type: ignore[arg-type]
