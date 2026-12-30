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


def test_load_client_secrets_installed_web_public_and_errors(
    isolated_env: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(MissingClientSecretsError):
        load_client_secrets(isolated_env)

    # CWD hint when client_secrets.json exists in current directory but not in config_dir
    cwd_dir = tmp_path / "legacy-cwd"
    cwd_dir.mkdir()
    _write_client_secrets(cwd_dir, section="installed", client_secret="sec")
    monkeypatch.chdir(cwd_dir)
    with pytest.raises(MissingClientSecretsError, match="--config-dir \\."):
        load_client_secrets(isolated_env)

    # SSH without DISPLAY/WAYLAND_DISPLAY must always detect headless (including on macOS)
    monkeypatch.setenv("SSH_CONNECTION", "10.0.0.1 55555 10.0.0.2 22")
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    assert is_headless_environment(isolated_env) is True
    monkeypatch.delenv("SSH_CONNECTION", raising=False)

    # Installed with client_secret
    _write_client_secrets(isolated_env, section="installed", client_secret="sec")
    cs = load_client_secrets(isolated_env)
    assert cs.client_id == "12345.apps.googleusercontent.com"
    assert cs.client_secret == "sec"
    assert cs.auth_uri == GOOGLE_AUTH_URI

    # Installed public PKCE client without client_secret works; 'web' client rejected
    _write_client_secrets(isolated_env, section="installed", client_secret=None)
    pub = load_client_secrets(isolated_env)
    assert pub.client_secret is None

    _write_client_secrets(isolated_env, section="web", client_secret="sec")
    with pytest.raises(ConfigError, match="redirect_uri_mismatch"):
        load_client_secrets(isolated_env)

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


def test_get_oauth_credentials_merges_existing_scopes_with_include_granted_scopes(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _write_client_secrets(isolated_env)
    creds_cls: Any = Credentials
    existing: Credentials = creds_cls(
        token="valid-ro",
        refresh_token="ref-ro",
        token_uri="https://oauth2.googleapis.com/token",
        client_id="12345.apps.googleusercontent.com",
        client_secret="secret-xyz",
        scopes=[SCOPE_EMAIL, SCOPE_GMAIL_READONLY],
        expiry=datetime(2099, 1, 1, 0, 0, 0),
    )
    save_token(isolated_env, "alice@example.com", existing)

    class FakeHttp:
        def request(self, uri: str, **kwargs: Any) -> tuple[dict[str, str], bytes]:
            return (
                {"status": "200"},
                json.dumps(
                    {
                        "access_token": "merged-tok",
                        "refresh_token": "merged-ref",
                        "id_token": "fake-jwt",
                        "expires_in": 3600,
                        "scope": f"{SCOPE_EMAIL} {SCOPE_GMAIL_READONLY} {SCOPE_GMAIL_MODIFY}",
                    }
                ).encode(),
            )

    def _verify_alice(*_a: Any, **_kw: Any) -> dict[str, str]:
        return {"iss": "https://accounts.google.com", "email": "alice@example.com"}

    monkeypatch.setattr(google.oauth2.id_token, "verify_oauth2_token", _verify_alice)

    printed: list[str] = []
    creds: Any = get_oauth_credentials(
        "alice@example.com",
        [SCOPE_GMAIL_MODIFY],
        config_dir=isolated_env,
        http=FakeHttp(),  # type: ignore[arg-type]
        headless=True,
        interactive=True,
        input_fn=lambda _p: "pasted-code",
        output_fn=printed.append,
    )
    assert creds.token == "merged-tok"
    full_out = "\n".join(printed)
    assert "preserving existing granted scopes" in full_out
    assert "include_granted_scopes=true" in full_out
    assert urllib.parse.quote(SCOPE_GMAIL_READONLY, safe="") in full_out
    assert urllib.parse.quote(SCOPE_GMAIL_MODIFY, safe="") in full_out


def test_loopback_ignores_favicon_and_browser_false_falls_back_to_paste(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _write_client_secrets(isolated_env)
    monkeypatch.delenv("SSH_TTY", raising=False)
    monkeypatch.delenv("SSH_CONNECTION", raising=False)
    monkeypatch.delenv("SSH_CLIENT", raising=False)

    class FakeHttp:
        def request(self, uri: str, **kwargs: Any) -> tuple[dict[str, str], bytes]:
            return (
                {"status": "200"},
                json.dumps(
                    {
                        "access_token": "ok-tok",
                        "refresh_token": "ok-ref",
                        "id_token": "jwt",
                        "expires_in": 3600,
                    }
                ).encode(),
            )

    def _verify(*_a: Any, **_kw: Any) -> dict[str, str]:
        return {"iss": "https://accounts.google.com", "email": "bob@example.com"}

    monkeypatch.setattr(google.oauth2.id_token, "verify_oauth2_token", _verify)

    # 1. Browser sends /favicon.ico and empty GET / before the real callback -> both ignored!
    probe_statuses: list[int] = []

    def simulate_browser_with_favicon(auth_url: str) -> bool:
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(auth_url).query)
        redirect_uri = qs["redirect_uri"][0]
        state = qs["state"][0]

        def _hit() -> None:
            with urllib.request.urlopen(f"{redirect_uri}favicon.ico", timeout=5) as r1:
                probe_statuses.append(r1.status)
            with urllib.request.urlopen(redirect_uri, timeout=5) as r2:
                probe_statuses.append(r2.status)
            cb_url = f"{redirect_uri}?code=real-code&state={state}"
            with urllib.request.urlopen(cb_url, timeout=5) as r3:
                probe_statuses.append(r3.status)

        threading.Thread(target=_hit, daemon=True).start()
        return True

    run_pkce_oauth_flow(
        "bob@example.com",
        [SCOPE_GMAIL_READONLY],
        config_dir=isolated_env,
        http=FakeHttp(),  # type: ignore[arg-type]
        browser_opener=simulate_browser_with_favicon,
        output_fn=lambda _s: None,
    )
    assert probe_statuses == [204, 204, 200]

    # 2. browser_opener returning False falls back cleanly to paste prompt (#575)
    fallback_out: list[str] = []
    creds: Any = run_pkce_oauth_flow(
        "bob@example.com",
        [SCOPE_GMAIL_READONLY],
        config_dir=isolated_env,
        http=FakeHttp(),  # type: ignore[arg-type]
        browser_opener=lambda _u: False,
        input_fn=lambda _p: "fallback-code",
        output_fn=fallback_out.append,
    )
    assert creds.token == "ok-tok"
    assert any("Could not launch a web browser automatically" in line for line in fallback_out)


def test_ssh_connection_headless_clock_skew_hint_and_global_headless_cli(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from click.testing import CliRunner

    from gyb.auth.oauth import verify_authorized_email
    from gyb.cli.main import cli

    # 1. SSH_CONNECTION triggers headless on Linux without GUI
    monkeypatch.delenv("SSH_TTY", raising=False)
    monkeypatch.delenv("SSH_CLIENT", raising=False)
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setenv("SSH_CONNECTION", "10.0.0.1 55555 10.0.0.2 22")
    assert is_headless_environment(isolated_env) is True

    # 2. Clock skew error in ID token verification gives NTP guidance
    def _skew_err(*_a: Any, **_kw: Any) -> dict[str, str]:
        raise ValueError("Token used too early, 1700000000 < 1700000100")

    monkeypatch.setattr(google.oauth2.id_token, "verify_oauth2_token", _skew_err)
    creds_cls: Any = Credentials
    creds: Credentials = creds_cls(token="t", id_token="jwt")
    with pytest.raises(AuthError, match="system clock"):
        verify_authorized_email(creds, "u@example.com", http=MagicMock())

    # 3. Global --headless flag works on non-auth subcommands like 'backup' (#575)
    runner = CliRunner()
    help_res = runner.invoke(cli, ["backup", "--help"])
    assert help_res.exit_code == 0
    assert "--headless" in help_res.output


def test_pkce_oauth_warns_and_retries_when_user_leaves_scopes_unchecked(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _write_client_secrets(isolated_env)

    def _fake_verify(*_a: Any, **_kw: Any) -> dict[str, str]:
        return {"iss": "https://accounts.google.com", "email": "alice@gmail.com"}

    monkeypatch.setattr(google.oauth2.id_token, "verify_oauth2_token", _fake_verify)

    # 1st attempt: user clicked Continue without checking Gmail scope (only userinfo.email granted)
    # 2nd attempt: user checks Gmail scope -> succeeds and saves token!
    responses = iter(
        [
            (
                MagicMock(status=200),
                json.dumps(
                    {
                        "access_token": "partial-tok",
                        "refresh_token": "partial-ref",
                        "id_token": "jwt-1",
                        "scope": SCOPE_EMAIL,
                    }
                ).encode(),
            ),
            (
                MagicMock(status=200),
                json.dumps(
                    {
                        "access_token": "full-tok",
                        "refresh_token": "full-ref",
                        "id_token": "jwt-2",
                        "scope": f"{SCOPE_EMAIL} {SCOPE_GMAIL_READONLY}",
                    }
                ).encode(),
            ),
        ]
    )

    class SequenceHttp:
        def request(self, *_a: Any, **_kw: Any) -> tuple[Any, bytes]:
            return next(responses)

    opened_urls: list[str] = []

    def _sim_browser(auth_url: str) -> bool:
        opened_urls.append(auth_url)
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(auth_url).query)
        cb_url = f"{qs['redirect_uri'][0]}?code=c-{len(opened_urls)}&state={qs['state'][0]}"
        threading.Thread(
            target=lambda: urllib.request.urlopen(cb_url, timeout=5).read(),
            daemon=True,
        ).start()
        return True

    out: list[str] = []
    creds: Any = run_pkce_oauth_flow(
        "alice@gmail.com",
        [SCOPE_GMAIL_READONLY],
        config_dir=isolated_env,
        http=SequenceHttp(),  # type: ignore[arg-type]
        browser_opener=_sim_browser,
        input_fn=lambda _p: "",  # press Enter to retry
        output_fn=out.append,
    )
    assert creds.token == "full-tok"
    assert len(opened_urls) == 2
    assert "include_granted_scopes=true" in opened_urls[1]
    joined = "\n".join(out)
    assert "check ALL permission boxes" in joined
    assert "Not all required Google permissions were granted" in joined
    assert SCOPE_GMAIL_READONLY in joined
    assert token_file_path(isolated_env, "alice@gmail.com").is_file()

    # Cancel ('q') when scope is still unchecked -> raises AuthError and does NOT save token
    token_file_path(isolated_env, "alice@gmail.com").unlink()

    class AlwaysPartialHttp:
        def request(self, *_a: Any, **_kw: Any) -> tuple[Any, bytes]:
            return (
                MagicMock(status=200),
                json.dumps(
                    {
                        "access_token": "partial-only",
                        "id_token": "jwt-p",
                        "scope": SCOPE_EMAIL,
                    }
                ).encode(),
            )

    with pytest.raises(AuthError, match="Authorization cancelled"):
        run_pkce_oauth_flow(
            "alice@gmail.com",
            [SCOPE_GMAIL_READONLY],
            config_dir=isolated_env,
            http=AlwaysPartialHttp(),  # type: ignore[arg-type]
            browser_opener=_sim_browser,
            input_fn=lambda _p: "q",
            output_fn=lambda _s: None,
        )
    assert not token_file_path(isolated_env, "alice@gmail.com").exists()


def test_pkce_oauth_falls_back_to_paste_when_loopback_bind_blocked(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from gyb.exceptions import TransportError

    _write_client_secrets(isolated_env)

    def _blocked_bind(_app: Any) -> Any:
        raise TransportError("WinError 10013: socket access forbidden")

    def _verify_win(*_a: Any, **_kw: Any) -> dict[str, str]:
        return {"iss": "https://accounts.google.com", "email": "win@example.com"}

    monkeypatch.setattr("gyb.auth.oauth._bind_loopback_server", _blocked_bind)
    monkeypatch.setattr(google.oauth2.id_token, "verify_oauth2_token", _verify_win)

    captured_url: dict[str, str] = {}
    token_bodies: list[str] = []

    class FakeHttp:
        def request(self, _uri: str, **kwargs: Any) -> tuple[Any, bytes]:
            token_bodies.append(str(kwargs.get("body", "")))
            return (
                MagicMock(status=200),
                json.dumps(
                    {
                        "access_token": "win-tok",
                        "refresh_token": "win-ref",
                        "id_token": "jwt-win",
                        "scope": f"{SCOPE_EMAIL} {SCOPE_GMAIL_READONLY}",
                    }
                ).encode(),
            )

    def _open_browser(url: str) -> bool:
        captured_url["auth_url"] = url
        return True

    def _paste_redirect(_prompt: str) -> str:
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(captured_url["auth_url"]).query)
        redir = qs["redirect_uri"][0]
        state = qs["state"][0]
        return f"{redir}?code=pasted-win-code&state={state}"

    printed: list[str] = []
    creds: Any = run_pkce_oauth_flow(
        "win@example.com",
        [SCOPE_GMAIL_READONLY],
        config_dir=isolated_env,
        http=FakeHttp(),  # type: ignore[arg-type]
        browser_opener=_open_browser,
        input_fn=_paste_redirect,
        output_fn=printed.append,
    )
    assert creds.token == "win-tok"
    assert "127.0.0.1" in captured_url["auth_url"]
    assert any("Could not bind a local callback listener" in line for line in printed)
    form = urllib.parse.parse_qs(token_bodies[0])
    assert form["code"] == ["pasted-win-code"]
    assert form["redirect_uri"] == ["http://127.0.0.1:8080/"]
