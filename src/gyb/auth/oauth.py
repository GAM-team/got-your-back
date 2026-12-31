"""3-Legged OAuth 2.0 with mandatory S256 PKCE, loopback + headless paste, and revocation."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
import urllib.parse
import webbrowser
import wsgiref.simple_server
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import google.auth.exceptions
import google.oauth2.id_token
from google.oauth2.credentials import Credentials

from gyb.api.transport import GybAuthRequest, GybHttp, create_http, is_mtls_enabled
from gyb.auth.scopes import SCOPE_EMAIL, describe_scope, missing_scopes, scopes_satisfied
from gyb.auth.store import (
    DEFAULT_OAUTH_TOKEN_URI,
    MTLS_OAUTH_TOKEN_URI,
    delete_token,
    load_token,
    save_token,
)
from gyb.config.paths import get_executable_dir
from gyb.exceptions import (
    AuthError,
    ConfigError,
    MissingClientSecretsError,
    TokenRefreshError,
    TransportError,
)

CLIENT_SECRETS_FILENAME = "client_secrets.json"
NOBROWSER_FILENAME = "nobrowser.txt"

GOOGLE_AUTH_URI = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_REVOKE_URI = "https://oauth2.googleapis.com/revoke"
VALID_GOOGLE_ISSUERS: frozenset[str] = frozenset(
    {
        "https://accounts.google.com",
        "accounts.google.com",
    }
)

LOOPBACK_HOST = "127.0.0.1"
LOOPBACK_FALLBACK_PORTS: tuple[int, ...] = tuple(range(8080, 8100))

_SUCCESS_HTML = (
    "<html><body><h2>GYB Authentication Complete</h2>"
    "<p>The authentication flow has completed. You may close this browser window "
    "and return to GYB.</p></body></html>"
)


@dataclass(slots=True, frozen=True)
class ClientSecrets:
    """Parsed OAuth 2.0 client credentials from ``client_secrets.json``."""

    client_id: str
    client_secret: str | None = None
    auth_uri: str = GOOGLE_AUTH_URI
    token_uri: str = DEFAULT_OAUTH_TOKEN_URI
    project_id: str | None = None


def load_client_secrets(config_dir: Path) -> ClientSecrets:
    """Load OAuth 2.0 client metadata from ``<config_dir>/client_secrets.json``."""
    secrets_path = config_dir / CLIENT_SECRETS_FILENAME
    if not secrets_path.is_file():
        cwd_candidate = Path.cwd() / CLIENT_SECRETS_FILENAME
        cwd_hint = ""
        if cwd_candidate.is_file():
            try:
                if cwd_candidate.parent.resolve() != config_dir.resolve():
                    cwd_hint = (
                        f"\nFound {CLIENT_SECRETS_FILENAME} in the current directory "
                        f"({cwd_candidate.parent}); pass '--config-dir .' or move your "
                        f"1.9x config files into {config_dir}."
                    )
            except OSError:
                pass
        raise MissingClientSecretsError(
            f"OAuth client secrets file not found: {secrets_path}\n"
            "Run 'gyb project create' or download a Desktop OAuth client JSON to this path."
            f"{cwd_hint}"
        )

    try:
        raw = json.loads(secrets_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Failed to parse {secrets_path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise ConfigError(f"Invalid format in {secrets_path}: expected JSON object.")

    raw_dict = cast(dict[str, Any], raw)
    section = raw_dict.get("installed")
    if not isinstance(section, dict):
        if isinstance(raw_dict.get("web"), dict):
            raise ConfigError(
                f"{secrets_path} contains a 'web' OAuth client, which causes "
                "'Error 400: redirect_uri_mismatch' with GYB's loopback flow. "
                "Create and download a 'Desktop app' ('installed') OAuth client under "
                "Google Cloud Console -> Google Auth Platform -> Clients."
            )
        raise ConfigError(
            f"Invalid format in {secrets_path}: expected top-level 'installed' "
            "(Desktop app) OAuth client section."
        )

    cfg = cast(dict[str, Any], section)
    client_id_raw = cfg.get("client_id")
    if not isinstance(client_id_raw, str) or not client_id_raw.strip():
        raise ConfigError(f"Missing 'client_id' in {secrets_path}.")

    client_secret_raw = cfg.get("client_secret")
    client_secret = (
        client_secret_raw.strip()
        if isinstance(client_secret_raw, str) and client_secret_raw.strip()
        else None
    )

    auth_uri_raw = cfg.get("auth_uri")
    auth_uri = (
        auth_uri_raw.strip()
        if isinstance(auth_uri_raw, str) and auth_uri_raw.strip()
        else GOOGLE_AUTH_URI
    )
    if auth_uri == "https://accounts.google.com/o/oauth2/auth":
        auth_uri = GOOGLE_AUTH_URI

    token_uri_raw = cfg.get("token_uri")
    token_uri = (
        token_uri_raw.strip()
        if isinstance(token_uri_raw, str) and token_uri_raw.strip()
        else DEFAULT_OAUTH_TOKEN_URI
    )
    if token_uri in {
        "https://accounts.google.com/o/oauth2/token",
        "https://www.googleapis.com/oauth2/v4/token",
    }:
        token_uri = DEFAULT_OAUTH_TOKEN_URI

    project_id_raw = cfg.get("project_id")
    project_id = (
        project_id_raw.strip()
        if isinstance(project_id_raw, str) and project_id_raw.strip()
        else None
    )

    return ClientSecrets(
        client_id=client_id_raw.strip(),
        client_secret=client_secret,
        auth_uri=auth_uri,
        token_uri=token_uri,
        project_id=project_id,
    )


def generate_pkce_pair() -> tuple[str, str]:
    """Generate a 64-byte cryptographic ``code_verifier`` and S256 ``code_challenge``."""
    code_verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return code_verifier, code_challenge


def is_headless_environment(
    config_dir: Path,
    *,
    headless_flag: bool = False,
) -> bool:
    """Return True when GYB should use paste-back headless OAuth instead of opening a browser."""
    if headless_flag:
        return True
    if (config_dir / NOBROWSER_FILENAME).is_file():
        return True
    exe_dir = get_executable_dir()
    if exe_dir is not None and (exe_dir / NOBROWSER_FILENAME).is_file():
        return True
    if (
        os.environ.get("SSH_TTY")
        or os.environ.get("SSH_CONNECTION")
        or os.environ.get("SSH_CLIENT")
    ):
        has_gui = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
        if not has_gui:
            return True
    return False


def build_authorization_url(
    *,
    client_id: str,
    redirect_uri: str,
    scopes: Sequence[str],
    state: str,
    code_challenge: str,
    auth_uri: str = GOOGLE_AUTH_URI,
    login_hint: str | None = None,
    access_type: str = "offline",
    prompt: str | None = "consent",
    include_granted_scopes: bool = False,
) -> str:
    """Build the full direct Google OAuth 2.0 S256 PKCE authorization URL (no shortener)."""
    params: dict[str, str] = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": " ".join(scopes),
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "access_type": access_type,
    }
    if prompt:
        params["prompt"] = prompt
    if login_hint:
        params["login_hint"] = login_hint
    if include_granted_scopes:
        params["include_granted_scopes"] = "true"
    return f"{auth_uri}?{urllib.parse.urlencode(params)}"


def parse_authorization_input(raw_input: str, *, expected_state: str) -> str:
    """Extract an authorization code from either a redirected loopback URL or a raw code."""
    text = raw_input.strip()
    if not text:
        raise AuthError("No authorization code or redirect URL was provided.")

    if text.startswith(("http://", "https://", "/?")):
        parsed = urllib.parse.urlparse(text)
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        error_values = query.get("error")
        if error_values and error_values[0]:
            desc = (query.get("error_description") or [""])[0]
            detail = f" ({desc})" if desc else ""
            raise AuthError(f"OAuth authorization failed: {error_values[0]}{detail}")

        received_state = (query.get("state") or [""])[0]
        if not received_state or not secrets.compare_digest(received_state, expected_state):
            raise AuthError("OAuth state mismatch (possible CSRF attack). Authorization aborted.")

        codes = query.get("code")
        if not codes or not codes[0].strip():
            raise AuthError("Redirect URL did not contain an authorization 'code' parameter.")
        return codes[0].strip()

    return text


class _QuietWSGIRequestHandler(wsgiref.simple_server.WSGIRequestHandler):
    """WSGI handler suppressing noisy stderr access logs during loopback OAuth capture."""

    def log_message(self, format: str, *args: Any) -> None:
        return


class _LoopbackCallbackApp:
    """Single-request WSGI application capturing the loopback OAuth callback query string."""

    def __init__(self) -> None:
        self.last_request_uri: str | None = None

    def __call__(
        self,
        environ: Mapping[str, Any],
        start_response: Callable[[str, list[tuple[str, str]]], Any],
    ) -> Iterable[bytes]:
        path = str(environ.get("PATH_INFO", "/"))
        query = str(environ.get("QUERY_STRING", ""))
        # Ignore background browser probes (e.g. /favicon.ico or empty preconnect GET /)
        # so they cannot prematurely terminate the loopback OAuth callback wait.
        if path != "/" or not query:
            start_response("204 No Content", [("Content-Length", "0")])
            return [b""]

        self.last_request_uri = f"http://{LOOPBACK_HOST}{path}?{query}"
        body = _SUCCESS_HTML.encode()
        start_response(
            "200 OK",
            [
                ("Content-Type", "text/html; charset=utf-8"),
                ("Content-Length", str(len(body))),
            ],
        )
        return [body]


def _bind_loopback_server(
    app: _LoopbackCallbackApp,
) -> tuple[wsgiref.simple_server.WSGIServer, str]:
    """Bind a WSGI loopback server on ``127.0.0.1`` (port 0 ephemeral, fallback 8080..8099)."""
    ports: tuple[int, ...] = (0, *LOOPBACK_FALLBACK_PORTS)
    last_error: OSError | None = None
    for port in ports:
        try:
            server = wsgiref.simple_server.make_server(
                LOOPBACK_HOST,
                port,
                cast(Any, app),
                handler_class=_QuietWSGIRequestHandler,
            )
            bound_port = int(server.server_address[1])
            return server, f"http://{LOOPBACK_HOST}:{bound_port}/"
        except OSError as exc:
            last_error = exc
            continue
    raise TransportError(
        f"Could not bind loopback OAuth callback server on {LOOPBACK_HOST}: {last_error}"
    )


def exchange_code_for_tokens(
    *,
    code: str,
    code_verifier: str,
    redirect_uri: str,
    client_secrets: ClientSecrets,
    requested_scopes: Sequence[str],
    http: GybHttp,
) -> Credentials:
    """Exchange an OAuth authorization code + PKCE verifier for Google OAuth tokens."""
    token_uri = MTLS_OAUTH_TOKEN_URI if is_mtls_enabled() else client_secrets.token_uri
    form: dict[str, str] = {
        "grant_type": "authorization_code",
        "code": code,
        "code_verifier": code_verifier,
        "client_id": client_secrets.client_id,
        "redirect_uri": redirect_uri,
    }
    if client_secrets.client_secret:
        form["client_secret"] = client_secrets.client_secret

    encoded_body = urllib.parse.urlencode(form)
    headers = {"Content-Type": "application/x-www-form-urlencoded"}

    try:
        resp, content = http.request(token_uri, method="POST", body=encoded_body, headers=headers)
    except Exception as exc:
        raise TransportError(f"OAuth token exchange request failed: {exc}") from exc

    status_raw = getattr(resp, "status", None)
    if status_raw is None and isinstance(resp, Mapping):
        status_raw = cast(Mapping[str, Any], resp).get("status")
    status_code = int(status_raw) if status_raw is not None else 0

    try:
        payload_raw = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AuthError(
            f"Invalid JSON returned by OAuth token endpoint (HTTP {status_code})."
        ) from exc

    if not isinstance(payload_raw, dict):
        raise AuthError("Unexpected non-object payload from OAuth token endpoint.")
    payload = cast(dict[str, Any], payload_raw)

    if status_code < 200 or status_code >= 300 or "error" in payload:
        err = payload.get("error", f"HTTP {status_code}")
        desc = payload.get("error_description", "")
        detail = f": {desc}" if desc else ""
        raise AuthError(f"OAuth token exchange failed ({err}){detail}")

    access_token = payload.get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise AuthError("OAuth token response missing 'access_token'.")

    refresh_token_raw = payload.get("refresh_token")
    refresh_token = (
        refresh_token_raw if isinstance(refresh_token_raw, str) and refresh_token_raw else None
    )
    id_token_raw = payload.get("id_token")
    id_token = id_token_raw if isinstance(id_token_raw, str) and id_token_raw else None

    scope_str = payload.get("scope")
    granted_scopes = (
        [s for s in scope_str.split() if s]
        if isinstance(scope_str, str) and scope_str.strip()
        else list(requested_scopes)
    )

    expires_in_raw = payload.get("expires_in")
    expiry: datetime | None = None
    if isinstance(expires_in_raw, (int, float)) and expires_in_raw > 0:
        expiry = (datetime.now(UTC) + timedelta(seconds=float(expires_in_raw))).replace(tzinfo=None)

    creds_ctor: Any = Credentials
    return cast(
        Credentials,
        creds_ctor(
            token=access_token,
            refresh_token=refresh_token,
            id_token=id_token,
            token_uri=token_uri,
            client_id=client_secrets.client_id,
            client_secret=client_secrets.client_secret,
            scopes=granted_scopes,
            expiry=expiry,
        ),
    )


def verify_authorized_email(
    credentials: Credentials,
    expected_email: str,
    *,
    http: GybHttp,
    client_id: str | None = None,
) -> dict[str, Any]:
    """Verify Google OIDC ID token issuer and confirm email matches ``expected_email``."""
    creds_any: Any = credentials
    id_token_jwt = creds_any.id_token
    if not isinstance(id_token_jwt, str) or not id_token_jwt.strip():
        raise AuthError(
            "OAuth response did not include an ID token; cannot verify authorized Google account."
        )

    auth_request = GybAuthRequest(http)
    id_token_mod: Any = google.oauth2.id_token
    try:
        claims = cast(
            dict[str, Any],
            id_token_mod.verify_oauth2_token(
                id_token_jwt,
                auth_request,
                audience=client_id,
                clock_skew_in_seconds=10,
            ),
        )
    except ValueError as exc:
        msg = str(exc)
        if "too early" in msg.lower() or "clock" in msg.lower():
            raise AuthError(
                f"Failed to verify OAuth ID token: {exc}. "
                "Your system clock appears to be out of sync — synchronize your machine's "
                "date/time via NTP and retry."
            ) from exc
        raise AuthError(f"Failed to verify OAuth ID token: {exc}") from exc

    issuer = claims.get("iss")
    if not isinstance(issuer, str) or issuer not in VALID_GOOGLE_ISSUERS:
        raise AuthError(
            f"Invalid OAuth 2.0 token issuer: {issuer!r}. "
            f"Expected one of: {', '.join(sorted(VALID_GOOGLE_ISSUERS))}."
        )

    actual_email = claims.get("email")
    if not isinstance(actual_email, str) or not actual_email.strip():
        raise AuthError("OAuth ID token did not contain an 'email' claim.")

    if actual_email.strip().lower() != expected_email.strip().lower():
        raise AuthError(
            f"Authorized Google Account ({actual_email}) does not match expected account "
            f"({expected_email}). Token was not saved."
        )

    return claims


def run_pkce_oauth_flow(
    actor_email: str,
    scopes: Sequence[str],
    *,
    config_dir: Path,
    http: GybHttp | None = None,
    headless: bool = False,
    client_secrets: ClientSecrets | None = None,
    access_type: str = "offline",
    include_granted_scopes: bool = False,
    loopback_timeout: float = 300.0,
    save: bool = True,
    verify_email: bool = True,
    max_scope_attempts: int = 3,
    browser_opener: Callable[[str], bool] = webbrowser.open,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
) -> Credentials:
    """Execute a 3LO OAuth 2.0 S256 PKCE authorization flow (loopback or headless paste).

    Reminds the user to check every permission box on Google's granular consent
    screen, verifies that all requested scopes were actually granted, and offers
    to re-open the consent screen (without saving an incomplete token) if any
    required scope was left unchecked.
    """
    http_obj = http if http is not None else create_http()
    secrets_obj = client_secrets if client_secrets is not None else load_client_secrets(config_dir)

    effective_scopes = list(scopes)
    if verify_email and SCOPE_EMAIL not in effective_scopes:
        effective_scopes.insert(0, SCOPE_EMAIL)

    use_headless = is_headless_environment(config_dir, headless_flag=headless)
    total_attempts = max(1, max_scope_attempts)
    current_include_granted = include_granted_scopes

    for attempt in range(1, total_attempts + 1):
        code_verifier, code_challenge = generate_pkce_pair()
        state = secrets.token_urlsafe(32)

        app = _LoopbackCallbackApp()
        server: wsgiref.simple_server.WSGIServer | None = None
        loopback_blocked = False
        if use_headless:
            redirect_uri = f"http://{LOOPBACK_HOST}:{LOOPBACK_FALLBACK_PORTS[0]}/"
        else:
            try:
                server, redirect_uri = _bind_loopback_server(app)
            except TransportError:
                loopback_blocked = True
                redirect_uri = f"http://{LOOPBACK_HOST}:{LOOPBACK_FALLBACK_PORTS[0]}/"

        auth_url = build_authorization_url(
            client_id=secrets_obj.client_id,
            redirect_uri=redirect_uri,
            scopes=effective_scopes,
            state=state,
            code_challenge=code_challenge,
            auth_uri=secrets_obj.auth_uri,
            login_hint=actor_email,
            access_type=access_type,
            include_granted_scopes=current_include_granted,
        )

        consent_reminder = (
            "Important: On the Google consent screen, make sure to check ALL permission "
            'boxes (or "Select all") before clicking Continue.'
        )

        try:
            if use_headless:
                output_fn(
                    f"\nOpen the following URL in your browser to authorize {actor_email}:\n\n"
                    f"  {auth_url}\n\n"
                    f"{consent_reminder}\n"
                    "After approving access, paste the full redirected http://127.0.0.1:... URL "
                    "(or authorization code) below.\n"
                )
                pasted = input_fn("Enter redirected URL or verification code: ")
                code = parse_authorization_input(pasted, expected_state=state)
            elif loopback_blocked or server is None:
                output_fn(
                    f"\nAuthorize {actor_email} by opening:\n\n  {auth_url}\n\n{consent_reminder}\n"
                )
                browser_opener(auth_url)
                output_fn(
                    "Note: Could not bind a local callback listener on 127.0.0.1 (local ports "
                    "blocked by OS or firewall). After approving access, your browser will show "
                    "an unable-to-connect page — copy the full http://127.0.0.1:... URL from "
                    "your browser's address bar and paste it below.\n"
                )
                pasted = input_fn("Enter redirected URL or verification code: ")
                code = parse_authorization_input(pasted, expected_state=state)
            else:
                output_fn(
                    f"\nAuthorize {actor_email} by opening:\n\n  {auth_url}\n\n{consent_reminder}\n"
                )
                opened = browser_opener(auth_url)
                if opened is False:
                    server.server_close()
                    output_fn(
                        "Could not launch a web browser automatically. Open the URL above in a "
                        "browser, then paste the full redirected http://127.0.0.1:... URL "
                        "(or authorization code) below.\n"
                    )
                    pasted = input_fn("Enter redirected URL or verification code: ")
                    code = parse_authorization_input(pasted, expected_state=state)
                else:
                    deadline = time.monotonic() + loopback_timeout
                    while app.last_request_uri is None:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise AuthError(
                                "Timed out waiting for OAuth browser callback on 127.0.0.1. "
                                "Re-run with --no-browser if no browser is available on this "
                                "machine."
                            )
                        server.timeout = min(remaining, 5.0)
                        server.handle_request()
                    code = parse_authorization_input(app.last_request_uri, expected_state=state)
        finally:
            if server is not None:
                server.server_close()

        credentials = exchange_code_for_tokens(
            code=code,
            code_verifier=code_verifier,
            redirect_uri=redirect_uri,
            client_secrets=secrets_obj,
            requested_scopes=effective_scopes,
            http=http_obj,
        )

        decoded_claims: dict[str, Any] | None = None
        if verify_email:
            decoded_claims = verify_authorized_email(
                credentials,
                actor_email,
                http=http_obj,
                client_id=secrets_obj.client_id,
            )

        creds_any: Any = credentials
        raw_granted = creds_any.scopes
        granted_list = (
            [str(s) for s in cast(list[object] | tuple[object, ...], raw_granted)]
            if isinstance(raw_granted, (list, tuple))
            else []
        )
        missing = missing_scopes(granted_list, effective_scopes)
        if not missing:
            if save:
                save_token(config_dir, actor_email, credentials, decoded_id_token=decoded_claims)
            return credentials

        missing_lines = "\n".join(f"  - {describe_scope(s)}" for s in missing)
        output_fn(
            f"\nWARNING: Not all required Google permissions were granted for {actor_email}.\n"
            f"Missing permission(s):\n{missing_lines}\n\n"
            "Google leaves permission checkboxes unchecked by default — make sure to check "
            'EVERY permission box (or "Select all") before clicking Continue.'
        )

        if attempt >= total_attempts:
            raise AuthError(
                f"Authorization incomplete for {actor_email}: required permission(s) were not "
                f"granted ({', '.join(missing)}). Token was not saved. Re-run and check all "
                "permission boxes on the Google consent screen."
            )

        try:
            reply = input_fn(
                "Press Enter to reopen the Google consent screen and grant all permissions "
                "(or type 'q' to cancel): "
            ).strip()
        except EOFError:
            reply = "q"
        if reply.lower() in {"q", "quit", "n", "no"}:
            raise AuthError(
                f"Authorization cancelled for {actor_email}: required permission(s) were not "
                f"granted ({', '.join(missing)}). Token was not saved."
            )
        current_include_granted = True

    raise AuthError(f"Authorization incomplete for {actor_email}. Token was not saved.")


def _refresh_oauth_token_with_retry(
    creds: Any,
    auth_request: Any,
    *,
    max_retries: int = 4,
    sleeper: Callable[[float], None] = time.sleep,
) -> None:
    """Refresh stored 3LO OAuth credentials with bounded backoff on transient network errors."""
    for attempt in range(max_retries + 1):
        try:
            creds.refresh(auth_request)
            return
        except google.auth.exceptions.RefreshError as exc:
            if bool(getattr(exc, "retryable", False)) and attempt < max_retries:
                sleeper(min(8.0, 0.5 * (2**attempt)))
                continue
            raise TokenRefreshError(f"Failed to refresh OAuth token: {exc}") from exc
        except google.auth.exceptions.TransportError as exc:
            if attempt < max_retries:
                sleeper(min(8.0, 0.5 * (2**attempt)))
                continue
            raise TransportError(f"Network error refreshing OAuth token: {exc}") from exc


def get_oauth_credentials(
    actor_email: str,
    required_scopes: Sequence[str],
    *,
    config_dir: Path,
    http: GybHttp | None = None,
    headless: bool = False,
    interactive: bool = True,
    force_refresh: bool = False,
    max_refresh_retries: int = 4,
    sleeper: Callable[[float], None] = time.sleep,
    browser_opener: Callable[[str], bool] = webbrowser.open,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
) -> Credentials:
    """Return valid, fresh 3LO OAuth credentials satisfying ``required_scopes``.

    Never forces re-authentication when a stored token already holds a superset
    scope (such as ``mail.google.com`` or ``gmail.modify``) or was imported from
    a legacy 1.9x ``<email>.cfg`` without recorded scope metadata.
    """
    http_obj = http if http is not None else create_http()
    stored = load_token(config_dir, actor_email, auto_import_legacy=True)

    needs_reauth = stored is None
    typed_stored_scopes: list[str] = []
    if stored is not None:
        stored_any: Any = stored
        stored_scopes = stored_any.scopes
        if isinstance(stored_scopes, (list, tuple)):
            typed_stored_scopes = [
                str(s) for s in cast(list[object] | tuple[object, ...], stored_scopes)
            ]
            if typed_stored_scopes and not scopes_satisfied(typed_stored_scopes, required_scopes):
                needs_reauth = True

    if not needs_reauth and stored is not None:
        stored_any = stored
        if force_refresh or not stored.valid or stored.expired:
            if not stored_any.refresh_token:
                needs_reauth = True
            else:
                auth_request = GybAuthRequest(http_obj)
                _refresh_oauth_token_with_retry(
                    stored_any,
                    auth_request,
                    max_retries=max_refresh_retries,
                    sleeper=sleeper,
                )
                save_token(config_dir, actor_email, stored)
                return stored
        else:
            return stored

    if not interactive:
        raise AuthError(
            f"No valid OAuth token for {actor_email} covering required scopes. "
            f"Run 'gyb auth login --email {actor_email}'."
        )

    flow_scopes: Sequence[str] = required_scopes
    include_granted_scopes = False
    if typed_stored_scopes:
        flow_scopes = list(dict.fromkeys((*typed_stored_scopes, *required_scopes)))
        include_granted_scopes = True
        output_fn(
            f"Additional OAuth scope(s) required for {actor_email}; re-authorizing while "
            "preserving existing granted scopes."
        )

    return run_pkce_oauth_flow(
        actor_email,
        flow_scopes,
        config_dir=config_dir,
        http=http_obj,
        headless=headless,
        include_granted_scopes=include_granted_scopes,
        browser_opener=browser_opener,
        input_fn=input_fn,
        output_fn=output_fn,
    )


def revoke_raw_token(
    token: str,
    *,
    http: GybHttp | None = None,
) -> bool:
    """Revoke a raw OAuth access or refresh token at Google's revocation endpoint.

    Returns ``True`` if Google acknowledged revocation (HTTP 2xx), ``False`` otherwise.
    Raises :class:`TransportError` on network/transport failure.
    """
    cleaned = token.strip()
    if not cleaned:
        return False
    http_obj = http if http is not None else create_http()
    body = urllib.parse.urlencode({"token": cleaned})
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    try:
        resp, _content = http_obj.request(
            GOOGLE_REVOKE_URI,
            method="POST",
            body=body,
            headers=headers,
        )
    except Exception as exc:
        raise TransportError(f"Failed to contact Google token revocation endpoint: {exc}") from exc

    status_raw = getattr(resp, "status", None)
    if status_raw is None and isinstance(resp, Mapping):
        status_raw = cast(Mapping[str, Any], resp).get("status")
    try:
        status_code = int(status_raw) if status_raw is not None else 0
    except (TypeError, ValueError):
        status_code = 0
    return 200 <= status_code < 300


def revoke_oauth_token(
    email: str,
    config_dir: Path,
    http: GybHttp | None = None,
) -> bool:
    """Revoke a stored 3LO OAuth token at Google and delete local token/legacy files."""
    credentials = load_token(config_dir, email, auto_import_legacy=False)
    if credentials is None:
        return False

    creds_any: Any = credentials
    refresh_tok = creds_any.refresh_token
    access_tok = creds_any.token
    token_to_revoke: str | None = (
        refresh_tok
        if isinstance(refresh_tok, str) and refresh_tok
        else (access_tok if isinstance(access_tok, str) and access_tok else None)
    )
    if token_to_revoke:
        revoke_raw_token(token_to_revoke, http=http)

    delete_token(config_dir, email, include_legacy=True)
    return True


__all__ = [
    "CLIENT_SECRETS_FILENAME",
    "GOOGLE_AUTH_URI",
    "GOOGLE_REVOKE_URI",
    "LOOPBACK_FALLBACK_PORTS",
    "LOOPBACK_HOST",
    "NOBROWSER_FILENAME",
    "VALID_GOOGLE_ISSUERS",
    "ClientSecrets",
    "build_authorization_url",
    "exchange_code_for_tokens",
    "generate_pkce_pair",
    "get_oauth_credentials",
    "is_headless_environment",
    "load_client_secrets",
    "parse_authorization_input",
    "revoke_oauth_token",
    "revoke_raw_token",
    "run_pkce_oauth_flow",
    "verify_authorized_email",
]
