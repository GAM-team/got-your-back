"""Unit tests for OAuth scopes, atomic 0600 token storage, and legacy .cfg auto-import."""

from __future__ import annotations

import json
import os
import stat
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from google.oauth2.credentials import Credentials

from gyb.api.transport import MTLS_CERT_ENV, MTLS_KEY_ENV
from gyb.auth.scopes import (
    SCOPE_DRIVE_APPDATA,
    SCOPE_EMAIL,
    SCOPE_GMAIL_FULL,
    SCOPE_GMAIL_INSERT,
    SCOPE_GMAIL_LABELS,
    SCOPE_GMAIL_MODIFY,
    SCOPE_GMAIL_READONLY,
    SCOPE_GROUPS_MIGRATION,
    scopes_for_command,
    scopes_for_preset,
    scopes_satisfied,
)
from gyb.auth.store import (
    DEFAULT_OAUTH_TOKEN_URI,
    MTLS_OAUTH_TOKEN_URI,
    delete_token,
    load_token,
    save_token,
    token_file_path,
)
from gyb.exceptions import AuthError


def test_least_privilege_scopes_and_superset_satisfaction() -> None:
    assert scopes_for_command("backup") == (SCOPE_GMAIL_READONLY,)
    assert scopes_for_command("estimate") == (SCOPE_GMAIL_READONLY,)
    assert scopes_for_command("count") == (SCOPE_GMAIL_READONLY,)
    assert scopes_for_command("labels list") == (SCOPE_GMAIL_READONLY,)
    assert scopes_for_command("restore") == (SCOPE_GMAIL_INSERT, SCOPE_GMAIL_LABELS)
    assert scopes_for_command("restore-mbox") == (SCOPE_GMAIL_INSERT, SCOPE_GMAIL_LABELS)
    assert scopes_for_command("labels create") == (SCOPE_GMAIL_INSERT, SCOPE_GMAIL_LABELS)
    assert scopes_for_command("labels purge") == (SCOPE_GMAIL_LABELS,)
    assert scopes_for_command("purge") == (SCOPE_GMAIL_FULL,)
    assert scopes_for_command("restore-group") == (SCOPE_GROUPS_MIGRATION,)
    assert scopes_for_command("quota") == (SCOPE_DRIVE_APPDATA,)

    # Broader stored scopes satisfy narrower commands without re-auth
    assert scopes_satisfied([SCOPE_GMAIL_FULL], scopes_for_command("backup")) is True
    assert scopes_satisfied([SCOPE_GMAIL_FULL], scopes_for_command("restore")) is True
    assert scopes_satisfied([SCOPE_GMAIL_FULL], scopes_for_command("purge")) is True
    assert scopes_satisfied([SCOPE_GMAIL_MODIFY], scopes_for_command("backup")) is True
    assert scopes_satisfied([SCOPE_GMAIL_MODIFY], scopes_for_command("restore")) is True
    assert scopes_satisfied([SCOPE_GMAIL_MODIFY], scopes_for_command("labels purge")) is True

    # Narrower scopes do NOT satisfy broader commands
    assert scopes_satisfied([SCOPE_GMAIL_MODIFY], scopes_for_command("purge")) is False
    assert scopes_satisfied([SCOPE_GMAIL_READONLY], scopes_for_command("restore")) is False
    assert scopes_satisfied([SCOPE_GMAIL_READONLY], scopes_for_command("quota")) is False

    # Aliases normalized
    assert scopes_satisfied(["email", "https://mail.google.com"], [SCOPE_EMAIL, SCOPE_GMAIL_FULL])

    # Preset builder
    assert scopes_for_preset("backup", include_groups=True, include_quota=True) == (
        SCOPE_EMAIL,
        SCOPE_GMAIL_READONLY,
        SCOPE_GROUPS_MIGRATION,
        SCOPE_DRIVE_APPDATA,
    )
    with pytest.raises(ValueError, match="Unknown scope preset"):
        scopes_for_preset("nonexistent")


def test_save_and_load_token_atomic_0600_roundtrip(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(MTLS_CERT_ENV, raising=False)
    monkeypatch.delenv(MTLS_KEY_ENV, raising=False)

    creds_cls: Any = Credentials
    creds: Credentials = creds_cls(
        token="access-123",
        refresh_token="refresh-456",
        id_token="jwt-789",
        token_uri=DEFAULT_OAUTH_TOKEN_URI,
        client_id="cid.apps.googleusercontent.com",
        client_secret="csec",
        scopes=[SCOPE_EMAIL, SCOPE_GMAIL_READONLY],
        expiry=datetime(2099, 1, 2, 3, 4, 5),
    )

    saved_path = save_token(
        isolated_env,
        "Alice@Example.COM",
        creds,
        decoded_id_token={"email": "alice@example.com"},
    )
    assert saved_path == token_file_path(isolated_env, "alice@example.com")
    assert saved_path.is_file()

    if os.name != "nt":
        mode = stat.S_IMODE(saved_path.stat().st_mode)
        assert mode == 0o600

    loaded_raw = load_token(isolated_env, "ALICE@example.com")
    assert loaded_raw is not None
    loaded: Any = loaded_raw
    assert loaded.token == "access-123"
    assert loaded.refresh_token == "refresh-456"
    assert loaded.id_token == "jwt-789"
    assert loaded.client_id == "cid.apps.googleusercontent.com"
    assert loaded.client_secret == "csec"
    assert loaded.scopes == [SCOPE_EMAIL, SCOPE_GMAIL_READONLY]
    assert loaded.expiry == datetime(2099, 1, 2, 3, 4, 5)
    assert loaded.valid is True


def test_legacy_cfg_auto_import_is_non_destructive(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(MTLS_CERT_ENV, raising=False)
    monkeypatch.delenv(MTLS_KEY_ENV, raising=False)

    legacy_path = isolated_env / "bob@example.com.cfg"
    legacy_payload = {
        "auth_token": "legacy-access-token",
        "refresh_token": "legacy-refresh-token",
        "client_id": "legacy-cid",
        "client_secret": "legacy-secret",
        "token_uri": "https://accounts.google.com/o/oauth2/token",
        "id_token_jwt": "legacy-jwt",
        "token_expiry": "2099-06-15T12:00:00Z",
        "scopes": f"{SCOPE_EMAIL} {SCOPE_GMAIL_FULL}",
    }
    legacy_path.write_text(json.dumps(legacy_payload), encoding="utf-8")

    creds_raw = load_token(isolated_env, "Bob@Example.com", auto_import_legacy=True)
    assert creds_raw is not None
    creds: Any = creds_raw
    assert creds.token == "legacy-access-token"
    assert creds.refresh_token == "legacy-refresh-token"
    assert creds.id_token == "legacy-jwt"
    assert creds.token_uri == DEFAULT_OAUTH_TOKEN_URI
    assert creds.scopes == [SCOPE_EMAIL, SCOPE_GMAIL_FULL]
    assert creds.expiry == datetime(2099, 6, 15, 12, 0, 0)

    # Legacy file preserved untouched AND new 0600 JSON created
    assert legacy_path.is_file()
    new_path = token_file_path(isolated_env, "bob@example.com")
    assert new_path.is_file()
    if os.name != "nt":
        assert stat.S_IMODE(new_path.stat().st_mode) == 0o600

    # Under mTLS, loaded token uses mTLS token URI
    monkeypatch.setenv(MTLS_CERT_ENV, "/tmp/c.pem")
    monkeypatch.setenv(MTLS_KEY_ENV, "/tmp/k.pem")
    mtls_raw = load_token(isolated_env, "bob@example.com")
    assert mtls_raw is not None
    mtls_creds: Any = mtls_raw
    assert mtls_creds.token_uri == MTLS_OAUTH_TOKEN_URI

    # delete_token removes both JSON and legacy .cfg
    removed = delete_token(isolated_env, "bob@example.com", include_legacy=True)
    assert set(removed) == {new_path, legacy_path}
    assert not new_path.is_file()
    assert not legacy_path.is_file()


def test_corrupt_token_file_raises_auth_error(isolated_env: Path) -> None:
    bad_path = token_file_path(isolated_env, "bad@example.com")
    bad_path.parent.mkdir(parents=True, exist_ok=True)
    bad_path.write_text("{not valid json", encoding="utf-8")

    with pytest.raises(AuthError, match="Failed to read OAuth token file"):
        load_token(isolated_env, "bad@example.com")
