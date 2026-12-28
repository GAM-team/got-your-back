"""Atomic 0600 JSON token storage with non-destructive legacy 1.9x <email>.cfg auto-import."""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from google.oauth2.credentials import Credentials

from gyb.api.transport import is_mtls_enabled
from gyb.exceptions import AuthError

TOKENS_DIRNAME = "tokens"
DEFAULT_OAUTH_TOKEN_URI = "https://oauth2.googleapis.com/token"
MTLS_OAUTH_TOKEN_URI = "https://oauth2.mtls.googleapis.com/token"

_LEGACY_TOKEN_URIS: frozenset[str] = frozenset(
    {
        "https://accounts.google.com/o/oauth2/token",
        "https://www.googleapis.com/oauth2/v4/token",
    }
)


def normalize_email(email: str) -> str:
    """Normalize an email address for deterministic token file naming."""
    return email.strip().lower()


def token_file_path(config_dir: Path, email: str) -> Path:
    """Return ``<config_dir>/tokens/<normalized_email>.json``."""
    return config_dir / TOKENS_DIRNAME / f"{normalize_email(email)}.json"


def legacy_cfg_path(config_dir: Path, email: str) -> Path | None:
    """Locate an existing legacy 1.9x ``<email>.cfg`` file in ``config_dir``, if any."""
    candidates = [config_dir / f"{email.strip()}.cfg"]
    normalized = normalize_email(email)
    norm_candidate = config_dir / f"{normalized}.cfg"
    if norm_candidate not in candidates:
        candidates.append(norm_candidate)
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _active_token_uri(stored_uri: str | None = None) -> str:
    if is_mtls_enabled():
        return MTLS_OAUTH_TOKEN_URI
    if stored_uri and stored_uri not in _LEGACY_TOKEN_URIS:
        return stored_uri
    return DEFAULT_OAUTH_TOKEN_URI


def _parse_expiry_naive_utc(raw_value: object) -> datetime | None:
    """Parse an ISO-8601 UTC expiry timestamp into a naive UTC ``datetime`` for google-auth."""
    if not isinstance(raw_value, str):
        return None
    text = raw_value.strip()
    if not text:
        return None
    normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        return parsed.astimezone(UTC).replace(tzinfo=None)
    return parsed


def _format_expiry_utc(expiry: datetime | None) -> str | None:
    if expiry is None:
        return None
    utc_dt = expiry.astimezone(UTC).replace(tzinfo=None) if expiry.tzinfo is not None else expiry
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_scopes(raw_scopes: object) -> list[str] | None:
    if raw_scopes is None:
        return None
    if isinstance(raw_scopes, str):
        parts = [part.strip() for part in raw_scopes.split() if part.strip()]
        return parts or None
    if isinstance(raw_scopes, list):
        scopes: list[str] = []
        for entry in cast(list[object], raw_scopes):
            if isinstance(entry, str):
                for part in entry.split():
                    if part.strip():
                        scopes.append(part.strip())
        return scopes or None
    return None


def _credentials_from_mapping(data: Mapping[str, Any]) -> Credentials:
    token_raw = data.get("token")
    if not isinstance(token_raw, str) or not token_raw:
        auth_token = data.get("auth_token")
        token_raw = auth_token if isinstance(auth_token, str) else ""

    refresh_token_raw = data.get("refresh_token")
    refresh_token = (
        refresh_token_raw if isinstance(refresh_token_raw, str) and refresh_token_raw else None
    )

    client_id_raw = data.get("client_id")
    client_id = client_id_raw if isinstance(client_id_raw, str) and client_id_raw else None

    client_secret_raw = data.get("client_secret")
    client_secret = (
        client_secret_raw if isinstance(client_secret_raw, str) and client_secret_raw else None
    )

    stored_uri_raw = data.get("token_uri")
    stored_uri = stored_uri_raw if isinstance(stored_uri_raw, str) else None
    token_uri = _active_token_uri(stored_uri)

    id_token_raw = data.get("id_token")
    if not isinstance(id_token_raw, str) or not id_token_raw:
        jwt_raw = data.get("id_token_jwt")
        id_token_raw = jwt_raw if isinstance(jwt_raw, str) and jwt_raw else None

    scopes = _normalize_scopes(data.get("scopes"))
    if scopes is None:
        scopes = _normalize_scopes(data.get("scope"))

    expiry = _parse_expiry_naive_utc(data.get("token_expiry") or data.get("expiry"))

    creds_ctor: Any = Credentials
    return cast(
        Credentials,
        creds_ctor(
            token=token_raw or None,
            refresh_token=refresh_token,
            id_token=id_token_raw,
            token_uri=token_uri,
            client_id=client_id,
            client_secret=client_secret,
            scopes=scopes,
            expiry=expiry,
        ),
    )


def save_token(
    config_dir: Path,
    email: str,
    credentials: Credentials,
    *,
    decoded_id_token: Mapping[str, Any] | None = None,
) -> Path:
    """Atomically write 3LO OAuth credentials to ``<config_dir>/tokens/<email>.json`` (0600)."""
    target_path = token_file_path(config_dir, email)
    tokens_dir = target_path.parent
    tokens_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        with contextlib.suppress(OSError):
            os.chmod(tokens_dir, 0o700)

    creds_any: Any = credentials
    raw_token = creds_any.token
    raw_refresh = creds_any.refresh_token
    raw_uri = creds_any.token_uri
    raw_cid = creds_any.client_id
    raw_csec = creds_any.client_secret
    raw_scopes = creds_any.scopes
    raw_id_token = creds_any.id_token
    raw_expiry = creds_any.expiry

    scopes_list: list[str] | None = None
    if isinstance(raw_scopes, (list, tuple)):
        scopes_list = [str(s) for s in cast(list[object] | tuple[object, ...], raw_scopes)]

    payload: dict[str, Any] = {
        "type": "authorized_user",
        "token": raw_token if isinstance(raw_token, str) else "",
        "refresh_token": raw_refresh if isinstance(raw_refresh, str) else None,
        "token_uri": _active_token_uri(raw_uri if isinstance(raw_uri, str) else None),
        "client_id": raw_cid if isinstance(raw_cid, str) else None,
        "client_secret": raw_csec if isinstance(raw_csec, str) else None,
        "scopes": scopes_list,
        "id_token": raw_id_token if isinstance(raw_id_token, str) else None,
        "token_expiry": _format_expiry_utc(
            raw_expiry if isinstance(raw_expiry, datetime) else None
        ),
    }
    if decoded_id_token is not None:
        payload["decoded_id_token"] = dict(decoded_id_token)

    serialized = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".token-", suffix=".json.tmp", dir=tokens_dir)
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
        raise AuthError(f"Failed to save OAuth token to {target_path}: {exc}") from exc

    return target_path


def _read_json_mapping(path: Path) -> dict[str, Any]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AuthError(f"Failed to read OAuth token file {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise AuthError(f"Invalid OAuth token format in {path}: expected JSON object.")
    return cast(dict[str, Any], raw)


def load_token(
    config_dir: Path,
    email: str,
    *,
    auto_import_legacy: bool = True,
) -> Credentials | None:
    """Load stored 3LO credentials, non-destructively auto-importing legacy ``<email>.cfg``."""
    target = token_file_path(config_dir, email)
    if target.is_file():
        data = _read_json_mapping(target)
        return _credentials_from_mapping(data)

    legacy = legacy_cfg_path(config_dir, email)
    if legacy is None:
        return None

    legacy_data = _read_json_mapping(legacy)
    credentials = _credentials_from_mapping(legacy_data)

    if auto_import_legacy:
        decoded_raw = legacy_data.get("decoded_id_token")
        decoded_map = cast(dict[str, Any], decoded_raw) if isinstance(decoded_raw, dict) else None
        save_token(config_dir, email, credentials, decoded_id_token=decoded_map)

    return credentials


def delete_token(
    config_dir: Path,
    email: str,
    *,
    include_legacy: bool = True,
) -> list[Path]:
    """Delete stored token JSON (and optionally legacy ``<email>.cfg``). Return removed paths."""
    removed: list[Path] = []
    target = token_file_path(config_dir, email)
    if target.is_file():
        target.unlink()
        removed.append(target)

    if include_legacy:
        legacy = legacy_cfg_path(config_dir, email)
        if legacy is not None and legacy.is_file():
            legacy.unlink()
            removed.append(legacy)

    return removed


__all__ = [
    "DEFAULT_OAUTH_TOKEN_URI",
    "MTLS_OAUTH_TOKEN_URI",
    "TOKENS_DIRNAME",
    "delete_token",
    "legacy_cfg_path",
    "load_token",
    "normalize_email",
    "save_token",
    "token_file_path",
]
