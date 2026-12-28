"""Friendly, non-blocking release update check (2s timeout, zero sleep)."""

from __future__ import annotations

import json
import os
import re
import ssl
import sys
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import TextIO, cast

from gyb import __version__
from gyb.config.constants import (
    GITHUB_LATEST_RELEASE_URL,
    UPDATE_CHECK_INTERVAL_SECONDS,
    UPDATE_CHECK_TIMEOUT_SECONDS,
)
from gyb.config.paths import get_executable_dir, resolve_ca_bundle

HttpFetcher = Callable[[str, float], bytes]

LAST_CHECK_FILENAME = "lastcheck.txt"
NO_UPDATE_CHECK_FILENAME = "noupdatecheck.txt"
_VERSION_RE = re.compile(r"^[vV]?(\d+(?:\.\d+)*)")
_TRUTHY_ENV_VALUES = frozenset({"1", "true", "yes", "on"})


def parse_version(version_str: str) -> tuple[int, ...] | None:
    """Parse a semantic version string (e.g. ``v2.0.1`` or ``1.100``) into an int tuple."""
    match = _VERSION_RE.match(version_str.strip())
    if match is None:
        return None
    parts = [int(part) for part in match.group(1).split(".")]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def is_newer_version(latest: str, current: str) -> bool:
    """Return True if ``latest`` represents a strictly newer version than ``current``."""
    latest_tuple = parse_version(latest)
    current_tuple = parse_version(current)
    if latest_tuple is None or current_tuple is None:
        return False
    max_len = max(len(latest_tuple), len(current_tuple))
    padded_latest = latest_tuple + (0,) * (max_len - len(latest_tuple))
    padded_current = current_tuple + (0,) * (max_len - len(current_tuple))
    return padded_latest > padded_current


def _is_env_disabled() -> bool:
    raw = os.environ.get("GYB_NO_UPDATE_CHECK", "").strip().lower()
    return raw in _TRUTHY_ENV_VALUES


def _read_last_check(config_dir: Path) -> float | None:
    last_check_path = config_dir / LAST_CHECK_FILENAME
    if not last_check_path.is_file():
        return None
    try:
        return float(last_check_path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


def _write_last_check(config_dir: Path, timestamp: float) -> None:
    try:
        config_dir.mkdir(parents=True, exist_ok=True)
        (config_dir / LAST_CHECK_FILENAME).write_text(f"{timestamp:.0f}\n", encoding="utf-8")
    except OSError:
        pass


def should_skip_update_check(
    *,
    config_dir: Path,
    no_update_check: bool = False,
    quiet: bool = False,
    now: float | None = None,
) -> bool:
    """Determine whether the update check should be skipped immediately."""
    if no_update_check or quiet or _is_env_disabled():
        return True

    if (config_dir / NO_UPDATE_CHECK_FILENAME).exists():
        return True

    exe_dir = get_executable_dir()
    if exe_dir is not None and (exe_dir / NO_UPDATE_CHECK_FILENAME).exists():
        return True

    last_ts = _read_last_check(config_dir)
    if last_ts is not None:
        current_ts = time.time() if now is None else now
        elapsed = current_ts - last_ts
        if 0.0 <= elapsed < UPDATE_CHECK_INTERVAL_SECONDS:
            return True

    return False


def default_http_fetcher(url: str, timeout: float) -> bytes:
    """Fetch ``url`` with a short timeout and GYB's resolved CA bundle."""
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"gyb/{__version__}",
        },
    )
    ca_bundle = resolve_ca_bundle()
    ssl_context = (
        ssl.create_default_context(cafile=str(ca_bundle))
        if ca_bundle is not None
        else ssl.create_default_context()
    )
    with urllib.request.urlopen(request, timeout=timeout, context=ssl_context) as response:
        data: bytes = response.read()
        return data


def check_for_update(
    *,
    current_version: str = __version__,
    config_dir: Path,
    no_update_check: bool = False,
    quiet: bool = False,
    debug: bool = False,
    fetcher: HttpFetcher | None = None,
    stderr: TextIO | None = None,
    now: float | None = None,
) -> str | None:
    """Check GitHub Releases for a newer GYB version and print a friendly notice.

    Never sleeps and never raises on network, SSL, filesystem, or JSON errors.
    Returns the newer version tag if one was reported, otherwise ``None``.
    """
    current_ts = time.time() if now is None else now
    if should_skip_update_check(
        config_dir=config_dir,
        no_update_check=no_update_check,
        quiet=quiet,
        now=current_ts,
    ):
        return None

    err_stream = sys.stderr if stderr is None else stderr
    http_fetch = default_http_fetcher if fetcher is None else fetcher

    try:
        payload = http_fetch(GITHUB_LATEST_RELEASE_URL, UPDATE_CHECK_TIMEOUT_SECONDS)
        parsed: object = json.loads(payload.decode("utf-8"))
        if not isinstance(parsed, dict):
            return None
        parsed_dict = cast(dict[str, object], parsed)
        tag_name = parsed_dict.get("tag_name")
        if not isinstance(tag_name, str) or not tag_name.strip():
            return None
        html_url = parsed_dict.get("html_url")
        release_url = (
            html_url
            if isinstance(html_url, str) and html_url.strip()
            else "https://github.com/GAM-team/got-your-back/releases/latest"
        )
    except Exception as exc:
        if debug:
            err_stream.write(f"[debug] Update check skipped: {exc}\n")
        return None

    _write_last_check(config_dir, current_ts)

    latest_tag = tag_name.strip()
    if is_newer_version(latest_tag, current_version):
        err_stream.write(
            f"A newer version of GYB is available: {latest_tag} (you have {current_version}).\n"
            f"Release notes: {release_url}\n"
        )
        return latest_tag

    return None


__all__ = [
    "LAST_CHECK_FILENAME",
    "NO_UPDATE_CHECK_FILENAME",
    "HttpFetcher",
    "check_for_update",
    "default_http_fetcher",
    "is_newer_version",
    "parse_version",
    "should_skip_update_check",
]
