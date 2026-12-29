"""Friendly, non-blocking release update check (2s timeout, zero sleep)."""

from __future__ import annotations

import contextlib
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
_VERSION_RE = re.compile(r"^[vV]?(\d+(?:\.\d+)*)(?:-([0-9A-Za-z.-]+))?")
_TRUTHY_ENV_VALUES = frozenset({"1", "true", "yes", "on"})


def _parse_semver(version_str: str) -> tuple[tuple[int, ...], str | None] | None:
    match = _VERSION_RE.match(version_str.strip())
    if match is None:
        return None
    parts = [int(part) for part in match.group(1).split(".")]
    while len(parts) < 3:
        parts.append(0)
    prerelease = match.group(2)
    return tuple(parts), (prerelease.lower() if prerelease else None)


def _prerelease_sort_key(tag: str) -> tuple[tuple[int, int, str], ...]:
    """SemVer 2.0 prerelease identifier comparison key (numeric < lexical)."""
    key_parts: list[tuple[int, int, str]] = []
    for ident in tag.split("."):
        if ident.isdigit():
            key_parts.append((0, int(ident), ""))
        else:
            key_parts.append((1, 0, ident))
    return tuple(key_parts)


def parse_version(version_str: str) -> tuple[int, ...] | None:
    """Parse a semantic version string (e.g. ``v2.0.1`` or ``1.100``) into an int tuple."""
    parsed = _parse_semver(version_str)
    return None if parsed is None else parsed[0]


def is_newer_version(latest: str, current: str) -> bool:
    """Return True if ``latest`` represents a strictly newer version than ``current``.

    Stable releases never treat a prerelease tag (e.g. ``v2.0.1-rc1``) as a newer
    update target, whereas a final release (``2.0.0``) is newer than its own
    prerelease (``2.0.0-beta.1``).
    """
    latest_parsed = _parse_semver(latest)
    current_parsed = _parse_semver(current)
    if latest_parsed is None or current_parsed is None:
        return False

    latest_nums, latest_pre = latest_parsed
    current_nums, current_pre = current_parsed

    # Do not prompt stable users to upgrade to a prerelease tag
    if latest_pre is not None and current_pre is None:
        return False

    max_len = max(len(latest_nums), len(current_nums))
    padded_latest = latest_nums + (0,) * (max_len - len(latest_nums))
    padded_current = current_nums + (0,) * (max_len - len(current_nums))
    if padded_latest != padded_current:
        return padded_latest > padded_current

    # Same numeric core: final release > prerelease; prerelease compares per SemVer 2.0
    if current_pre is None:
        return False
    if latest_pre is None:
        return True
    return _prerelease_sort_key(latest_pre) > _prerelease_sort_key(current_pre)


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
    """Persist ``lastcheck.txt`` only when ``config_dir`` already exists (never mkdir)."""
    if not config_dir.is_dir():
        return
    with contextlib.suppress(OSError):
        (config_dir / LAST_CHECK_FILENAME).write_text(f"{timestamp:.0f}\n", encoding="utf-8")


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


def default_http_fetcher(
    url: str,
    timeout: float,
    *,
    ca_file: Path | None = None,
) -> bytes:
    """Fetch ``url`` with a short timeout and GYB's resolved CA bundle."""
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"gyb/{__version__}",
        },
    )
    ca_bundle = resolve_ca_bundle(ca_file)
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
    ca_file: Path | None = None,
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

    def _default_fetch(url: str, timeout: float) -> bytes:
        return default_http_fetcher(url, timeout, ca_file=ca_file)

    http_fetch = _default_fetch if fetcher is None else fetcher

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
