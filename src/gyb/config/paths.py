"""OS-native config directory, backup folder, and CA bundle path resolution."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from gyb.exceptions import ConfigError

PORTABLE_CONFIG_MARKERS: tuple[str, ...] = (
    "client_secrets.json",
    "config.toml",
    "noupdatecheck.txt",
    "oauth2service.json",
    "nobrowser.txt",
    "extra-args.txt",
)


def is_frozen() -> bool:
    """Return True when running inside a frozen binary (PyInstaller or staticx)."""
    return bool(getattr(sys, "frozen", False)) or bool(os.environ.get("STATICX_PROG_PATH"))


def get_executable_dir() -> Path | None:
    """Return the directory containing the frozen executable, or None if not frozen."""
    staticx_path = os.environ.get("STATICX_PROG_PATH", "").strip()
    if staticx_path:
        return Path(staticx_path).resolve().parent
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return None


def _has_portable_config_markers(directory: Path) -> bool:
    """Check whether ``directory`` contains portable GYB config or credential files."""
    if not directory.is_dir():
        return False
    for marker in PORTABLE_CONFIG_MARKERS:
        if (directory / marker).is_file():
            return True
    try:
        return any(path.is_file() for path in directory.glob("*.cfg"))
    except OSError:
        return False


def _is_windows() -> bool:
    """Return True when running on Windows."""
    return os.name == "nt"


def resolve_config_dir(explicit: Path | None = None) -> Path:
    """Resolve the active GYB configuration directory.

    Precedence:
    1. Explicit ``--config-dir`` / ``--config-folder`` argument.
    2. ``GYB_CONFIG_DIR`` environment variable (when non-empty).
    3. Frozen binary portable fallback when executable dir contains config markers.
    4. OS-native default (``%APPDATA%\\gyb`` on Windows, ``$XDG_CONFIG_HOME/gyb``
       or ``~/.config/gyb`` on macOS/Linux).
    """
    if explicit is not None:
        return explicit.expanduser()

    env_dir = os.environ.get("GYB_CONFIG_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser()

    exe_dir = get_executable_dir()
    if exe_dir is not None and _has_portable_config_markers(exe_dir):
        return exe_dir

    if _is_windows():
        appdata = os.environ.get("APPDATA", "").strip()
        if appdata:
            return Path(appdata) / "gyb"
        return Path.home() / "AppData" / "Roaming" / "gyb"

    xdg_config = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg_config:
        return Path(xdg_config).expanduser() / "gyb"
    return Path.home() / ".config" / "gyb"


def default_backup_folder(email: str) -> Path:
    """Return the default backup folder path for ``email``."""
    return Path(f"GYB-GMail-Backup-{email}")


def resolve_ca_bundle(explicit_ca_file: Path | None = None) -> Path | None:
    """Resolve the TLS CA certificate bundle path.

    Precedence:
    1. Explicit ``--ca-file`` (must exist; raises ``ConfigError`` if missing).
    2. ``SSL_CERT_FILE`` environment variable (if non-empty and exists).
    3. Frozen binary bundled ``cacerts.pem`` (``lib/cacerts.pem``, ``_MEIPASS``, exe dir).
    4. Packaged ``gyb/cacerts.pem`` or repository root ``cacerts.pem``.
    5. ``None`` if no bundled file is found (caller falls back to system trust store).
    """
    if explicit_ca_file is not None:
        expanded = explicit_ca_file.expanduser()
        if not expanded.is_file():
            raise ConfigError(f"CA bundle file not found: {expanded}")
        return expanded

    env_ca = os.environ.get("SSL_CERT_FILE", "").strip()
    if env_ca:
        env_path = Path(env_ca).expanduser()
        if env_path.is_file():
            return env_path

    candidates: list[Path] = []
    exe_dir = get_executable_dir()
    if exe_dir is not None:
        candidates.append(exe_dir / "lib" / "cacerts.pem")
        meipass = getattr(sys, "_MEIPASS", None)
        if isinstance(meipass, str) and meipass:
            candidates.append(Path(meipass) / "cacerts.pem")
        candidates.append(exe_dir / "cacerts.pem")

    # Packaged wheel path: src/gyb/cacerts.pem or site-packages/gyb/cacerts.pem
    package_root = Path(__file__).resolve().parent.parent
    candidates.append(package_root / "cacerts.pem")

    # Editable checkout repository root: <repo>/cacerts.pem
    if len(package_root.parents) >= 2:
        candidates.append(package_root.parents[1] / "cacerts.pem")

    for candidate in candidates:
        if candidate.is_file():
            return candidate

    return None


__all__ = [
    "PORTABLE_CONFIG_MARKERS",
    "default_backup_folder",
    "get_executable_dir",
    "is_frozen",
    "resolve_ca_bundle",
    "resolve_config_dir",
]
