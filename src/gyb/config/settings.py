"""Configuration dataclasses, TOML project config I/O, and extra-args loader."""

from __future__ import annotations

import configparser
import json
import os
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, cast

from gyb.config.constants import AuthMode, TlsVersion
from gyb.config.paths import resolve_config_dir
from gyb.exceptions import ConfigError

CONFIG_FILENAME = "config.toml"
EXTRA_ARGS_FILENAME = "extra-args.txt"
MIN_GMAIL_QUOTA_PER_MINUTE = 60

GmailQuotaSetting = int | Literal["unlimited"]


class _CaseSensitiveConfigParser(configparser.ConfigParser):
    """INI parser preserving exact option key case for Google API query parameters."""

    def optionxform(self, optionstr: str) -> str:
        return optionstr


@dataclass(slots=True, frozen=True)
class ProjectConfig:
    """Persisted GCP project, keyless SA, quota, and auth defaults from ``config.toml``."""

    project_id: str | None = None
    service_account_email: str | None = None
    service_account_client_id: str | None = None
    gmail_quota_per_minute: GmailQuotaSetting | None = None
    adc_readonly: bool = False


def _extract_optional_str(mapping: dict[str, object], key: str, source: Path) -> str | None:
    value = mapping.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ConfigError(f"Expected string for '{key}' in {source}, got {type(value).__name__}")
    stripped = value.strip()
    return stripped or None


def _extract_optional_bool(mapping: dict[str, object], key: str, source: Path) -> bool:
    value = mapping.get(key)
    if value is None:
        return False
    if not isinstance(value, bool):
        raise ConfigError(f"Expected boolean for '{key}' in {source}, got {type(value).__name__}")
    return value


def parse_gmail_quota_setting(
    value: object,
    *,
    source_desc: str = "--gmail-quota-per-minute",
) -> GmailQuotaSetting:
    """Validate a Gmail per-user quota setting (integer ``>= 60`` or ``'unlimited'``)."""
    if isinstance(value, bool):
        raise ConfigError(
            f"Expected an integer >= {MIN_GMAIL_QUOTA_PER_MINUTE} or 'unlimited' for "
            f"{source_desc}, got boolean."
        )
    if isinstance(value, int):
        if value < MIN_GMAIL_QUOTA_PER_MINUTE:
            raise ConfigError(
                f"{source_desc} must be >= {MIN_GMAIL_QUOTA_PER_MINUTE} (or 'unlimited'), "
                f"got {value}."
            )
        return value
    if isinstance(value, str):
        cleaned = value.strip().lower()
        if cleaned in {"unlimited", "legacy"}:
            return "unlimited"
        try:
            parsed = int(cleaned)
        except ValueError as exc:
            raise ConfigError(
                f"Expected an integer >= {MIN_GMAIL_QUOTA_PER_MINUTE} or 'unlimited' for "
                f"{source_desc}, got {value!r}."
            ) from exc
        if parsed < MIN_GMAIL_QUOTA_PER_MINUTE:
            raise ConfigError(
                f"{source_desc} must be >= {MIN_GMAIL_QUOTA_PER_MINUTE} (or 'unlimited'), "
                f"got {parsed}."
            )
        return parsed
    raise ConfigError(
        f"Expected an integer >= {MIN_GMAIL_QUOTA_PER_MINUTE} or 'unlimited' for "
        f"{source_desc}, got {type(value).__name__}."
    )


def _extract_optional_quota_setting(
    mapping: dict[str, object],
    key: str,
    source: Path,
) -> GmailQuotaSetting | None:
    value = mapping.get(key)
    if value is None:
        return None
    return parse_gmail_quota_setting(value, source_desc=f"'{key}' in {source}")


def load_project_config(config_dir: Path) -> ProjectConfig:
    """Load ``<config_dir>/config.toml`` if present; return empty ``ProjectConfig`` otherwise."""
    config_path = config_dir / CONFIG_FILENAME
    if not config_path.is_file():
        return ProjectConfig()

    try:
        raw_bytes = config_path.read_bytes()
        data = tomllib.loads(raw_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"Failed to parse {config_path}: {exc}") from exc

    project_table = data.get("project")
    source_map: dict[str, object]
    if isinstance(project_table, dict):
        source_map = cast(dict[str, object], project_table)
    else:
        source_map = dict(data)

    auth_table = data.get("auth")
    auth_map: dict[str, object] = (
        cast(dict[str, object], auth_table) if isinstance(auth_table, dict) else source_map
    )

    quota_setting = _extract_optional_quota_setting(
        source_map, "gmail_quota_per_minute_per_user", config_path
    )
    if quota_setting is None:
        quota_setting = _extract_optional_quota_setting(
            source_map, "gmail_quota_per_minute", config_path
        )

    return ProjectConfig(
        project_id=_extract_optional_str(source_map, "project_id", config_path),
        service_account_email=_extract_optional_str(
            source_map, "service_account_email", config_path
        ),
        service_account_client_id=_extract_optional_str(
            source_map, "service_account_client_id", config_path
        ),
        gmail_quota_per_minute=quota_setting,
        adc_readonly=_extract_optional_bool(auth_map, "adc_readonly", config_path),
    )


def save_project_config(config_dir: Path, config: ProjectConfig) -> Path:
    """Atomically write ``ProjectConfig`` to ``<config_dir>/config.toml``."""
    config_dir.mkdir(parents=True, exist_ok=True)
    config_path = config_dir / CONFIG_FILENAME

    lines: list[str] = ["[project]"]
    if config.project_id is not None:
        lines.append(f"project_id = {json.dumps(config.project_id)}")
    if config.service_account_email is not None:
        lines.append(f"service_account_email = {json.dumps(config.service_account_email)}")
    if config.service_account_client_id is not None:
        lines.append(f"service_account_client_id = {json.dumps(config.service_account_client_id)}")
    if config.gmail_quota_per_minute is not None:
        if config.gmail_quota_per_minute == "unlimited":
            lines.append('gmail_quota_per_minute_per_user = "unlimited"')
        else:
            lines.append(f"gmail_quota_per_minute_per_user = {config.gmail_quota_per_minute}")
    if config.adc_readonly:
        lines.append("")
        lines.append("[auth]")
        lines.append("adc_readonly = true")
    content = "\n".join(lines) + "\n"

    fd, tmp_name = tempfile.mkstemp(prefix=".config-", suffix=".toml.tmp", dir=config_dir)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name != "nt":
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, config_path)
    except OSError as exc:
        tmp_path.unlink(missing_ok=True)
        raise ConfigError(f"Failed to write {config_path}: {exc}") from exc

    return config_path


def load_extra_api_args(config_dir: Path, *, debug: bool = False) -> dict[str, str | bool]:
    """Load default Google API extra query arguments merged with ``extra-args.txt``."""
    args: dict[str, str | bool] = {"prettyPrint": debug}
    extra_path = config_dir / EXTRA_ARGS_FILENAME
    if not extra_path.is_file():
        return args

    parser = _CaseSensitiveConfigParser(interpolation=None)
    try:
        with extra_path.open("r", encoding="utf-8") as handle:
            parser.read_file(handle)
    except (OSError, UnicodeDecodeError, configparser.Error) as exc:
        raise ConfigError(f"Failed to parse {extra_path}: {exc}") from exc

    if parser.has_section("extra-args"):
        for key, value in parser.items("extra-args"):
            args[key] = value
    return args


@dataclass(slots=True, frozen=True)
class GlobalOptions:
    """Immutable merged global CLI options available to all subcommands."""

    email: str | None = None
    auth_mode: AuthMode = AuthMode.AUTO
    service_account_email: str | None = None
    use_admin: str | None = None
    config_dir: Path = field(default_factory=resolve_config_dir)
    tls_min_version: TlsVersion = TlsVersion.TLSv1_3
    tls_max_version: TlsVersion | None = None
    ca_file: Path | None = None
    enable_http2: bool = True
    no_update_check: bool = False
    headless: bool = False
    readonly_scope: bool = False
    network_storage: bool = False
    gmail_quota_per_minute: GmailQuotaSetting | None = None
    log_file: Path | None = None
    debug: bool = False
    quiet: bool = False

    def __post_init__(self) -> None:
        if (
            self.tls_max_version is not None
            and self.tls_min_version == TlsVersion.TLSv1_3
            and self.tls_max_version == TlsVersion.TLSv1_2
        ):
            raise ConfigError(
                "Invalid TLS bounds: --tls-min-version (TLSv1_3) cannot exceed "
                "--tls-max-version (TLSv1_2)."
            )
        if self.gmail_quota_per_minute is not None:
            normalized = parse_gmail_quota_setting(
                self.gmail_quota_per_minute,
                source_desc="--gmail-quota-per-minute-per-user",
            )
            object.__setattr__(self, "gmail_quota_per_minute", normalized)


def resolve_explicit_gmail_quota_per_minute(opts: GlobalOptions) -> GmailQuotaSetting | None:
    """Resolve explicit Gmail per-user quota override: CLI -> env -> ``config.toml``."""
    if opts.gmail_quota_per_minute is not None:
        return opts.gmail_quota_per_minute

    env_new = os.environ.get("GYB_GMAIL_QUOTA_PER_MINUTE_PER_USER", "").strip()
    if env_new:
        return parse_gmail_quota_setting(
            env_new, source_desc="GYB_GMAIL_QUOTA_PER_MINUTE_PER_USER"
        )

    env_legacy = os.environ.get("GYB_GMAIL_QUOTA_PER_MINUTE", "").strip()
    if env_legacy:
        return parse_gmail_quota_setting(env_legacy, source_desc="GYB_GMAIL_QUOTA_PER_MINUTE")

    return load_project_config(opts.config_dir).gmail_quota_per_minute


__all__ = [
    "CONFIG_FILENAME",
    "EXTRA_ARGS_FILENAME",
    "MIN_GMAIL_QUOTA_PER_MINUTE",
    "GlobalOptions",
    "GmailQuotaSetting",
    "ProjectConfig",
    "load_extra_api_args",
    "load_project_config",
    "parse_gmail_quota_setting",
    "resolve_explicit_gmail_quota_per_minute",
    "save_project_config",
]
