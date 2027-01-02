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
ProgressMode = Literal["auto", "inline", "newline"]

PROGRESS_METRIC_TOKENS: tuple[str, ...] = (
    "rate_1s",
    "rate_1m",
    "rate_30m",
    "rate_1h",
    "rate_total",
    "eta",
    "eta_time",
)
DEFAULT_PROGRESS_METRICS: tuple[str, ...] = ("rate_1m", "rate_30m", "eta")
VALID_PROGRESS_MODES: frozenset[str] = frozenset({"auto", "inline", "newline"})


@dataclass(slots=True, frozen=True)
class ProgressConfig:
    """User-configurable progress metrics, line mode, and throttle interval from ``config.toml``."""

    metrics: tuple[str, ...] = DEFAULT_PROGRESS_METRICS
    mode: ProgressMode = "auto"
    interval_seconds: float = 0.0


class _CaseSensitiveConfigParser(configparser.ConfigParser):
    """INI parser preserving exact option key case for Google API query parameters."""

    def optionxform(self, optionstr: str) -> str:
        return optionstr


@dataclass(slots=True, frozen=True)
class ProjectConfig:
    """Persisted GCP project, keyless SA, quota, auth, and progress defaults."""

    project_id: str | None = None
    service_account_email: str | None = None
    service_account_client_id: str | None = None
    gmail_quota_per_minute: GmailQuotaSetting | None = None
    adc_readonly: bool = False
    progress: ProgressConfig = field(default_factory=ProgressConfig)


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


def _extract_progress_config(
    data: dict[str, object],
    source: Path,
) -> ProgressConfig:
    raw_section = data.get("progress")
    if raw_section is None:
        return ProgressConfig()
    if not isinstance(raw_section, dict):
        raise ConfigError(
            f"Expected [progress] table in {source}, got {type(raw_section).__name__}"
        )
    section = cast(dict[str, object], raw_section)

    metrics_val = section.get("metrics")
    if metrics_val is None:
        metrics: tuple[str, ...] = DEFAULT_PROGRESS_METRICS
    else:
        if not isinstance(metrics_val, list):
            raise ConfigError(
                f"Expected list of metric names for 'progress.metrics' in {source}, "
                f"got {type(metrics_val).__name__}"
            )
        parsed_metrics: list[str] = []
        valid_set = set(PROGRESS_METRIC_TOKENS)
        for item in cast(list[object], metrics_val):
            if not isinstance(item, str):
                raise ConfigError(
                    f"Expected string in 'progress.metrics' in {source}, got {type(item).__name__}"
                )
            token = item.strip().lower()
            if token not in valid_set:
                allowed = ", ".join(PROGRESS_METRIC_TOKENS)
                raise ConfigError(
                    f"Unknown metric {item!r} in 'progress.metrics' in {source}. "
                    f"Valid metrics: {allowed}."
                )
            if token not in parsed_metrics:
                parsed_metrics.append(token)
        metrics = tuple(parsed_metrics)

    mode_val = section.get("mode")
    if mode_val is None:
        mode: ProgressMode = "auto"
    elif isinstance(mode_val, str) and mode_val.strip().lower() in VALID_PROGRESS_MODES:
        mode = cast(ProgressMode, mode_val.strip().lower())
    else:
        raise ConfigError(
            f"Invalid 'progress.mode' {mode_val!r} in {source}. "
            "Expected 'auto', 'inline', or 'newline'."
        )

    interval_val = section.get("interval_seconds")
    if interval_val is None:
        interval_seconds = 0.0
    elif isinstance(interval_val, bool) or not isinstance(interval_val, (int, float)):
        raise ConfigError(
            f"Expected non-negative number for 'progress.interval_seconds' in {source}, "
            f"got {type(interval_val).__name__}"
        )
    else:
        interval_seconds = float(interval_val)
        if interval_seconds < 0.0:
            raise ConfigError(
                f"'progress.interval_seconds' in {source} must be >= 0, got {interval_seconds}."
            )

    return ProgressConfig(metrics=metrics, mode=mode, interval_seconds=interval_seconds)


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
        progress=_extract_progress_config(data, config_path),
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

    prog = config.progress
    metrics_toml = "[" + ", ".join(json.dumps(m) for m in prog.metrics) + "]"
    interval_toml = (
        str(int(prog.interval_seconds))
        if prog.interval_seconds.is_integer()
        else str(prog.interval_seconds)
    )
    lines.extend(
        [
            "",
            "[progress]",
            "# Metrics shown in progress lines (order preserved; [] hides stats).",
            "# Available: rate_1s, rate_1m, rate_30m, rate_1h, rate_total, eta, eta_time",
            f"metrics = {metrics_toml}",
            "# Line update mode: auto (\\r on TTY, newline in cron/pipes), inline, or newline",
            f"mode = {json.dumps(prog.mode)}",
            "# Minimum seconds between progress updates (0 = every message; e.g. 60 for cron logs)",
            f"interval_seconds = {interval_toml}",
        ]
    )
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
    ipv4: bool = False
    ipv6: bool = False
    no_update_check: bool = False
    headless: bool = False
    readonly_scope: bool = False
    network_storage: bool = False
    gmail_quota_per_minute: GmailQuotaSetting | None = None
    log_file: Path | None = None
    debug: bool = False
    quiet: bool = False

    def __post_init__(self) -> None:
        if self.ipv4 and self.ipv6:
            raise ConfigError(
                "Cannot combine --ipv4 and --ipv6; choose one or omit both for automatic "
                "IPv4/IPv6 resolution."
            )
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

    @property
    def ip_family_label(self) -> Literal["auto", "ipv4", "ipv6"]:
        """Return ``'ipv4'``, ``'ipv6'``, or ``'auto'`` based on ``--ipv4`` / ``--ipv6``."""
        if self.ipv4:
            return "ipv4"
        if self.ipv6:
            return "ipv6"
        return "auto"


def resolve_explicit_gmail_quota_per_minute(opts: GlobalOptions) -> GmailQuotaSetting | None:
    """Resolve explicit Gmail per-user quota override: CLI -> env -> ``config.toml``."""
    if opts.gmail_quota_per_minute is not None:
        return opts.gmail_quota_per_minute

    env_new = os.environ.get("GYB_GMAIL_QUOTA_PER_MINUTE_PER_USER", "").strip()
    if env_new:
        return parse_gmail_quota_setting(env_new, source_desc="GYB_GMAIL_QUOTA_PER_MINUTE_PER_USER")

    env_legacy = os.environ.get("GYB_GMAIL_QUOTA_PER_MINUTE", "").strip()
    if env_legacy:
        return parse_gmail_quota_setting(env_legacy, source_desc="GYB_GMAIL_QUOTA_PER_MINUTE")

    return load_project_config(opts.config_dir).gmail_quota_per_minute


__all__ = [
    "CONFIG_FILENAME",
    "DEFAULT_PROGRESS_METRICS",
    "EXTRA_ARGS_FILENAME",
    "MIN_GMAIL_QUOTA_PER_MINUTE",
    "PROGRESS_METRIC_TOKENS",
    "VALID_PROGRESS_MODES",
    "GlobalOptions",
    "GmailQuotaSetting",
    "ProgressConfig",
    "ProgressMode",
    "ProjectConfig",
    "load_extra_api_args",
    "load_project_config",
    "parse_gmail_quota_setting",
    "resolve_explicit_gmail_quota_per_minute",
    "save_project_config",
]
