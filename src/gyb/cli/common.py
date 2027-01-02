"""Shared Click option decorators supporting global flags before or after subcommands.

IMPORTANT: When adding, renaming, or changing CLI options here, you MUST update
``docs/commands.md`` AND sync ``Command-Reference.md`` in the GitHub Wiki.
"""

from __future__ import annotations

import contextlib
import functools
import logging
import platform
import ssl
import sys
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar, cast

import click
from click.core import ParameterSource
from click.shell_completion import CompletionItem

from gyb import __version__
from gyb.api.transport import is_env_http2_disabled, scoped_ip_family
from gyb.config.constants import AuthMode, TlsVersion
from gyb.config.paths import resolve_config_dir
from gyb.config.settings import GlobalOptions, GmailQuotaSetting, parse_gmail_quota_setting
from gyb.exceptions import ConfigError
from gyb.logging_config import configure_logging
from gyb.update_check import check_for_update

_RAW_OPTIONS_META_KEY = "gyb_raw_global_options"
_UPDATE_CHECKED_META_KEY = "gyb_update_checked"

F = TypeVar("F", bound=Callable[..., Any])

_SOURCE_PRIORITY: dict[ParameterSource | None, int] = {
    None: 0,
    ParameterSource.DEFAULT: 1,
    ParameterSource.DEFAULT_MAP: 2,
    ParameterSource.ENVIRONMENT: 3,
    ParameterSource.PROMPT: 4,
    ParameterSource.COMMANDLINE: 5,
}


@dataclass(slots=True)
class _RecordedValue:
    value: object
    source: ParameterSource | None


def _get_raw_store(ctx: click.Context) -> dict[str, _RecordedValue]:
    root = ctx.find_root()
    store = root.meta.get(_RAW_OPTIONS_META_KEY)
    if not isinstance(store, dict):
        typed_store: dict[str, _RecordedValue] = {}
        root.meta[_RAW_OPTIONS_META_KEY] = typed_store
        return typed_store
    return cast(dict[str, _RecordedValue], store)


def _record_option(
    ctx: click.Context,
    param: click.Parameter,
    value: object,
) -> object:
    if value is None or not param.name:
        return value

    source = ctx.get_parameter_source(param.name)
    if source == ParameterSource.DEFAULT:
        return value

    store = _get_raw_store(ctx)
    existing = store.get(param.name)
    incoming_priority = _SOURCE_PRIORITY.get(source, 0)
    existing_priority = _SOURCE_PRIORITY.get(existing.source, 0) if existing is not None else -1

    if incoming_priority >= existing_priority:
        store[param.name] = _RecordedValue(value=value, source=source)

    return value


def _get_recorded(store: dict[str, _RecordedValue], key: str) -> object:
    entry = store.get(key)
    return None if entry is None else entry.value


def build_global_options(ctx: click.Context) -> GlobalOptions:
    """Build an immutable ``GlobalOptions`` from all recorded root + subcommand options."""
    store = _get_raw_store(ctx)

    email_raw = _get_recorded(store, "email")
    email = str(email_raw) if isinstance(email_raw, str) and email_raw else None

    service_account_flag = bool(_get_recorded(store, "service_account"))
    auth_mode_raw = _get_recorded(store, "auth_mode")

    if service_account_flag:
        if isinstance(auth_mode_raw, str) and AuthMode(auth_mode_raw.lower()) == AuthMode.OAUTH:
            raise ConfigError("Cannot combine --service-account with --auth-mode oauth.")
        auth_mode = AuthMode.ADC
    elif isinstance(auth_mode_raw, str):
        auth_mode = AuthMode(auth_mode_raw.lower())
    else:
        auth_mode = AuthMode.AUTO

    sa_email_raw = _get_recorded(store, "service_account_email")
    service_account_email = (
        str(sa_email_raw) if isinstance(sa_email_raw, str) and sa_email_raw else None
    )

    use_admin_raw = _get_recorded(store, "use_admin")
    use_admin = str(use_admin_raw) if isinstance(use_admin_raw, str) and use_admin_raw else None

    config_dir_raw = _get_recorded(store, "config_dir")
    explicit_config_dir = config_dir_raw if isinstance(config_dir_raw, Path) else None
    config_dir = resolve_config_dir(explicit_config_dir)

    tls_min_raw = _get_recorded(store, "tls_min_version")
    tls_min_version = (
        TlsVersion(tls_min_raw) if isinstance(tls_min_raw, str) else TlsVersion.TLSv1_3
    )

    tls_max_raw = _get_recorded(store, "tls_max_version")
    tls_max_version = TlsVersion(tls_max_raw) if isinstance(tls_max_raw, str) else None

    ca_file_raw = _get_recorded(store, "ca_file")
    ca_file = ca_file_raw.expanduser() if isinstance(ca_file_raw, Path) else None

    no_http2 = bool(_get_recorded(store, "no_http2"))
    ipv4 = bool(_get_recorded(store, "ipv4"))
    ipv6 = bool(_get_recorded(store, "ipv6"))
    no_update_check = bool(_get_recorded(store, "no_update_check"))
    headless = bool(_get_recorded(store, "headless"))
    readonly_scope = bool(_get_recorded(store, "readonly_scope"))
    network_storage = bool(_get_recorded(store, "network_storage"))
    quota_raw = _get_recorded(store, "gmail_quota_per_minute")
    gmail_quota_per_minute: GmailQuotaSetting | None = (
        parse_gmail_quota_setting(quota_raw, source_desc="--gmail-quota-per-minute-per-user")
        if quota_raw is not None
        else None
    )
    log_file_raw = _get_recorded(store, "log_file")
    log_file = log_file_raw.expanduser() if isinstance(log_file_raw, Path) else None
    debug = bool(_get_recorded(store, "debug"))
    quiet = bool(_get_recorded(store, "quiet"))

    return GlobalOptions(
        email=email,
        auth_mode=auth_mode,
        service_account_email=service_account_email,
        use_admin=use_admin,
        config_dir=config_dir,
        tls_min_version=tls_min_version,
        tls_max_version=tls_max_version,
        ca_file=ca_file,
        enable_http2=(not no_http2) and (not is_env_http2_disabled()),
        ipv4=ipv4,
        ipv6=ipv6,
        no_update_check=no_update_check,
        headless=headless,
        readonly_scope=readonly_scope,
        network_storage=network_storage,
        gmail_quota_per_minute=gmail_quota_per_minute,
        log_file=log_file,
        debug=debug,
        quiet=quiet,
    )


def finalize_global_options(ctx: click.Context) -> GlobalOptions:
    """Resolve ``GlobalOptions`` and bind it to ``ctx.obj`` (and the root context)."""
    opts = build_global_options(ctx)
    ctx.obj = opts
    ctx.find_root().obj = opts
    return opts


def get_global_options(ctx: click.Context) -> GlobalOptions:
    """Return the active ``GlobalOptions`` from ``ctx`` (finalizing if needed)."""
    if isinstance(ctx.obj, GlobalOptions):
        return ctx.obj
    return finalize_global_options(ctx)


def has_commandline_global_options(ctx: click.Context) -> bool:
    """Return True if any shared global option was explicitly supplied on the command line."""
    store = _get_raw_store(ctx)
    return any(entry.source == ParameterSource.COMMANDLINE for entry in store.values())


def _complete_saved_emails(
    ctx: click.Context,
    _param: click.Parameter,
    incomplete: str,
) -> list[CompletionItem]:
    """Suggest saved account emails from ``<config-dir>/tokens/*.json`` and ``*.cfg``."""
    store = _get_raw_store(ctx)
    cfg_raw = _get_recorded(store, "config_dir")
    explicit_cfg = cfg_raw if isinstance(cfg_raw, Path) else None
    candidates: set[str] = set()
    prefix = incomplete.lower()
    with contextlib.suppress(OSError):
        cfg_dir = resolve_config_dir(explicit_cfg)
        tokens_dir = cfg_dir / "tokens"
        if tokens_dir.is_dir():
            for path in tokens_dir.glob("*.json"):
                if "@" in path.stem and path.stem.lower().startswith(prefix):
                    candidates.add(path.stem)
        if cfg_dir.is_dir():
            for path in cfg_dir.glob("*.cfg"):
                if "@" in path.stem and path.stem.lower().startswith(prefix):
                    candidates.add(path.stem)
    return [CompletionItem(email) for email in sorted(candidates)]


_OptionDecorator = Callable[[Callable[..., Any]], Callable[..., Any]]

_SHARED_OPTION_DECORATORS: tuple[_OptionDecorator, ...] = (
    click.option(
        "-e",
        "--email",
        "email",
        type=str,
        default=None,
        envvar="GYB_EMAIL",
        expose_value=False,
        callback=_record_option,
        shell_complete=_complete_saved_emails,
        help="Full email address of the Gmail user or Workspace group.",
    ),
    click.option(
        "-s",
        "--service-account",
        "service_account",
        is_flag=True,
        default=None,
        expose_value=False,
        callback=_record_option,
        help="Authenticate using Application Default Credentials (sets --auth-mode adc).",
    ),
    click.option(
        "--auth-mode",
        "auth_mode",
        type=click.Choice([m.value for m in AuthMode], case_sensitive=False),
        default=None,
        expose_value=False,
        callback=_record_option,
        help="Authentication mode: auto, oauth, or adc (service account).",
    ),
    click.option(
        "--service-account-email",
        "service_account_email",
        type=str,
        default=None,
        envvar="GYB_SERVICE_ACCOUNT_EMAIL",
        expose_value=False,
        callback=_record_option,
        help="Service account email to impersonate for Workspace access.",
    ),
    click.option(
        "--use-admin",
        "use_admin",
        type=str,
        default=None,
        expose_value=False,
        callback=_record_option,
        help="Workspace admin email to authenticate as (used for restore-group).",
    ),
    click.option(
        "--config-dir",
        "--config-folder",
        "config_dir",
        type=click.Path(file_okay=False, path_type=Path),
        default=None,
        expose_value=False,
        callback=_record_option,
        help="Directory for GYB configuration and credentials.",
    ),
    click.option(
        "--tls-min-version",
        "tls_min_version",
        type=click.Choice([v.value for v in TlsVersion], case_sensitive=False),
        default=None,
        expose_value=False,
        callback=_record_option,
        help="Minimum TLS protocol version (default: TLSv1_3).",
    ),
    click.option(
        "--tls-max-version",
        "tls_max_version",
        type=click.Choice([v.value for v in TlsVersion], case_sensitive=False),
        default=None,
        expose_value=False,
        callback=_record_option,
        help="Maximum TLS protocol version (TLSv1_2 or TLSv1_3).",
    ),
    click.option(
        "--ca-file",
        "ca_file",
        type=click.Path(dir_okay=False, path_type=Path),
        default=None,
        expose_value=False,
        callback=_record_option,
        help="Path to a custom CA certificate bundle PEM file.",
    ),
    click.option(
        "--no-http2",
        "no_http2",
        is_flag=True,
        default=None,
        expose_value=False,
        callback=_record_option,
        help="Disable HTTP/2 multistreaming and fall back to sequential HTTP/1.1.",
    ),
    click.option(
        "--ipv4",
        "ipv4",
        is_flag=True,
        default=None,
        expose_value=False,
        callback=_record_option,
        help="Connect exclusively over IPv4.",
    ),
    click.option(
        "--ipv6",
        "ipv6",
        is_flag=True,
        default=None,
        expose_value=False,
        callback=_record_option,
        help="Connect exclusively over IPv6.",
    ),
    click.option(
        "--no-update-check",
        "no_update_check",
        is_flag=True,
        default=None,
        expose_value=False,
        callback=_record_option,
        help="Skip the startup check for newer GYB releases.",
    ),
    click.option(
        "--headless",
        "headless",
        is_flag=True,
        default=None,
        expose_value=False,
        callback=_record_option,
        help="Print the login URL and prompt for the code without opening a browser.",
    ),
    click.option(
        "--readonly-scope",
        "readonly_scope",
        is_flag=True,
        default=None,
        expose_value=False,
        callback=_record_option,
        help="Restrict service account access to read-only Gmail permissions.",
    ),
    click.option(
        "--network-storage",
        "network_storage",
        is_flag=True,
        default=None,
        expose_value=False,
        callback=_record_option,
        help="Use safer locking and retries for NAS, SMB/NFS, or cloud-synced folders.",
    ),
    click.option(
        "--gmail-quota-per-minute-per-user",
        "--gmail-quota-per-minute",
        "gmail_quota_per_minute",
        type=str,
        metavar="UNITS",
        default=None,
        envvar=("GYB_GMAIL_QUOTA_PER_MINUTE_PER_USER", "GYB_GMAIL_QUOTA_PER_MINUTE"),
        expose_value=False,
        callback=_record_option,
        help="Per-user Gmail API quota in units per minute (default: 6000).",
    ),
    click.option(
        "--log-file",
        "log_file",
        type=click.Path(dir_okay=False, path_type=Path),
        default=None,
        expose_value=False,
        callback=_record_option,
        help="Write structured diagnostic logs (with tokens/secrets redacted) to this file.",
    ),
    click.option(
        "--debug",
        "debug",
        is_flag=True,
        default=None,
        expose_value=False,
        callback=_record_option,
        help="Enable verbose debug logging and API pretty-printing.",
    ),
    click.option(
        "--quiet",
        "quiet",
        is_flag=True,
        default=None,
        expose_value=False,
        callback=_record_option,
        help="Suppress progress output and update check notices.",
    ),
)


def _maybe_run_update_check(ctx: click.Context, opts: GlobalOptions) -> None:
    """Run the non-blocking startup update check once right before a leaf subcommand."""
    root = ctx.find_root()
    if root.meta.get(_UPDATE_CHECKED_META_KEY):
        return
    root.meta[_UPDATE_CHECKED_META_KEY] = True
    check_for_update(
        current_version=__version__,
        config_dir=opts.config_dir,
        ca_file=opts.ca_file,
        no_update_check=opts.no_update_check,
        quiet=opts.quiet,
        debug=opts.debug,
    )


def common_options(func: F) -> F:
    """Attach shared global GYB options to the root group or any subcommand.

    Options provided on either the root ``gyb`` command or the subcommand merge
    into a single ``GlobalOptions`` instance stored on ``ctx.obj``.
    """

    @functools.wraps(func)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        ctx = click.get_current_context()
        if ctx.invoked_subcommand is None:
            opts = finalize_global_options(ctx)
            gyb_logger = configure_logging(debug=opts.debug, log_file=opts.log_file)
            if gyb_logger.isEnabledFor(logging.DEBUG):
                sys_proxies: dict[str, str] = {}
                with contextlib.suppress(Exception):
                    sys_proxies = urllib.request.getproxies()
                gyb_logger.debug(
                    "GYB %s starting (subcommand=%s, os=%s %s, python=%s, tls_lib=%s, "
                    "http2=%s, ip=%s, tls_min=%s, tls_max=%s, network_storage=%s, "
                    "config_dir=%s, system_proxies=%s)",
                    __version__,
                    ctx.info_name,
                    platform.platform(),
                    platform.machine(),
                    sys.version.split()[0],
                    ssl.OPENSSL_VERSION,
                    opts.enable_http2,
                    opts.ip_family_label,
                    opts.tls_min_version.value,
                    opts.tls_max_version.value if opts.tls_max_version else "default",
                    opts.network_storage,
                    opts.config_dir,
                    list(sys_proxies.keys()),
                )
            with scoped_ip_family(ipv4=opts.ipv4, ipv6=opts.ipv6):
                if ctx.parent is not None:
                    _maybe_run_update_check(ctx, opts)
                return func(*args, **kwargs)
        return func(*args, **kwargs)

    decorated: Callable[..., Any] = wrapped
    for option_decorator in reversed(_SHARED_OPTION_DECORATORS):
        decorated = option_decorator(decorated)
    return cast(F, decorated)


class ExpandedPath(click.Path):
    """``click.Path`` subclass that consistently expands leading ``~`` to the user home dir."""

    def __init__(self, **kwargs: Any) -> None:
        kwargs.setdefault("path_type", Path)
        super().__init__(**kwargs)

    def convert(
        self,
        value: Any,
        param: click.Parameter | None,
        ctx: click.Context | None,
    ) -> Any:
        converted = super().convert(value, param, ctx)
        if isinstance(converted, Path):
            return converted.expanduser()
        return converted


_REPORT_OPTION_DECORATORS: tuple[_OptionDecorator, ...] = (
    click.option(
        "--report",
        "report",
        type=str,
        metavar="PATH",
        default=None,
        help=(
            "Write the HTML run report to this absolute or relative file or directory path "
            "(overrides --quiet and GYB_NO_REPORT)."
        ),
    ),
    click.option(
        "--no-report",
        "no_report",
        is_flag=True,
        default=False,
        help="Disable writing an HTML run report file.",
    ),
)


def report_options(func: F) -> F:
    """Attach ``--report`` and ``--no-report`` options."""
    decorated: Callable[..., Any] = func
    for option_decorator in reversed(_REPORT_OPTION_DECORATORS):
        decorated = option_decorator(decorated)
    return cast(F, decorated)


__all__ = [
    "ExpandedPath",
    "build_global_options",
    "common_options",
    "finalize_global_options",
    "get_global_options",
    "has_commandline_global_options",
    "report_options",
]
