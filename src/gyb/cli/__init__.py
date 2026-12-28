"""Click CLI package for GYB 2.0."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from gyb.cli.common import (
    build_global_options,
    common_options,
    finalize_global_options,
    get_global_options,
)
from gyb.cli.output import ProgressReporter, format_bytes, print_error

if TYPE_CHECKING:
    from gyb.cli.main import (
        GybGroup,
        cli,
        entrypoint,
        get_version_info,
        register_command,
        register_commands,
    )

_LAZY_MAIN_EXPORTS: frozenset[str] = frozenset(
    {
        "GybGroup",
        "cli",
        "entrypoint",
        "get_version_info",
        "register_command",
        "register_commands",
    }
)


def __getattr__(name: str) -> Any:
    if name in _LAZY_MAIN_EXPORTS:
        from gyb.cli import main as _main_mod

        return getattr(_main_mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "GybGroup",
    "ProgressReporter",
    "build_global_options",
    "cli",
    "common_options",
    "entrypoint",
    "finalize_global_options",
    "format_bytes",
    "get_global_options",
    "get_version_info",
    "print_error",
    "register_command",
    "register_commands",
]
