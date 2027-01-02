"""Click CLI subcommand for ``gyb diagnose``."""

from __future__ import annotations

from pathlib import Path

import click

from gyb.actions.diagnose import (
    DEFAULT_DIAGNOSE_STREAMS,
    DEFAULT_DIAGNOSE_TIMEOUT_SECONDS,
    DiagnoseOptions,
    run_diagnose,
)
from gyb.api.concurrency import MAX_CONCURRENT_STREAMS
from gyb.cli.common import ExpandedPath, common_options, get_global_options
from gyb.exceptions import TransportError


@click.command(
    "diagnose",
    short_help="Run network, TLS, and HTTP/2 diagnostics.",
    help=(
        "Run non-destructive environment, proxy, DNS, TLS/ALPN, certificate, and "
        "concurrent HTTP/2 multiplexing diagnostics (capturing live thread and connection "
        "pool state if any probe stalls)."
    ),
)
@click.option(
    "-o",
    "--output",
    "output",
    type=ExpandedPath(dir_okay=False),
    default=None,
    help="Save the redacted diagnostic report text to this file path.",
)
@click.option(
    "--streams",
    "--batch-size",
    "streams",
    type=click.IntRange(1, MAX_CONCURRENT_STREAMS),
    default=DEFAULT_DIAGNOSE_STREAMS,
    show_default=True,
    help="Number of concurrent HTTP/2 streams to test.",
)
@click.option(
    "--timeout",
    "timeout",
    type=click.FloatRange(min=0.5),
    default=DEFAULT_DIAGNOSE_TIMEOUT_SECONDS,
    show_default=True,
    help="Per-probe timeout in seconds before capturing a stall stack dump.",
)
@common_options
@click.pass_context
def diagnose_command(
    ctx: click.Context,
    output: Path | None,
    streams: int,
    timeout: float,
) -> None:
    """Execute network, TLS, and concurrent HTTP/2 diagnostics."""
    opts = get_global_options(ctx)
    report = run_diagnose(
        opts,
        DiagnoseOptions(
            output=output,
            streams=streams,
            timeout=timeout,
        ),
    )
    if not report.all_passed:
        raise TransportError("One or more diagnostic checks failed (see report output above).")


__all__ = ["diagnose_command"]
