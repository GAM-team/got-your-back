"""Live thread-stack, socket, and HTTP/2 connection-pool diagnostics for GYB."""

from __future__ import annotations

import contextlib
import os
import platform
import socket
import ssl
import sys
import threading
import time
import traceback
import weakref
from collections.abc import Sequence
from pathlib import Path
from typing import Any, cast

from gyb import __version__
from gyb.logging_config import redact_secrets

_ACTIVE_HTTP_LOCK = threading.Lock()
_ACTIVE_HTTP_CLIENTS: weakref.WeakSet[Any] = weakref.WeakSet()

# Well-known Windows Filtering Platform (WFP) / security callout drivers under
# %SystemRoot%\System32\drivers\ that intercept or proxy outbound TCP/TLS traffic.
_WINDOWS_NETWORK_FILTER_DRIVERS: tuple[tuple[str, str], ...] = (
    ("mwac.sys", "Malwarebytes Web Protection (WFP callout)"),
    ("mbamchameleon.sys", "Malwarebytes Chameleon"),
    ("wdnisdrv.sys", "Microsoft Defender Network Inspection"),
    ("MpKslDrv.sys", "Microsoft Defender Antivirus"),
    ("klwtp.sys", "Kaspersky Web Traffic Protection"),
    ("klim6.sys", "Kaspersky NDIS Filter"),
    ("epfwwfp.sys", "ESET Personal Firewall WFP"),
    ("epfwlwf.sys", "ESET NDIS LightWeight Filter"),
    ("bdfwfpf.sys", "Bitdefender Firewall WFP"),
    ("bdvedisk.sys", "Bitdefender Endpoint Security"),
    ("aswNetSec.sys", "Avast/AVG Network Security WFP"),
    ("aswArPot.sys", "Avast/AVG Anti-Rootkit / Web Shield"),
    ("SophosNtpFilter.sys", "Sophos Network Threat Protection"),
    ("swi_callout.sys", "Sophos Web Intelligence WFP"),
    ("csagent.sys", "CrowdStrike Falcon Sensor"),
    ("stadrv.sys", "Netskope Client Driver"),
    ("ztapacket.sys", "Zscaler Client Connector"),
    ("fortishield.sys", "FortiClient Shield"),
    ("tmwfp.sys", "Trend Micro WFP Callout"),
    (" mfewfpk.sys".strip(), "McAfee / Trellix WFP Filter"),
    ("symnets.sys", "Symantec / Broadcom Network Driver"),
)


def register_http_client(http_client: Any) -> None:
    """Register a ``GybHttp`` instance in a weak set for live stall introspection."""
    with _ACTIVE_HTTP_LOCK, contextlib.suppress(TypeError):
        _ACTIVE_HTTP_CLIENTS.add(http_client)


def get_active_http_clients() -> list[Any]:
    """Return a snapshot list of live ``GybHttp`` instances."""
    with _ACTIVE_HTTP_LOCK:
        return list(_ACTIVE_HTTP_CLIENTS)


def detect_windows_network_drivers(
    drivers_dir: Path | None = None,
) -> list[tuple[str, str]]:
    """Return ``(driver_filename, product_label)`` for present Windows WFP/AV drivers.

    Performs strictly read-only ``Path.is_file()`` checks with zero elevation or
    subprocesses. Returns ``[]`` on non-Windows platforms unless ``drivers_dir`` is
    explicitly supplied (e.g. in unit tests).
    """
    if drivers_dir is None:
        if platform.system().lower() != "windows":
            return []
        sys_root = os.environ.get("SYSTEMROOT") or os.environ.get("WINDIR") or r"C:\Windows"
        drivers_dir = Path(sys_root) / "System32" / "drivers"

    detected: list[tuple[str, str]] = []
    for filename, description in _WINDOWS_NETWORK_FILTER_DRIVERS:
        with contextlib.suppress(OSError):
            if (drivers_dir / filename).is_file():
                detected.append((filename, description))
    return detected


def _safe_lock_held(obj: Any, attr_name: str) -> str:
    lock_obj = getattr(obj, attr_name, None)
    if lock_obj is None:
        return "n/a"
    locked_fn = getattr(lock_obj, "locked", None)
    if callable(locked_fn):
        with contextlib.suppress(Exception):
            return str(bool(locked_fn()))
    # threading.RLock repr includes 'locked' / 'unlocked' and count in CPython
    rep = repr(lock_obj)
    if "unlocked" in rep:
        return "False"
    if "locked" in rep:
        return "True"
    return "unknown"


def _describe_socket(sock: Any) -> str:
    if sock is None:
        return "sock=None"
    parts: list[str] = []
    with contextlib.suppress(Exception):
        fam = getattr(sock, "family", None)
        if fam == socket.AF_INET:
            parts.append("family=IPv4")
        elif fam == socket.AF_INET6:
            parts.append("family=IPv6")
        elif fam is not None:
            parts.append(f"family={fam}")
    with contextlib.suppress(Exception):
        parts.append(f"fd={sock.fileno()}")
    with contextlib.suppress(Exception):
        parts.append(f"local={sock.getsockname()}")
    with contextlib.suppress(Exception):
        parts.append(f"peer={sock.getpeername()}")
    with contextlib.suppress(Exception):
        parts.append(f"timeout={sock.gettimeout()}")
    if isinstance(sock, ssl.SSLSocket):
        with contextlib.suppress(Exception):
            parts.append(f"tls={sock.version()}")
        with contextlib.suppress(Exception):
            cipher = sock.cipher()
            if cipher:
                parts.append(f"cipher={cipher[0]}")
        with contextlib.suppress(Exception):
            parts.append(f"alpn={sock.selected_alpn_protocol()!r}")
    return " ".join(parts) if parts else "sock=present"


def inspect_http_client(http_client: Any) -> list[str]:
    """Introspect a ``GybHttp`` / ``modern_httplib2.Http`` instance and its HTTP/2 pools."""
    lines: list[str] = []
    enable_h2 = getattr(http_client, "enable_http2", None)
    timeout = getattr(http_client, "timeout", None)
    pool_max = getattr(http_client, "pool_maxsize", None)
    downgraded = sorted(str(x) for x in getattr(http_client, "_http2_downgraded_hosts", ()))
    verified = sorted(str(x) for x in getattr(http_client, "_http2_verified_hosts", ()))
    lines.append(
        f"Http(id=0x{id(http_client):x}, enable_http2={enable_h2}, "
        f"timeout={timeout}, pool_maxsize={pool_max}, "
        f"h2_verified={verified}, h2_downgraded={downgraded})"
    )

    conns_raw = getattr(http_client, "connections", None)
    if not isinstance(conns_raw, dict) or not conns_raw:
        lines.append("  connections: (empty)")
        return lines

    conns_snapshot = list(cast(dict[object, Any], conns_raw).items())
    for key, conn in conns_snapshot:
        c_h2 = getattr(conn, "enable_http2", None)
        c_est = getattr(conn, "_http2_established", None)
        lines.append(
            f"  conn[{key!r}]: {type(conn).__name__} enable_http2={c_h2} h2_established={c_est}"
        )
        pool = getattr(conn, "httpcore_pool", None)
        if pool is None:
            continue
        pool_conns = list(getattr(pool, "_connections", ()))
        pool_reqs = list(getattr(pool, "_requests", ()))
        lines.append(
            f"    httpcore_pool: connections={len(pool_conns)} "
            f"queued_or_active_requests={len(pool_reqs)}"
        )
        for idx, hc_conn in enumerate(pool_conns):
            inner = getattr(hc_conn, "_connection", None)
            if inner is None:
                req_lock = _safe_lock_held(hc_conn, "_request_lock")
                lines.append(f"      pool_conn[{idx}]: connecting (request_lock_held={req_lock})")
                continue

            net_stream = getattr(inner, "_network_stream", None)
            raw_sock = getattr(net_stream, "_sock", None) if net_stream is not None else None
            ssl_lock = _safe_lock_held(net_stream, "_ssl_lock") if net_stream is not None else "n/a"
            sock_desc = _describe_socket(raw_sock)
            state = getattr(inner, "_state", None)
            req_count = getattr(inner, "_request_count", None)
            active_s = getattr(inner, "_active_streams", None)
            max_s = getattr(inner, "_max_streams", None)
            read_lk = _safe_lock_held(inner, "_read_lock")
            write_lk = _safe_lock_held(inner, "_write_lock")
            state_lk = _safe_lock_held(inner, "_state_lock")
            init_lk = _safe_lock_held(inner, "_init_lock")
            conn_err = getattr(inner, "_connection_error", None)
            conn_term = getattr(inner, "_connection_terminated", None)
            raw_buf = getattr(inner, "_raw_recv_buf", None)
            raw_buf_len = len(raw_buf) if isinstance(raw_buf, (bytes, bytearray)) else "n/a"

            events_summary = "n/a"
            events_map = getattr(inner, "_events", None)
            if isinstance(events_map, dict):
                typed_events = cast(dict[Any, Sequence[object]], events_map)
                ev_snap = {int(k): len(v) for k, v in list(typed_events.items())[:24]}
                events_summary = f"{ev_snap} (total_streams={len(typed_events)})"

            h2_win = "n/a"
            h2_state = getattr(inner, "_h2_state", None)
            if h2_state is not None:
                with contextlib.suppress(Exception):
                    h2_win = str(h2_state.outbound_flow_control_window)

            lines.append(
                f"      pool_conn[{idx}]: {type(inner).__name__} state={state} "
                f"requests={req_count} active_streams={active_s}/{max_s} "
                f"locks(read={read_lk}, write={write_lk}, ssl={ssl_lock}, "
                f"state={state_lk}, init={init_lk}) "
                f"conn_err={conn_err} terminated={conn_term!r} "
                f"raw_recv_buf={raw_buf_len} h2_out_win={h2_win}"
            )
            lines.append(f"        {sock_desc}")
            if events_summary != "n/a":
                lines.append(f"        stream_events={events_summary}")
    return lines


def inspect_active_http_clients() -> list[str]:
    """Introspect all live registered ``GybHttp`` instances."""
    clients = get_active_http_clients()
    if not clients:
        return ["No active GybHttp instances registered."]
    out: list[str] = []
    for client in clients:
        out.extend(inspect_http_client(client))
    return out


def format_live_thread_stacks(*, max_frames: int = 25) -> str:
    """Format Python call stacks of all currently alive threads via ``sys._current_frames()``."""
    frames_by_ident = sys._current_frames()  # pyright: ignore[reportPrivateUsage]
    threads_by_ident = {t.ident: t for t in threading.enumerate() if t.ident is not None}

    sections: list[str] = []
    for ident, frame in sorted(frames_by_ident.items(), key=lambda pair: pair[0]):
        thread = threads_by_ident.get(ident)
        t_name = thread.name if thread is not None else f"Thread-{ident}"
        daemon_str = "daemon" if (thread is not None and thread.daemon) else "non-daemon"
        extracted = traceback.extract_stack(frame, limit=max_frames)
        stack_lines = [
            f'    File "{fs.filename}", line {fs.lineno}, in {fs.name}'
            + (f"\n      {fs.line.strip()}" if fs.line else "")
            for fs in extracted
        ]
        sections.append(
            f"  Thread {t_name!r} (ident={ident}, {daemon_str}):\n" + "\n".join(stack_lines)
        )
    return "\n".join(sections) if sections else "  (no thread frames available)"


def format_diagnostic_dump(
    reason: str,
    *,
    in_flight_summary: Sequence[str] = (),
    extra_lines: Sequence[str] = (),
) -> str:
    """Build a complete secret-redacted diagnostic snapshot for stalls or interrupts."""
    ts = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    parts: list[str] = [
        f"=== GYB DIAGNOSTIC SNAPSHOT ({ts}) ===",
        f"Reason: {reason}",
        f"Runtime: GYB {__version__} | Python {sys.version.split()[0]} | "
        f"{platform.platform()} ({platform.machine()}) | {ssl.OPENSSL_VERSION}",
    ]
    if extra_lines:
        parts.append("--- Context ---")
        parts.extend(f"  {line}" for line in extra_lines)
    if in_flight_summary:
        parts.append(f"--- In-Flight Streams ({len(in_flight_summary)} shown) ---")
        parts.extend(f"  {line}" for line in in_flight_summary)
    parts.append("--- Active HTTP / HTTP/2 Connection Pools ---")
    parts.extend(f"  {line}" for line in inspect_active_http_clients())
    parts.append("--- Live Thread Stacks ---")
    parts.append(format_live_thread_stacks())
    parts.append("=== END GYB DIAGNOSTIC SNAPSHOT ===")
    return redact_secrets("\n".join(parts))


__all__ = [
    "detect_windows_network_drivers",
    "format_diagnostic_dump",
    "format_live_thread_stacks",
    "get_active_http_clients",
    "inspect_active_http_clients",
    "inspect_http_client",
    "register_http_client",
]
