"""Network, TLS, ALPN, proxy, and concurrent HTTP/2 diagnostics (``gyb diagnose``)."""

from __future__ import annotations

import contextlib
import hashlib
import importlib
import os
import platform
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as pkg_version
from pathlib import Path
from typing import Literal

import click
import googleapiclient.discovery

from gyb import __version__
from gyb.actions._common import resolve_credentials
from gyb.api.concurrency import MAX_CONCURRENT_STREAMS, StreamItem, execute_streams
from gyb.api.gmail import GmailClient
from gyb.api.transport import (
    DEFAULT_TLS_PROBE_HOST,
    DEFAULT_TLS_PROBE_MTLS_HOST,
    GybHttp,
    create_http,
    is_mtls_enabled,
    probe_tls_connection,
    resolve_address_family,
    scoped_ip_family,
)
from gyb.auth.scopes import SCOPE_GMAIL_READONLY
from gyb.config.constants import TlsVersion
from gyb.config.paths import resolve_ca_bundle
from gyb.config.settings import GlobalOptions, resolve_explicit_gmail_quota_per_minute
from gyb.diagnostics import (
    detect_windows_network_drivers,
    format_live_thread_stacks,
    inspect_http_client,
)
from gyb.exceptions import AuthError, ConfigError, GybError, TransportError
from gyb.formatting import format_bytes
from gyb.logging_config import redact_secrets
from gyb.reporting import detect_install_mode

DEFAULT_DIAGNOSE_STREAMS = 16
DEFAULT_DIAGNOSE_TIMEOUT_SECONDS = 15.0

_DIAGNOSTIC_ENV_KEYS: tuple[str, ...] = (
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "MODERN_HTTPLIB2_ENABLE_HTTP2",
    "HTTPLIB2_ENABLE_HTTP2",
    "MODERN_HTTPLIB2_AUTO_DOWNGRADE",
    "MODERN_HTTPLIB2_TLS_GROUPS",
    "GOOGLE_API_CLIENT_CERTIFICATE",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GYB_CONFIG_DIR",
    "GYB_GMAIL_QUOTA_PER_MINUTE",
    "GYB_GMAIL_QUOTA_PER_MINUTE_PER_USER",
    "GYB_STALL_TIMEOUT",
)


@dataclass(slots=True, frozen=True)
class DiagnoseOptions:
    """Options controlling ``gyb diagnose``."""

    output: Path | None = None
    streams: int = DEFAULT_DIAGNOSE_STREAMS
    timeout: float = DEFAULT_DIAGNOSE_TIMEOUT_SECONDS
    probe_url: str | None = None


@dataclass(slots=True, frozen=True)
class ProbeStepResult:
    """Outcome of a single diagnostic check."""

    name: str
    status: Literal["PASS", "WARN", "FAIL", "SKIP"]
    summary: str
    elapsed_ms: float | None = None
    diagnostic_dump: str | None = None


@dataclass(slots=True, frozen=True)
class DiagnoseReport:
    """Structured result returned by ``run_diagnose``."""

    steps: tuple[ProbeStepResult, ...]
    all_passed: bool
    report_text: str
    output_path: Path | None = None


def _pkg_ver(dist_name: str, module_name: str | None = None) -> str:
    try:
        return pkg_version(dist_name)
    except PackageNotFoundError:
        mod_target = module_name or dist_name.replace("-", "_")
        with contextlib.suppress(Exception):
            mod = importlib.import_module(mod_target)
            ver = getattr(mod, "__version__", None)
            if ver:
                return str(ver)
        return "unknown"


def _scrub_proxy_url(raw_url: str) -> str:
    """Redact embedded ``user:password@`` credentials inside proxy URLs."""
    with contextlib.suppress(Exception):
        parts = urllib.parse.urlsplit(raw_url)
        if parts.username or parts.password:
            host = parts.hostname or ""
            port_suffix = f":{parts.port}" if parts.port else ""
            netloc = f"[REDACTED]@{host}{port_suffix}"
            return urllib.parse.urlunsplit(
                (parts.scheme, netloc, parts.path, parts.query, parts.fragment)
            )
    return redact_secrets(raw_url)


def _resolve_default_probe_url() -> str:
    template = str(googleapiclient.discovery.V2_DISCOVERY_URI)
    return template.format(api="gmail", apiVersion="v1")


def _probe_tcp_connect(
    host: str,
    port: int,
    family: socket.AddressFamily,
    timeout: float,
) -> tuple[str | None, float | None, str | None]:
    """Resolve and TCP-connect to ``(host, port)`` on ``family``, returning ``(ip, ms, err)``."""
    try:
        infos = socket.getaddrinfo(host, port, family, socket.SOCK_STREAM)
    except OSError as exc:
        return (None, None, str(exc))
    if not infos:
        return (None, None, "no records")

    af, socktype, proto, _canon, sockaddr = infos[0]
    ip_str = str(sockaddr[0])
    sock = socket.socket(af, socktype, proto)
    sock.settimeout(timeout)
    t0 = time.monotonic()
    try:
        sock.connect(sockaddr)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        return (ip_str, elapsed_ms, None)
    except OSError as exc:
        return (ip_str, None, str(exc))
    finally:
        with contextlib.suppress(OSError):
            sock.close()


def _run_bounded_http_probe(
    name: str,
    *,
    http: GybHttp,
    url: str,
    total_requests: int,
    max_streams: int,
    enable_http2: bool,
    timeout: float,
    ipv4: bool = False,
    ipv6: bool = False,
) -> ProbeStepResult:
    """Execute an HTTP/1.1 or HTTP/2 probe inside a daemon thread with stall stack capture."""
    outcome_box: list[tuple[str, str]] = []
    err_box: list[BaseException] = []
    done_event = threading.Event()
    total_bytes = 0
    protocols_seen: set[str] = set()
    streams_seen: set[int] = set()
    by_lock = threading.Lock()

    items = [
        StreamItem(item_id=f"probe-{i}", payload=i, metadata=i)
        for i in range(1, total_requests + 1)
    ]

    def _one_req(item: StreamItem[int, int]) -> int:
        _ = item
        sep = "&" if "?" in url else "?"
        bust_url = f"{url}{sep}_gyb_diag={item.payload}"
        resp, content = http.request(bust_url, method="GET")
        status = int(getattr(resp, "status", 0))
        if status < 200 or status >= 400:
            raise TransportError(f"HTTP {status} from {url}")
        proto = str(getattr(resp, "http_version", "?"))
        sid = getattr(resp, "stream_id", None)
        with by_lock:
            nonlocal total_bytes
            total_bytes += len(content)
            protocols_seen.add(proto)
            if isinstance(sid, int):
                streams_seen.add(sid)
        return len(content)

    def _runner() -> None:
        try:
            res = execute_streams(
                items,
                _one_req,
                max_streams=max_streams,
                enable_http2=enable_http2,
                collect_results=False,
                stall_timeout_seconds=0.0,
            )
            proto_str = ",".join(sorted(protocols_seen)) or "unknown"
            sid_note = f", h2_streams={len(streams_seen)}" if streams_seen else ""
            outcome_box.append(
                (
                    "PASS",
                    f"{res.succeeded_count}/{total_requests} ok via {proto_str}"
                    f"{sid_note}, {format_bytes(total_bytes)} received",
                )
            )
        except BaseException as exc:
            err_box.append(exc)
        finally:
            done_event.set()

    t0 = time.monotonic()
    with scoped_ip_family(ipv4=ipv4, ipv6=ipv6):
        worker = threading.Thread(target=_runner, name="gyb-diag-runner", daemon=True)
        worker.start()
        finished = done_event.wait(timeout=timeout)
    elapsed_ms = (time.monotonic() - t0) * 1000.0

    if not finished:
        pool_lines = "\n".join(f"  {ln}" for ln in inspect_http_client(http))
        stacks = format_live_thread_stacks()
        dump = (
            f"Stalled probe: {name} (waited {elapsed_ms / 1000.0:.1f}s, "
            f"completed_bytes={total_bytes}, protocols_seen={sorted(protocols_seen)})\n"
            f"HTTP Pool State:\n{pool_lines}\n"
            f"Live Thread Stacks:\n{stacks}"
        )
        with contextlib.suppress(Exception):
            http.close()
        return ProbeStepResult(
            name=name,
            status="FAIL",
            summary=(
                f"STALLED / TIMED OUT after {timeout:.1f}s "
                f"(received {format_bytes(total_bytes)} before timeout)"
            ),
            elapsed_ms=elapsed_ms,
            diagnostic_dump=redact_secrets(dump),
        )

    if err_box:
        exc = err_box[0]
        return ProbeStepResult(
            name=name,
            status="FAIL",
            summary=f"{type(exc).__name__}: {exc}",
            elapsed_ms=elapsed_ms,
        )

    status_label, summary_str = outcome_box[0]
    return ProbeStepResult(
        name=name,
        status="PASS" if status_label == "PASS" else "FAIL",
        summary=summary_str,
        elapsed_ms=elapsed_ms,
    )


def _atomic_write_text(dest: Path, content: str) -> Path:
    resolved = dest.expanduser().resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{resolved.stem}-",
        suffix=".diag.tmp",
        dir=resolved.parent,
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
        os.replace(tmp_path, resolved)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return resolved


def run_diagnose(
    opts: GlobalOptions,
    diag_opts: DiagnoseOptions | None = None,
    *,
    output_fn: Callable[[str], None] = click.echo,
) -> DiagnoseReport:
    """Run comprehensive environment, DNS, TLS/ALPN, proxy, and HTTP/2 diagnostics."""
    effective = diag_opts if diag_opts is not None else DiagnoseOptions()
    if not (1 <= effective.streams <= MAX_CONCURRENT_STREAMS):
        raise ConfigError(
            f"--streams must be between 1 and {MAX_CONCURRENT_STREAMS}, got {effective.streams}."
        )
    if effective.timeout <= 0.0:
        raise ConfigError(f"--timeout must be positive, got {effective.timeout}.")

    probe_url = effective.probe_url or _resolve_default_probe_url()
    parsed_probe = urllib.parse.urlsplit(probe_url)
    probe_scheme = (parsed_probe.scheme or "https").lower()
    probe_host = parsed_probe.hostname or (
        DEFAULT_TLS_PROBE_MTLS_HOST if is_mtls_enabled() else DEFAULT_TLS_PROBE_HOST
    )
    probe_port = parsed_probe.port or (443 if probe_scheme == "https" else 80)

    lines: list[str] = []
    steps: list[ProbeStepResult] = []

    def _emit(line: str = "") -> None:
        clean = redact_secrets(line)
        lines.append(clean)
        if not opts.quiet:
            output_fn(clean)

    bits = struct.calcsize("P") * 8
    ca_path = resolve_ca_bundle(opts.ca_file)
    ca_desc = "system default"
    if ca_path is not None and ca_path.is_file():
        ca_bytes = ca_path.read_bytes()
        ca_sha = hashlib.sha256(ca_bytes).hexdigest()[:12]
        ca_desc = f"{ca_path} ({format_bytes(len(ca_bytes))}, sha256:{ca_sha})"

    _emit(f"GYB Diagnostics Report — Got Your Back {__version__}")
    _emit("=" * 72)
    _emit("[1] Runtime & Configuration")
    _emit(f"  Install Mode:        {detect_install_mode()}")
    _emit(f"  Platform:            {platform.platform()} ({platform.machine()})")
    py_impl = platform.python_implementation()
    _emit(f"  Python:              {sys.version.split()[0]} ({bits}-bit {py_impl})")
    _emit(f"  TLS Library:         {ssl.OPENSSL_VERSION}")
    _emit(f"  CPU Cores:           {os.cpu_count() or 'unknown'}")
    _emit(
        "  Packages:            "
        f"modern-httplib2={_pkg_ver('modern-httplib2', 'modern_httplib2')}, "
        f"httpcore={_pkg_ver('httpcore', 'httpcore')}, "
        f"h2={_pkg_ver('h2', 'h2')}, "
        f"google-api-python-client={_pkg_ver('google-api-python-client', 'googleapiclient')}, "
        f"google-auth={_pkg_ver('google-auth', 'google.auth')}"
    )
    _emit(f"  Config Directory:    {opts.config_dir}")
    _emit(f"  CA Bundle:           {ca_desc}")
    _emit(
        f"  Transport Settings:  http2={opts.enable_http2}, "
        f"tls_min={opts.tls_min_version.value}, "
        f"tls_max={opts.tls_max_version.value if opts.tls_max_version else 'none'}, "
        f"ip={opts.ip_family_label}, "
        f"network_storage={opts.network_storage}"
    )
    explicit_quota = resolve_explicit_gmail_quota_per_minute(opts)
    quota_label = explicit_quota if explicit_quota is not None else "6000 (default)"
    _emit(f"  Gmail Quota Config:  {quota_label}")

    _emit()
    _emit("[2] Proxy, mTLS & Local Network Filter Environment")
    env_set: list[str] = []
    for env_key in _DIAGNOSTIC_ENV_KEYS:
        val = os.environ.get(env_key)
        if val is not None and val.strip():
            scrubbed = _scrub_proxy_url(val.strip()) if "proxy" in env_key.lower() else val.strip()
            env_set.append(f"{env_key}={scrubbed}")
    _emit(f"  Environment Vars:    {', '.join(env_set) if env_set else '(none set)'}")

    sys_proxies: dict[str, str] = {}
    with contextlib.suppress(Exception):
        sys_proxies = {k: _scrub_proxy_url(v) for k, v in urllib.request.getproxies().items()}
    _emit(f"  OS System Proxies:   {sys_proxies if sys_proxies else '(none detected)'}")
    if "https" in sys_proxies and not (
        os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    ):
        _emit(
            "  NOTE: OS system HTTPS proxy is active in system settings, while HTTPS_PROXY "
            "environment variable is unset."
        )
    _emit(f"  Enterprise mTLS:     {'enabled' if is_mtls_enabled() else 'disabled'}")

    win_drivers = detect_windows_network_drivers()
    if platform.system().lower() == "windows":
        if win_drivers:
            drv_list = ", ".join(f"{fn} ({desc})" for fn, desc in win_drivers)
            _emit(f"  Windows WFP/AV:      {drv_list}")
        else:
            _emit("  Windows WFP/AV:      (no known 3rd-party WFP callout drivers detected)")

    _emit()
    _emit(f"[3] DNS & Dual-Stack TCP Reachability ({probe_host}:{probe_port})")
    v4_ms: float | None = None
    if opts.ipv6:
        steps.append(ProbeStepResult("TCP IPv4", "SKIP", "--ipv6 specified"))
        _emit("  IPv4 (AF_INET):      SKIP — --ipv6 specified")
    else:
        v4_ip, v4_ms, v4_err = _probe_tcp_connect(
            probe_host,
            probe_port,
            socket.AF_INET,
            min(effective.timeout, 5.0),
        )
        if v4_ms is not None:
            v4_summary = f"{v4_ip} connected in {v4_ms:.1f}ms"
            steps.append(ProbeStepResult("TCP IPv4", "PASS", v4_summary, v4_ms))
            _emit(f"  IPv4 (AF_INET):      PASS — {v4_summary}")
        else:
            v4_status: Literal["WARN", "FAIL"] = "FAIL" if opts.ipv4 else "WARN"
            v4_summary = f"{v4_ip or 'unresolved'} ({v4_err})"
            steps.append(ProbeStepResult("TCP IPv4", v4_status, v4_summary))
            _emit(f"  IPv4 (AF_INET):      {v4_status} — {v4_summary}")

    if opts.ipv4:
        steps.append(ProbeStepResult("TCP IPv6", "SKIP", "--ipv4 specified"))
        _emit("  IPv6 (AF_INET6):     SKIP — --ipv4 specified")
    elif probe_host not in {"127.0.0.1", "localhost"} or opts.ipv6:
        v6_ip, v6_ms, v6_err = _probe_tcp_connect(
            probe_host,
            probe_port,
            socket.AF_INET6,
            min(effective.timeout, 5.0),
        )
        if v6_ms is not None:
            v6_summary = f"[{v6_ip}] connected in {v6_ms:.1f}ms"
            steps.append(ProbeStepResult("TCP IPv6", "PASS", v6_summary, v6_ms))
            _emit(f"  IPv6 (AF_INET6):     PASS — {v6_summary}")
        else:
            v6_status: Literal["SKIP", "FAIL"] = "FAIL" if opts.ipv6 else "SKIP"
            v6_summary = f"{v6_ip or 'unavailable'} ({v6_err})"
            steps.append(ProbeStepResult("TCP IPv6", v6_status, v6_summary))
            _emit(f"  IPv6 (AF_INET6):     {v6_status} — {v6_summary}")

    if all(s.status != "PASS" for s in steps):
        _emit("  ERROR: Could not establish a TCP connection to target host.")

    _emit()
    _emit("[4] TLS Handshake, ALPN & Certificate Check")
    if probe_scheme != "https":
        _emit(f"  SKIP — probe URL uses plain HTTP ({probe_url})")
        steps.append(ProbeStepResult("TLS & ALPN", "SKIP", "plain HTTP probe URL"))
    else:
        tls_matrix: tuple[tuple[str, TlsVersion, TlsVersion | None, tuple[str, ...]], ...] = (
            ("TLS 1.3 + ALPN h2", TlsVersion.TLSv1_3, TlsVersion.TLSv1_3, ("h2", "http/1.1")),
            ("TLS 1.2 + ALPN h2", TlsVersion.TLSv1_2, TlsVersion.TLSv1_2, ("h2", "http/1.1")),
            ("TLS 1.2 + HTTP/1.1", TlsVersion.TLSv1_2, TlsVersion.TLSv1_2, ("http/1.1",)),
        )
        forced_af = resolve_address_family(ipv4=opts.ipv4, ipv6=opts.ipv6)
        printed_cert = False
        for label, t_min, t_max, alpn_list in tls_matrix:
            t0 = time.monotonic()
            try:
                tls_res = probe_tls_connection(
                    host=probe_host,
                    port=probe_port,
                    timeout=min(effective.timeout, 5.0),
                    tls_min_version=t_min,
                    tls_max_version=t_max,
                    ca_file=opts.ca_file,
                    alpn_protocols=alpn_list,
                    address_family=forced_af,
                )
                ms = (time.monotonic() - t0) * 1000.0
                fam_note = f" {tls_res.address_family}" if tls_res.address_family else ""
                summary = (
                    f"{tls_res.tls_version} {tls_res.cipher_name} "
                    f"alpn={tls_res.alpn_protocol!r}{fam_note} ({ms:.1f}ms)"
                )
                steps.append(ProbeStepResult(label, "PASS", summary, ms))
                _emit(f"  {label:<20} PASS — {summary}")
                if not printed_cert and (tls_res.cert_issuer or tls_res.cert_subject):
                    printed_cert = True
                    _emit(f"  Peer Certificate:    subject=({tls_res.cert_subject})")
                    _emit(f"  Certificate Issuer:  issuer=({tls_res.cert_issuer})")
                    if (
                        probe_host.endswith("googleapis.com")
                        and tls_res.cert_issuer
                        and "google trust services" not in tls_res.cert_issuer.lower()
                        and "gts" not in tls_res.cert_issuer.lower()
                    ):
                        _emit(
                            "  WARNING: Certificate issuer is NOT Google Trust Services — "
                            "an HTTPS proxy, firewall, or antivirus is intercepting TLS traffic!"
                        )
            except TransportError as exc:
                ms = (time.monotonic() - t0) * 1000.0
                steps.append(ProbeStepResult(label, "FAIL", str(exc), ms))
                _emit(f"  {label:<20} FAIL — {exc}")

    _emit()
    _emit(f"[5] HTTP/1.1 vs HTTP/2 Multiplexing Probes ({probe_url})")

    # Keep underlying socket timeout longer than the bounded probe deadline so any stall
    # is always snapshotted with live in-flight pool/stream/thread frames before teardown.
    sock_timeout = max(effective.timeout * 2.0, effective.timeout + 2.0)

    # 5a. Sequential HTTP/1.1
    h1_http = create_http(
        timeout=sock_timeout,
        tls_min_version=opts.tls_min_version,
        tls_max_version=opts.tls_max_version,
        ca_file=opts.ca_file,
        enable_http2=False,
        pool_maxsize=4,
    )
    try:
        step_h1 = _run_bounded_http_probe(
            "HTTP/1.1 sequential (2 reqs)",
            http=h1_http,
            url=probe_url,
            total_requests=2,
            max_streams=1,
            enable_http2=False,
            timeout=effective.timeout,
            ipv4=opts.ipv4,
            ipv6=opts.ipv6,
        )
    finally:
        with contextlib.suppress(Exception):
            h1_http.close()
    steps.append(step_h1)
    h1_ms = f" ({step_h1.elapsed_ms:.1f}ms)" if step_h1.elapsed_ms is not None else ""
    _emit(f"  {step_h1.name:<34} {step_h1.status} — {step_h1.summary}{h1_ms}")

    # 5b. Single-stream HTTP/2
    h2_single_http = create_http(
        timeout=sock_timeout,
        tls_min_version=opts.tls_min_version,
        tls_max_version=opts.tls_max_version,
        ca_file=opts.ca_file,
        enable_http2=True,
        pool_maxsize=4,
    )
    try:
        step_h2_single = _run_bounded_http_probe(
            "HTTP/2 single-stream (2 reqs)",
            http=h2_single_http,
            url=probe_url,
            total_requests=2,
            max_streams=1,
            enable_http2=True,
            timeout=effective.timeout,
            ipv4=opts.ipv4,
            ipv6=opts.ipv6,
        )
    finally:
        with contextlib.suppress(Exception):
            h2_single_http.close()
    steps.append(step_h2_single)
    h2s_ms = (
        f" ({step_h2_single.elapsed_ms:.1f}ms)" if step_h2_single.elapsed_ms is not None else ""
    )
    _emit(f"  {step_h2_single.name:<34} {step_h2_single.status} — {step_h2_single.summary}{h2s_ms}")

    # 5c. Concurrent multi-stream HTTP/2 (reproduces backup/restore stream multiplexing)
    total_multi = max(4, effective.streams * 2)
    h2_multi_http = create_http(
        timeout=sock_timeout,
        tls_min_version=opts.tls_min_version,
        tls_max_version=opts.tls_max_version,
        ca_file=opts.ca_file,
        enable_http2=True,
        pool_maxsize=max(16, min(effective.streams, 64)),
    )
    try:
        step_h2_multi = _run_bounded_http_probe(
            f"HTTP/2 concurrent ({effective.streams} streams, {total_multi} reqs)",
            http=h2_multi_http,
            url=probe_url,
            total_requests=total_multi,
            max_streams=effective.streams,
            enable_http2=True,
            timeout=effective.timeout,
            ipv4=opts.ipv4,
            ipv6=opts.ipv6,
        )
    finally:
        with contextlib.suppress(Exception):
            h2_multi_http.close()
    steps.append(step_h2_multi)
    h2m_ms = f" ({step_h2_multi.elapsed_ms:.1f}ms)" if step_h2_multi.elapsed_ms is not None else ""
    _emit(f"  {step_h2_multi.name:<34} {step_h2_multi.status} — {step_h2_multi.summary}{h2m_ms}")

    # 5d. Optional non-interactive read-only Gmail API probe when --email is supplied
    if opts.email and opts.email.strip():
        target_email = opts.email.strip()
        _emit()
        _emit(f"[6] Authenticated Read-Only Gmail API Probe ({target_email})")
        gmail_http = create_http(
            timeout=sock_timeout,
            tls_min_version=opts.tls_min_version,
            tls_max_version=opts.tls_max_version,
            ca_file=opts.ca_file,
            enable_http2=opts.enable_http2,
            pool_maxsize=max(16, min(effective.streams, 64)),
        )
        try:
            with scoped_ip_family(ipv4=opts.ipv4, ipv6=opts.ipv6):
                creds = resolve_credentials(
                    opts,
                    (SCOPE_GMAIL_READONLY,),
                    target_email=target_email,
                    http=gmail_http,
                    interactive=False,
                )
                gclient = GmailClient.from_credentials(
                    creds,
                    http=gmail_http,
                    config_dir=opts.config_dir,
                    debug=opts.debug,
                    max_retries=1,
                    enable_http2=opts.enable_http2,
                    quota_per_minute=explicit_quota,
                )
                probe_done = threading.Event()
                probe_err: list[BaseException] = []
                probe_info: list[str] = []

                def _gmail_worker() -> None:
                    try:
                        lbls = gclient.list_labels()
                        ids = gclient.list_message_ids(
                            max_results=min(effective.streams, 25),
                        )
                        sample_ids = ids[: min(len(ids), effective.streams)]
                        raw_fetched = 0
                        raw_bytes_total = 0
                        if sample_ids:
                            raw_res = gclient.get_messages_raw(
                                sample_ids,
                                max_streams=effective.streams,
                                collect_results=True,
                            )
                            raw_fetched = raw_res.succeeded_count
                            for _mid, payload in raw_res.succeeded:
                                raw_str = payload.get("raw")
                                if isinstance(raw_str, str):
                                    raw_bytes_total += len(raw_str)
                        probe_info.append(
                            f"labels={len(lbls)}, listed={len(ids)}, "
                            f"concurrent_raw_fetched={raw_fetched}/{len(sample_ids)} "
                            f"({format_bytes(raw_bytes_total)} b64)"
                        )
                    except BaseException as exc:
                        probe_err.append(exc)
                    finally:
                        probe_done.set()

                t_gm = time.monotonic()
                gm_thread = threading.Thread(
                    target=_gmail_worker, name="gyb-diag-gmail", daemon=True
                )
                gm_thread.start()
                gm_finished = probe_done.wait(timeout=effective.timeout)
                gm_ms = (time.monotonic() - t_gm) * 1000.0
                if not gm_finished:
                    pool_lines = "\n".join(f"  {ln}" for ln in inspect_http_client(gmail_http))
                    stacks = format_live_thread_stacks()
                    gm_dump = (
                        f"Stalled probe: Authenticated Gmail raw stream probe "
                        f"(waited {gm_ms / 1000.0:.1f}s)\n"
                        f"HTTP Pool State:\n{pool_lines}\n"
                        f"Live Thread Stacks:\n{stacks}"
                    )
                    steps.append(
                        ProbeStepResult(
                            "Gmail concurrent raw fetch",
                            "FAIL",
                            f"STALLED / TIMED OUT after {effective.timeout:.1f}s",
                            gm_ms,
                            redact_secrets(gm_dump),
                        )
                    )
                    _emit(
                        f"  Gmail concurrent raw fetch         FAIL — STALLED after "
                        f"{effective.timeout:.1f}s"
                    )
                elif probe_err:
                    gm_exc = probe_err[0]
                    steps.append(
                        ProbeStepResult(
                            "Gmail concurrent raw fetch",
                            "FAIL",
                            f"{type(gm_exc).__name__}: {gm_exc}",
                            gm_ms,
                        )
                    )
                    _emit(f"  Gmail concurrent raw fetch         FAIL — {gm_exc}")
                else:
                    steps.append(
                        ProbeStepResult(
                            "Gmail concurrent raw fetch",
                            "PASS",
                            probe_info[0],
                            gm_ms,
                        )
                    )
                    _emit(
                        f"  Gmail concurrent raw fetch         PASS — {probe_info[0]} "
                        f"({gm_ms:.1f}ms)"
                    )
        except AuthError as exc:
            first_line = str(exc).splitlines()[0]
            steps.append(
                ProbeStepResult(
                    "Gmail concurrent raw fetch",
                    "SKIP",
                    f"credentials not ready ({first_line})",
                )
            )
            _emit(f"  Gmail concurrent raw fetch         SKIP — {first_line}")
        except GybError as exc:
            steps.append(ProbeStepResult("Gmail concurrent raw fetch", "FAIL", str(exc)))
            _emit(f"  Gmail concurrent raw fetch         FAIL — {exc}")
        finally:
            with contextlib.suppress(Exception):
                gmail_http.close()

    # Emit any captured stall diagnostic dumps at the bottom for easy sharing
    for step in steps:
        if step.diagnostic_dump:
            _emit()
            _emit(f"--- Captured Stall Dump: {step.name} ---")
            for d_line in step.diagnostic_dump.splitlines():
                _emit(d_line)

    failed_steps = [s for s in steps if s.status == "FAIL"]
    _emit()
    _emit("=" * 72)
    if not failed_steps:
        _emit("Overall Result: ALL DIAGNOSTIC CHECKS PASSED")
    else:
        _emit(f"Overall Result: {len(failed_steps)} CHECK(S) FAILED")
        if step_h1.status == "PASS" and step_h2_multi.status == "FAIL":
            _emit("Suggested Isolation Steps:")
            if step_h2_single.status == "PASS":
                _emit("  - Single-stream HTTP/2 succeeded while concurrent HTTP/2 failed/stalled.")
                _emit("    Test single-stream HTTP/2 with:  gyb backup -e <email> --batch-size 1")
            _emit("  - Test HTTP/1.1 fallback with:     gyb backup -e <email> --no-http2")
            if not opts.ipv4 and not opts.ipv6:
                _emit("  - Test IPv4-only isolation with:   gyb diagnose --ipv4")
            if win_drivers:
                _emit(
                    "  - Temporarily add gyb.exe to exclusions in Web/HTTPS Protection "
                    f"({', '.join(fn for fn, _ in win_drivers)}) and re-run 'gyb diagnose'."
                )

    report_text = "\n".join(lines) + "\n"
    written_path: Path | None = None
    if effective.output is not None:
        written_path = _atomic_write_text(effective.output, report_text)
        if not opts.quiet:
            output_fn(f"\nDiagnostic report saved to: {written_path}")

    return DiagnoseReport(
        steps=tuple(steps),
        all_passed=(len(failed_steps) == 0),
        report_text=report_text,
        output_path=written_path,
    )


__all__ = [
    "DEFAULT_DIAGNOSE_STREAMS",
    "DEFAULT_DIAGNOSE_TIMEOUT_SECONDS",
    "DiagnoseOptions",
    "DiagnoseReport",
    "ProbeStepResult",
    "run_diagnose",
]
