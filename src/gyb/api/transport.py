"""HTTP/TLS transport powered by modern-httplib2, mTLS support, and service discovery."""

from __future__ import annotations

import contextlib
import http.client
import itertools
import logging
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.parse
import warnings
from collections.abc import Generator, Mapping, Sequence
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as pkg_version
from pathlib import Path
from typing import Any, cast

# Suppress urllib3's spurious NotOpenSSLWarning when running under BoringSSL
if "boringssl" in ssl.OPENSSL_VERSION.lower():
    warnings.filterwarnings("ignore", message=".*urllib3 v2 only supports OpenSSL.*")

# Google Compute Engine does not offer macOS VMs; skip GCE metadata server pings on darwin
# unless explicitly overridden via GCE_METADATA_HOST / GCE_METADATA_IP / NO_GCE_CHECK.
if (
    sys.platform == "darwin"
    and "NO_GCE_CHECK" not in os.environ
    and "GCE_METADATA_HOST" not in os.environ
    and "GCE_METADATA_IP" not in os.environ
):
    os.environ["NO_GCE_CHECK"] = "true"

import google.auth.exceptions
import google_auth_httplib2
import googleapiclient.discovery
import googleapiclient.errors
import modern_httplib2
import modern_httplib2.auto as _modern_httplib2_auto

from gyb import __version__
from gyb.config.constants import TlsVersion
from gyb.config.paths import resolve_ca_bundle
from gyb.diagnostics import register_http_client
from gyb.exceptions import ApiError, TransportError

logger = logging.getLogger("gyb.api.transport")
_REQUEST_SEQ = itertools.count(1)
_SENSITIVE_QUERY_KEYS: frozenset[str] = frozenset(
    {
        "access_token",
        "refresh_token",
        "id_token",
        "client_secret",
        "code",
        "code_verifier",
        "assertion",
        "subject_token",
        "key",
    }
)


def _sanitize_uri_for_log(uri: str) -> str:
    """Redact sensitive query parameters and custom search queries from ``uri``."""
    if "?" not in uri:
        return uri
    with contextlib.suppress(Exception):
        parts = urllib.parse.urlsplit(uri)
        pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        needs_redaction = any(
            k.lower() in _SENSITIVE_QUERY_KEYS or (k.lower() == "q" and v != "-is:chat")
            for k, v in pairs
        )
        if not needs_redaction:
            return uri
        redacted = [
            (
                k,
                "[REDACTED]"
                if k.lower() in _SENSITIVE_QUERY_KEYS
                else ("[REDACTED_QUERY]" if (k.lower() == "q" and v != "-is:chat") else v),
            )
            for k, v in pairs
        ]
        return urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(redacted), "")
        )
    return uri.split("?", 1)[0] + "?[REDACTED]"


_EVICT_ON_TRANSPORT_ERRORS: tuple[type[BaseException], ...] = (
    OSError,
    http.client.HTTPException,
    ssl.SSLError,
    TimeoutError,
    modern_httplib2.HttpLib2Error,
)

# Ensure modern-httplib2 stays transparently registered as httplib2
_ = _modern_httplib2_auto

MTLS_CERT_ENV = "GOOGLE_API_CLIENT_CERTIFICATE"
MTLS_KEY_ENV = "GOOGLE_API_CLIENT_PRIVATE_KEY"

DEFAULT_TLS_PROBE_HOST = "gmail.googleapis.com"
DEFAULT_TLS_PROBE_MTLS_HOST = "gmail.mtls.googleapis.com"

# Gmail messages.get(format="raw") returns a base64url JSON response up to ~67 MiB
# for a 50 MiB message, and repetitive attachments/logs can legitimately compress >100:1
# over gzip. Raise modern_httplib2's LimitDecoder safe_limit to 100 MiB so valid Gmail
# API responses do not trip DecodeRatioError while keeping hard_limit protection intact.
DEFAULT_DECODE_LIMIT_SAFE_BYTES = 100 * 1024 * 1024

_DEFAULT_DISCOVERY_APIS: frozenset[str] = frozenset({"drive", "oauth2"})
_MTLS_HOST_RE = re.compile(r"(?<!mtls\.)googleapis\.com")


def _get_modern_httplib2_version() -> str:
    try:
        return pkg_version("modern-httplib2")
    except PackageNotFoundError:
        raw = getattr(modern_httplib2, "__version__", None)
        return str(raw) if raw else "unknown"


def build_user_agent() -> str:
    """Build the GYB User-Agent string with Python, SSL, and modern-httplib2 versions."""
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    transport_ver = _get_modern_httplib2_version()
    return (
        f"Got Your Back {__version__} | Python {py_ver} | "
        f"{ssl.OPENSSL_VERSION} | modern-httplib2 {transport_ver}"
    )


def get_mtls_cert_paths() -> tuple[str, str] | None:
    """Return ``(cert_path, key_path)`` if both enterprise mTLS env vars are configured."""
    cert = os.environ.get(MTLS_CERT_ENV, "").strip()
    key = os.environ.get(MTLS_KEY_ENV, "").strip()
    if cert and key:
        return (cert, key)
    return None


def is_mtls_enabled() -> bool:
    """Return True when enterprise mTLS client certificate and private key env vars are set."""
    return get_mtls_cert_paths() is not None


def get_mtls_client_options() -> dict[str, Any]:
    """Return ``googleapiclient`` client_options dict for mTLS when configured."""
    paths = get_mtls_cert_paths()
    if paths is None:
        return {}
    cert, key = paths
    return {"client_encrypted_cert_source": lambda: (cert, key, None)}


def rewrite_url_for_mtls(url: str, *, api_name: str | None = None) -> str:
    """Rewrite a ``googleapis.com`` URL to ``mtls.googleapis.com``.

    The ``oauth2`` discovery API root does not support mTLS endpoints (matching
    legacy GYB 1.9x behavior) and is returned unchanged when ``api_name == "oauth2"``.
    """
    if api_name == "oauth2":
        return url
    return _MTLS_HOST_RE.sub("mtls.googleapis.com", url)


class GybHttp(modern_httplib2.Http):  # type: ignore[misc]
    """``modern_httplib2.Http`` subclass with User-Agent injection and stale-socket eviction."""

    def __init__(
        self,
        *args: Any,
        user_agent: str | None = None,
        **kwargs: Any,
    ) -> None:
        self._evict_lock = threading.Lock()
        cast(Any, super()).__init__(*args, **kwargs)
        self.user_agent: str = user_agent if user_agent is not None else build_user_agent()
        # Google resumable media uploads (>4 MiB chunks) return HTTP 308 Resume Incomplete
        # without a Location header. Exclude 308 from redirect_codes (matching
        # googleapiclient.http.build_http) so modern_httplib2 returns 308 to MediaIoBaseUpload.
        self_any: Any = self
        if hasattr(self_any, "redirect_codes"):
            self_any.redirect_codes = self_any.redirect_codes - {308}
        register_http_client(self)

    def evict_connections(self) -> int:
        """Close and drop pooled sockets without clearing mTLS certificates or credentials.

        Evicting stale half-open sockets on transport errors (WiFi drops, hotspot
        roaming, sleep/wake, HTTP/2 resets) ensures retries immediately establish
        a clean connection instead of hitting a dead pooled socket.
        """
        self_any: Any = self
        with self._evict_lock:
            conns = getattr(self_any, "connections", None)
            if not isinstance(conns, dict) or not conns:
                return 0
            existing: dict[object, object] = dict(cast(dict[object, object], conns))
            self_any.connections = {}

        closed_count = 0
        for conn in existing.values():
            closer = getattr(conn, "close_all", None) or getattr(conn, "close", None)
            if callable(closer):
                with contextlib.suppress(Exception):
                    closer()
                closed_count += 1
        if closed_count:
            logger.debug("Evicted %d pooled HTTP connection(s) after transport error", closed_count)
        return closed_count

    def request(
        self,
        uri: str,
        method: str = "GET",
        body: Any = None,
        headers: Mapping[str, str] | None = None,
        redirections: int = 5,
        connection_type: Any = None,
    ) -> tuple[Any, bytes]:
        merged_headers: dict[str, str] = dict(headers) if headers is not None else {}
        if not any(key.lower() == "user-agent" for key in merged_headers):
            merged_headers["User-Agent"] = self.user_agent

        debug_enabled = logger.isEnabledFor(logging.DEBUG)
        seq = next(_REQUEST_SEQ) if debug_enabled else 0
        safe_uri = _sanitize_uri_for_log(uri) if debug_enabled else uri
        t0 = time.monotonic() if debug_enabled else 0.0
        if debug_enabled:
            if body is None:
                req_bytes_desc = "0"
            elif isinstance(body, (bytes, bytearray, str)):
                req_bytes_desc = str(len(body))
            elif isinstance(body, memoryview):
                req_bytes_desc = str(body.nbytes)
            else:
                req_bytes_desc = "stream"
            self_any_dbg: Any = self
            logger.debug(
                "HTTP #%d -> %s %s (req_bytes=%s, h2=%s)",
                seq,
                method,
                safe_uri,
                req_bytes_desc,
                getattr(self_any_dbg, "enable_http2", None),
            )
        try:
            resp, content = cast(
                tuple[Any, bytes],
                cast(Any, super()).request(
                    uri,
                    method=method,
                    body=body,
                    headers=merged_headers,
                    redirections=redirections,
                    connection_type=connection_type,
                ),
            )
        except _EVICT_ON_TRANSPORT_ERRORS as exc:
            self.evict_connections()
            if debug_enabled:
                elapsed_ms = (time.monotonic() - t0) * 1000.0
                logger.debug(
                    "HTTP #%d !! %s %s failed after %.1fms (%s): %s",
                    seq,
                    method,
                    safe_uri,
                    elapsed_ms,
                    type(exc).__name__,
                    exc,
                )
            raise

        if debug_enabled:
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            logger.debug(
                "HTTP #%d <- %s proto=%s stream=%s resp_bytes=%d elapsed=%.1fms",
                seq,
                getattr(resp, "status", "?"),
                getattr(resp, "http_version", "?"),
                getattr(resp, "stream_id", None),
                len(content),
                elapsed_ms,
            )
        return (resp, content)


_METADATA_HOSTS: tuple[str, ...] = (
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
)


def _is_metadata_server_url(url: str) -> bool:
    lowered = url.lower()
    return any(host in lowered for host in _METADATA_HOSTS)


class GybAuthRequest(google_auth_httplib2.Request):  # type: ignore[misc]
    """``google-auth`` request adapter honoring per-request timeouts without warnings."""

    def __call__(
        self,
        url: str,
        method: str = "GET",
        body: Any = None,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> Any:
        http_target: Any = self.http
        if timeout is not None and isinstance(http_target, modern_httplib2.Http):
            is_mds = _is_metadata_server_url(url)
            effective_timeout = min(float(timeout), 0.5) if is_mds else float(timeout)
            http_target = GybHttp(
                timeout=effective_timeout,
                ca_certs=getattr(http_target, "ca_certs", None),
                tls_minimum_version=getattr(http_target, "tls_minimum_version", None),
                tls_maximum_version=getattr(http_target, "tls_maximum_version", None),
                enable_http2=False if is_mds else bool(getattr(http_target, "enable_http2", True)),
                auto_downgrade_http2=True,
                tls_groups=getattr(http_target, "tls_groups", None),
                proxy_info=None if is_mds else getattr(http_target, "proxy_info", None),
                user_agent=getattr(http_target, "user_agent", None),
            )
            self_http: Any = self.http
            certs = getattr(self_http, "certificates", None)
            if not is_mds and certs is not None:
                http_target.certificates = certs

        try:
            response, data = http_target.request(
                url,
                method=method,
                body=body,
                headers=headers,
                **kwargs,
            )
            ga_mod: Any = google_auth_httplib2
            return ga_mod._Response(response, data)
        except (modern_httplib2.HttpLib2Error, http.client.HTTPException, OSError) as exc:
            self_any_obj: Any = self
            base_http: Any = self_any_obj.http
            if http_target is not base_http:
                evict_fn = getattr(base_http, "evict_connections", None)
                if callable(evict_fn):
                    evict_fn()
            err_cls: Any = google.auth.exceptions.TransportError
            raise err_cls(exc) from exc


class ThreadSafeAuthorizedHttp(google_auth_httplib2.AuthorizedHttp):  # type: ignore[misc]
    """Thread-safe ``AuthorizedHttp`` coalescing credential refreshes across HTTP/2 streams."""

    def __init__(self, credentials: Any, *, http: Any = None, **kwargs: Any) -> None:
        cast(Any, super()).__init__(credentials, http=http, **kwargs)
        self._cred_lock = threading.Lock()
        self_any: Any = self
        self_any._request = GybAuthRequest(self_any.http)

    def request(
        self,
        uri: str,
        method: str = "GET",
        body: Any = None,
        headers: Mapping[str, str] | None = None,
        redirections: int = 5,
        connection_type: Any = None,
        **kwargs: Any,
    ) -> tuple[Any, bytes]:
        credential_refresh_attempt = int(kwargs.pop("_credential_refresh_attempt", 0))
        request_headers: dict[str, str] = dict(headers) if headers is not None else {}
        self_any: Any = self
        creds_any: Any = self_any.credentials
        http_any: Any = self_any.http

        with self._cred_lock:
            creds_any.before_request(self_any._request, method, uri, request_headers)
            used_token: object = getattr(creds_any, "token", None)

        body_stream_position: int | None = None
        if (
            body is not None
            and callable(getattr(body, "read", None))
            and callable(getattr(body, "seek", None))
            and callable(getattr(body, "tell", None))
        ):
            body_stream_position = int(body.tell())

        raw_pair: tuple[Any, bytes] = cast(
            tuple[Any, bytes],
            http_any.request(
                uri,
                method=method,
                body=body,
                headers=request_headers,
                redirections=redirections,
                connection_type=connection_type,
                **kwargs,
            ),
        )
        response, content = raw_pair
        status_val: Any = getattr(response, "status", None)
        refresh_codes: Any = self_any._refresh_status_codes
        max_attempts = int(self_any._max_refresh_attempts)

        if status_val in refresh_codes and credential_refresh_attempt < max_attempts:
            with self._cred_lock:
                if getattr(creds_any, "token", None) == used_token:
                    creds_any.refresh(self_any._request)

            if body_stream_position is not None and body is not None:
                body.seek(body_stream_position)

            return self.request(
                uri,
                method=method,
                body=body,
                headers=headers,
                redirections=redirections,
                connection_type=connection_type,
                _credential_refresh_attempt=credential_refresh_attempt + 1,
                **kwargs,
            )

        return (response, content)


def is_env_http2_disabled() -> bool:
    """Return True when HTTP/2 is disabled via environment variables or modern-httplib2 state."""
    for var in ("MODERN_HTTPLIB2_ENABLE_HTTP2", "HTTPLIB2_ENABLE_HTTP2"):
        raw = os.environ.get(var)
        if raw is not None:
            return raw.strip().lower() in {"0", "false", "no", "off", ""}
    return not bool(getattr(modern_httplib2, "ENABLE_HTTP2", True))


def is_http2_enabled(http: Any = None) -> bool:
    """Return True when HTTP/2 is enabled both globally and on ``http`` (if provided)."""
    if is_env_http2_disabled():
        return False
    if http is None:
        return True
    inner = getattr(http, "http", http)
    return bool(getattr(inner, "enable_http2", True))


def create_http(
    *,
    timeout: float = 600.0,
    tls_min_version: TlsVersion = TlsVersion.TLSv1_3,
    tls_max_version: TlsVersion | None = None,
    ca_file: Path | None = None,
    enable_http2: bool = True,
    tls_groups: str | None = None,
    pool_maxsize: int = 16,
    decode_limit_safe: int | None = DEFAULT_DECODE_LIMIT_SAFE_BYTES,
    user_agent: str | None = None,
) -> GybHttp:
    """Create a configured ``GybHttp`` (``modern_httplib2.Http``) transport instance."""
    ca_path = resolve_ca_bundle(ca_file)
    effective_http2 = bool(enable_http2) and not is_env_http2_disabled()
    http = GybHttp(
        timeout=timeout,
        ca_certs=str(ca_path) if ca_path is not None else None,
        tls_minimum_version=tls_min_version.value,
        tls_maximum_version=tls_max_version.value if tls_max_version is not None else None,
        enable_http2=effective_http2,
        auto_downgrade_http2=True,
        tls_groups=tls_groups,
        pool_maxsize=pool_maxsize,
        decode_limit_safe=decode_limit_safe,
        user_agent=user_agent,
    )

    mtls_paths = get_mtls_cert_paths()
    if mtls_paths is not None:
        cert_path, key_path = mtls_paths
        http_any: Any = http
        http_any.add_certificate(key_path, cert_path, "")

    return http


@dataclass(slots=True, frozen=True)
class TlsProbeResult:
    """Negotiated TLS protocol, ALPN, peer address, and certificate diagnostics."""

    host: str
    port: int
    tls_version: str | None
    cipher_name: str | None
    cipher_bits: int | None
    mtls_enabled: bool
    alpn_protocol: str | None = None
    peer_address: str | None = None
    address_family: str | None = None
    cert_subject: str | None = None
    cert_issuer: str | None = None


def _format_x509_dn(dn_tuples: object) -> str | None:
    """Format an ``SSLSocket.getpeercert()`` RDN tuple into ``CN=..., O=...``."""
    if not isinstance(dn_tuples, tuple):
        return None
    parts: list[str] = []
    for rdn in cast(tuple[object, ...], dn_tuples):
        if not isinstance(rdn, tuple):
            continue
        for attr in cast(tuple[object, ...], rdn):
            if isinstance(attr, tuple):
                typed_attr = cast(tuple[object, ...], attr)
                if len(typed_attr) == 2:
                    k, v = typed_attr
                    if k in {"organizationName", "commonName"}:
                        short_k = "O" if k == "organizationName" else "CN"
                        parts.append(f"{short_k}={v}")
    return ", ".join(parts) if parts else None


@dataclass(slots=True)
class _IpFamilyState:
    depth: int = 0
    active_family: socket.AddressFamily | None = None
    unpatched_getaddrinfo: Any = None


_IP_FAMILY_LOCK = threading.RLock()
_IP_FAMILY_STATE = _IpFamilyState()


def resolve_address_family(
    *,
    ipv4: bool = False,
    ipv6: bool = False,
) -> socket.AddressFamily | None:
    """Translate ``--ipv4`` / ``--ipv6`` booleans into an explicit ``socket.AddressFamily``."""
    if ipv4:
        return socket.AF_INET
    if ipv6:
        return socket.AF_INET6
    return None


def _filtered_getaddrinfo(
    host: Any,
    port: Any,
    family: int = 0,
    type: int = 0,
    proto: int = 0,
    flags: int = 0,
) -> Any:
    base_fn = _IP_FAMILY_STATE.unpatched_getaddrinfo
    forced = _IP_FAMILY_STATE.active_family
    if base_fn is None:
        return socket.getaddrinfo(host, port, family, type, proto, flags)
    eff_family = int(forced) if (forced is not None and family in (0, socket.AF_UNSPEC)) else family
    return base_fn(host, port, eff_family, type, proto, flags)


@contextlib.contextmanager
def scoped_ip_family(
    *,
    ipv4: bool = False,
    ipv6: bool = False,
) -> Generator[None, None, None]:
    """Constrain unspecified ``socket.getaddrinfo`` lookups to IPv4 or IPv6 within a block."""
    target_family = resolve_address_family(ipv4=ipv4, ipv6=ipv6)
    if target_family is None:
        yield
        return

    socket_mod: Any = socket
    prev_family: socket.AddressFamily | None = None
    with _IP_FAMILY_LOCK:
        prev_family = _IP_FAMILY_STATE.active_family
        if _IP_FAMILY_STATE.depth == 0:
            _IP_FAMILY_STATE.unpatched_getaddrinfo = socket_mod.getaddrinfo
            socket_mod.getaddrinfo = _filtered_getaddrinfo
        _IP_FAMILY_STATE.active_family = target_family
        _IP_FAMILY_STATE.depth += 1
    try:
        yield
    finally:
        with _IP_FAMILY_LOCK:
            _IP_FAMILY_STATE.depth -= 1
            if _IP_FAMILY_STATE.depth <= 0:
                _IP_FAMILY_STATE.depth = 0
                _IP_FAMILY_STATE.active_family = None
                if _IP_FAMILY_STATE.unpatched_getaddrinfo is not None:
                    socket_mod.getaddrinfo = _IP_FAMILY_STATE.unpatched_getaddrinfo
                    _IP_FAMILY_STATE.unpatched_getaddrinfo = None
            else:
                _IP_FAMILY_STATE.active_family = prev_family


def probe_tls_connection(
    *,
    host: str | None = None,
    port: int = 443,
    timeout: float = 5.0,
    tls_min_version: TlsVersion = TlsVersion.TLSv1_3,
    tls_max_version: TlsVersion | None = None,
    ca_file: Path | None = None,
    alpn_protocols: Sequence[str] | None = ("h2", "http/1.1"),
    address_family: socket.AddressFamily | None = None,
) -> TlsProbeResult:
    """Open a TLS handshake to Gmail (or ``host``) and report negotiated protocol & cipher."""
    mtls_paths = get_mtls_cert_paths()
    mtls_active = mtls_paths is not None
    target_host = (
        host
        if host is not None
        else (DEFAULT_TLS_PROBE_MTLS_HOST if mtls_active else DEFAULT_TLS_PROBE_HOST)
    )

    ca_path = resolve_ca_bundle(ca_file)
    context = ssl.create_default_context(cafile=str(ca_path) if ca_path is not None else None)
    context.minimum_version = cast(ssl.TLSVersion, getattr(ssl.TLSVersion, tls_min_version.value))
    if tls_max_version is not None:
        context.maximum_version = cast(
            ssl.TLSVersion, getattr(ssl.TLSVersion, tls_max_version.value)
        )
    if alpn_protocols:
        set_alpn = getattr(context, "set_alpn_protocols", None)
        if callable(set_alpn):
            with contextlib.suppress(NotImplementedError, ssl.SSLError):
                set_alpn(list(alpn_protocols))
    if mtls_paths is not None:
        cert_path, key_path = mtls_paths
        context.load_cert_chain(certfile=cert_path, keyfile=key_path)

    alpn_negotiated: str | None = None
    peer_addr_str: str | None = None
    family_str: str | None = None
    cert_subj_str: str | None = None
    cert_iss_str: str | None = None

    try:
        if address_family is None:
            raw_sock = socket.create_connection((target_host, port), timeout=timeout)
        else:
            infos = socket.getaddrinfo(target_host, port, address_family, socket.SOCK_STREAM)
            if not infos:
                raise OSError(f"No {address_family.name} addresses resolved for {target_host}")
            af, socktype, proto, _canon, sockaddr = infos[0]
            raw_sock = socket.socket(af, socktype, proto)
            raw_sock.settimeout(timeout)
            try:
                raw_sock.connect(sockaddr)
            except BaseException:
                raw_sock.close()
                raise

        with (
            raw_sock,
            context.wrap_socket(raw_sock, server_hostname=target_host) as tls_sock,
        ):
            negotiated_version = tls_sock.version()
            cipher_info = tls_sock.cipher()
            alpn_fn = getattr(tls_sock, "selected_alpn_protocol", None)
            if callable(alpn_fn):
                with contextlib.suppress(Exception):
                    alpn_raw = alpn_fn()
                    alpn_negotiated = str(alpn_raw) if alpn_raw else None
            peer_fn = getattr(tls_sock, "getpeername", None)
            if callable(peer_fn):
                with contextlib.suppress(Exception):
                    peer = peer_fn()
                    if isinstance(peer, tuple):
                        typed_peer = cast(tuple[object, ...], peer)
                        if typed_peer:
                            peer_addr_str = str(typed_peer[0])
            fam_val = getattr(tls_sock, "family", None)
            if fam_val == socket.AF_INET:
                family_str = "IPv4"
            elif fam_val == socket.AF_INET6:
                family_str = "IPv6"
            cert_fn = getattr(tls_sock, "getpeercert", None)
            if callable(cert_fn):
                with contextlib.suppress(Exception):
                    cert_dict = cert_fn()
                    if isinstance(cert_dict, dict):
                        typed_cert = cast(dict[str, object], cert_dict)
                        cert_subj_str = _format_x509_dn(typed_cert.get("subject"))
                        cert_iss_str = _format_x509_dn(typed_cert.get("issuer"))
    except (OSError, ssl.SSLError) as exc:
        raise TransportError(f"TLS probe to {target_host}:{port} failed: {exc}") from exc

    cipher_name: str | None = cipher_info[0] if cipher_info else None
    cipher_bits: int | None = cipher_info[2] if cipher_info else None

    return TlsProbeResult(
        host=target_host,
        port=port,
        tls_version=negotiated_version,
        cipher_name=cipher_name,
        cipher_bits=cipher_bits,
        mtls_enabled=mtls_active,
        alpn_protocol=alpn_negotiated,
        peer_address=peer_addr_str,
        address_family=family_str,
        cert_subject=cert_subj_str,
        cert_issuer=cert_iss_str,
    )


def apply_mtls_to_service(service: Any, *, api_name: str) -> Any:
    """Rewrite a discovered Google API Resource to use mTLS endpoints when enabled."""
    if not is_mtls_enabled():
        return service

    root_desc = getattr(service, "_rootDesc", None)
    if not isinstance(root_desc, dict):
        return service
    desc = cast(dict[str, Any], root_desc)

    root_url = desc.get("rootUrl")
    base_url = desc.get("baseUrl")
    if not isinstance(root_url, str) or not isinstance(base_url, str):
        return service

    mtls_root_raw = desc.get("mtlsRootUrl")
    if api_name == "oauth2":
        mtls_root_url = root_url
    elif isinstance(mtls_root_raw, str) and mtls_root_raw:
        mtls_root_url = mtls_root_raw
    else:
        mtls_root_url = rewrite_url_for_mtls(root_url, api_name=api_name)

    suffix = base_url.replace(root_url, "", 1)
    mtls_base_url = f"{mtls_root_url}{suffix}"

    desc["rootUrl"] = mtls_root_url
    desc["baseUrl"] = mtls_base_url
    service._baseUrl = mtls_base_url

    add_basic = getattr(service, "_add_basic_methods", None)
    if callable(add_basic) and hasattr(service, "_resourceDesc") and hasattr(service, "_schema"):
        add_basic(service._resourceDesc, desc, service._schema)

    return service


def build_google_service(
    api_name: str,
    version: str,
    *,
    http: Any,
    config_dir: Path | None = None,
    num_retries: int = 0,
) -> Any:
    """Build a Google API discovery Resource with offline JSON fallback and mTLS support."""
    discovery_url: str | None = (
        None if api_name in _DEFAULT_DISCOVERY_APIS else googleapiclient.discovery.V2_DISCOVERY_URI
    )
    client_options = get_mtls_client_options() or None

    discovery_mod: Any = googleapiclient.discovery
    service: Any
    try:
        service = discovery_mod.build(
            api_name,
            version,
            http=http,
            cache_discovery=False,
            static_discovery=False,
            discoveryServiceUrl=discovery_url,
            client_options=client_options,
            num_retries=num_retries,
        )
    except (
        googleapiclient.errors.UnknownApiNameOrVersion,
        modern_httplib2.HttpLib2Error,
        modern_httplib2.ServerNotFoundError,
        OSError,
    ) as exc:
        if config_dir is not None:
            local_doc = config_dir / f"{api_name}-{version}.json"
            if local_doc.is_file():
                doc_text = local_doc.read_text(encoding="utf-8")
                service = discovery_mod.build_from_document(
                    doc_text,
                    http=http,
                    client_options=client_options,
                )
                return apply_mtls_to_service(service, api_name=api_name)
        if isinstance(exc, googleapiclient.errors.UnknownApiNameOrVersion):
            raise ApiError(f"Failed to discover Google API {api_name} {version}: {exc}") from exc
        raise TransportError(f"Failed to discover Google API {api_name} {version}: {exc}") from exc

    return apply_mtls_to_service(service, api_name=api_name)


__all__ = [
    "DEFAULT_DECODE_LIMIT_SAFE_BYTES",
    "DEFAULT_TLS_PROBE_HOST",
    "DEFAULT_TLS_PROBE_MTLS_HOST",
    "MTLS_CERT_ENV",
    "MTLS_KEY_ENV",
    "GybAuthRequest",
    "GybHttp",
    "ThreadSafeAuthorizedHttp",
    "TlsProbeResult",
    "apply_mtls_to_service",
    "build_google_service",
    "build_user_agent",
    "create_http",
    "get_mtls_cert_paths",
    "get_mtls_client_options",
    "is_env_http2_disabled",
    "is_http2_enabled",
    "is_mtls_enabled",
    "probe_tls_connection",
    "resolve_address_family",
    "rewrite_url_for_mtls",
    "scoped_ip_family",
]
