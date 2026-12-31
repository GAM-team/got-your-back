"""Realistic in-process HTTP mock Google API server for end-to-end integration tests.

Speaks real HTTP over ``127.0.0.1:<ephemeral>`` with ``modern-httplib2``,
``googleapiclient`` discovery, concurrent per-request streams, and
``MediaIoBaseUpload`` (resumable + multipart uploads).
"""

from __future__ import annotations

import base64
import copy
import email.parser
import email.policy
import gzip
import http.server
import json
import re
import shlex
import threading
import time
import urllib.parse
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from http import HTTPStatus
from pathlib import Path
from types import TracebackType
from typing import Any, Self, cast

import googleapiclient

_DEFAULT_SYSTEM_LABELS: tuple[tuple[str, str], ...] = (
    ("INBOX", "INBOX"),
    ("SENT", "SENT"),
    ("DRAFT", "DRAFT"),
    ("SPAM", "SPAM"),
    ("TRASH", "TRASH"),
    ("UNREAD", "UNREAD"),
    ("STARRED", "STARRED"),
    ("IMPORTANT", "IMPORTANT"),
    ("CHAT", "CHAT"),
    ("CATEGORY_PERSONAL", "CATEGORY_PERSONAL"),
    ("CATEGORY_SOCIAL", "CATEGORY_SOCIAL"),
    ("CATEGORY_PROMOTIONS", "CATEGORY_PROMOTIONS"),
    ("CATEGORY_UPDATES", "CATEGORY_UPDATES"),
    ("CATEGORY_FORUMS", "CATEGORY_FORUMS"),
)

_HEADER_PARSER = email.parser.BytesHeaderParser(policy=email.policy.compat32)
_CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+|\*)$", re.IGNORECASE)
_THREAD_ID_VALID_RE = re.compile(r"^[0-9a-fA-F]{12,32}$")

_DISCOVERY_DOC_MAP: dict[tuple[str, str], str] = {
    ("gmail", "v1"): "gmail.v1.json",
    ("groupsmigration", "v1"): "groupsmigration.v1.json",
    ("drive", "v2"): "drive.v2.json",
    ("oauth2", "v2"): "oauth2.v2.json",
    ("cloudresourcemanager", "v1"): "cloudresourcemanager.v1.json",
    ("serviceusage", "v1"): "serviceusage.v1.json",
    ("iam", "v1"): "iam.v1.json",
    ("iap", "v1"): "iap.v1.json",
}


@dataclass(slots=True)
class MockMessage:
    """In-memory Gmail message stored by ``MockGoogleServer``."""

    id: str
    thread_id: str
    label_ids: list[str]
    internal_date_ms: int
    raw_bytes: bytes
    deleted: bool = False


@dataclass(slots=True)
class MockLabel:
    """In-memory Gmail label stored by ``MockGoogleServer``."""

    id: str
    name: str
    type: str = "user"  # "system" | "user"


def _empty_str_dict() -> dict[str, str]:
    return {}


@dataclass(slots=True)
class MockRequestRecord:
    """Recorded HTTP request for test assertions."""

    method: str
    path: str
    query: dict[str, list[str]]
    headers: dict[str, str] = field(default_factory=_empty_str_dict)


@dataclass(slots=True)
class _PathFault:
    path_substring: str
    status: int
    reason: str
    remaining: int
    message: str


@dataclass(slots=True)
class _ResumableSession:
    kind: str  # "gmail_import" | "groups_archive"
    target_id: str  # userId or groupId
    metadata: dict[str, Any]
    query: dict[str, list[str]]
    expected_length: int | None
    buffer: bytearray = field(default_factory=bytearray)


@dataclass(slots=True, frozen=True)
class _HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes


def _google_error_response(
    status: int,
    *,
    reason: str,
    message: str,
) -> _HttpResponse:
    payload = {
        "error": {
            "code": status,
            "message": message,
            "errors": [
                {
                    "domain": "global",
                    "reason": reason,
                    "message": message,
                }
            ],
        }
    }
    return _HttpResponse(
        status=status,
        headers={"Content-Type": "application/json; charset=utf-8"},
        body=json.dumps(payload).encode("utf-8"),
    )


def _json_response(payload: Any, *, status: int = 200) -> _HttpResponse:
    return _HttpResponse(
        status=status,
        headers={"Content-Type": "application/json; charset=utf-8"},
        body=json.dumps(payload).encode("utf-8"),
    )


def _extract_header_text(raw_bytes: bytes, header_name: str) -> str:
    try:
        msg = _HEADER_PARSER.parsebytes(raw_bytes)
        val = msg.get(header_name)
        return str(val) if val is not None else ""
    except Exception:
        return ""


def _parse_bool_param(query: Mapping[str, list[str]], key: str, default: bool = False) -> bool:
    vals = query.get(key)
    if not vals:
        return default
    return vals[0].strip().lower() in {"true", "1", "yes"}


def _first_param(query: Mapping[str, list[str]], key: str, default: str = "") -> str:
    vals = query.get(key)
    if not vals:
        return default
    return vals[0]


def _load_discovery_document(api_name: str, api_version: str, base_url: str) -> dict[str, Any]:
    filename = _DISCOVERY_DOC_MAP.get((api_name, api_version))
    if filename is None:
        raise KeyError(f"Unsupported mock discovery API: {api_name}/{api_version}")

    doc_path = Path(googleapiclient.__file__).parent / "discovery_cache" / "documents" / filename
    raw = json.loads(doc_path.read_text(encoding="utf-8"))
    doc = copy.deepcopy(cast(dict[str, Any], raw))

    root_url = f"{base_url.rstrip('/')}/"
    service_path = str(doc.get("servicePath", ""))
    doc["rootUrl"] = root_url
    doc["baseUrl"] = f"{root_url}{service_path}"
    doc["mtlsRootUrl"] = root_url
    if api_name == "gmail":
        doc["batchPath"] = "batch/gmail/v1"
    elif api_name == "drive":
        doc["batchPath"] = "batch/drive/v2"
    elif api_name == "groupsmigration":
        doc["batchPath"] = "batch/groupsmigration/v1"
    elif api_name == "oauth2":
        doc["batchPath"] = "batch/oauth2/v2"
    return doc


class MockGoogleServer:
    """In-process multi-threaded HTTP server mocking Google Gmail, Drive, Groups, OAuth2 & IAM."""

    def __init__(
        self,
        *,
        userinfo_email: str = "user@example.com",
        default_page_size: int = 500,
    ) -> None:
        self._lock = threading.Lock()
        self.userinfo_email = userinfo_email
        self.default_page_size = default_page_size

        self.messages: dict[str, MockMessage] = {}
        self.message_order: list[str] = []
        self.labels: dict[str, MockLabel] = {
            lid: MockLabel(id=lid, name=name, type="system") for lid, name in _DEFAULT_SYSTEM_LABELS
        }
        self._next_label_num = 1
        self._next_msg_num = 1

        self.group_archives: dict[str, list[bytes]] = {}
        self.quota: dict[str, Any] = {
            "quotaType": "LIMITED",
            "quotaBytesTotal": str(15 * 1024 * 1024 * 1024),
            "quotaBytesUsedAggregate": str(4 * 1024 * 1024 * 1024),
            "quotaBytesUsedInTrash": str(128 * 1024 * 1024),
            "quotaBytesByService": [
                {"serviceName": "GMAIL", "bytesUsed": str(2 * 1024 * 1024 * 1024)},
                {"serviceName": "DRIVE", "bytesUsed": str(1536 * 1024 * 1024)},
                {"serviceName": "PHOTOS", "bytesUsed": str(512 * 1024 * 1024)},
            ],
        }
        self.revoked_tokens: list[str] = []
        self.issued_tokens: list[dict[str, Any]] = []
        self.signed_jwts: list[dict[str, Any]] = []
        self.signed_blobs: list[dict[str, Any]] = []
        self.request_log: list[MockRequestRecord] = []

        # OAuth2 / DwD / Cloud Setup state
        self.dwd_authorized_scopes: set[str] | None = None
        self.valid_oauth_clients: set[tuple[str, str]] | None = None
        self._token_metadata: dict[str, dict[str, str]] = {}
        self.gcp_projects: dict[str, dict[str, Any]] = {}
        self.deleted_projects: list[str] = []
        self.organizations: list[dict[str, Any]] = []
        self.org_policies: dict[str, dict[str, Any]] = {}
        self.enabled_services: dict[str, list[str]] = {}
        self.service_accounts: dict[str, dict[str, Any]] = {}
        self.service_account_keys_created: list[str] = []
        self.sa_iam_policies: dict[str, dict[str, Any]] = {}
        self.oauth_brands: dict[str, dict[str, Any]] = {}
        self._next_sa_uid = 100_000_000_000_000_000_001
        self._project_op_errors: list[dict[str, Any]] = []

        self.reject_invalid_thread_ids: bool = False
        self.valid_thread_ids: set[str] = set()
        self.strict_gmail_import_validation: bool = False
        self.gmail_import_max_size: str | None = None

        self._path_faults: list[_PathFault] = []
        self._resumable_sessions: dict[str, _ResumableSession] = {}
        self._discovery_cache: dict[tuple[str, str], bytes] = {}

        self._httpd: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def base_url(self) -> str:
        """Base HTTP URL of the running mock server (e.g. ``http://127.0.0.1:54321``)."""
        return f"http://127.0.0.1:{self.port}"

    @property
    def discovery_url_template(self) -> str:
        """``googleapiclient`` discovery URI template pointing at this mock server."""
        return f"{self.base_url}/discovery/v1/apis/{{api}}/{{apiVersion}}/rest"

    def start(self) -> Self:
        """Start the background ``ThreadingHTTPServer`` on ``127.0.0.1:0``."""
        if self._httpd is not None:
            return self

        mock_server = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _handle_request(self) -> None:
                content_len_raw = self.headers.get("Content-Length")
                body = b""
                if content_len_raw is not None:
                    length = int(content_len_raw)
                    if length > 0:
                        body = self.rfile.read(length)
                elif (self.headers.get("Transfer-Encoding") or "").lower() == "chunked":
                    body = self._read_chunked_body()

                headers_map = {k.lower(): v for k, v in self.headers.items()}
                response = mock_server._handle_outer_request(
                    self.command,
                    self.path,
                    headers_map,
                    body,
                )
                self.send_response(response.status)
                has_content_length = False
                for key, val in response.headers.items():
                    if key.lower() == "content-length":
                        has_content_length = True
                    self.send_header(key, val)
                if not has_content_length:
                    self.send_header("Content-Length", str(len(response.body)))
                self.end_headers()
                if response.body and self.command != "HEAD":
                    self.wfile.write(response.body)

            def _read_chunked_body(self) -> bytes:
                chunks: list[bytes] = []
                while True:
                    size_line = self.rfile.readline().strip()
                    if not size_line:
                        break
                    chunk_size = int(size_line.split(b";", 1)[0], 16)
                    if chunk_size == 0:
                        self.rfile.readline()
                        break
                    chunks.append(self.rfile.read(chunk_size))
                    self.rfile.readline()
                return b"".join(chunks)

            def do_GET(self) -> None:
                self._handle_request()

            def do_POST(self) -> None:
                self._handle_request()

            def do_PUT(self) -> None:
                self._handle_request()

            def do_DELETE(self) -> None:
                self._handle_request()

            def do_PATCH(self) -> None:
                self._handle_request()

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        httpd.daemon_threads = True
        self._httpd = httpd
        self.port = int(httpd.server_address[1])
        self._discovery_cache.clear()
        self._thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        """Shut down the background HTTP server cleanly."""
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None

    def __enter__(self) -> Self:
        return self.start()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.stop()

    def patch_discovery(self, monkeypatch: Any) -> None:
        """Redirect ``googleapiclient`` discovery URLs to this mock server."""
        uri = self.discovery_url_template
        monkeypatch.setattr("googleapiclient.discovery.DISCOVERY_URI", uri)
        monkeypatch.setattr("googleapiclient.discovery.V2_DISCOVERY_URI", uri)

    # ------------------------------------------------------------------
    # State seeding & fault injection helpers
    # ------------------------------------------------------------------

    def add_label(
        self,
        name: str,
        *,
        label_id: str | None = None,
        label_type: str = "user",
    ) -> MockLabel:
        """Ensure a label exists in the mock mailbox and return it."""
        with self._lock:
            for existing in self.labels.values():
                if existing.name.lower() == name.lower():
                    return existing
            lid = label_id or f"Label_{self._next_label_num}"
            self._next_label_num += 1
            lbl = MockLabel(id=lid, name=name, type=label_type)
            self.labels[lid] = lbl
            return lbl

    def add_message(
        self,
        raw_bytes: bytes,
        *,
        msg_id: str | None = None,
        thread_id: str | None = None,
        label_ids: Sequence[str] = ("INBOX",),
        internal_date_ms: int | None = None,
        deleted: bool = False,
    ) -> MockMessage:
        """Insert or replace a message in the mock Gmail store."""
        with self._lock:
            mid = msg_id or f"{self._next_msg_num:016x}"
            self._next_msg_num += 1
            tid = thread_id or mid
            ts = internal_date_ms if internal_date_ms is not None else int(time.time() * 1000)
            msg = MockMessage(
                id=mid,
                thread_id=tid,
                label_ids=list(label_ids),
                internal_date_ms=ts,
                raw_bytes=raw_bytes,
                deleted=deleted,
            )
            if mid not in self.messages:
                self.message_order.append(mid)
            self.messages[mid] = msg
            self.valid_thread_ids.add(tid)
            return msg

    def set_message_labels(self, msg_id: str, label_ids: Sequence[str]) -> None:
        """Replace label IDs on an existing mock message."""
        with self._lock:
            self.messages[msg_id].label_ids = list(label_ids)

    def inject_failures(
        self,
        path_substring: str,
        *,
        status: int = 429,
        reason: str = "userRateLimitExceeded",
        count: int = 2,
        message: str | None = None,
    ) -> None:
        """Inject ``count`` synthetic HTTP error responses matching ``path_substring``."""
        with self._lock:
            self._path_faults.append(
                _PathFault(
                    path_substring=path_substring,
                    status=status,
                    reason=reason,
                    remaining=count,
                    message=message or f"Injected {status} ({reason}) for {path_substring}",
                )
            )

    # ------------------------------------------------------------------
    # HTTP routing & dispatch
    # ------------------------------------------------------------------

    def _consume_path_fault_locked(self, full_path: str) -> _HttpResponse | None:
        for fault in self._path_faults:
            if fault.remaining > 0 and fault.path_substring in full_path:
                fault.remaining -= 1
                return _google_error_response(
                    fault.status,
                    reason=fault.reason,
                    message=fault.message,
                )
        return None

    def _handle_outer_request(
        self,
        method: str,
        raw_path: str,
        headers: dict[str, str],
        body: bytes,
    ) -> _HttpResponse:
        parsed = urllib.parse.urlparse(raw_path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        with self._lock:
            self.request_log.append(
                MockRequestRecord(
                    method=method,
                    path=path,
                    query=query,
                    headers=dict(headers),
                )
            )
            fault_resp = self._consume_path_fault_locked(raw_path)
            if fault_resp is not None:
                return fault_resp

        content_enc = headers.get("content-encoding", "").strip().lower()
        if content_enc and content_enc != "identity":
            if content_enc != "gzip":
                return _google_error_response(
                    415,
                    reason="failedPrecondition",
                    message="Unsupported Content-Encoding; only identity/gzip are supported.",
                )
            try:
                body = gzip.decompress(body)
            except (OSError, EOFError) as exc:
                return _google_error_response(
                    400,
                    reason="invalidArgument",
                    message=f"Invalid gzip request body: {exc}",
                )

        return self._dispatch_route(method, path, query, headers, body)

    def _dispatch_route(
        self,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        body: bytes,
    ) -> _HttpResponse:
        # 1. Discovery
        disc_match = re.fullmatch(r"/discovery/v1/apis/([^/]+)/([^/]+)/rest", path)
        if method == "GET" and disc_match is not None:
            return self._handle_discovery(disc_match.group(1), disc_match.group(2))

        # 2. Resumable upload chunk PUT
        resumable_match = re.fullmatch(r"/upload/resumable/([^/]+)", path)
        if method == "PUT" and resumable_match is not None:
            return self._handle_resumable_put(resumable_match.group(1), headers, body)

        # 3. Gmail v1 endpoints
        gmail_messages = re.fullmatch(r"/gmail/v1/users/([^/]+)/messages", path)
        if method == "GET" and gmail_messages is not None:
            return self._handle_gmail_list_messages(query)

        gmail_import = re.fullmatch(
            r"(?:/(?:resumable/)?upload)?/gmail/v1/users/([^/]+)/messages/import",
            path,
        )
        if method == "POST" and gmail_import is not None:
            return self._handle_gmail_import(gmail_import.group(1), query, headers, body)

        gmail_batch_delete = re.fullmatch(r"/gmail/v1/users/([^/]+)/messages/batchDelete", path)
        if method == "POST" and gmail_batch_delete is not None:
            return self._handle_gmail_batch_delete(body)

        gmail_get_msg = re.fullmatch(r"/gmail/v1/users/([^/]+)/messages/([^/]+)", path)
        if method == "GET" and gmail_get_msg is not None:
            return self._handle_gmail_get_message(gmail_get_msg.group(2), query)

        gmail_labels = re.fullmatch(r"/gmail/v1/users/([^/]+)/labels", path)
        if gmail_labels is not None:
            if method == "GET":
                return self._handle_gmail_list_labels()
            if method == "POST":
                return self._handle_gmail_create_label(body)

        gmail_label_id = re.fullmatch(r"/gmail/v1/users/([^/]+)/labels/([^/]+)", path)
        if gmail_label_id is not None:
            if method == "DELETE":
                return self._handle_gmail_delete_label(
                    urllib.parse.unquote(gmail_label_id.group(2))
                )
            if method == "GET":
                return self._handle_gmail_get_label(urllib.parse.unquote(gmail_label_id.group(2)))

        # 4. Groups Migration v1
        groups_archive = re.fullmatch(
            r"(?:/(?:resumable/)?upload)?/groups/v1/groups/([^/]+)/archive",
            path,
        )
        if method == "POST" and groups_archive is not None:
            return self._handle_groups_archive(
                urllib.parse.unquote(groups_archive.group(1)),
                query,
                headers,
                body,
            )

        # 5. Drive v2 quota
        if method == "GET" and path == "/drive/v2/about":
            with self._lock:
                return _json_response(copy.deepcopy(self.quota))

        # 6. OAuth2 & IAM Credentials
        if method == "POST" and path == "/token":
            return self._handle_oauth_token(body)
        if method == "POST" and path == "/revoke":
            return self._handle_oauth_revoke(query, body)
        if method == "GET" and path == "/oauth2/v2/userinfo":
            return _json_response({"email": self.userinfo_email, "verified_email": True})
        if method in {"GET", "POST"} and path == "/oauth2/v2/tokeninfo":
            return self._handle_oauth_tokeninfo(query, body)
        iam_sign = re.fullmatch(r"/v1/projects/-/serviceAccounts/([^/:]+):signJwt", path)
        if method == "POST" and iam_sign is not None:
            return self._handle_iam_sign_jwt(urllib.parse.unquote(iam_sign.group(1)), body)
        iam_sign_blob = re.fullmatch(r"/v1/projects/-/serviceAccounts/([^/:]+):signBlob", path)
        if method == "POST" and iam_sign_blob is not None:
            return self._handle_iam_sign_blob(urllib.parse.unquote(iam_sign_blob.group(1)), body)

        # 7. Cloud Resource Manager / Service Usage / IAM / IAP v1
        cloud_resp = self._dispatch_cloud_setup_route(method, path, query, body)
        if cloud_resp is not None:
            return cloud_resp

        return _google_error_response(
            404,
            reason="notFound",
            message=f"MockGoogleServer: unhandled route {method} {path}",
        )

    # ------------------------------------------------------------------
    # Discovery handler
    # ------------------------------------------------------------------

    def _handle_discovery(self, api_name: str, api_version: str) -> _HttpResponse:
        key = (api_name, api_version)
        with self._lock:
            max_size_override = self.gmail_import_max_size if api_name == "gmail" else None
            cached = self._discovery_cache.get(key) if max_size_override is None else None
        if cached is not None:
            return _HttpResponse(
                status=200,
                headers={"Content-Type": "application/json; charset=utf-8"},
                body=cached,
            )

        try:
            doc = _load_discovery_document(api_name, api_version, self.base_url)
        except (KeyError, OSError) as exc:
            return _google_error_response(404, reason="notFound", message=str(exc))

        if max_size_override is not None:
            doc["resources"]["users"]["resources"]["messages"]["methods"]["import"]["mediaUpload"][
                "maxSize"
            ] = max_size_override

        encoded = json.dumps(doc).encode("utf-8")
        if max_size_override is None:
            with self._lock:
                self._discovery_cache[key] = encoded
        return _HttpResponse(
            status=200,
            headers={"Content-Type": "application/json; charset=utf-8"},
            body=encoded,
        )

    # ------------------------------------------------------------------
    # Gmail handlers
    # ------------------------------------------------------------------

    def _message_matches_query_locked(self, msg: MockMessage, query_str: str) -> bool:
        cleaned = query_str.strip()
        if not cleaned or cleaned == "*":
            return True

        try:
            tokens = shlex.split(cleaned)
        except ValueError:
            tokens = cleaned.split()

        label_names_lower: set[str] = set()
        for lid in msg.label_ids:
            label_names_lower.add(lid.lower())
            lbl = self.labels.get(lid)
            if lbl is not None:
                label_names_lower.add(lbl.name.lower())

        for raw_token in tokens:
            if not raw_token or raw_token == "*":
                continue
            negated = raw_token.startswith("-")
            token = raw_token[1:] if negated else raw_token
            lower_tok = token.lower()

            matched = True
            if lower_tok == "is:chat":
                matched = "chat" in label_names_lower or "chats" in label_names_lower
            elif lower_tok == "is:unread":
                matched = "unread" in label_names_lower
            elif lower_tok.startswith("label:"):
                target = lower_tok.split(":", 1)[1].strip()
                matched = target in label_names_lower
            elif lower_tok.startswith("subject:"):
                target = lower_tok.split(":", 1)[1].strip()
                subj = _extract_header_text(msg.raw_bytes, "subject").lower()
                matched = target in subj
            elif lower_tok.startswith("from:"):
                target = lower_tok.split(":", 1)[1].strip()
                sender = _extract_header_text(msg.raw_bytes, "from").lower()
                matched = target in sender
            elif lower_tok.startswith("rfc822msgid:"):
                target = lower_tok.split(":", 1)[1].strip().strip("<>")
                msgid = (
                    _extract_header_text(msg.raw_bytes, "message-id").strip().strip("<>").lower()
                )
                matched = bool(target) and msgid == target
            else:
                matched = lower_tok.encode("utf-8") in msg.raw_bytes.lower()

            if negated:
                matched = not matched
            if not matched:
                return False

        return True

    def _handle_gmail_list_messages(self, query: dict[str, list[str]]) -> _HttpResponse:
        include_spam_trash = _parse_bool_param(query, "includeSpamTrash", False)
        q_str = _first_param(query, "q", "")
        max_results_raw = _first_param(query, "maxResults", str(self.default_page_size))
        try:
            max_results = max(1, int(max_results_raw))
        except ValueError:
            max_results = self.default_page_size

        page_token_raw = _first_param(query, "pageToken", "")
        try:
            offset = int(page_token_raw) if page_token_raw else 0
        except ValueError:
            return _google_error_response(
                400,
                reason="invalidArgument",
                message=f"Invalid pageToken: {page_token_raw!r}",
            )

        with self._lock:
            matched: list[MockMessage] = []
            for mid in self.message_order:
                msg = self.messages.get(mid)
                if msg is None or msg.deleted:
                    continue
                if not include_spam_trash and any(
                    lbl in {"SPAM", "TRASH"} for lbl in msg.label_ids
                ):
                    continue
                if not self._message_matches_query_locked(msg, q_str):
                    continue
                matched.append(msg)

            page = matched[offset : offset + max_results]
            next_offset = offset + max_results
            payload: dict[str, Any] = {
                "resultSizeEstimate": len(matched),
            }
            if page:
                payload["messages"] = [{"id": m.id, "threadId": m.thread_id} for m in page]
            if next_offset < len(matched):
                payload["nextPageToken"] = str(next_offset)
            return _json_response(payload)

    def _handle_gmail_get_message(
        self,
        msg_id: str,
        query: dict[str, list[str]],
    ) -> _HttpResponse:
        fmt = _first_param(query, "format", "full").lower()
        with self._lock:
            msg = self.messages.get(msg_id)
            if msg is None:
                return _google_error_response(
                    404,
                    reason="notFound",
                    message=f"Requested entity was not found: {msg_id}",
                )

            if fmt == "minimal":
                return _json_response(
                    {
                        "id": msg.id,
                        "threadId": msg.thread_id,
                        "labelIds": list(msg.label_ids),
                        "internalDate": str(msg.internal_date_ms),
                        "sizeEstimate": len(msg.raw_bytes),
                    }
                )

            if fmt == "raw":
                raw_b64 = base64.urlsafe_b64encode(msg.raw_bytes).decode("ascii")
                return _json_response(
                    {
                        "id": msg.id,
                        "threadId": msg.thread_id,
                        "labelIds": list(msg.label_ids),
                        "internalDate": str(msg.internal_date_ms),
                        "sizeEstimate": len(msg.raw_bytes),
                        "raw": raw_b64,
                    }
                )

            parsed_headers = _HEADER_PARSER.parsebytes(msg.raw_bytes)
            header_list = [{"name": k, "value": str(v)} for k, v in parsed_headers.items()]
            return _json_response(
                {
                    "id": msg.id,
                    "threadId": msg.thread_id,
                    "labelIds": list(msg.label_ids),
                    "internalDate": str(msg.internal_date_ms),
                    "sizeEstimate": len(msg.raw_bytes),
                    "payload": {"headers": header_list},
                }
            )

    def _complete_gmail_import(
        self,
        metadata: dict[str, Any],
        raw_bytes: bytes,
        query: dict[str, list[str]],
    ) -> _HttpResponse:
        thread_id_raw = metadata.get("threadId")
        thread_id: str | None = None
        if thread_id_raw is not None:
            if not isinstance(thread_id_raw, str) or not thread_id_raw.strip():
                return _google_error_response(
                    400,
                    reason="invalidArgument",
                    message="Invalid threadId value.",
                )
            thread_id = thread_id_raw.strip()
            with self._lock:
                if self.reject_invalid_thread_ids and (
                    not _THREAD_ID_VALID_RE.match(thread_id)
                    or (self.valid_thread_ids and thread_id not in self.valid_thread_ids)
                ):
                    return _google_error_response(
                        400,
                        reason="invalidArgument",
                        message=f"Invalid threadId: {thread_id}",
                    )

        raw_labels = metadata.get("labelIds")
        label_ids: list[str] = []
        if isinstance(raw_labels, list):
            for entry in cast(list[object], raw_labels):
                if isinstance(entry, str) and entry:
                    label_ids.append(entry)

        deleted = _parse_bool_param(query, "deleted", False)
        if self.strict_gmail_import_validation:
            validation_err = self._validate_strict_gmail_import(raw_bytes)
            if validation_err is not None:
                return validation_err

        msg = self.add_message(
            raw_bytes,
            thread_id=thread_id,
            label_ids=label_ids,
            deleted=deleted,
        )
        return _json_response(
            {
                "id": msg.id,
                "threadId": msg.thread_id,
                "labelIds": list(msg.label_ids),
            }
        )

    def _validate_strict_gmail_import(self, raw_bytes: bytes) -> _HttpResponse | None:
        """Simulate Gmail's real HTTP 400 header/attachment rejections for E2E report tests."""
        sep_idx = raw_bytes.find(b"\r\n\r\n")
        if sep_idx == -1:
            sep_idx = raw_bytes.find(b"\n\n")
        header_block = raw_bytes[:sep_idx] if sep_idx != -1 else raw_bytes

        header_lines = re.split(rb"\r?\n(?![ \t])", header_block)
        if len(header_block) > 512_000 or len(header_lines) > 5_000:
            return _google_error_response(
                400,
                reason="invalidArgument",
                message=(
                    "Your message exceeds Google's message header size limits. "
                    "Messages must not exceed 512000 total header bytes or 5000 header fields. "
                    "Please visit https://support.google.com/a?p=header-limits to view our size "
                    "guidelines."
                ),
            )

        from_count = 0
        for raw_line in header_lines:
            colon = raw_line.find(b":")
            if colon <= 0:
                continue
            hdr_name = raw_line[:colon].strip().decode("ascii", errors="ignore")
            hdr_val = raw_line[colon + 1 :].strip()
            if hdr_name.lower() == "from":
                from_count += 1
            if len(hdr_val) > 32_768:
                return _google_error_response(
                    400,
                    reason="invalidArgument",
                    message=(
                        f"The size of the {hdr_name} header value ({len(hdr_val)} bytes) exceeds "
                        "Google's limit of 32768 bytes per individual header size. Please visit "
                        "https://support.google.com/a?p=header-limits to view our size guidelines."
                    ),
                )

        if from_count != 1:
            return _google_error_response(
                400,
                reason="invalidArgument",
                message="Expected a single 'From' header",
            )

        parser = email.parser.BytesParser(policy=email.policy.compat32)
        parsed_msg = parser.parsebytes(raw_bytes)
        for part in parsed_msg.walk():
            fname = (part.get_filename() or "").lower()
            if fname.endswith((".exe", ".bat", ".js", ".com")):
                return _google_error_response(
                    400,
                    reason="invalidArgument",
                    message=(
                        "Invalid attachment. Please check https://support.google.com/mail/answer/6590."
                    ),
                )
            payload = part.get_payload(decode=True)
            if (
                isinstance(payload, (bytes, bytearray))
                and b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in payload
            ):
                return _google_error_response(
                    400,
                    reason="invalidArgument",
                    message=(
                        "Invalid attachment. Please check https://support.google.com/mail/answer/6590."
                    ),
                )
        return None

    def _parse_multipart_related(
        self,
        content_type: str,
        body: bytes,
    ) -> tuple[dict[str, Any], bytes]:
        m_bnd = re.search(r'boundary=(?:"([^"]+)"|([^\s;]+))', content_type, re.IGNORECASE)
        if m_bnd is not None:
            boundary = (m_bnd.group(1) or m_bnd.group(2) or "").encode("ascii")
            delim = b"--" + boundary
            raw_segments = body.split(delim)
            metadata: dict[str, Any] = {}
            media_bytes = b""
            for seg in raw_segments[1:]:
                if seg.startswith(b"--"):
                    break
                if seg.startswith(b"\r\n"):
                    seg = seg[2:]
                elif seg.startswith(b"\n"):
                    seg = seg[1:]
                if seg.endswith(b"\r\n"):
                    seg = seg[:-2]
                elif seg.endswith(b"\n"):
                    seg = seg[:-1]

                sep_idx = seg.find(b"\r\n\r\n")
                sep_len = 4
                if sep_idx == -1:
                    sep_idx = seg.find(b"\n\n")
                    sep_len = 2
                if sep_idx == -1:
                    continue
                part_hdr_bytes = seg[:sep_idx]
                part_body = seg[sep_idx + sep_len :]
                part_hdr = _HEADER_PARSER.parsebytes(part_hdr_bytes)
                part_ct = str(part_hdr.get_content_type()).lower()
                if part_ct == "application/json":
                    parsed = json.loads(part_body.decode("utf-8"))
                    if isinstance(parsed, dict):
                        metadata = cast(dict[str, Any], parsed)
                else:
                    media_bytes = part_body
            return metadata, media_bytes

        parser = email.parser.BytesFeedParser(policy=email.policy.compat32)
        parser.feed(f"Content-Type: {content_type}\r\n\r\n".encode())
        parser.feed(body)
        mime_msg = parser.close()
        metadata = {}
        media_bytes = b""
        if mime_msg.is_multipart():
            parts = cast(list[Any], mime_msg.get_payload())
            for part in parts:
                part_ct = str(part.get_content_type()).lower()
                payload_raw = part.get_payload(decode=True)
                payload_bytes = payload_raw if isinstance(payload_raw, bytes) else b""
                if part_ct == "application/json":
                    parsed = json.loads(payload_bytes.decode("utf-8"))
                    if isinstance(parsed, dict):
                        metadata = cast(dict[str, Any], parsed)
                else:
                    media_bytes = payload_bytes
        return metadata, media_bytes

    def _handle_gmail_import(
        self,
        user_id: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        body: bytes,
    ) -> _HttpResponse:
        upload_type = _first_param(query, "uploadType", "").lower()

        if upload_type == "resumable":
            metadata: dict[str, Any] = {}
            if body.strip():
                try:
                    parsed_meta = json.loads(body.decode("utf-8"))
                    if isinstance(parsed_meta, dict):
                        metadata = cast(dict[str, Any], parsed_meta)
                except (UnicodeDecodeError, json.JSONDecodeError):
                    return _google_error_response(
                        400,
                        reason="invalidArgument",
                        message="Invalid JSON metadata for resumable import.",
                    )
            expected_len_raw = headers.get("x-upload-content-length")
            expected_len = (
                int(expected_len_raw) if expected_len_raw and expected_len_raw.isdigit() else None
            )
            session_id = uuid.uuid4().hex
            session = _ResumableSession(
                kind="gmail_import",
                target_id=user_id,
                metadata=metadata,
                query=dict(query),
                expected_length=expected_len,
            )
            with self._lock:
                self._resumable_sessions[session_id] = session
            return _HttpResponse(
                status=200,
                headers={
                    "Location": f"{self.base_url}/upload/resumable/{session_id}",
                    "Content-Type": "application/json; charset=utf-8",
                },
                body=b"{}",
            )

        if upload_type == "multipart":
            ct = headers.get("content-type", "")
            metadata, media_bytes = self._parse_multipart_related(ct, body)
            return self._complete_gmail_import(metadata, media_bytes, query)

        if upload_type == "media":
            return self._complete_gmail_import({}, body, query)

        # Standard JSON import with base64url "raw"
        try:
            parsed_body = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return _google_error_response(
                400,
                reason="invalidArgument",
                message=f"Invalid JSON body: {exc}",
            )
        if not isinstance(parsed_body, dict):
            return _google_error_response(
                400,
                reason="invalidArgument",
                message="Expected JSON object body.",
            )
        body_dict = cast(dict[str, Any], parsed_body)
        raw_b64 = body_dict.get("raw")
        if not isinstance(raw_b64, str) or not raw_b64:
            return _google_error_response(
                400,
                reason="invalidArgument",
                message="Missing base64url 'raw' field in import body.",
            )
        padded = raw_b64 + "=" * (-len(raw_b64) % 4)
        try:
            raw_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
        except Exception as exc:
            return _google_error_response(
                400,
                reason="invalidArgument",
                message=f"Invalid base64url 'raw' field: {exc}",
            )
        return self._complete_gmail_import(body_dict, raw_bytes, query)

    def _handle_resumable_put(
        self,
        session_id: str,
        headers: dict[str, str],
        body: bytes,
    ) -> _HttpResponse:
        with self._lock:
            session = self._resumable_sessions.get(session_id)
            if session is None:
                return _google_error_response(
                    404,
                    reason="notFound",
                    message=f"Unknown resumable upload session: {session_id}",
                )

            content_range = headers.get("content-range")
            complete = True
            end_byte = len(session.buffer) + len(body) - 1
            if content_range:
                match = _CONTENT_RANGE_RE.match(content_range.strip())
                if match is not None:
                    start_b = int(match.group(1))
                    end_b = int(match.group(2))
                    total_raw = match.group(3)
                    if start_b == len(session.buffer):
                        session.buffer.extend(body)
                    else:
                        if start_b + len(body) > len(session.buffer):
                            session.buffer.extend(
                                b"\x00" * (start_b + len(body) - len(session.buffer))
                            )
                        session.buffer[start_b : start_b + len(body)] = body
                    end_byte = end_b
                    complete = False if total_raw == "*" else (end_b + 1) >= int(total_raw)
                else:
                    session.buffer.extend(body)
            else:
                session.buffer.extend(body)
                if session.expected_length is not None:
                    complete = len(session.buffer) >= session.expected_length

            if not complete:
                return _HttpResponse(
                    status=308,
                    headers={"Range": f"bytes=0-{max(0, end_byte)}"},
                    body=b"",
                )

            raw_bytes = bytes(session.buffer)
            del self._resumable_sessions[session_id]

        if session.kind == "gmail_import":
            return self._complete_gmail_import(session.metadata, raw_bytes, session.query)

        with self._lock:
            self.group_archives.setdefault(session.target_id, []).append(raw_bytes)
        return _json_response({"kind": "groupsmigration#groups", "responseCode": "SUCCESS"})

    def _handle_gmail_batch_delete(self, body: bytes) -> _HttpResponse:
        try:
            parsed = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return _google_error_response(400, reason="invalidArgument", message=str(exc))

        if not isinstance(parsed, dict):
            return _google_error_response(
                400, reason="invalidArgument", message="Expected JSON object."
            )
        ids_raw = cast(dict[str, Any], parsed).get("ids")
        if not isinstance(ids_raw, list):
            return _google_error_response(
                400, reason="invalidArgument", message="Missing 'ids' list."
            )
        typed_ids = [str(item) for item in cast(list[object], ids_raw)]
        if len(typed_ids) > 1000:
            return _google_error_response(
                400,
                reason="invalidArgument",
                message=f"batchDelete accepts at most 1000 IDs, got {len(typed_ids)}.",
            )

        with self._lock:
            delete_set = set(typed_ids)
            for mid in delete_set:
                self.messages.pop(mid, None)
            self.message_order = [mid for mid in self.message_order if mid not in delete_set]
        return _HttpResponse(status=204, headers={}, body=b"")

    def _handle_gmail_list_labels(self) -> _HttpResponse:
        with self._lock:
            items = [
                {"id": lbl.id, "name": lbl.name, "type": lbl.type} for lbl in self.labels.values()
            ]
        return _json_response({"labels": items})

    def _handle_gmail_get_label(self, label_id: str) -> _HttpResponse:
        with self._lock:
            lbl = self.labels.get(label_id)
            if lbl is None:
                return _google_error_response(
                    404, reason="notFound", message=f"Label not found: {label_id}"
                )
            return _json_response({"id": lbl.id, "name": lbl.name, "type": lbl.type})

    def _handle_gmail_create_label(self, body: bytes) -> _HttpResponse:
        try:
            parsed = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return _google_error_response(400, reason="invalidArgument", message=str(exc))

        if not isinstance(parsed, dict):
            return _google_error_response(
                400, reason="invalidArgument", message="Expected JSON object."
            )
        name_raw = cast(dict[str, Any], parsed).get("name")
        if not isinstance(name_raw, str) or not name_raw.strip():
            return _google_error_response(
                400, reason="invalidArgument", message="Label name is required."
            )
        name = name_raw.strip()
        with self._lock:
            for existing in self.labels.values():
                if existing.name.lower() == name.lower():
                    return _google_error_response(
                        409,
                        reason="duplicate",
                        message=f"Label name exists or conflicts: {name}",
                    )
            lid = f"Label_{self._next_label_num}"
            self._next_label_num += 1
            lbl = MockLabel(id=lid, name=name, type="user")
            self.labels[lid] = lbl
        return _json_response({"id": lbl.id, "name": lbl.name, "type": lbl.type})

    def _handle_gmail_delete_label(self, label_id: str) -> _HttpResponse:
        with self._lock:
            lbl = self.labels.get(label_id)
            if lbl is None:
                return _google_error_response(
                    404, reason="notFound", message=f"Label not found: {label_id}"
                )
            if lbl.type == "system":
                return _google_error_response(
                    400,
                    reason="invalidArgument",
                    message=f"Cannot delete system label: {label_id}",
                )
            del self.labels[label_id]
            for msg in self.messages.values():
                msg.label_ids = [lid for lid in msg.label_ids if lid != label_id]
        return _HttpResponse(status=204, headers={}, body=b"")

    # ------------------------------------------------------------------
    # Groups Migration, OAuth2, and IAM handlers
    # ------------------------------------------------------------------

    def _handle_groups_archive(
        self,
        group_id: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        body: bytes,
    ) -> _HttpResponse:
        upload_type = _first_param(query, "uploadType", "").lower()
        if upload_type == "resumable":
            expected_len_raw = headers.get("x-upload-content-length")
            expected_len = (
                int(expected_len_raw) if expected_len_raw and expected_len_raw.isdigit() else None
            )
            session_id = uuid.uuid4().hex
            session = _ResumableSession(
                kind="groups_archive",
                target_id=group_id,
                metadata={},
                query=dict(query),
                expected_length=expected_len,
            )
            with self._lock:
                self._resumable_sessions[session_id] = session
            return _HttpResponse(
                status=200,
                headers={
                    "Location": f"{self.base_url}/upload/resumable/{session_id}",
                    "Content-Type": "application/json; charset=utf-8",
                },
                body=b"{}",
            )

        if upload_type == "multipart":
            ct = headers.get("content-type", "")
            _, media_bytes = self._parse_multipart_related(ct, body)
            raw_bytes = media_bytes
        else:
            raw_bytes = body

        with self._lock:
            self.group_archives.setdefault(group_id, []).append(raw_bytes)
        return _json_response({"kind": "groupsmigration#groups", "responseCode": "SUCCESS"})

    def _handle_oauth_token(self, body: bytes) -> _HttpResponse:
        form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"))
        grant_type = _first_param(form, "grant_type", "")

        # Handle Desktop OAuth client_id/client_secret validation probe
        if grant_type == "authorization_code" and _first_param(form, "code", "") == (
            "ThisIsAnInvalidCodeOnlyBeingUsedToTestIfClientAndSecretAreValid"
        ):
            cid = _first_param(form, "client_id", "")
            csec = _first_param(form, "client_secret", "")
            with self._lock:
                allowed = self.valid_oauth_clients
            if allowed is not None and (cid, csec) not in allowed:
                known_ids = {pair[0] for pair in allowed}
                if cid not in known_ids:
                    return _json_response(
                        {
                            "error": "invalid_client",
                            "error_description": "The OAuth client was not found.",
                        },
                        status=401,
                    )
                return _json_response(
                    {"error": "invalid_client", "error_description": "Unauthorized"},
                    status=401,
                )
            return _json_response(
                {"error": "invalid_grant", "error_description": "Malformed auth code."},
                status=400,
            )

        token_email = self.userinfo_email
        token_scope = "https://www.googleapis.com/auth/userinfo.email https://mail.google.com/"

        if grant_type == "urn:ietf:params:oauth:grant-type:jwt-bearer":
            assertion = _first_param(form, "assertion", "")
            parts = assertion.split(".")
            if len(parts) >= 2:
                padded = parts[1] + "=" * (-len(parts[1]) % 4)
                try:
                    claims_raw = json.loads(
                        base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
                    )
                    if isinstance(claims_raw, dict):
                        claims = cast(dict[str, Any], claims_raw)
                        sub = claims.get("sub")
                        if isinstance(sub, str) and sub.strip():
                            token_email = sub.strip()
                        scp = claims.get("scope")
                        if isinstance(scp, str) and scp.strip():
                            token_scope = scp.strip()
                except Exception:
                    pass

            with self._lock:
                allowed_dwd = self.dwd_authorized_scopes
            if allowed_dwd is not None:
                requested = {s for s in token_scope.split() if s}
                if not requested.issubset(allowed_dwd):
                    return _json_response(
                        {
                            "error": "unauthorized_client",
                            "error_description": (
                                "Client is unauthorized to retrieve access tokens using this "
                                "method, or client not authorized for any of the scopes requested."
                            ),
                        },
                        status=400,
                    )

        token_val = f"mock-access-token-{uuid.uuid4().hex[:12]}"
        record: dict[str, Any] = {
            "grant_type": grant_type,
            "access_token": token_val,
            "email": token_email,
            "scope": token_scope,
            "form": {k: v[0] if len(v) == 1 else v for k, v in form.items()},
        }
        with self._lock:
            self.issued_tokens.append(record)
            self._token_metadata[token_val] = {"email": token_email, "scope": token_scope}
        return _json_response(
            {
                "access_token": token_val,
                "token_type": "Bearer",
                "expires_in": 3600,
                "refresh_token": _first_param(form, "refresh_token", "mock-refresh-token"),
                "scope": token_scope,
            }
        )

    def _handle_oauth_tokeninfo(
        self,
        query: dict[str, list[str]],
        body: bytes,
    ) -> _HttpResponse:
        access_token = _first_param(query, "access_token", "")
        if not access_token and body:
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"))
            access_token = _first_param(form, "access_token", "")
        with self._lock:
            meta = self._token_metadata.get(access_token)
        if meta is not None:
            return _json_response(
                {
                    "email": meta["email"],
                    "verified_email": True,
                    "expires_in": "3600",
                    "scope": meta["scope"],
                }
            )
        return _json_response(
            {
                "email": self.userinfo_email,
                "verified_email": True,
                "expires_in": "3600",
                "scope": "https://mail.google.com/",
            }
        )

    def _handle_oauth_revoke(self, query: dict[str, list[str]], body: bytes) -> _HttpResponse:
        token = _first_param(query, "token", "")
        if not token and body:
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"))
            token = _first_param(form, "token", "")
        with self._lock:
            self.revoked_tokens.append(token)
        return _json_response({})

    def _handle_iam_sign_blob(self, sa_email: str, body: bytes) -> _HttpResponse:
        try:
            parsed = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return _google_error_response(400, reason="invalidArgument", message=str(exc))

        payload_b64 = (
            str(cast(dict[str, Any], parsed).get("payload", "")) if isinstance(parsed, dict) else ""
        )
        signed_blob = base64.b64encode(b"mock-iam-blob-signature").decode("ascii")
        with self._lock:
            self.signed_blobs.append(
                {
                    "service_account": sa_email,
                    "payload": payload_b64,
                }
            )
        return _json_response({"keyId": "mock-key-id", "signedBlob": signed_blob})

    def _dispatch_cloud_setup_route(
        self,
        method: str,
        path: str,
        query: dict[str, list[str]],
        body: bytes,
    ) -> _HttpResponse | None:
        # CRM projects create / list / delete
        if path == "/v1/projects":
            if method == "POST":
                data = cast(dict[str, Any], json.loads(body.decode("utf-8")))
                pid = str(data.get("projectId", ""))
                name = str(data.get("name", "GYB Project"))
                with self._lock:
                    self.gcp_projects[pid] = {
                        "projectId": pid,
                        "name": name,
                        "lifecycleState": "ACTIVE",
                    }
                return _json_response({"name": f"operations/pc.{pid}"})
            if method == "GET":
                flt = _first_param(query, "filter", "")
                with self._lock:
                    items = list(self.gcp_projects.values())
                if flt.startswith("id:"):
                    pattern = flt[3:]
                    if pattern.endswith("*"):
                        prefix = pattern[:-1]
                        items = [p for p in items if str(p.get("projectId", "")).startswith(prefix)]
                    else:
                        items = [p for p in items if str(p.get("projectId", "")) == pattern]
                return _json_response({"projects": items})

        proj_del = re.fullmatch(r"/v1/projects/([^/:]+)", path)
        if method == "DELETE" and proj_del is not None:
            pid = urllib.parse.unquote(proj_del.group(1))
            with self._lock:
                self.deleted_projects.append(pid)
                if pid in self.gcp_projects:
                    self.gcp_projects[pid]["lifecycleState"] = "DELETE_REQUESTED"
            return _json_response({})

        op_get = re.fullmatch(r"/v1/(operations/.+)", path)
        if method == "GET" and op_get is not None:
            op_name = op_get.group(1)
            with self._lock:
                if self._project_op_errors:
                    err = self._project_op_errors.pop(0)
                    return _json_response({"name": op_name, "done": True, "error": err})
            return _json_response({"name": op_name, "done": True})

        # CRM organizations search / getIamPolicy / setIamPolicy
        if method == "POST" and path == "/v1/organizations:search":
            with self._lock:
                return _json_response({"organizations": copy.deepcopy(self.organizations)})

        org_get_iam = re.fullmatch(r"/v1/(organizations/[^/:]+):getIamPolicy", path)
        if method == "POST" and org_get_iam is not None:
            org_name = org_get_iam.group(1)
            with self._lock:
                pol = copy.deepcopy(self.org_policies.get(org_name, {"bindings": []}))
            return _json_response(pol)

        org_set_iam = re.fullmatch(r"/v1/(organizations/[^/:]+):setIamPolicy", path)
        if method == "POST" and org_set_iam is not None:
            org_name = org_set_iam.group(1)
            data = cast(dict[str, Any], json.loads(body.decode("utf-8")))
            pol = cast(dict[str, Any], data.get("policy", {}))
            with self._lock:
                self.org_policies[org_name] = pol
            return _json_response(pol)

        # Service Usage v1
        su_enable = re.fullmatch(r"/v1/projects/([^/]+)/services/([^/:]+):enable", path)
        if method == "POST" and su_enable is not None:
            pid = urllib.parse.unquote(su_enable.group(1))
            api_name = urllib.parse.unquote(su_enable.group(2))
            with self._lock:
                self.enabled_services.setdefault(pid, []).append(api_name)
            return _json_response({"done": True})

        su_list = re.fullmatch(r"/v1/projects/([^/]+)/services", path)
        if method == "GET" and su_list is not None:
            pid = urllib.parse.unquote(su_list.group(1))
            with self._lock:
                svcs = [
                    {"name": f"projects/{pid}/services/{s}"}
                    for s in self.enabled_services.get(pid, [])
                ]
            return _json_response({"services": svcs})

        # IAM v1 service accounts (create, get, getIamPolicy, setIamPolicy, keys.create)
        sa_create = re.fullmatch(r"/v1/projects/([^/]+)/serviceAccounts", path)
        if method == "POST" and sa_create is not None:
            pid = urllib.parse.unquote(sa_create.group(1))
            data = cast(dict[str, Any], json.loads(body.decode("utf-8")))
            acct_id = str(data.get("accountId", "gyb-sa"))
            sa_email = f"{acct_id}@{pid}.iam.gserviceaccount.com"
            with self._lock:
                uid = str(self._next_sa_uid)
                self._next_sa_uid += 1
                info = {
                    "name": f"projects/{pid}/serviceAccounts/{sa_email}",
                    "projectId": pid,
                    "uniqueId": uid,
                    "email": sa_email,
                }
                self.service_accounts[sa_email] = info
            return _json_response(info)

        sa_keys = re.fullmatch(r"/v1/projects/([^/]+)/serviceAccounts/([^/]+)/keys", path)
        if method == "POST" and sa_keys is not None:
            sa_email = urllib.parse.unquote(sa_keys.group(2))
            with self._lock:
                self.service_account_keys_created.append(sa_email)
            return _json_response(
                {"name": f"projects/{sa_keys.group(1)}/serviceAccounts/{sa_email}/keys/1"}
            )

        sa_get = re.fullmatch(r"/v1/projects/([^/]+)/serviceAccounts/([^/:]+)", path)
        if method == "GET" and sa_get is not None:
            sa_email = urllib.parse.unquote(sa_get.group(2))
            with self._lock:
                sa_record = self.service_accounts.get(sa_email)
            if sa_record is None:
                return _google_error_response(
                    404, reason="notFound", message=f"Service account not found: {sa_email}"
                )
            return _json_response(sa_record)

        sa_get_iam = re.fullmatch(r"/v1/(projects/[^/]+/serviceAccounts/[^/:]+):getIamPolicy", path)
        if method == "POST" and sa_get_iam is not None:
            res_name = urllib.parse.unquote(sa_get_iam.group(1))
            with self._lock:
                pol = copy.deepcopy(self.sa_iam_policies.get(res_name, {"bindings": []}))
            return _json_response(pol)

        sa_set_iam = re.fullmatch(r"/v1/(projects/[^/]+/serviceAccounts/[^/:]+):setIamPolicy", path)
        if method == "POST" and sa_set_iam is not None:
            res_name = urllib.parse.unquote(sa_set_iam.group(1))
            data = cast(dict[str, Any], json.loads(body.decode("utf-8")))
            pol = cast(dict[str, Any], data.get("policy", {}))
            with self._lock:
                self.sa_iam_policies[res_name] = pol
            return _json_response(pol)

        # IAP v1 OAuth consent brand
        iap_brand = re.fullmatch(r"/v1/projects/([^/]+)/brands", path)
        if method == "POST" and iap_brand is not None:
            pid = urllib.parse.unquote(iap_brand.group(1))
            data = cast(dict[str, Any], json.loads(body.decode("utf-8")))
            brand = {"name": f"projects/{pid}/brands/12345", **data}
            with self._lock:
                self.oauth_brands[pid] = brand
            return _json_response(brand)

        # Cloud Quotas v1 Gmail API quotaInfos
        cq_match = re.fullmatch(
            r"/v1/projects/([^/]+)/locations/global/services/gmail\.googleapis\.com/quotaInfos",
            path,
        )
        if method == "GET" and cq_match is not None:
            return _json_response(
                {
                    "quotaInfos": [
                        {
                            "quotaId": "defaultPerMinutePerProject",
                            "dimensionsInfos": [{"details": {"value": "1200000"}}],
                        },
                        {
                            "quotaId": "defaultPerMinutePerUser",
                            "dimensionsInfos": [{"details": {"value": "15000"}}],
                        },
                        {
                            "quotaId": "totalQueryCostPerMinutePerProject",
                            "dimensionsInfos": [{"details": {"value": "1200000"}}],
                        },
                        {
                            "quotaId": "totalQueryCostPerMinutePerUser",
                            "dimensionsInfos": [{"details": {"value": "6000"}}],
                        },
                    ]
                }
            )

        return None

    def _handle_iam_sign_jwt(self, sa_email: str, body: bytes) -> _HttpResponse:
        try:
            parsed = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return _google_error_response(400, reason="invalidArgument", message=str(exc))

        payload_str = (
            str(cast(dict[str, Any], parsed).get("payload", "{}"))
            if isinstance(parsed, dict)
            else "{}"
        )
        header_b64 = (
            base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode("utf-8"))
            .rstrip(b"=")
            .decode("ascii")
        )
        payload_b64 = (
            base64.urlsafe_b64encode(payload_str.encode("utf-8")).rstrip(b"=").decode("ascii")
        )
        sig_b64 = base64.urlsafe_b64encode(b"mock-iam-signature").rstrip(b"=").decode("ascii")
        signed_jwt = f"{header_b64}.{payload_b64}.{sig_b64}"

        with self._lock:
            self.signed_jwts.append(
                {
                    "service_account": sa_email,
                    "payload": payload_str,
                    "signedJwt": signed_jwt,
                }
            )
        return _json_response({"keyId": "mock-key-id", "signedJwt": signed_jwt})

    @staticmethod
    def _status_phrase(status: int) -> str:
        try:
            return HTTPStatus(status).phrase
        except ValueError:
            return "Unknown"


__all__ = [
    "MockGoogleServer",
    "MockLabel",
    "MockMessage",
    "MockRequestRecord",
]
