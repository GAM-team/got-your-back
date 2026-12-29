"""Typed Gmail API v1 client wrapper with AIMD pacing, HTTP/2 multistreaming, and MIME import."""

from __future__ import annotations

import base64
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from typing import Any, cast

import googleapiclient.http

from gyb.api.concurrency import (
    DEFAULT_MAX_INFLIGHT_BYTES,
    StreamItem,
    StreamResult,
    execute_streams,
)
from gyb.api.rate_limit import AdaptiveRateLimiter, execute_with_retry
from gyb.api.transport import (
    GybHttp,
    ThreadSafeAuthorizedHttp,
    build_google_service,
    create_http,
    is_http2_enabled,
)
from gyb.config.constants import LabelType
from gyb.config.settings import load_extra_api_args
from gyb.exceptions import ApiError

GMAIL_API_NAME = "gmail"
GMAIL_API_VERSION = "v1"

GMAIL_JSON_IMPORT_THRESHOLD_BYTES = 1024 * 1024  # 1 MiB
GMAIL_RESUMABLE_CHUNK_BYTES = 4 * 1024 * 1024  # 4 MiB
GMAIL_MAX_MESSAGE_BYTES = 50 * 1024 * 1024  # 50 MiB
GMAIL_BATCH_DELETE_MAX_IDS = 1000

# Gmail v1 per-method AIMD weights normalized to messages.get = 1.0 (5 quota units)
GMAIL_GET_WEIGHT = 1.0
GMAIL_IMPORT_WEIGHT = 5.0  # 25 quota units -> caps at 8 imports/s (200 units/s)
GMAIL_BATCH_DELETE_WEIGHT = 10.0  # 50 quota units -> caps at 4 batchDeletes/s
GMAIL_DEFAULT_INITIAL_RATE = 30.0
GMAIL_DEFAULT_MAX_RATE = 40.0


def is_invalid_thread_error(err: ApiError) -> bool:
    """Return True when Gmail rejects a ``threadId`` on ``messages.import``."""
    if err.status_code != 400:
        return False
    lowered = str(err).lower()
    return "thread" in lowered and (
        "invalid" in lowered or "not found" in lowered or "not allowed" in lowered
    )


@dataclass(slots=True, frozen=True)
class GmailLabel:
    """Typed Gmail label metadata."""

    id: str
    name: str
    label_type: LabelType


@dataclass(slots=True, frozen=True)
class GmailImportSpec:
    """Descriptor for a single Gmail ``messages.import`` operation."""

    item_id: str
    raw_bytes: bytes
    label_ids: tuple[str, ...]
    deleted: bool = False
    preserve_thread_id: str | None = None
    source_desc: str | None = None


class GmailClient:
    """Typed wrapper around the Gmail v1 API with AIMD rate limiting and HTTP/2 multistreaming."""

    def __init__(
        self,
        service: Any,
        *,
        limiter: AdaptiveRateLimiter,
        extra_args: Mapping[str, str | bool] | None = None,
        user_id: str = "me",
        max_retries: int = 10,
        enable_http2: bool = True,
    ) -> None:
        self._service = service
        self._limiter = limiter
        self._extra_args: dict[str, str | bool] = dict(extra_args) if extra_args else {}
        self._user_id = user_id
        self._max_retries = max_retries
        self._enable_http2 = enable_http2
        self._req_build_lock = threading.Lock()

    @classmethod
    def from_credentials(
        cls,
        credentials: Any,
        *,
        http: GybHttp | None = None,
        limiter: AdaptiveRateLimiter | None = None,
        config_dir: Path | None = None,
        debug: bool = False,
        user_id: str = "me",
        max_retries: int = 10,
        enable_http2: bool | None = None,
    ) -> GmailClient:
        """Build a ``GmailClient`` from Google credentials and optional config/HTTP settings."""
        base_http = http if http is not None else create_http()
        effective_h2 = (
            (bool(enable_http2) and is_http2_enabled(base_http))
            if enable_http2 is not None
            else is_http2_enabled(base_http)
        )
        authorized_http = ThreadSafeAuthorizedHttp(credentials, http=base_http)
        service = build_google_service(
            GMAIL_API_NAME,
            GMAIL_API_VERSION,
            http=authorized_http,
            config_dir=config_dir,
        )
        extra_args = (
            load_extra_api_args(config_dir, debug=debug)
            if config_dir is not None
            else {"prettyPrint": debug}
        )
        default_limiter = (
            limiter
            if limiter is not None
            else AdaptiveRateLimiter(
                initial_rate=GMAIL_DEFAULT_INITIAL_RATE,
                max_rate=GMAIL_DEFAULT_MAX_RATE,
            )
        )
        return cls(
            service,
            limiter=default_limiter,
            extra_args=extra_args,
            user_id=user_id,
            max_retries=max_retries,
            enable_http2=effective_h2,
        )

    @property
    def service(self) -> Any:
        return self._service

    @property
    def limiter(self) -> AdaptiveRateLimiter:
        return self._limiter

    @property
    def enable_http2(self) -> bool:
        return self._enable_http2

    def _params(self, **kwargs: Any) -> dict[str, Any]:
        params: dict[str, Any] = dict(self._extra_args)
        for key, value in kwargs.items():
            if value is not None:
                params[key] = value
        return params

    def list_message_ids(
        self,
        query: str = "",
        *,
        include_spam_trash: bool = False,
        max_results: int = 500,
        on_page: Callable[[int], None] | None = None,
    ) -> list[str]:
        """Paginate ``users.messages.list`` and return all matching Gmail message IDs."""
        collected: list[str] = []
        page_token: str | None = None
        messages_res = self._service.users().messages()

        while True:
            req_params = self._params(
                userId=self._user_id,
                q=query if query else None,
                includeSpamTrash=include_spam_trash,
                maxResults=max_results,
                pageToken=page_token,
                fields="nextPageToken,messages(id)",
            )

            def _do_list(p: dict[str, Any] = req_params) -> dict[str, Any]:
                with self._req_build_lock:
                    req = messages_res.list(**p)
                return cast(dict[str, Any], req.execute())

            response = execute_with_retry(
                _do_list,
                limiter=self._limiter,
                weight=GMAIL_GET_WEIGHT,
                max_retries=self._max_retries,
            )
            messages = response.get("messages")
            if isinstance(messages, list):
                for entry in cast(list[object], messages):
                    if isinstance(entry, dict):
                        msg_id = cast(dict[str, Any], entry).get("id")
                        if isinstance(msg_id, str) and msg_id:
                            collected.append(msg_id)
            if on_page is not None:
                on_page(len(collected))

            next_token = response.get("nextPageToken")
            if not isinstance(next_token, str) or not next_token:
                break
            page_token = next_token

        return collected

    def get_messages_raw(
        self,
        ids: Sequence[str],
        *,
        max_streams: int = 10,
        max_inflight_bytes: int = DEFAULT_MAX_INFLIGHT_BYTES,
        estimated_sizes: Mapping[str, int] | None = None,
        collect_results: bool = True,
        on_success: Callable[[StreamItem[str, str], dict[str, Any]], None] | None = None,
        on_permanent_error: Callable[[StreamItem[str, str], ApiError], None] | None = None,
    ) -> StreamResult[str, dict[str, Any]]:
        """Fetch raw RFC 822 Gmail messages concurrently over HTTP/2 streams."""
        if not ids:
            return StreamResult()

        messages_res = self._service.users().messages()
        items = [
            StreamItem(
                item_id=msg_id,
                payload=msg_id,
                metadata=msg_id,
                estimated_bytes=(estimated_sizes.get(msg_id, 0) if estimated_sizes else 0),
            )
            for msg_id in ids
        ]

        def _fetch_one(item: StreamItem[str, str]) -> dict[str, Any]:
            params = self._params(
                userId=self._user_id,
                id=item.payload,
                format="raw",
                fields="id,threadId,labelIds,internalDate,raw",
            )

            def _do_get() -> dict[str, Any]:
                with self._req_build_lock:
                    req = messages_res.get(**params)
                raw_resp = req.execute()
                return dict(cast(dict[str, Any], raw_resp)) if isinstance(raw_resp, dict) else {}

            return execute_with_retry(
                _do_get,
                limiter=self._limiter,
                weight=GMAIL_GET_WEIGHT,
                max_retries=self._max_retries,
            )

        return execute_streams(
            items,
            _fetch_one,
            max_streams=max_streams,
            enable_http2=self._enable_http2,
            max_inflight_bytes=max_inflight_bytes,
            collect_results=collect_results,
            on_success=on_success,
            on_permanent_error=on_permanent_error,
        )

    def get_messages_minimal(
        self,
        ids: Sequence[str],
        *,
        fields: str = "id,labelIds,sizeEstimate",
        max_streams: int = 25,
        collect_results: bool = True,
        on_success: Callable[[StreamItem[str, str], dict[str, Any]], None] | None = None,
        on_permanent_error: Callable[[StreamItem[str, str], ApiError], None] | None = None,
    ) -> StreamResult[str, dict[str, Any]]:
        """Fetch minimal Gmail metadata (labels and/or sizeEstimate) over HTTP/2 streams."""
        if not ids:
            return StreamResult()

        messages_res = self._service.users().messages()
        items = [
            StreamItem(
                item_id=msg_id,
                payload=msg_id,
                metadata=msg_id,
                estimated_bytes=1024,
            )
            for msg_id in ids
        ]

        def _fetch_min(item: StreamItem[str, str]) -> dict[str, Any]:
            params = self._params(
                userId=self._user_id,
                id=item.payload,
                format="minimal",
                fields=fields,
            )

            def _do_min_get() -> dict[str, Any]:
                with self._req_build_lock:
                    req = messages_res.get(**params)
                raw_resp = req.execute()
                return dict(cast(dict[str, Any], raw_resp)) if isinstance(raw_resp, dict) else {}

            return execute_with_retry(
                _do_min_get,
                limiter=self._limiter,
                weight=GMAIL_GET_WEIGHT,
                max_retries=self._max_retries,
            )

        return execute_streams(
            items,
            _fetch_min,
            max_streams=max_streams,
            enable_http2=self._enable_http2,
            collect_results=collect_results,
            on_success=on_success,
            on_permanent_error=on_permanent_error,
        )

    def _build_import_body(
        self,
        label_ids: Sequence[str],
        *,
        raw_b64: str | None = None,
        preserve_thread_id: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"labelIds": list(label_ids)}
        if raw_b64 is not None:
            body["raw"] = raw_b64
        if preserve_thread_id is not None:
            body["threadId"] = preserve_thread_id
        return body

    def import_message_single(
        self,
        raw_bytes: bytes,
        label_ids: Sequence[str],
        *,
        deleted: bool = False,
        preserve_thread_id: str | None = None,
        soft_errors: bool = False,
    ) -> dict[str, Any] | None:
        """Import a single RFC 822 message into Gmail.

        Uses base64url JSON ``body["raw"]`` for payloads ``< 1 MiB`` (avoiding
        ``googleapiclient``'s 8-bit MIME ``BytesGenerator`` mangling bug) and
        chunked resumable ``MediaIoBaseUpload`` for payloads ``>= 1 MiB``.
        """
        deleted_param: bool | None = True if deleted else None

        if len(raw_bytes) < GMAIL_JSON_IMPORT_THRESHOLD_BYTES:
            raw_b64 = base64.urlsafe_b64encode(raw_bytes).decode("ascii")
            body = self._build_import_body(
                label_ids,
                raw_b64=raw_b64,
                preserve_thread_id=preserve_thread_id,
            )
            params = self._params(
                userId=self._user_id,
                body=body,
                neverMarkSpam=True,
                deleted=deleted_param,
                fields="id",
            )

            def _do_json_import(p: dict[str, Any] = params) -> dict[str, Any]:
                with self._req_build_lock:
                    req = self._service.users().messages().import_(**p)
                return cast(dict[str, Any], req.execute())

            return execute_with_retry(
                _do_json_import,
                limiter=self._limiter,
                weight=GMAIL_IMPORT_WEIGHT,
                max_retries=self._max_retries,
                soft_errors=soft_errors,
            )

        self._limiter.acquire_upload_gate(len(raw_bytes), max_bytes=GMAIL_MAX_MESSAGE_BYTES)
        body = self._build_import_body(label_ids, preserve_thread_id=preserve_thread_id)

        def _upload() -> dict[str, Any]:
            media = googleapiclient.http.MediaIoBaseUpload(
                BytesIO(raw_bytes),
                mimetype="message/rfc822",
                chunksize=GMAIL_RESUMABLE_CHUNK_BYTES,
                resumable=True,
            )
            params = self._params(
                userId=self._user_id,
                body=body,
                media_body=media,
                neverMarkSpam=True,
                deleted=deleted_param,
                fields="id",
            )
            with self._req_build_lock:
                req = self._service.users().messages().import_(**params)
            return cast(dict[str, Any], req.execute())

        return execute_with_retry(
            _upload,
            limiter=self._limiter,
            weight=max(0.0, GMAIL_IMPORT_WEIGHT - max(1.0, len(raw_bytes) / (1024 * 1024))),
            max_retries=self._max_retries,
            soft_errors=soft_errors,
        )

    def import_messages(
        self,
        specs: Sequence[GmailImportSpec],
        *,
        max_streams: int = 10,
        max_inflight_bytes: int = DEFAULT_MAX_INFLIGHT_BYTES,
        collect_results: bool = True,
        on_success: (
            Callable[[StreamItem[GmailImportSpec, GmailImportSpec], dict[str, Any]], None] | None
        ) = None,
        on_permanent_error: (
            Callable[[StreamItem[GmailImportSpec, GmailImportSpec], ApiError], None] | None
        ) = None,
    ) -> StreamResult[GmailImportSpec, dict[str, Any]]:
        """Import ``specs`` concurrently over HTTP/2 streams (both ``< 1 MiB`` and ``>= 1 MiB``).

        Automatically falls back once without ``preserve_thread_id`` when a target
        mailbox rejects an unknown cross-account ``threadId``.
        """
        if not specs:
            return StreamResult()

        items = [
            StreamItem(
                item_id=spec.item_id,
                payload=spec,
                metadata=spec,
                estimated_bytes=len(spec.raw_bytes),
            )
            for spec in specs
        ]

        def _import_one(
            item: StreamItem[GmailImportSpec, GmailImportSpec],
        ) -> dict[str, Any]:
            spec = item.payload
            try:
                resp = self.import_message_single(
                    spec.raw_bytes,
                    spec.label_ids,
                    deleted=spec.deleted,
                    preserve_thread_id=spec.preserve_thread_id,
                    soft_errors=False,
                )
            except ApiError as exc:
                if spec.preserve_thread_id is not None and is_invalid_thread_error(exc):
                    resp = self.import_message_single(
                        spec.raw_bytes,
                        spec.label_ids,
                        deleted=spec.deleted,
                        preserve_thread_id=None,
                        soft_errors=False,
                    )
                else:
                    raise
            return resp if isinstance(resp, dict) else {}

        return execute_streams(
            items,
            _import_one,
            max_streams=max_streams,
            enable_http2=self._enable_http2,
            max_inflight_bytes=max_inflight_bytes,
            collect_results=collect_results,
            on_success=on_success,
            on_permanent_error=on_permanent_error,
        )

    def batch_delete_messages(self, ids: Sequence[str]) -> None:
        """Permanently delete up to 1,000 Gmail messages via ``users.messages.batchDelete``."""
        if len(ids) > GMAIL_BATCH_DELETE_MAX_IDS:
            raise ValueError(
                f"batchDelete supports at most {GMAIL_BATCH_DELETE_MAX_IDS} IDs per call, "
                f"got {len(ids)}"
            )
        if not ids:
            return

        params = self._params(userId=self._user_id, body={"ids": list(ids)})

        def _do_delete() -> Any:
            with self._req_build_lock:
                req = self._service.users().messages().batchDelete(**params)
            return req.execute()

        execute_with_retry(
            _do_delete,
            limiter=self._limiter,
            weight=GMAIL_BATCH_DELETE_WEIGHT,
            max_retries=self._max_retries,
        )

    def list_labels(self) -> list[GmailLabel]:
        """Return all system and user labels in the mailbox."""
        params = self._params(userId=self._user_id, fields="labels(id,name,type)")

        def _do_list_labels() -> dict[str, Any]:
            with self._req_build_lock:
                req = self._service.users().labels().list(**params)
            return cast(dict[str, Any], req.execute())

        response = execute_with_retry(
            _do_list_labels,
            limiter=self._limiter,
            max_retries=self._max_retries,
        )
        labels: list[GmailLabel] = []
        raw_labels = response.get("labels")
        if isinstance(raw_labels, list):
            for raw in cast(list[object], raw_labels):
                if not isinstance(raw, dict):
                    continue
                entry = cast(dict[str, Any], raw)
                label_id = str(entry.get("id", ""))
                label_name = str(entry.get("name", label_id))
                raw_type = str(entry.get("type", "user")).lower()
                label_type = LabelType.SYSTEM if raw_type == "system" else LabelType.USER
                if label_id:
                    labels.append(GmailLabel(id=label_id, name=label_name, label_type=label_type))
        return labels

    def create_label(self, name: str) -> GmailLabel:
        """Create a visible Gmail user label and return its metadata."""
        body = {
            "name": name,
            "labelListVisibility": "labelShow",
            "messageListVisibility": "show",
        }
        params = self._params(userId=self._user_id, body=body, fields="id,name,type")

        def _do_create() -> dict[str, Any]:
            with self._req_build_lock:
                req = self._service.users().labels().create(**params)
            return cast(dict[str, Any], req.execute())

        response = execute_with_retry(
            _do_create,
            limiter=self._limiter,
            max_retries=self._max_retries,
            throw_reasons=("aborted",),
        )
        label_id = str(response.get("id", ""))
        label_name = str(response.get("name", name))
        raw_type = str(response.get("type", "user")).lower()
        label_type = LabelType.SYSTEM if raw_type == "system" else LabelType.USER
        return GmailLabel(id=label_id, name=label_name, label_type=label_type)

    def delete_label(self, label_id: str) -> None:
        """Delete a Gmail user label by its label ID."""
        params = self._params(userId=self._user_id, id=label_id)

        def _do_delete_label() -> Any:
            with self._req_build_lock:
                req = self._service.users().labels().delete(**params)
            return req.execute()

        execute_with_retry(
            _do_delete_label,
            limiter=self._limiter,
            max_retries=self._max_retries,
        )


__all__ = [
    "GMAIL_API_NAME",
    "GMAIL_API_VERSION",
    "GMAIL_BATCH_DELETE_MAX_IDS",
    "GMAIL_BATCH_DELETE_WEIGHT",
    "GMAIL_DEFAULT_INITIAL_RATE",
    "GMAIL_DEFAULT_MAX_RATE",
    "GMAIL_GET_WEIGHT",
    "GMAIL_IMPORT_WEIGHT",
    "GMAIL_JSON_IMPORT_THRESHOLD_BYTES",
    "GMAIL_MAX_MESSAGE_BYTES",
    "GMAIL_RESUMABLE_CHUNK_BYTES",
    "GmailClient",
    "GmailImportSpec",
    "GmailLabel",
    "is_invalid_thread_error",
]
