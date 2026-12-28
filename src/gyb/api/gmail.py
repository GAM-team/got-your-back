"""Typed Gmail API v1 client wrapper with AIMD pacing, batching, and safe MIME import."""

from __future__ import annotations

import base64
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from typing import Any, cast

import google_auth_httplib2
import googleapiclient.http

from gyb.api.batch import DEFAULT_MAX_BATCH_BYTES, BatchExecutor, BatchItem, BatchResult
from gyb.api.rate_limit import AdaptiveRateLimiter, execute_with_retry
from gyb.api.transport import GybHttp, build_google_service, create_http
from gyb.config.constants import LabelType
from gyb.config.settings import load_extra_api_args
from gyb.exceptions import ApiError

GMAIL_API_NAME = "gmail"
GMAIL_API_VERSION = "v1"

GMAIL_JSON_IMPORT_THRESHOLD_BYTES = 1024 * 1024  # 1 MiB
GMAIL_RESUMABLE_CHUNK_BYTES = 4 * 1024 * 1024  # 4 MiB
GMAIL_MAX_MESSAGE_BYTES = 50 * 1024 * 1024  # 50 MiB
GMAIL_BATCH_DELETE_MAX_IDS = 1000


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


class GmailClient:
    """Typed wrapper around the Gmail v1 API with AIMD rate limiting and batch retry."""

    def __init__(
        self,
        service: Any,
        *,
        limiter: AdaptiveRateLimiter,
        extra_args: Mapping[str, str | bool] | None = None,
        user_id: str = "me",
        max_retries: int = 10,
    ) -> None:
        self._service = service
        self._limiter = limiter
        self._extra_args: dict[str, str | bool] = dict(extra_args) if extra_args else {}
        self._user_id = user_id
        self._max_retries = max_retries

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
    ) -> GmailClient:
        """Build a ``GmailClient`` from Google credentials and optional config/HTTP settings."""
        base_http = http if http is not None else create_http()
        authorized_http = google_auth_httplib2.AuthorizedHttp(credentials, http=base_http)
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
        return cls(
            service,
            limiter=limiter if limiter is not None else AdaptiveRateLimiter(),
            extra_args=extra_args,
            user_id=user_id,
            max_retries=max_retries,
        )

    @property
    def service(self) -> Any:
        return self._service

    @property
    def limiter(self) -> AdaptiveRateLimiter:
        return self._limiter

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
                return cast(dict[str, Any], self._service.users().messages().list(**p).execute())

            response = execute_with_retry(
                _do_list,
                limiter=self._limiter,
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

    def get_messages_raw_batch(
        self,
        ids: Sequence[str],
        *,
        batch_size: int = 10,
        max_batch_bytes: int = DEFAULT_MAX_BATCH_BYTES,
        estimated_sizes: Mapping[str, int] | None = None,
        on_success: Callable[[BatchItem[Any, str], dict[str, Any]], None] | None = None,
        on_permanent_error: Callable[[BatchItem[Any, str], ApiError], None] | None = None,
    ) -> BatchResult[Any, str]:
        """Fetch raw RFC 822 Gmail messages in memory- and count-bounded batches."""
        items: list[BatchItem[Any, str]] = []
        for msg_id in ids:
            params = self._params(
                userId=self._user_id,
                id=msg_id,
                format="raw",
                fields="id,threadId,labelIds,internalDate,raw",
            )

            def _make_get(p: dict[str, Any] = params) -> Any:
                return self._service.users().messages().get(**p)

            est = estimated_sizes.get(msg_id, 0) if estimated_sizes is not None else 0
            items.append(
                BatchItem(
                    request_id=msg_id,
                    request=_make_get,
                    metadata=msg_id,
                    estimated_bytes=est,
                )
            )

        executor = BatchExecutor(
            new_batch=self._service.new_batch_http_request,
            limiter=self._limiter,
            max_items=batch_size,
            max_batch_bytes=max_batch_bytes,
            max_retries=self._max_retries,
        )
        return executor.execute(
            items,
            on_success=on_success,
            on_permanent_error=on_permanent_error,
        )

    def get_messages_minimal_batch(
        self,
        ids: Sequence[str],
        *,
        fields: str = "id,labelIds,sizeEstimate",
        batch_size: int = 50,
        max_batch_bytes: int = DEFAULT_MAX_BATCH_BYTES,
        on_success: Callable[[BatchItem[Any, str], dict[str, Any]], None] | None = None,
        on_permanent_error: Callable[[BatchItem[Any, str], ApiError], None] | None = None,
    ) -> BatchResult[Any, str]:
        """Fetch minimal Gmail metadata (labels and/or sizeEstimate) in bounded batches."""
        items: list[BatchItem[Any, str]] = []
        for msg_id in ids:
            params = self._params(
                userId=self._user_id,
                id=msg_id,
                format="minimal",
                fields=fields,
            )

            def _make_min_get(p: dict[str, Any] = params) -> Any:
                return self._service.users().messages().get(**p)

            items.append(
                BatchItem(
                    request_id=msg_id,
                    request=_make_min_get,
                    metadata=msg_id,
                    estimated_bytes=1024,
                )
            )

        executor = BatchExecutor(
            new_batch=self._service.new_batch_http_request,
            limiter=self._limiter,
            max_items=batch_size,
            max_batch_bytes=max_batch_bytes,
            max_retries=self._max_retries,
        )
        return executor.execute(
            items,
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
                return cast(
                    dict[str, Any],
                    self._service.users().messages().import_(**p).execute(),
                )

            return execute_with_retry(
                _do_json_import,
                limiter=self._limiter,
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
            req = self._service.users().messages().import_(**params)
            return cast(dict[str, Any], req.execute())

        return execute_with_retry(
            _upload,
            limiter=self._limiter,
            max_retries=self._max_retries,
            soft_errors=soft_errors,
        )

    def import_messages_batch(
        self,
        specs: Sequence[GmailImportSpec],
        *,
        batch_size: int = 10,
        max_batch_bytes: int = DEFAULT_MAX_BATCH_BYTES,
        on_success: Callable[[BatchItem[Any, GmailImportSpec], dict[str, Any]], None] | None = None,
        on_permanent_error: (
            Callable[[BatchItem[Any, GmailImportSpec], ApiError], None] | None
        ) = None,
    ) -> BatchResult[Any, GmailImportSpec]:
        """Batch-import ``< 1 MiB`` messages when ``batch_size > 1``; upload larger ones singly."""
        small_items: list[BatchItem[Any, GmailImportSpec]] = []
        single_specs: list[GmailImportSpec] = []

        for spec in specs:
            if batch_size <= 1 or len(spec.raw_bytes) >= GMAIL_JSON_IMPORT_THRESHOLD_BYTES:
                single_specs.append(spec)
                continue

            raw_b64 = base64.urlsafe_b64encode(spec.raw_bytes).decode("ascii")
            body = self._build_import_body(
                spec.label_ids,
                raw_b64=raw_b64,
                preserve_thread_id=spec.preserve_thread_id,
            )
            params = self._params(
                userId=self._user_id,
                body=body,
                neverMarkSpam=True,
                deleted=True if spec.deleted else None,
                fields="id",
            )

            def _make_import(p: dict[str, Any] = params) -> Any:
                return self._service.users().messages().import_(**p)

            small_items.append(
                BatchItem(
                    request_id=spec.item_id,
                    request=_make_import,
                    metadata=spec,
                    estimated_bytes=len(raw_b64),
                )
            )

        result: BatchResult[Any, GmailImportSpec] = BatchResult()
        if small_items:
            executor = BatchExecutor(
                new_batch=self._service.new_batch_http_request,
                limiter=self._limiter,
                max_items=batch_size,
                max_batch_bytes=max_batch_bytes,
                max_retries=self._max_retries,
            )
            result = executor.execute(
                small_items,
                on_success=on_success,
                on_permanent_error=on_permanent_error,
            )

        for spec in single_specs:
            synthetic_item: BatchItem[Any, GmailImportSpec] = BatchItem(
                request_id=spec.item_id,
                request=None,
                metadata=spec,
                estimated_bytes=len(spec.raw_bytes),
            )
            try:
                response = self.import_message_single(
                    spec.raw_bytes,
                    spec.label_ids,
                    deleted=spec.deleted,
                    preserve_thread_id=spec.preserve_thread_id,
                    soft_errors=False,
                )
            except ApiError as exc:
                result.failed.append((synthetic_item, exc))
                if on_permanent_error is not None:
                    on_permanent_error(synthetic_item, exc)
                continue

            resp_dict = response if isinstance(response, dict) else {}
            result.succeeded.append((synthetic_item, resp_dict))
            if on_success is not None:
                on_success(synthetic_item, resp_dict)

        return result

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
            return self._service.users().messages().batchDelete(**params).execute()

        execute_with_retry(
            _do_delete,
            limiter=self._limiter,
            max_retries=self._max_retries,
        )

    def list_labels(self) -> list[GmailLabel]:
        """Return all system and user labels in the mailbox."""
        params = self._params(userId=self._user_id, fields="labels(id,name,type)")

        def _do_list_labels() -> dict[str, Any]:
            return cast(dict[str, Any], self._service.users().labels().list(**params).execute())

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
            return cast(dict[str, Any], self._service.users().labels().create(**params).execute())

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
            return self._service.users().labels().delete(**params).execute()

        execute_with_retry(
            _do_delete_label,
            limiter=self._limiter,
            max_retries=self._max_retries,
        )


__all__ = [
    "GMAIL_API_NAME",
    "GMAIL_API_VERSION",
    "GMAIL_BATCH_DELETE_MAX_IDS",
    "GMAIL_JSON_IMPORT_THRESHOLD_BYTES",
    "GMAIL_MAX_MESSAGE_BYTES",
    "GMAIL_RESUMABLE_CHUNK_BYTES",
    "GmailClient",
    "GmailImportSpec",
    "GmailLabel",
]
