"""Unit tests for typed Google API wrappers (Gmail, GroupsMigration, Drive, CloudSetup)."""

from __future__ import annotations

import base64
from typing import Any, cast
from unittest.mock import MagicMock

import googleapiclient.http
import pytest

from gyb.api.cloud_setup import (
    SERVICE_ACCOUNT_TOKEN_CREATOR_ROLE,
    CloudSetupClient,
)
from gyb.api.drive import DriveQuotaClient
from gyb.api.gmail import (
    GMAIL_JSON_IMPORT_THRESHOLD_BYTES,
    GMAIL_MAX_MESSAGE_BYTES,
    GMAIL_RESUMABLE_CHUNK_BYTES,
    GmailClient,
    GmailImportSpec,
)
from gyb.api.groups import (
    GROUPS_DEFAULT_MAX_BYTES,
    GroupsMigrationClient,
    parse_discovery_size,
)
from gyb.api.rate_limit import AdaptiveRateLimiter
from gyb.config.constants import LabelType
from gyb.exceptions import ApiError, PayloadTooLargeError


def _make_limiter() -> AdaptiveRateLimiter:
    now = [0.0]

    def clock() -> float:
        return now[0]

    def sleep(s: float) -> None:
        now[0] += s

    return AdaptiveRateLimiter(clock=clock, sleeper=sleep)


def test_gmail_list_message_ids_paginates_and_invokes_on_page() -> None:
    pages = [
        {"messages": [{"id": "m1"}, {"id": "m2"}], "nextPageToken": "tok2"},
        {"messages": [{"id": "m3"}]},
    ]
    recorded_kwargs: list[dict[str, Any]] = []

    def fake_list(**kwargs: Any) -> Any:
        recorded_kwargs.append(kwargs)
        resp = pages.pop(0)
        req = MagicMock()
        req.execute.return_value = resp
        return req

    svc = MagicMock()
    svc.users.return_value.messages.return_value.list.side_effect = fake_list

    client = GmailClient(svc, limiter=_make_limiter(), extra_args={"prettyPrint": False})
    counts: list[int] = []
    ids = client.list_message_ids(
        "-is:chat",
        include_spam_trash=True,
        on_page=counts.append,
    )

    assert ids == ["m1", "m2", "m3"]
    assert counts == [2, 3]
    assert recorded_kwargs[0]["q"] == "-is:chat"
    assert recorded_kwargs[0]["includeSpamTrash"] is True
    assert recorded_kwargs[0]["prettyPrint"] is False
    assert recorded_kwargs[1]["pageToken"] == "tok2"


def test_gmail_import_message_single_json_vs_resumable_and_deleted_flag() -> None:
    import_calls: list[dict[str, Any]] = []

    def fake_import(**kwargs: Any) -> Any:
        import_calls.append(kwargs)
        req = MagicMock()
        req.execute.return_value = {"id": "restored-1"}
        return req

    svc = MagicMock()
    svc.users.return_value.messages.return_value.import_.side_effect = fake_import
    client = GmailClient(svc, limiter=_make_limiter())

    # 1. Small (< 1 MiB) message with 8-bit non-UTF8 bytes -> JSON base64url, deleted omitted
    raw_8bit = b"From: a@example.com\r\nSubject: Hi\r\n\r\n\xff\xfe\xfd8-bit-body"
    resp = client.import_message_single(
        raw_8bit,
        ["INBOX", "Label_1"],
        deleted=False,
        preserve_thread_id="thr-9",
    )
    assert resp == {"id": "restored-1"}
    call0 = import_calls[0]
    assert "media_body" not in call0
    assert "deleted" not in call0  # CRITICAL: only pass deleted=True when deleted is True!
    assert call0["neverMarkSpam"] is True
    assert call0["body"]["labelIds"] == ["INBOX", "Label_1"]
    assert call0["body"]["threadId"] == "thr-9"
    assert base64.urlsafe_b64decode(call0["body"]["raw"].encode("ascii")) == raw_8bit

    # 2. Small message with deleted=True -> deleted=True passed
    client.import_message_single(b"From: b@example.com\r\n\r\nbody", ["TRASH"], deleted=True)
    assert import_calls[1]["deleted"] is True

    # 3. Large (>= 1 MiB) message -> resumable MediaIoBaseUpload (4 MiB chunks)
    large_raw = b"X" * GMAIL_JSON_IMPORT_THRESHOLD_BYTES
    client.import_message_single(large_raw, ["INBOX"], deleted=False)
    call2 = import_calls[2]
    assert "raw" not in call2["body"]
    assert "deleted" not in call2
    media = call2["media_body"]
    assert isinstance(media, googleapiclient.http.MediaIoBaseUpload)
    assert media.mimetype() == "message/rfc822"
    assert media.resumable() is True
    assert media.chunksize() == GMAIL_RESUMABLE_CHUNK_BYTES

    # 4. Oversized (> 50 MiB) raises PayloadTooLargeError before calling API
    too_big = b"Y" * (GMAIL_MAX_MESSAGE_BYTES + 1)
    before_calls = len(import_calls)
    with pytest.raises(PayloadTooLargeError):
        client.import_message_single(too_big, ["INBOX"])
    assert len(import_calls) == before_calls


def test_gmail_multistream_get_import_delete_and_labels() -> None:
    svc = MagicMock()

    def _fake_get(**kw: Any) -> MagicMock:
        msg_id = kw["id"]
        return MagicMock(execute=MagicMock(return_value={"id": msg_id, "labelIds": ["INBOX"]}))

    import_seen_threads: list[str | None] = []

    def _fake_import(**kw: Any) -> MagicMock:
        raw_body = kw.get("body")
        body: dict[str, Any] = cast(dict[str, Any], raw_body) if isinstance(raw_body, dict) else {}
        tid_val = body.get("threadId")
        tid: str | None = tid_val if isinstance(tid_val, str) else None
        import_seen_threads.append(tid)
        if tid == "cross-account-bad-tid":

            def _raise_bad_thread() -> Any:
                raise ApiError("Invalid threadId value", status_code=400, reason="invalidArgument")

            return MagicMock(execute=_raise_bad_thread)
        if tid == "disallowed-tid":

            def _raise_not_allowed_thread() -> Any:
                raise ApiError("threadId not allowed", status_code=400, reason="invalidArgument")

            return MagicMock(execute=_raise_not_allowed_thread)
        return MagicMock(execute=MagicMock(return_value={"id": "imported-ok"}), _kw=kw)

    svc.users.return_value.messages.return_value.get.side_effect = _fake_get
    svc.users.return_value.messages.return_value.import_.side_effect = _fake_import
    svc.users.return_value.labels.return_value.list.return_value.execute.return_value = {
        "labels": [
            {"id": "INBOX", "name": "INBOX", "type": "system"},
            {"id": "Label_42", "name": "Work/2026", "type": "user"},
        ]
    }
    svc.users.return_value.labels.return_value.create.return_value.execute.return_value = {
        "id": "Label_99",
        "name": "NewLabel",
        "type": "user",
    }

    client = GmailClient(svc, limiter=_make_limiter(), enable_http2=True)

    raw_res = client.get_messages_raw(["m1", "m2"], max_streams=4)
    assert [meta for meta, _ in raw_res.succeeded] == ["m1", "m2"]
    svc.new_batch_http_request.assert_not_called()

    min_res = client.get_messages_minimal(["m1"], max_streams=4)
    assert len(min_res.succeeded) == 1

    # import_messages streams < 1 MiB, >= 1 MiB resumable, and retries rejected threadId
    imp_res = client.import_messages(
        [
            GmailImportSpec("s1", b"small", ("INBOX",), preserve_thread_id="cross-account-bad-tid"),
            GmailImportSpec("s2", b"small2", ("INBOX",), preserve_thread_id="disallowed-tid"),
            GmailImportSpec("b1", b"Z" * GMAIL_JSON_IMPORT_THRESHOLD_BYTES, ("INBOX",)),
        ],
        max_streams=4,
    )
    assert [spec.item_id for spec, _ in imp_res.succeeded] == ["s1", "s2", "b1"]
    assert "cross-account-bad-tid" in import_seen_threads
    assert "disallowed-tid" in import_seen_threads
    assert None in import_seen_threads

    # Sequential fallback when enable_http2=False (--no-http2)
    h1_client = GmailClient(svc, limiter=_make_limiter(), enable_http2=False)
    assert h1_client.enable_http2 is False
    h1_res = h1_client.get_messages_raw(["m1", "m2"], max_streams=50)
    assert [meta for meta, _ in h1_res.succeeded] == ["m1", "m2"]

    # batch_delete_messages enforces <= 1000 limit
    with pytest.raises(ValueError, match="1000"):
        client.batch_delete_messages([str(i) for i in range(1001)])
    client.batch_delete_messages([])
    svc.users.return_value.messages.return_value.batchDelete.assert_not_called()
    client.batch_delete_messages(["m1", "m2"])
    svc.users.return_value.messages.return_value.batchDelete.assert_called_once()

    labels = client.list_labels()
    assert labels[0].label_type is LabelType.SYSTEM
    assert labels[1].label_type is LabelType.USER
    assert labels[1].name == "Work/2026"

    created = client.create_label("NewLabel")
    assert created.id == "Label_99"
    client.delete_label("Label_99")
    svc.users.return_value.labels.return_value.delete.assert_called_once()


def test_groups_migration_client_size_gate_and_upload() -> None:
    assert parse_discovery_size("25MB") == 25 * 1024 * 1024
    assert parse_discovery_size("100KB") == 100 * 1024
    assert parse_discovery_size("1048576") == 1_048_576
    assert parse_discovery_size("invalid") == GROUPS_DEFAULT_MAX_BYTES

    svc = MagicMock()
    svc._rootDesc = {
        "resources": {
            "archive": {
                "methods": {
                    "insert": {
                        "mediaUpload": {"maxSize": "10KB"},
                    }
                }
            }
        }
    }
    svc.archive.return_value.insert.return_value.execute.return_value = {"responseCode": "SUCCESS"}

    client = GroupsMigrationClient(svc, limiter=_make_limiter())
    assert client.get_max_message_bytes() == 10 * 1024

    # Oversized rejected BEFORE calling archive.insert
    with pytest.raises(PayloadTooLargeError):
        client.insert_message("grp@example.com", b"A" * (10 * 1024 + 1))
    svc.archive.return_value.insert.assert_not_called()

    # Valid upload uses resumable message/rfc822 MediaIoBaseUpload
    res = client.insert_message("grp@example.com", b"From: u@example.com\r\n\r\nHi")
    assert res == {"responseCode": "SUCCESS"}
    _, kwargs = svc.archive.return_value.insert.call_args
    assert kwargs["groupId"] == "grp@example.com"
    assert isinstance(kwargs["media_body"], googleapiclient.http.MediaIoBaseUpload)
    assert kwargs["media_body"].mimetype() == "message/rfc822"
    assert kwargs["media_body"].resumable() is True


def test_drive_quota_client_parses_report() -> None:
    svc = MagicMock()
    svc.about.return_value.get.return_value.execute.return_value = {
        "quotaType": "LIMITED",
        "quotaBytesTotal": "16106127360",
        "quotaBytesUsedInTrash": "1024",
        "quotaBytesUsedAggregate": "5000000",
        "quotaBytesByService": [
            {"serviceName": "GMAIL", "bytesUsed": "3000000"},
            {"serviceName": "DRIVE", "bytesUsed": "2000000"},
        ],
    }

    client = DriveQuotaClient(svc, limiter=_make_limiter())
    report = client.get_storage_quota()
    assert report.quota_type == "LIMITED"
    assert report.bytes_total == 16_106_127_360
    assert report.bytes_used_in_trash == 1024
    assert report.bytes_used_aggregate == 5_000_000
    assert len(report.services) == 2
    assert report.services[0].service_name == "GMAIL"
    assert report.services[0].bytes_used == 3_000_000


def test_cloud_setup_client_keyless_sa_and_iam_bindings() -> None:
    crm = MagicMock()
    su = MagicMock()
    iam = MagicMock()
    iap = MagicMock()

    crm.projects.return_value.create.return_value.execute.return_value = {"name": "operations/pc.1"}
    crm.operations.return_value.get.return_value.execute.return_value = {"done": True}
    crm.projects.return_value.list.return_value.execute.return_value = {
        "projects": [{"projectId": "gyb-project-123"}]
    }
    crm.organizations.return_value.search.return_value.execute.return_value = {
        "organizations": [{"name": "organizations/123"}]
    }
    su.services.return_value.list.return_value.execute.return_value = {
        "services": [{"name": "projects/gyb-project-123/services/gmail.googleapis.com"}]
    }
    su.services.return_value.enable.return_value.execute.return_value = {"done": True}
    sa_resource = (
        "projects/gyb-project-123/serviceAccounts/gyb@gyb-project-123.iam.gserviceaccount.com"
    )
    sa_api = iam.projects.return_value.serviceAccounts.return_value
    sa_api.create.return_value.execute.return_value = {
        "name": sa_resource,
        "email": "gyb@gyb-project-123.iam.gserviceaccount.com",
        "uniqueId": "1122334455",
        "projectId": "gyb-project-123",
    }
    sa_api.getIamPolicy.return_value.execute.return_value = {"bindings": []}
    sa_api.setIamPolicy.return_value.execute.return_value = {
        "bindings": [
            {
                "role": SERVICE_ACCOUNT_TOKEN_CREATOR_ROLE,
                "members": ["user:admin@example.com"],
            }
        ]
    }
    iap.projects.return_value.brands.return_value.create.return_value.execute.return_value = {
        "name": "projects/gyb-project-123/brands/1"
    }

    client = CloudSetupClient(
        crm_service=crm,
        serviceusage_service=su,
        iam_service=iam,
        iap_service=iap,
        limiter=_make_limiter(),
    )

    assert client.create_project("gyb-project-123")["name"] == "operations/pc.1"
    assert client.get_operation("operations/pc.1")["done"] is True
    assert client.list_projects("id:gyb-project-*") == [{"projectId": "gyb-project-123"}]
    assert client.search_organizations("example.com") == [{"name": "organizations/123"}]
    assert client.list_enabled_services("gyb-project-123") == ["gmail.googleapis.com"]
    assert client.enable_service("gyb-project-123", "iamcredentials.googleapis.com")["done"] is True

    sa = client.create_service_account("gyb-project-123", "gyb")
    assert sa.email == "gyb@gyb-project-123.iam.gserviceaccount.com"
    assert sa.unique_id == "1122334455"
    # Keyless guarantee: never calls serviceAccounts().keys().create()
    iam.projects.return_value.serviceAccounts.return_value.keys.assert_not_called()

    updated = client.grant_service_account_token_creator(sa.name, "user:admin@example.com")
    assert updated["bindings"][0]["role"] == SERVICE_ACCOUNT_TOKEN_CREATOR_ROLE

    # Appending a second member to an existing tokenCreator binding
    sa_api.getIamPolicy.return_value.execute.return_value = {
        "bindings": [
            {
                "role": SERVICE_ACCOUNT_TOKEN_CREATOR_ROLE,
                "members": ["user:admin@example.com"],
            }
        ]
    }
    client.grant_service_account_token_creator(sa.name, "user:other@example.com")
    _, set_kwargs = sa_api.setIamPolicy.call_args
    assert set_kwargs["body"]["policy"]["bindings"][0]["members"] == [
        "user:admin@example.com",
        "user:other@example.com",
    ]

    # get_service_account, delete_project, org IAM policy
    sa_api.get.return_value.execute.return_value = {
        "name": sa_resource,
        "email": "gyb@gyb-project-123.iam.gserviceaccount.com",
        "uniqueId": "1122334455",
        "projectId": "gyb-project-123",
    }
    fetched_sa = client.get_service_account(
        "gyb-project-123",
        "gyb@gyb-project-123.iam.gserviceaccount.com",
    )
    assert fetched_sa.unique_id == "1122334455"

    crm.projects.return_value.delete.return_value.execute.return_value = {}
    assert client.delete_project("gyb-project-123") == {}

    crm.organizations.return_value.getIamPolicy.return_value.execute.return_value = {"bindings": []}
    crm.organizations.return_value.setIamPolicy.return_value.execute.return_value = {
        "bindings": [{"role": "roles/resourcemanager.projectCreator", "members": ["user:a@b.com"]}]
    }
    org_pol = client.get_organization_iam_policy("organizations/123")
    assert org_pol == {"bindings": []}
    updated_org = client.set_organization_iam_policy("organizations/123", org_pol)
    assert updated_org["bindings"][0]["role"] == "roles/resourcemanager.projectCreator"

    brand = client.create_oauth_brand("gyb-project-123", support_email="admin@example.com")
    assert brand is not None
    assert "brands/1" in brand["name"]
