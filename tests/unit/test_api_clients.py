"""Unit tests for typed Google API wrappers (Gmail, GroupsMigration, Drive, CloudSetup)."""

from __future__ import annotations

import base64
import gzip
import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import googleapiclient
import googleapiclient.discovery
import googleapiclient.http
import pytest

from gyb.api.cloud_setup import (
    SERVICE_ACCOUNT_TOKEN_CREATOR_ROLE,
    CloudSetupClient,
)
from gyb.api.drive import DriveQuotaClient
from gyb.api.gmail import (
    GMAIL_BATCH_DELETE_WEIGHT,
    GMAIL_DEFAULT_ADDITIVE_ALPHA,
    GMAIL_DEFAULT_INITIAL_RATE,
    GMAIL_DEFAULT_MAX_BYTES,
    GMAIL_DEFAULT_MAX_RATE,
    GMAIL_DEFAULT_MIN_RATE,
    GMAIL_GET_MINIMAL_WEIGHT,
    GMAIL_GET_RAW_WEIGHT,
    GMAIL_IMPORT_WEIGHT,
    GMAIL_JSON_IMPORT_THRESHOLD_BYTES,
    GMAIL_LABELS_LIST_WEIGHT,
    GMAIL_LABELS_MUTATE_WEIGHT,
    GMAIL_LEGACY_GET_WEIGHT,
    GMAIL_LIST_WEIGHT,
    GMAIL_MULTIPART_IMPORT_THRESHOLD_BYTES,
    GMAIL_PER_USER_QUOTA_PER_MINUTE,
    GMAIL_PREVIOUS_PER_USER_QUOTA_PER_MINUTE,
    GMAIL_RESUMABLE_CHUNK_BYTES,
    GmailClient,
    GmailImportSpec,
    build_multipart_related,
    resolve_import_tier,
)
from gyb.api.groups import (
    GROUPS_DEFAULT_INITIAL_RATE,
    GROUPS_DEFAULT_MAX_BYTES,
    GROUPS_DEFAULT_MAX_RATE,
    GROUPS_DEFAULT_MIN_RATE,
    GroupsMigrationClient,
    parse_discovery_size,
)
from gyb.api.rate_limit import AdaptiveRateLimiter
from gyb.config.constants import ImportMode, LabelType, UploadCompression
from gyb.exceptions import PayloadTooLargeError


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
    )
    assert resp == {"id": "restored-1"}
    call0 = import_calls[0]
    assert "media_body" not in call0
    assert "deleted" not in call0  # CRITICAL: only pass deleted=True when deleted is True!
    assert call0["neverMarkSpam"] is True
    assert call0["body"]["labelIds"] == ["INBOX", "Label_1"]
    assert "threadId" not in call0["body"]
    assert base64.urlsafe_b64decode(call0["body"]["raw"].encode("ascii")) == raw_8bit

    # 2. Small message with deleted=True -> deleted=True passed
    client.import_message_single(b"From: b@example.com\r\n\r\nbody", ["TRASH"], deleted=True)
    assert import_calls[1]["deleted"] is True

    # 3. Medium (1 MiB .. < 8 MiB) message -> direct multipart tier
    med_raw = b"M" * GMAIL_JSON_IMPORT_THRESHOLD_BYTES
    client.import_message_single(med_raw, ["INBOX"], deleted=False)
    call2 = import_calls[2]
    assert "media_body" not in call2
    assert "raw" not in call2["body"]
    assert call2["body"]["labelIds"] == ["INBOX"]
    assert "deleted" not in call2

    # 4. Large (>= 8 MiB) message -> resumable MediaIoBaseUpload (4 MiB chunks)
    large_raw = b"X" * GMAIL_MULTIPART_IMPORT_THRESHOLD_BYTES
    client.import_message_single(large_raw, ["INBOX"], deleted=False)
    call3 = import_calls[3]
    assert "raw" not in call3["body"]
    assert "deleted" not in call3
    media = call3["media_body"]
    assert isinstance(media, googleapiclient.http.MediaIoBaseUpload)
    assert media.mimetype() == "message/rfc822"
    assert media.resumable() is True
    assert media.chunksize() == GMAIL_RESUMABLE_CHUNK_BYTES

    # 5. Dynamic discovery maxSize (e.g. 1 TB or 10 KB) is respected and stated in error
    svc._rootDesc = {
        "resources": {
            "users": {
                "resources": {
                    "messages": {
                        "methods": {
                            "import": {
                                "mediaUpload": {"maxSize": "1TB"},
                            }
                        }
                    }
                }
            }
        }
    }
    assert client.get_max_message_bytes() == 1024 * 1024 * 1024 * 1024

    svc._rootDesc["resources"]["users"]["resources"]["messages"]["methods"]["import"][
        "mediaUpload"
    ]["maxSize"] = "2KB"
    assert client.get_max_message_bytes() == 2048

    too_big = b"Y" * 2049
    before_calls = len(import_calls)
    with pytest.raises(PayloadTooLargeError) as exc_info:
        client.import_message_single(too_big, ["INBOX"])
    assert len(import_calls) == before_calls
    assert exc_info.value.max_bytes == 2048
    assert "2.00 KB" in str(exc_info.value)
    assert "2,048 bytes" in str(exc_info.value)


def test_gmail_multipart_8bit_compression_and_adaptive_link_selection() -> None:
    # 1. Direct binary multipart preserves arbitrary 8-bit bytes and avoids boundary collisions
    tricky_raw = (
        b"From: sender@example.com\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        b"Caf\xc3\xa9 \xf0\x9f\x9a\x80 \xff\x00\xfe\r\n"
    )
    ctype, mp_body = build_multipart_related({"labelIds": ["INBOX"]}, tricky_raw)
    assert ctype.startswith('multipart/related; boundary="')
    assert tricky_raw in mp_body
    assert b"\r\nContent-Transfer-Encoding: binary\r\n\r\n" in mp_body

    # 2. Tier resolution across AUTO and explicit modes
    assert resolve_import_tier(4096, ImportMode.AUTO) == "json"
    assert resolve_import_tier(2 * 1024 * 1024, ImportMode.AUTO) == "multipart"
    assert resolve_import_tier(9 * 1024 * 1024, ImportMode.AUTO) == "resumable"
    assert resolve_import_tier(4096, ImportMode.MULTIPART) == "multipart"
    assert resolve_import_tier(9 * 1024 * 1024, ImportMode.JSON) == "json"
    assert resolve_import_tier(4096, ImportMode.RESUMABLE) == "resumable"

    # 3. Real googleapiclient HttpRequest wire formatting + gzip + mTLS URI rewrite
    doc_path = Path(googleapiclient.__file__).parent / "discovery_cache/documents/gmail.v1.json"
    doc = json.loads(doc_path.read_text(encoding="utf-8"))
    doc["rootUrl"] = "https://gmail.mtls.googleapis.com/"
    doc["baseUrl"] = "https://gmail.mtls.googleapis.com/gmail/v1/"

    captured_requests: list[tuple[str, str, bytes, dict[str, str]]] = []

    class _FakeHttp:
        def request(
            self,
            uri: str,
            method: str = "GET",
            body: Any = None,
            headers: dict[str, str] | None = None,
            redirections: int = 5,
            connection_type: Any = None,
        ) -> tuple[Any, bytes]:
            _ = (redirections, connection_type)
            raw_b = body.encode("utf-8") if isinstance(body, str) else bytes(body or b"")
            hdrs = {k.lower(): v for k, v in (headers or {}).items()}
            captured_requests.append((method, uri, raw_b, hdrs))

            class _Resp(dict[str, str]):
                status = 200

            r = _Resp({"status": "200", "content-type": "application/json"})
            return r, b'{"id": "ok-1"}'

    discovery_mod: Any = googleapiclient.discovery
    svc: Any = discovery_mod.build_from_document(doc, http=_FakeHttp())
    client = GmailClient(svc, limiter=_make_limiter())
    assert client.get_max_message_bytes() == GMAIL_DEFAULT_MAX_BYTES

    # AUTO compresses >= 1 KiB JSON imports
    msg_4k = tricky_raw + (b"Hello world line!\r\n" * 240)
    client.import_message_single(msg_4k, ["INBOX"])
    _, uri0, body0, hdrs0 = captured_requests[0]
    assert uri0.startswith("https://gmail.mtls.googleapis.com/gmail/v1/users/me/messages/import")
    assert hdrs0.get("content-encoding") == "gzip"
    decoded_json = json.loads(gzip.decompress(body0).decode("utf-8"))
    assert base64.urlsafe_b64decode(decoded_json["raw"].encode("ascii")) == msg_4k

    # Explicit MULTIPART + OFF sends uncompressed binary multipart/related to /upload/
    client.import_message_single(
        msg_4k,
        ["INBOX", "Label_7"],
        import_mode=ImportMode.MULTIPART,
        upload_compression=UploadCompression.OFF,
    )
    _, uri1, body1, hdrs1 = captured_requests[1]
    assert uri1.startswith(
        "https://gmail.mtls.googleapis.com/upload/gmail/v1/users/me/messages/import"
    )
    assert "uploadType=multipart" in uri1
    assert "content-encoding" not in hdrs1
    assert msg_4k in body1

    # Adaptive link speed: simulate ultra-fast link (50 MiB/s) -> >= 256 KiB skips gzip under AUTO
    for _ in range(10):
        client.record_upload_sample(
            uncompressed_bytes=50 * 1024 * 1024,
            wire_bytes=50 * 1024 * 1024,
            elapsed_s=1.0,
            compressed=False,
        )
    assert client.should_compress_upload(8192, "json", UploadCompression.AUTO) is True
    assert client.should_compress_upload(512 * 1024, "json", UploadCompression.AUTO) is False
    assert (
        client.should_compress_upload(2 * 1024 * 1024, "multipart", UploadCompression.AUTO) is False
    )

    # Simulate constrained link (1 MiB/s) -> 2 MiB multipart enables gzip under AUTO
    slow_client = GmailClient(svc, limiter=_make_limiter())
    slow_client.record_upload_sample(
        uncompressed_bytes=1024 * 1024,
        wire_bytes=1024 * 1024,
        elapsed_s=1.0,
        compressed=False,
    )
    assert (
        slow_client.should_compress_upload(2 * 1024 * 1024, "multipart", UploadCompression.AUTO)
        is True
    )
    assert (
        slow_client.should_compress_upload(9 * 1024 * 1024, "resumable", UploadCompression.ON)
        is False
    )


def test_gmail_multistream_get_import_delete_and_labels() -> None:
    svc = MagicMock()

    def _fake_get(**kw: Any) -> MagicMock:
        msg_id = kw["id"]
        return MagicMock(execute=MagicMock(return_value={"id": msg_id, "labelIds": ["INBOX"]}))

    def _fake_import(**kw: Any) -> MagicMock:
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

    # import_messages streams < 1 MiB JSON and >= 1 MiB multipart/resumable
    imp_res = client.import_messages(
        [
            GmailImportSpec("s1", b"small", ("INBOX",)),
            GmailImportSpec("s2", b"small2", ("INBOX",)),
            GmailImportSpec("b1", b"Z" * GMAIL_JSON_IMPORT_THRESHOLD_BYTES, ("INBOX",)),
        ],
        max_streams=4,
    )
    assert [spec.item_id for spec, _ in imp_res.succeeded] == ["s1", "s2", "b1"]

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

    # Small (< 4 MiB) upload uses 1-RTT direct message/rfc822 MediaIoBaseUpload (resumable=False)
    res = client.insert_message("grp@example.com", b"From: u@example.com\r\n\r\nHi")
    assert res == {"responseCode": "SUCCESS"}
    _, kwargs = svc.archive.return_value.insert.call_args
    assert kwargs["groupId"] == "grp@example.com"
    assert isinstance(kwargs["media_body"], googleapiclient.http.MediaIoBaseUpload)
    assert kwargs["media_body"].mimetype() == "message/rfc822"
    assert kwargs["media_body"].resumable() is False

    # >= 4 MiB upload uses chunked resumable=True
    svc._rootDesc["resources"]["archive"]["methods"]["insert"]["mediaUpload"]["maxSize"] = "25MB"
    big_client = GroupsMigrationClient(svc, limiter=_make_limiter())
    big_client.insert_message("grp@example.com", b"B" * (4 * 1024 * 1024))
    _, big_kwargs = svc.archive.return_value.insert.call_args
    assert big_kwargs["media_body"].resumable() is True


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


def test_gmail_and_groups_default_rate_limiter_bounds_and_groups_503_throttling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import googleapiclient.errors
    import modern_httplib2

    def _fake_service(*_a: Any, **_kw: Any) -> MagicMock:
        return MagicMock()

    monkeypatch.setattr("gyb.api.gmail.build_google_service", _fake_service)
    monkeypatch.setattr("gyb.api.groups.build_google_service", _fake_service)

    gmail = GmailClient.from_credentials(MagicMock(), http=MagicMock())
    assert GMAIL_PER_USER_QUOTA_PER_MINUTE == 6000.0
    assert GMAIL_LABELS_LIST_WEIGHT == 1.0
    assert GMAIL_LABELS_MUTATE_WEIGHT == 5.0
    assert GMAIL_LIST_WEIGHT == 5.0
    assert GMAIL_GET_MINIMAL_WEIGHT == 20.0
    assert GMAIL_IMPORT_WEIGHT == 25.0
    assert GMAIL_BATCH_DELETE_WEIGHT == 50.0
    assert GMAIL_GET_RAW_WEIGHT == 60.0
    assert GMAIL_DEFAULT_INITIAL_RATE == 85.0
    assert GMAIL_DEFAULT_MIN_RATE == 15.0
    assert GMAIL_DEFAULT_MAX_RATE == 90.0
    assert GMAIL_DEFAULT_ADDITIVE_ALPHA == 45.0
    assert gmail.limiter.rate == pytest.approx(85.0)

    # Simulated 60-second rolling window: raw gets (60u), minimal gets (20u), and imports (25u)
    # stay within Google's 6,000 quota-unit/min per-user budget.
    for unit_cost, call_count in [(GMAIL_GET_RAW_WEIGHT, 120), (GMAIL_IMPORT_WEIGHT, 260)]:
        sim_now = [0.0]
        call_times: list[float] = []

        def _sim_clock(t: list[float] = sim_now) -> float:
            return t[0]

        def _sim_sleep(sec: float, t: list[float] = sim_now) -> None:
            t[0] += sec

        paced_limiter = AdaptiveRateLimiter(
            initial_rate=GMAIL_DEFAULT_INITIAL_RATE,
            min_rate=GMAIL_DEFAULT_MIN_RATE,
            max_rate=GMAIL_DEFAULT_MAX_RATE,
            additive_alpha=GMAIL_DEFAULT_ADDITIVE_ALPHA,
            clock=_sim_clock,
            sleeper=_sim_sleep,
        )
        for _ in range(call_count):
            paced_limiter.acquire(weight=unit_cost)
            call_times.append(sim_now[0])
            paced_limiter.record_success()

        # Check rolling 60s window starting after initial burst slot (call index >= 1)
        window_start = call_times[0]
        in_first_minute = [ts for ts in call_times if ts < window_start + 60.0 - 1e-9]
        assert len(in_first_minute) * unit_cost <= GMAIL_PER_USER_QUOTA_PER_MINUTE

    # Grandfathered 'unlimited' project uses 15,000 Previous-quota ceiling + 5u messages.get
    assert GMAIL_PREVIOUS_PER_USER_QUOTA_PER_MINUTE == 15000.0
    assert GMAIL_LEGACY_GET_WEIGHT == 5.0
    gmail_legacy = GmailClient.from_credentials(
        MagicMock(),
        http=MagicMock(),
        quota_per_minute="unlimited",
    )
    assert gmail_legacy._get_raw_weight == 5.0  # pyright: ignore[reportPrivateUsage]
    assert gmail_legacy._get_minimal_weight == 5.0  # pyright: ignore[reportPrivateUsage]
    assert gmail_legacy.limiter.rate == pytest.approx(0.85 * 250.0)
    for _ in range(80):
        gmail_legacy.limiter.record_success()
    assert gmail_legacy.limiter.rate == pytest.approx(0.90 * 250.0)

    groups_default = GroupsMigrationClient.from_credentials(MagicMock(), http=MagicMock())
    assert GROUPS_DEFAULT_INITIAL_RATE == 5.0
    assert GROUPS_DEFAULT_MIN_RATE == 0.25
    assert GROUPS_DEFAULT_MAX_RATE == 10.0
    assert groups_default._limiter.rate == pytest.approx(5.0)  # pyright: ignore[reportPrivateUsage]

    # GroupsMigrationClient.insert_message treats HTTP 503 as a throttle signal (#571)
    lim = _make_limiter()
    start_rate = lim.rate
    svc = MagicMock()
    err_503 = googleapiclient.errors.HttpError(
        modern_httplib2.Response({"status": "503"}),
        b'{"error": {"code": 503, "message": "Backend Error"}}',
    )
    svc.archive.return_value.insert.return_value.execute.side_effect = [
        err_503,
        {"responseCode": "SUCCESS"},
    ]
    groups = GroupsMigrationClient(svc, limiter=lim)
    resp = groups.insert_message("team@example.com", b"From: a@b.com\r\n\r\nhi")
    assert resp == {"responseCode": "SUCCESS"}
    assert lim.rate < start_rate
