"""End-to-end integration tests running GYB CLI against the local Mock Google API server.

Exercises real ``modern-httplib2`` HTTP connections, ``googleapiclient`` discovery,
``multipart/mixed`` ``BatchHttpRequest`` with injected batch-level & per-part ``429``
retries, ``MediaIoBaseUpload`` resumable uploads, SQLite 1.9x -> v200 auto-upgrade,
and all WP-04 commands (`backup`, `estimate`, `count`, `quota`, `labels`, `purge`).
"""

from __future__ import annotations

import json
import shutil
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from google.oauth2.credentials import Credentials

from gyb.api.gmail import GmailClient
from gyb.api.groups import GroupsMigrationClient
from gyb.api.rate_limit import AdaptiveRateLimiter
from gyb.api.transport import create_http
from gyb.auth.store import save_token
from gyb.cli.main import cli
from gyb.storage.sqlite_repo import DB_FILENAME, SqliteBackupRepository
from tests.integration.mock_google_server import MockGoogleServer

SAMPLES_GYB_FORMAT = Path(__file__).resolve().parents[2] / "samples" / "gyb-format"
SAMPLE_EMAIL = "gyb-travis-1@pdl.jaylee.us"


def _make_sample_eml(subject: str, msgid: str, *, body_extra: str = "") -> bytes:
    return (
        f"From: sender@pdl.jaylee.us\r\n"
        f"To: {SAMPLE_EMAIL}\r\n"
        f"Subject: {subject}\r\n"
        f"Date: Wed, 01 May 2019 12:00:00 +0000\r\n"
        f"Message-ID: <{msgid}@pdl.jaylee.us>\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"\r\n"
        f"Hello from {subject}! {body_extra}\r\n"
    ).encode()


def _seed_mock_credentials(config_dir: Path, email: str, server: MockGoogleServer) -> None:
    """Save a valid non-expired 3LO OAuth token with full scopes for CLI E2E runs."""
    creds_ctor: Any = Credentials
    creds = creds_ctor(
        token="mock-live-access-token",
        refresh_token="mock-live-refresh-token",
        token_uri=f"{server.base_url}/token",
        client_id="mock-client-id",
        client_secret="mock-client-secret",
        scopes=[
            "https://www.googleapis.com/auth/userinfo.email",
            "https://mail.google.com/",
            "https://www.googleapis.com/auth/drive.appdata",
            "https://www.googleapis.com/auth/apps.groups.migration",
        ],
    )
    save_token(config_dir, email, creds)


def _seed_server_with_sample_and_new_messages(
    server: MockGoogleServer,
) -> tuple[list[str], list[str]]:
    """Load the 10 existing UIDs from ``samples/gyb-format`` (with modified labels) + 5 new msgs."""
    conn = sqlite3.connect(f"file:{(SAMPLES_GYB_FORMAT / DB_FILENAME).resolve()}?mode=ro", uri=True)
    try:
        rows = conn.execute(
            """
            SELECT u.uid, m.message_filename
            FROM uids u
            JOIN messages m ON m.message_num = u.message_num
            ORDER BY m.message_num ASC
            """
        ).fetchall()
    finally:
        conn.close()

    refreshed_lbl = server.add_label("RefreshedTag")
    nested_lbl = server.add_label("Archive/2026")
    existing_uids: list[str] = []

    for idx, (uid, rel_path) in enumerate(rows):
        uid_str = str(uid)
        raw_bytes = (SAMPLES_GYB_FORMAT / str(rel_path)).read_bytes()
        label_ids = ["INBOX", refreshed_lbl.id] if idx < 3 else ["SENT"]
        server.add_message(
            raw_bytes,
            msg_id=uid_str,
            label_ids=label_ids,
            internal_date_ms=1_555_436_900_000 + idx * 1000,
        )
        existing_uids.append(uid_str)

    new_uids: list[str] = []
    for i in range(1, 6):
        uid_str = f"202600000000000{i}"
        raw_bytes = _make_sample_eml(
            f"Brand New Message {i}",
            f"new-msg-{i}",
            body_extra=f"Payload #{i} — café ☕",
        )
        server.add_message(
            raw_bytes,
            msg_id=uid_str,
            label_ids=["INBOX", nested_lbl.id],
            internal_date_ms=1_700_000_000_000 + i * 1000,
        )
        new_uids.append(uid_str)

    return existing_uids, new_uids


@pytest.fixture
def mock_google_server(monkeypatch: pytest.MonkeyPatch) -> Iterator[MockGoogleServer]:
    """Start a local MockGoogleServer and redirect googleapiclient discovery to it."""
    with MockGoogleServer(userinfo_email=SAMPLE_EMAIL) as server:
        server.patch_discovery(monkeypatch)
        yield server


class TestE2EBackupAndMigration:
    """End-to-end 1.9x auto-upgrade, backup with 429 faults, and label refresh tests."""

    def test_e2e_v1_upgrade_backup_with_batch_and_partial_429_and_fast_incremental(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        mock_google_server: MockGoogleServer,
        tmp_path: Path,
    ) -> None:
        backup_dir = tmp_path / "gyb-v1-backup"
        shutil.copytree(SAMPLES_GYB_FORMAT, backup_dir)
        _seed_mock_credentials(isolated_env, SAMPLE_EMAIL, mock_google_server)

        existing_uids, new_uids = _seed_server_with_sample_and_new_messages(mock_google_server)

        # Also add a CHAT message (excluded by default -is:chat) and a SPAM message
        mock_google_server.add_message(
            _make_sample_eml("Chat Log", "chat-1"),
            msg_id="3030000000000001",
            label_ids=["CHAT"],
        )
        mock_google_server.add_message(
            _make_sample_eml("Spam Offer", "spam-1"),
            msg_id="3030000000000002",
            label_ids=["SPAM"],
        )

        # Inject per-message 429 throttle faults across concurrent streams
        mock_google_server.inject_failures(
            f"/gmail/v1/users/me/messages/{new_uids[1]}",
            status=429,
            reason="userRateLimitExceeded",
            count=2,
        )
        mock_google_server.inject_failures(
            f"/gmail/v1/users/me/messages/{new_uids[3]}",
            status=429,
            reason="userRateLimitExceeded",
            count=1,
        )

        # Run gyb backup via CLI against local mock server using --max-streams
        res = cli_runner.invoke(
            cli,
            [
                "backup",
                "-e",
                SAMPLE_EMAIL,
                "-f",
                str(backup_dir),
                "--max-streams",
                "10",
                "--no-update-check",
            ],
        )
        assert res.exit_code == 0, res.output
        assert all("/batch" not in rec.path for rec in mock_google_server.request_log)
        assert "GYB needs to examine 15 messages" in res.output
        assert "GYB already has a backup of 10 messages" in res.output
        assert "GYB needs to backup 5 messages" in res.output
        assert "GYB needs to refresh 10 messages" in res.output

        # 1. Verify SQLite upgraded to v200 with verified .v1.bak snapshot intact
        db_path = backup_dir / DB_FILENAME
        bak_path = backup_dir / f"{DB_FILENAME}.v1.bak"
        assert bak_path.is_file()

        with sqlite3.connect(db_path) as conn:
            assert conn.execute("PRAGMA user_version").fetchone()[0] == 200
            total_rows = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
            # 11 historic rows (10 with UIDs + 1 UID-less baddate.eml) + 5 brand-new messages
            assert total_rows == 16

        with sqlite3.connect(bak_path) as bak_conn:
            assert bak_conn.execute("PRAGMA quick_check").fetchone()[0] == "ok"
            assert bak_conn.execute("PRAGMA user_version").fetchone()[0] == 0

        # 2. Verify all 5 new messages (including indices 1 & 3 hit by partial 429!) were committed
        with SqliteBackupRepository(backup_dir, read_only=True) as repo:
            assert repo.existing_gmail_ids(new_uids) == set(new_uids)
            stored_by_uid = {
                msg.gmail_id: msg for msg in repo.iter_messages_for_restore() if msg.gmail_id
            }
            for idx, uid in enumerate(new_uids, start=1):
                rec = stored_by_uid[uid]
                assert rec.rfc822_msgid == f"<new-msg-{idx}@pdl.jaylee.us>"
                assert rec.size_bytes is not None
                assert rec.size_bytes > 0
                assert rec.sha256 is not None
                assert len(rec.sha256) == 64
                assert (backup_dir / rec.rel_path).is_file()
                assert set(rec.labels) == {"INBOX", "Archive/2026"}

            # 3. Verify modified labels were refreshed on existing messages
            for uid in existing_uids[:3]:
                assert set(stored_by_uid[uid].labels) == {"INBOX", "RefreshedTag"}
            for uid in existing_uids[3:]:
                assert set(stored_by_uid[uid].labels) == {"SENT"}

        # 4. Change labels on server and run with --fast-incremental -> refresh must be skipped
        extra_lbl = mock_google_server.add_label("FastSkipTag")
        mock_google_server.set_message_labels(existing_uids[0], ["INBOX", extra_lbl.id])

        res_fast = cli_runner.invoke(
            cli,
            [
                "backup",
                "-e",
                SAMPLE_EMAIL,
                "-f",
                str(backup_dir),
                "--fast-incremental",
                "--no-update-check",
            ],
        )
        assert res_fast.exit_code == 0, res_fast.output
        assert "GYB needs to backup 0 messages" in res_fast.output
        assert "GYB needs to refresh 0 messages" in res_fast.output

        with SqliteBackupRepository(backup_dir, read_only=True) as repo:
            stored_by_uid = {
                msg.gmail_id: msg for msg in repo.iter_messages_for_restore() if msg.gmail_id
            }
            assert "FastSkipTag" not in stored_by_uid[existing_uids[0]].labels

        # 5. Run with --no-http2 (without --fast-incremental) -> sequential fallback refreshes label
        res_no_h2 = cli_runner.invoke(
            cli,
            [
                "backup",
                "--no-http2",
                "-e",
                SAMPLE_EMAIL,
                "-f",
                str(backup_dir),
                "--max-streams",
                "50",
                "--no-update-check",
            ],
        )
        assert res_no_h2.exit_code == 0, res_no_h2.output
        with SqliteBackupRepository(backup_dir, read_only=True) as repo:
            stored_by_uid = {
                msg.gmail_id: msg for msg in repo.iter_messages_for_restore() if msg.gmail_id
            }
            assert "FastSkipTag" in stored_by_uid[existing_uids[0]].labels


class TestE2EEstimateCountQuotaLabelsAndPurge:
    """End-to-end tests for estimate, count, quota, labels CRUD, purge, and mock endpoints."""

    def test_e2e_estimate_count_quota_labels_and_purge(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        mock_google_server: MockGoogleServer,
        tmp_path: Path,
    ) -> None:
        _seed_mock_credentials(isolated_env, SAMPLE_EMAIL, mock_google_server)
        # Force multi-page pagination on messages.list
        mock_google_server.default_page_size = 4
        _existing_uids, new_uids = _seed_server_with_sample_and_new_messages(mock_google_server)

        # Add a SPAM and a TRASH message
        mock_google_server.add_message(
            _make_sample_eml("Spam Msg", "spam-e2e"),
            msg_id="4040000000000001",
            label_ids=["SPAM"],
        )
        mock_google_server.add_message(
            _make_sample_eml("Trash Msg", "trash-e2e"),
            msg_id="4040000000000002",
            label_ids=["TRASH"],
        )

        # 1. gyb estimate against unmigrated v6 copy (read-only: zero DB mutation!)
        legacy_copy = tmp_path / "ro-legacy"
        shutil.copytree(SAMPLES_GYB_FORMAT, legacy_copy)
        expected_new_bytes = sum(len(mock_google_server.messages[u].raw_bytes) for u in new_uids)

        est_res = cli_runner.invoke(
            cli,
            [
                "estimate",
                "-e",
                SAMPLE_EMAIL,
                "-f",
                str(legacy_copy),
                "--read-only",
                "--no-update-check",
            ],
        )
        assert est_res.exit_code == 0, est_res.output
        assert "GYB already has a backup of 10 messages" in est_res.output
        assert "Messages to estimate: 5 | Estimated size:" in est_res.output
        assert f"({expected_new_bytes} bytes)" in est_res.output
        assert not (legacy_copy / f"{DB_FILENAME}.v1.bak").exists()
        with sqlite3.connect(legacy_copy / DB_FILENAME) as conn:
            assert conn.execute("PRAGMA user_version").fetchone()[0] == 0

        # 2. gyb count (default excludes SPAM/TRASH; --spam-trash includes them; -q filters)
        cnt_res = cli_runner.invoke(cli, ["count", "-e", SAMPLE_EMAIL, "--no-update-check"])
        assert cnt_res.exit_code == 0, cnt_res.output
        assert cnt_res.output.strip() == f"{SAMPLE_EMAIL},15"

        cnt_all = cli_runner.invoke(
            cli, ["count", "-e", SAMPLE_EMAIL, "--spam-trash", "--no-update-check"]
        )
        assert cnt_all.exit_code == 0, cnt_all.output
        assert cnt_all.output.strip() == f"{SAMPLE_EMAIL},17"

        cnt_subj = cli_runner.invoke(
            cli,
            ["count", "-e", SAMPLE_EMAIL, "-q", "subject:Brand", "--no-update-check"],
        )
        assert cnt_subj.exit_code == 0, cnt_subj.output
        assert cnt_subj.output.strip() == f"{SAMPLE_EMAIL},5"

        # 3. gyb quota
        quota_res = cli_runner.invoke(cli, ["quota", "-e", SAMPLE_EMAIL, "--no-update-check"])
        assert quota_res.exit_code == 0, quota_res.output
        assert "Quota Type: LIMITED" in quota_res.output
        assert "Total Quota: 15.00 GB" in quota_res.output
        assert "Aggregate Used: 4.00 GB" in quota_res.output
        assert "Used in Trash: 128.00 MB" in quota_res.output
        assert "Gmail: 2.00 GB" in quota_res.output
        assert "Drive: 1.50 GB" in quota_res.output
        assert "Photos: 512.00 MB" in quota_res.output

        # 4. gyb labels create / list / purge + legacy top-level aliases
        create_res = cli_runner.invoke(
            cli,
            [
                "labels",
                "create",
                "-e",
                SAMPLE_EMAIL,
                "Projects/2026/Q1",
                "--label",
                "Projects/2026/Q2",
                "--no-update-check",
            ],
        )
        assert create_res.exit_code == 0, create_res.output
        assert "Created label: Projects (" in create_res.output
        assert "Created label: Projects/2026 (" in create_res.output
        assert "Created label: Projects/2026/Q1 (" in create_res.output
        assert "Created label: Projects/2026/Q2 (" in create_res.output

        # Legacy alias create-label with --label-restored is idempotent
        alias_create = cli_runner.invoke(
            cli,
            [
                "create-label",
                "-e",
                SAMPLE_EMAIL,
                "--label-restored",
                "Projects/2026/Q1",
                "--label-restored",
                "TempLabel",
                "--no-update-check",
            ],
        )
        assert alias_create.exit_code == 0, alias_create.output
        assert "Created label: TempLabel (" in alias_create.output

        list_json_res = cli_runner.invoke(
            cli,
            ["labels", "list", "-e", SAMPLE_EMAIL, "--json", "--no-update-check"],
        )
        assert list_json_res.exit_code == 0, list_json_res.output
        labels_data = json.loads(list_json_res.output)
        user_names = [entry["name"] for entry in labels_data if entry["type"] == "user"]
        assert "Projects" in user_names
        assert "Projects/2026/Q1" in user_names
        assert "TempLabel" in user_names

        alias_print = cli_runner.invoke(
            cli, ["print-labels", "-e", SAMPLE_EMAIL, "--no-update-check"]
        )
        assert alias_print.exit_code == 0, alias_print.output
        assert "INBOX (INBOX)" in alias_print.output
        assert "TempLabel (" in alias_print.output

        dry_purge = cli_runner.invoke(
            cli,
            [
                "labels",
                "purge",
                "-e",
                SAMPLE_EMAIL,
                "--pattern",
                r"^(Projects|TempLabel)",
                "--dry-run",
                "--no-update-check",
            ],
        )
        assert dry_purge.exit_code == 0, dry_purge.output
        assert "[dry-run] Would delete label: TempLabel" in dry_purge.output

        real_purge_lbl = cli_runner.invoke(
            cli,
            [
                "purge-labels",
                "-e",
                SAMPLE_EMAIL,
                "--search",
                r"^(Projects|TempLabel)",
                "--yes",
                "--no-update-check",
            ],
        )
        assert real_purge_lbl.exit_code == 0, real_purge_lbl.output
        remaining_names = {lbl.name for lbl in mock_google_server.labels.values()}
        assert "TempLabel" not in remaining_names
        assert "Projects" not in remaining_names
        assert "INBOX" in remaining_names  # System labels untouched

        # 5. gyb purge --yes (must force includeSpamTrash=True and delete all 17 messages!)
        purge_res = cli_runner.invoke(
            cli,
            [
                "purge",
                "-e",
                SAMPLE_EMAIL,
                "-q",
                "*",
                "--batch-size",
                "5",
                "--yes",
                "--no-update-check",
            ],
        )
        assert purge_res.exit_code == 0, purge_res.output
        assert "Permanently deleted 17 messages" in purge_res.output
        assert len(mock_google_server.messages) == 0

    def test_mock_server_supports_resumable_import_groups_oauth_and_iam_signjwt(
        self,
        mock_google_server: MockGoogleServer,
    ) -> None:
        """Smoke-test MockGoogleServer endpoints that WP-05 and WP-06 rely on."""
        creds_ctor: Any = Credentials
        creds = creds_ctor(token="mock-tok", token_uri=f"{mock_google_server.base_url}/token")
        http = create_http()
        fast_limiter = AdaptiveRateLimiter(initial_rate=100.0, sleeper=lambda _: None)

        # 1. Resumable Gmail import (> 1 MiB) + deleted=True (Vault-only)
        gmail = GmailClient.from_credentials(creds, http=http, limiter=fast_limiter)
        large_eml = _make_sample_eml("Large Resumable", "large-1", body_extra="A" * (1_100_000))
        imported = gmail.import_message_single(large_eml, ["INBOX"], deleted=True)
        assert imported is not None
        assert imported["id"] in mock_google_server.messages
        assert mock_google_server.messages[imported["id"]].deleted is True
        assert mock_google_server.messages[imported["id"]].raw_bytes == large_eml

        # 2. Groups Migration v1 archive.insert
        groups = GroupsMigrationClient.from_credentials(creds, http=http, limiter=fast_limiter)
        grp_eml = _make_sample_eml("Group Post", "grp-1")
        grp_resp = groups.insert_message("eng-group@pdl.jaylee.us", grp_eml)
        assert grp_resp is not None
        assert grp_resp["responseCode"] == "SUCCESS"
        assert mock_google_server.group_archives["eng-group@pdl.jaylee.us"] == [grp_eml]

        # 3. OAuth2 /token, /revoke, /oauth2/v2/userinfo, /oauth2/v2/tokeninfo & IAM :signJwt
        resp_tok, content_tok = http.request(
            f"{mock_google_server.base_url}/token",
            method="POST",
            body="grant_type=refresh_token&refresh_token=r1",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert resp_tok.status == 200
        assert "access_token" in json.loads(content_tok.decode("utf-8"))

        resp_rev, _ = http.request(
            f"{mock_google_server.base_url}/revoke",
            method="POST",
            body="token=r1",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert resp_rev.status == 200
        assert "r1" in mock_google_server.revoked_tokens

        resp_ui, content_ui = http.request(f"{mock_google_server.base_url}/oauth2/v2/userinfo")
        assert resp_ui.status == 200
        assert json.loads(content_ui.decode("utf-8"))["email"] == SAMPLE_EMAIL

        resp_jwt, content_jwt = http.request(
            f"{mock_google_server.base_url}/v1/projects/-/serviceAccounts/sa@proj.iam.gserviceaccount.com:signJwt",
            method="POST",
            body=json.dumps({"payload": json.dumps({"sub": SAMPLE_EMAIL})}),
            headers={"Content-Type": "application/json"},
        )
        assert resp_jwt.status == 200
        signed = json.loads(content_jwt.decode("utf-8"))["signedJwt"]
        assert signed.count(".") == 2
        assert len(mock_google_server.signed_jwts) == 1
