"""End-to-end integration tests for WP-05 restore and maintenance commands against MockGoogleServer.

Covers:
1. ``gyb restore`` from copies of ``samples/gyb-format/`` (read-only v6, auto-upgrade v6->v200,
   ``--cleanup``, ``--label-prefix``, ``--label-restored``, ``--vault``, cross-mailbox invalid
   ``threadId`` fallback, and mid-restore interruption + resume with zero duplicates).
2. ``gyb restore-mbox`` across copies of ``samples/vault-export-mbox/`` (53 XML-mapped messages +
   ``^DELETED`` Vault semantics), ``samples/google-takeout/`` (39 messages + ``X-Gmail-Labels``),
   and ``samples/historic-public-mbox/`` (``odd-mails.mbox`` with ``--cleanup`` +
   ``rfc2047-samples.mbox`` 8-bit/ISO-8859-1 headers).
3. ``gyb restore-group`` from both ``samples/gyb-format/`` and ``samples/google-takeout/``
   with ``--use-admin`` + oversized message soft-skip.
4. ``gyb upgrade-db`` and ``gyb reindex`` populating metadata, indexing untracked ``.eml`` files,
   and detecting tampered hashes.
"""

from __future__ import annotations

import email
import email.policy
import hashlib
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
from gyb.auth.store import save_token
from gyb.cli.main import cli
from gyb.storage.sqlite_repo import DB_FILENAME, SqliteBackupRepository
from tests.integration.mock_google_server import MockGoogleServer
from tests.problem_mbox_helper import (
    EXPECTED_GOOD_COUNT,
    assert_problem_mbox_html_report_valid,
    generate_problem_mbox,
)

SAMPLES_ROOT = Path(__file__).resolve().parents[1] / "samples"
SAMPLES_GYB_FORMAT = SAMPLES_ROOT / "gyb-format"
SAMPLES_VAULT_MBOX = SAMPLES_ROOT / "vault-export-mbox"
SAMPLES_TAKEOUT = SAMPLES_ROOT / "google-takeout"
SAMPLES_HISTORIC = SAMPLES_ROOT / "historic-public-mbox"

TARGET_EMAIL = "restore-target@pdl.jaylee.us"
ADMIN_EMAIL = "admin@pdl.jaylee.us"
GROUP_EMAIL = "eng-archive@pdl.jaylee.us"


def _seed_mock_credentials(config_dir: Path, email_addr: str, server: MockGoogleServer) -> None:
    """Save a valid 3LO OAuth token for ``email_addr`` pointing at ``server``."""
    creds_ctor: Any = Credentials
    creds = creds_ctor(
        token="mock-access-token",
        refresh_token="mock-refresh-token",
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
    save_token(config_dir, email_addr, creds)


@pytest.fixture
def mock_google_server(monkeypatch: pytest.MonkeyPatch) -> Iterator[MockGoogleServer]:
    """Start a local MockGoogleServer and redirect googleapiclient discovery to it."""
    with MockGoogleServer(userinfo_email=TARGET_EMAIL) as server:
        server.patch_discovery(monkeypatch)
        yield server


class TestE2ERestoreGybFormat:
    """End-to-end ``gyb restore`` tests against ``samples/gyb-format/``."""

    def test_e2e_restore_read_only_cleanup_prefix_restored_and_vault(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        mock_google_server: MockGoogleServer,
        tmp_path: Path,
    ) -> None:
        ro_copy = tmp_path / "gyb-ro"
        shutil.copytree(SAMPLES_GYB_FORMAT, ro_copy)
        # Corrupt Date header in the temp copy of baddate.eml so --cleanup actively repairs it
        # while --read-only guarantees the copy itself is never modified during restore.
        baddate_path = ro_copy / "2019/4/16/baddate.eml"
        baddate_path.write_bytes(
            baddate_path.read_bytes().replace(
                b"Date: Tue, 16 Apr 2019 17:47:58 -0400",
                b"Date: NOT-A-VALID-DATE",
                1,
            )
        )
        before_files = sorted(p.relative_to(ro_copy).as_posix() for p in ro_copy.rglob("*"))
        before_sha = hashlib.sha256((ro_copy / DB_FILENAME).read_bytes()).hexdigest()

        _seed_mock_credentials(isolated_env, TARGET_EMAIL, mock_google_server)

        res = cli_runner.invoke(
            cli,
            [
                "restore",
                "-e",
                TARGET_EMAIL,
                "-f",
                str(ro_copy),
                "--read-only",
                "--cleanup",
                "--cleanup-date",
                "Wed, 01 Jan 2020 00:00:00 +0000",
                "--cleanup-from",
                "GYB Test <test@gyb-restore.local>",
                "--label-prefix",
                "Archive",
                "--label-restored",
                "Restored",
                "--vault",
                "--no-update-check",
            ],
        )
        assert res.exit_code == 0, res.output
        assert "Restored 11 message(s)" in res.output

        # Source folder untouched (zero mutation, no .v1.bak, no local resume DB)
        after_files = sorted(p.relative_to(ro_copy).as_posix() for p in ro_copy.rglob("*"))
        after_sha = hashlib.sha256((ro_copy / DB_FILENAME).read_bytes()).hexdigest()
        assert after_files == before_files
        assert after_sha == before_sha

        # Resume DB stored in config_dir/resume/
        resume_files = list((isolated_env / "resume").glob(f"*{TARGET_EMAIL}-restored.sqlite"))
        assert len(resume_files) == 1

        # All 11 messages imported with deleted=True (Vault mode)
        assert len(mock_google_server.messages) == 11
        assert all(m.deleted for m in mock_google_server.messages.values())

        # Verify label creation & mapping:
        # "Archive" is in RESERVED_LABELS so base becomes "_Archive", UNREAD is NOT prefixed,
        # and "Restored" is attached to every restored message.
        id_to_name = {lbl.id: lbl.name for lbl in mock_google_server.labels.values()}
        all_user_names = {
            lbl.name for lbl in mock_google_server.labels.values() if lbl.type == "user"
        }
        assert "Restored" in all_user_names
        assert "_Archive" in all_user_names
        assert "_Archive/top" in all_user_names
        assert "_Archive/top/nested" in all_user_names
        assert "_Archive/señor" in all_user_names
        assert "_Archive/💩💩💩💩" in all_user_names

        for msg in mock_google_server.messages.values():
            names = {id_to_name[lid] for lid in msg.label_ids}
            assert "Restored" in names
            assert "_Archive/UNREAD" not in names

        # At least one message had UNREAD preserved unprefixed
        assert any(
            "UNREAD" in {id_to_name[lid] for lid in m.label_ids}
            for m in mock_google_server.messages.values()
        )
        # baddate.eml had its malformed Date repaired by --cleanup
        assert any(
            b"X-GYB-Orig-Msg-Date:" in m.raw_bytes for m in mock_google_server.messages.values()
        )

    def test_e2e_restore_auto_upgrade_interrupted_after_5_then_resumed_without_duplicates(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        mock_google_server: MockGoogleServer,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        work = tmp_path / "gyb-interrupt"
        shutil.copytree(SAMPLES_GYB_FORMAT, work)
        _seed_mock_credentials(isolated_env, TARGET_EMAIL, mock_google_server)

        # Simulate a mid-restore KeyboardInterrupt immediately after 5 messages succeed
        original_import = GmailClient.import_message_single
        imported_so_far = 0

        def _interrupt_after_5(
            self: GmailClient,
            raw_bytes: bytes,
            label_ids: Any,
            *,
            deleted: bool = False,
        ) -> dict[str, Any]:
            nonlocal imported_so_far
            if imported_so_far >= 5:
                raise KeyboardInterrupt("Simulated Ctrl-C after 5 messages")
            resp = original_import(
                self,
                raw_bytes,
                label_ids,
                deleted=deleted,
            )
            imported_so_far += 1
            return resp

        monkeypatch.setattr(GmailClient, "import_message_single", _interrupt_after_5)

        res1 = cli_runner.invoke(
            cli,
            [
                "restore",
                "-e",
                TARGET_EMAIL,
                "-f",
                str(work),
                "--batch-size",
                "1",
                "--no-update-check",
            ],
        )
        assert res1.exit_code == 4  # KeyboardInterrupt deterministic exit code
        assert len(mock_google_server.messages) == 5

        # Auto-upgrade from v6 -> v200 happened with .v1.bak preserved
        assert (work / f"{DB_FILENAME}.v1.bak").is_file()
        with sqlite3.connect(work / DB_FILENAME) as conn:
            assert conn.execute("PRAGMA user_version").fetchone()[0] == 200

        # Restore original method and resume with --batch-size 4 to finish remaining 6 messages
        monkeypatch.setattr(GmailClient, "import_message_single", original_import)
        res2 = cli_runner.invoke(
            cli,
            [
                "restore",
                "-e",
                TARGET_EMAIL,
                "-f",
                str(work),
                "--batch-size",
                "4",
                "--no-update-check",
            ],
        )
        assert res2.exit_code == 0, res2.output
        assert "Restored 6 message(s)" in res2.output
        assert len(mock_google_server.messages) == 11

        # Third run with resume active restores 0 messages
        res3 = cli_runner.invoke(
            cli,
            [
                "restore",
                "-e",
                TARGET_EMAIL,
                "-f",
                str(work),
                "--no-update-check",
            ],
        )
        assert res3.exit_code == 0, res3.output
        assert "Restored 0 message(s)" in res3.output
        assert len(mock_google_server.messages) == 11

    def test_e2e_restore_retries_invalid_cross_mailbox_thread_id(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        mock_google_server: MockGoogleServer,
        tmp_path: Path,
    ) -> None:
        work = tmp_path / "gyb-bad-thread"
        shutil.copytree(SAMPLES_GYB_FORMAT, work)
        _seed_mock_credentials(isolated_env, TARGET_EMAIL, mock_google_server)

        # Upgrade and inject cross-mailbox thread_ids that target server rejects
        with SqliteBackupRepository(work):
            pass
        with sqlite3.connect(work / DB_FILENAME) as conn:
            conn.execute("UPDATE messages SET thread_id = 'deadbeef00000001'")
            conn.commit()

        mock_google_server.reject_invalid_thread_ids = True
        mock_google_server.valid_thread_ids.add("1111111111111111")

        res = cli_runner.invoke(
            cli,
            [
                "restore",
                "-e",
                TARGET_EMAIL,
                "-f",
                str(work),
                "--batch-size",
                "5",
                "--no-update-check",
            ],
        )
        assert res.exit_code == 0, res.output
        assert "Restored 11 message(s)" in res.output
        assert len(mock_google_server.messages) == 11


class TestE2ERestoreMboxSamples:
    """End-to-end ``gyb restore-mbox`` tests across Vault, Takeout, and historic mbox fixtures."""

    def test_e2e_restore_mbox_google_vault_xml_and_deleted_semantics(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        mock_google_server: MockGoogleServer,
        tmp_path: Path,
    ) -> None:
        work = tmp_path / "vault-export"
        shutil.copytree(SAMPLES_VAULT_MBOX, work)
        _seed_mock_credentials(isolated_env, TARGET_EMAIL, mock_google_server)

        # Patch the first Document's Labels tag in our temp copy to include ^DELETED
        # so we verify per-message Vault deleted=True even when --vault is False!
        xml_files = list(work.glob("*.xml"))
        assert len(xml_files) == 1
        xml_text = xml_files[0].read_text(encoding="utf-8")
        needle = "TagName='Labels' TagDataType='Text' TagValue='^INBOX,^UNREAD'"
        assert needle in xml_text
        xml_files[0].write_text(
            xml_text.replace(
                needle,
                "TagName='Labels' TagDataType='Text' TagValue='^DELETED,^INBOX,^UNREAD,^OPENED'",
                1,
            ),
            encoding="utf-8",
        )

        res = cli_runner.invoke(
            cli,
            [
                "restore-mbox",
                "-e",
                TARGET_EMAIL,
                "-f",
                str(work),
                "--batch-size",
                "10",
                "--no-update-check",
            ],
        )
        assert res.exit_code == 0, res.output
        assert "Restored 53 message(s)" in res.output
        assert len(mock_google_server.messages) == 53

        id_to_name = {lbl.id: lbl.name for lbl in mock_google_server.labels.values()}
        deleted_msgs = [m for m in mock_google_server.messages.values() if m.deleted]
        assert len(deleted_msgs) == 1

        inbox_count = 0
        unread_count = 0
        ubuntu_count = 0
        for msg in mock_google_server.messages.values():
            names = {id_to_name[lid] for lid in msg.label_ids}
            assert "OPENED" not in names
            assert "^OPENED" not in names
            assert "DELETED" not in names
            if "INBOX" in names:
                inbox_count += 1
            if "UNREAD" in names:
                unread_count += 1
            if "ubuntu" in names:
                ubuntu_count += 1

        assert inbox_count == 53
        assert unread_count == 53
        assert ubuntu_count > 0

        # Resume skips all 53 messages without duplicating
        res_again = cli_runner.invoke(
            cli,
            [
                "restore-mbox",
                "-e",
                TARGET_EMAIL,
                "-f",
                str(work),
                "--no-update-check",
            ],
        )
        assert res_again.exit_code == 0, res_again.output
        assert "Restored 0 message(s)" in res_again.output
        assert len(mock_google_server.messages) == 53

    def test_e2e_restore_mbox_google_takeout_labels(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        mock_google_server: MockGoogleServer,
        tmp_path: Path,
    ) -> None:
        work = tmp_path / "takeout"
        shutil.copytree(SAMPLES_TAKEOUT, work)
        _seed_mock_credentials(isolated_env, TARGET_EMAIL, mock_google_server)

        res = cli_runner.invoke(
            cli,
            [
                "restore-mbox",
                "-e",
                TARGET_EMAIL,
                "-f",
                str(work),
                "--batch-size",
                "10",
                "--no-update-check",
            ],
        )
        assert res.exit_code == 0, res.output
        assert "Restored 39 message(s)" in res.output
        assert len(mock_google_server.messages) == 39

        user_label_names = {
            lbl.name for lbl in mock_google_server.labels.values() if lbl.type == "user"
        }
        assert "takeout" in user_label_names
        assert "1.Organizační" in user_label_names
        assert "3. Culture, Hledání ztraceného času" in user_label_names
        # Nested parent + child labels created for X/@s-itsolution.cz .../Procesy/...
        assert "X" in user_label_names
        assert "X/@s-itsolution.cz (2011-2015)" in user_label_names
        assert "X/@s-itsolution.cz (2011-2015)/Procesy" in user_label_names
        # Reserved "Archived" protected with "_"
        assert "_Archived" in user_label_names

    def test_e2e_restore_mbox_historic_odd_mails_cleanup_and_rfc2047(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        mock_google_server: MockGoogleServer,
        tmp_path: Path,
    ) -> None:
        _seed_mock_credentials(isolated_env, TARGET_EMAIL, mock_google_server)

        # 1. odd-mails.mbox (6 messages) with --cleanup and custom --cleanup-from
        odd_dir = tmp_path / "odd-mails"
        odd_dir.mkdir()
        shutil.copy2(SAMPLES_HISTORIC / "odd-mails.mbox", odd_dir / "odd-mails.mbox")

        res_odd = cli_runner.invoke(
            cli,
            [
                "restore-mbox",
                "-e",
                TARGET_EMAIL,
                "-f",
                str(odd_dir),
                "--cleanup",
                "--cleanup-from",
                "God of Thunder <thor@avengers.com>",
                "--cleanup-date",
                "Wed, 01 Jan 2020 00:00:00 +0000",
                "--no-update-check",
            ],
        )
        assert res_odd.exit_code == 0, res_odd.output
        assert "Restored 6 message(s)" in res_odd.output
        assert len(mock_google_server.messages) == 6

        parsed_froms: list[str] = []
        for msg in mock_google_server.messages.values():
            parsed = email.message_from_bytes(msg.raw_bytes, policy=email.policy.compat32)
            assert parsed["Message-ID"] is not None
            assert parsed["Date"] == "Wed, 01 Jan 2020 00:00:00 +0000"
            assert parsed["X-GYB-Changes"] is not None
            parsed_froms.append(str(parsed["From"]))

        # <notanemail> fell back to full cleanup_from;
        # unbracketed display name preserved with thor@avengers.com
        assert "God of Thunder <thor@avengers.com>" in parsed_froms
        assert "notbracketed <thor@avengers.com>" in parsed_froms

        # 2. rfc2047-samples.mbox (11 messages) with 8-bit / ISO-8859-1 headers & bodies
        rfc_dir = tmp_path / "rfc2047"
        rfc_dir.mkdir()
        shutil.copy2(SAMPLES_HISTORIC / "rfc2047-samples.mbox", rfc_dir / "rfc2047-samples.mbox")

        res_rfc = cli_runner.invoke(
            cli,
            [
                "restore-mbox",
                "-e",
                TARGET_EMAIL,
                "-f",
                str(rfc_dir),
                "--cleanup",
                "--batch-size",
                "5",
                "--no-update-check",
            ],
        )
        assert res_rfc.exit_code == 0, res_rfc.output
        assert "Restored 11 message(s)" in res_rfc.output
        assert len(mock_google_server.messages) == 17


class TestE2ERestoreGroup:
    """End-to-end ``gyb restore-group`` tests from SQLite and Takeout mbox sources."""

    def test_e2e_restore_group_from_gyb_format_and_takeout_with_oversized_skip(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        mock_google_server: MockGoogleServer,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # Seed credentials ONLY for ADMIN_EMAIL (proving --use-admin authenticates as admin!)
        _seed_mock_credentials(isolated_env, ADMIN_EMAIL, mock_google_server)

        # 1. Restore from copy of samples/gyb-format/ (11 messages)
        gyb_copy = tmp_path / "grp-gyb"
        shutil.copytree(SAMPLES_GYB_FORMAT, gyb_copy)

        res_gyb = cli_runner.invoke(
            cli,
            [
                "restore-group",
                "-e",
                GROUP_EMAIL,
                "--use-admin",
                ADMIN_EMAIL,
                "-f",
                str(gyb_copy),
                "--cleanup",
                "--no-update-check",
            ],
        )
        assert res_gyb.exit_code == 0, res_gyb.output
        assert f"Restored 11 message(s) to group {GROUP_EMAIL}" in res_gyb.output
        assert len(mock_google_server.group_archives[GROUP_EMAIL]) == 11

        # Re-running resumes and skips all 11
        res_gyb_resume = cli_runner.invoke(
            cli,
            [
                "restore-group",
                "-e",
                GROUP_EMAIL,
                "--use-admin",
                ADMIN_EMAIL,
                "-f",
                str(gyb_copy),
                "--no-update-check",
            ],
        )
        assert res_gyb_resume.exit_code == 0, res_gyb_resume.output
        assert f"Restored 0 message(s) to group {GROUP_EMAIL}" in res_gyb_resume.output
        assert len(mock_google_server.group_archives[GROUP_EMAIL]) == 11

        # 2. Restore from copy of samples/google-takeout/ + an oversized .eml (soft-skipped!)
        takeout_copy = tmp_path / "grp-takeout"
        shutil.copytree(SAMPLES_TAKEOUT, takeout_copy)

        # Lower discovery max size in test to 200 KB so an added 300 KB .eml triggers soft-skip
        def _small_limit(_self: GroupsMigrationClient) -> int:
            return 200_000

        monkeypatch.setattr(GroupsMigrationClient, "get_max_message_bytes", _small_limit)
        oversized_eml = (
            b"From: big@example.com\r\n"
            b"To: grp@example.com\r\n"
            b"Subject: Huge Attachment\r\n"
            b"Date: Wed, 01 Jan 2020 00:00:00 +0000\r\n"
            b"Message-ID: <huge@example.com>\r\n"
            b"\r\n" + b"Z" * 300_000
        )
        (takeout_copy / "zz_oversized.eml").write_bytes(oversized_eml)

        group2 = "takeout-group@pdl.jaylee.us"
        res_mbox = cli_runner.invoke(
            cli,
            [
                "restore-group",
                "-e",
                group2,
                "--use-admin",
                ADMIN_EMAIL,
                "-f",
                str(takeout_copy),
                "--no-update-check",
            ],
        )
        assert res_mbox.exit_code == 7, res_mbox.output
        assert "exceeds Groups Migration limit" in res_mbox.output
        assert f"Restored 39 message(s) to group {group2}" in res_mbox.output
        assert "1 oversized" in res_mbox.output
        assert len(mock_google_server.group_archives[group2]) == 39


class TestE2EMaintenanceCommands:
    """End-to-end CLI tests for ``gyb upgrade-db`` and ``gyb reindex``."""

    def test_e2e_upgrade_db_and_reindex_workflow(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        tmp_path: Path,
    ) -> None:
        work = tmp_path / "maint-gyb"
        shutil.copytree(SAMPLES_GYB_FORMAT, work)

        # 1. gyb upgrade-db --dry-run inspects v6 without modifying disk
        dry_res = cli_runner.invoke(
            cli,
            ["upgrade-db", "-f", str(work), "--dry-run", "--no-update-check"],
        )
        assert dry_res.exit_code == 0, dry_res.output
        assert "1.9x v6" in dry_res.output
        assert "11 messages" in dry_res.output
        assert not (work / f"{DB_FILENAME}.v1.bak").exists()

        # 2. gyb upgrade-db upgrades to v200 and preserves .v1.bak
        upg_res = cli_runner.invoke(
            cli,
            ["upgrade-db", "-f", str(work), "--keep-backup", "--no-update-check"],
        )
        assert upg_res.exit_code == 0, upg_res.output
        assert "Upgraded database" in upg_res.output
        assert "Messages migrated: 11" in upg_res.output
        assert (work / f"{DB_FILENAME}.v1.bak").is_file()

        # 3. Add a recovered untracked .eml file with a 16-hex Gmail ID filename
        added_eml = work / "2026/12/28/a1b2c3d4e5f60718.eml"
        added_eml.parent.mkdir(parents=True, exist_ok=True)
        added_bytes = (
            b"From: recovered@pdl.jaylee.us\r\n"
            b"To: gyb-travis-1@pdl.jaylee.us\r\n"
            b"Subject: Recovered Message\r\n"
            b"Date: Mon, 28 Dec 2026 12:00:00 +0000\r\n"
            b"Message-ID: <recovered-2026@pdl.jaylee.us>\r\n"
            b"\r\n"
            b"Recovered body\r\n"
        )
        added_eml.write_bytes(added_bytes)

        # 4. Run gyb reindex -> populates metadata on all 11 migrated rows + indexes added .eml
        reidx_res = cli_runner.invoke(
            cli,
            ["reindex", "-f", str(work), "--no-update-check"],
        )
        assert reidx_res.exit_code == 0, reidx_res.output
        assert "Total messages in database: 12" in reidx_res.output
        assert "Updated metadata rows: 11" in reidx_res.output
        assert "Indexed untracked .eml files: 1" in reidx_res.output

        with SqliteBackupRepository(work, read_only=True) as repo:
            assert repo.count_messages() == 12
            assert "a1b2c3d4e5f60718" in repo.existing_gmail_ids(["a1b2c3d4e5f60718"])
            all_msgs = list(repo.iter_messages_for_restore())
            for m in all_msgs:
                assert m.rfc822_msgid is not None
                assert m.size_bytes is not None
                assert m.size_bytes > 0
                assert m.sha256 is not None
                assert len(m.sha256) == 64

        # 5. Tamper with added .eml and verify --verify-hashes catches it repeatedly & exits 7
        added_eml.write_bytes(added_bytes + b"TAMPERED")
        verify_res = cli_runner.invoke(
            cli,
            ["reindex", "-f", str(work), "--verify-hashes", "--no-update-check"],
        )
        assert verify_res.exit_code == 7, verify_res.output
        assert "SHA-256 hash mismatches: 1" in verify_res.output
        assert "2026/12/28/a1b2c3d4e5f60718.eml" in verify_res.output

        # Running a second time must STILL detect the same tampering (hash not overwritten)
        verify_res2 = cli_runner.invoke(
            cli,
            ["reindex", "-f", str(work), "--verify-hashes", "--no-update-check"],
        )
        assert verify_res2.exit_code == 7, verify_res2.output
        assert "SHA-256 hash mismatches: 1" in verify_res2.output


class TestE2EProblemMboxHtmlReport:
    """End-to-end mixed good/problem MBOX restore verifying HTML report accuracy & formatting."""

    def test_e2e_problem_mbox_restore_generates_verified_html_report(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        mock_google_server: MockGoogleServer,
        tmp_path: Path,
    ) -> None:
        mock_google_server.strict_gmail_import_validation = True
        _seed_mock_credentials(isolated_env, TARGET_EMAIL, mock_google_server)

        mbox_dir = tmp_path / "problem-mbox"
        mbox_path = generate_problem_mbox(mbox_dir, target_email=TARGET_EMAIL)
        report_file = tmp_path / "reports" / "problem-restore-report.html"

        res = cli_runner.invoke(
            cli,
            [
                "restore-mbox",
                "-e",
                TARGET_EMAIL,
                "-f",
                str(mbox_dir),
                "--label-restored",
                "gyb-report-test",
                "--no-resume",
                "--report",
                str(report_file),
                "--no-update-check",
            ],
        )
        assert res.exit_code == 7, res.output
        assert f"Restored {EXPECTED_GOOD_COUNT} message(s) to {TARGET_EMAIL}" in res.output
        assert f"HTML report written to: {report_file.resolve()}" in res.output
        assert len(mock_google_server.messages) == EXPECTED_GOOD_COUNT

        assert_problem_mbox_html_report_valid(
            report_file,
            mbox_path=mbox_path,
            target_email=TARGET_EMAIL,
        )

    def test_e2e_restore_multipart_gzip_and_dynamic_discovery_maxsize(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        mock_google_server: MockGoogleServer,
        tmp_path: Path,
    ) -> None:
        _seed_mock_credentials(isolated_env, TARGET_EMAIL, mock_google_server)
        mock_google_server.gmail_import_max_size = "4KB"

        mbox_dir = tmp_path / "mp-gzip-mbox"
        mbox_dir.mkdir()
        small_8bit = (
            b"From: Caf\xc3\xa9 <cafe@example.com>\r\n"
            b"To: restore-target@pdl.jaylee.us\r\n"
            b"Subject: Multipart Gzip 8-Bit Test\r\n"
            b"Date: Tue, 29 Dec 2026 09:00:00 +0000\r\n"
            b"Message-ID: <mp-gz-ok@example.com>\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n"
            b"Content-Transfer-Encoding: 8bit\r\n\r\n"
            + (b"Caf\xc3\xa9 \xf0\x9f\x9a\x80 compression test line!\r\n" * 50)
        )
        assert 1024 < len(small_8bit) < 4096
        (mbox_dir / "01_ok.eml").write_bytes(small_8bit)

        too_big_for_4k = (
            b"From: Big <big@example.com>\r\n"
            b"To: restore-target@pdl.jaylee.us\r\n"
            b"Subject: Exceeds Dynamic 4KB Discovery Cap\r\n"
            b"Date: Tue, 29 Dec 2026 09:01:00 +0000\r\n"
            b"Message-ID: <mp-gz-big@example.com>\r\n\r\n" + (b"Z" * 5000)
        )
        (mbox_dir / "02_too_big.eml").write_bytes(too_big_for_4k)

        report_file = tmp_path / "mp-gzip-report.html"
        res = cli_runner.invoke(
            cli,
            [
                "restore-mbox",
                "-e",
                TARGET_EMAIL,
                "-f",
                str(mbox_dir),
                "--import-mode",
                "multipart",
                "-z",
                "--memory-limit",
                "16",
                "--report",
                str(report_file),
                "--no-update-check",
            ],
        )
        assert res.exit_code == 7, res.output
        assert "4.00 KB" in res.output
        assert "4,096 bytes" in res.output

        # Verify the <4KB message uploaded via /upload/...?uploadType=multipart with gzip
        # and preserved 8-bit UTF-8 bytes verbatim!
        assert len(mock_google_server.messages) == 1
        stored = next(iter(mock_google_server.messages.values()))
        assert b"Caf\xc3\xa9 \xf0\x9f\x9a\x80 compression test line!" in stored.raw_bytes
        assert stored.raw_bytes == small_8bit.replace(b"\r\n", b"\n")
        import_reqs = [
            r for r in mock_google_server.request_log if r.path.endswith("/messages/import")
        ]
        assert len(import_reqs) == 1
        assert import_reqs[0].path.startswith("/upload/gmail/v1/")
        assert import_reqs[0].query.get("uploadType") == ["multipart"]
        assert import_reqs[0].headers.get("content-encoding") == "gzip"

        html_text = report_file.read_text(encoding="utf-8")
        assert "4.00 KB (4,096 bytes)" in html_text
        assert "multipart" in html_text
        assert "compressed, saved" in html_text
        assert "16.00 MB" in html_text

    def test_e2e_restore_survives_single_message_403_and_reports_message(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        mock_google_server: MockGoogleServer,
        tmp_path: Path,
    ) -> None:
        """Reproduces #588 item 4: a 403 on one message during restore skips & names
        that message, restores the rest, and exits 7 instead of aborting anonymously.
        """
        _seed_mock_credentials(isolated_env, TARGET_EMAIL, mock_google_server)
        work = tmp_path / "restore-403"
        shutil.copytree(SAMPLES_GYB_FORMAT, work)
        report_file = tmp_path / "restore-403-report.html"

        mock_google_server.inject_failures(
            "/messages/import",
            status=403,
            reason="forbidden",
            count=1,
            message="Message rejected by Workspace policy",
        )

        res = cli_runner.invoke(
            cli,
            [
                "restore",
                "-e",
                TARGET_EMAIL,
                "-f",
                str(work),
                "--batch-size",
                "1",
                "--report",
                str(report_file),
                "--no-update-check",
            ],
        )
        assert res.exit_code == 7, res.output
        assert len(mock_google_server.messages) == 10
        assert ".eml" in res.output
        assert "HTTP 403" in res.output

        html_text = report_file.read_text(encoding="utf-8")
        assert "HTTP 403" in html_text
        assert "403 Forbidden" in html_text
        assert ".eml" in html_text

    def test_e2e_concurrent_restores_on_same_folder_prevent_duplicate_uploads(
        self,
        isolated_env: Path,
        mock_google_server: MockGoogleServer,
        tmp_path: Path,
    ) -> None:
        """Reproduces #588 item 5: two restores launched concurrently on the same
        folder must not both upload the same messages and both exit 0.
        """
        import threading

        from gyb.actions.restore import RestoreOptions, run_restore
        from gyb.config.settings import GlobalOptions
        from gyb.exceptions import StorageError
        from gyb.reporting import ReportOptions

        _seed_mock_credentials(isolated_env, TARGET_EMAIL, mock_google_server)
        work = tmp_path / "concurrent-restore"
        shutil.copytree(SAMPLES_GYB_FORMAT, work)

        # Gate the first import on MockGoogleServer until thread 2 attempts to start restore
        first_import_entered = threading.Event()
        release_first_import = threading.Event()
        orig_dispatch = mock_google_server._dispatch_route  # pyright: ignore[reportPrivateUsage]

        def _gated_dispatch(
            method: str,
            path: str,
            query: dict[str, list[str]],
            headers: dict[str, str],
            body: bytes,
        ) -> Any:
            if path.endswith("/messages/import") and not first_import_entered.is_set():
                first_import_entered.set()
                release_first_import.wait(timeout=5.0)
            return orig_dispatch(method, path, query, headers, body)

        mock_google_server._dispatch_route = _gated_dispatch  # type: ignore[method-assign]  # pyright: ignore[reportPrivateUsage]

        opts = GlobalOptions(
            email=TARGET_EMAIL,
            config_dir=isolated_env,
            quiet=True,
            no_update_check=True,
        )
        r_opts = RestoreOptions(
            folder=work,
            max_streams=1,
            report=ReportOptions(enabled=False),
        )

        t1_outcomes: list[Any] = []

        def _run_first() -> None:
            rep = run_restore(opts, r_opts)
            t1_outcomes.append(rep)

        t1 = threading.Thread(target=_run_first)
        t1.start()
        assert first_import_entered.wait(timeout=5.0)

        # Second concurrent restore fails immediately with StorageError (exit code 8)
        with pytest.raises(StorageError, match="Another GYB process is already using") as exc_info:
            run_restore(opts, r_opts)
        assert exc_info.value.exit_code == 8

        release_first_import.set()
        t1.join(timeout=10.0)
        assert len(t1_outcomes) == 1
        assert t1_outcomes[0].restored == 11
        # Exactly 11 messages uploaded — zero duplicates!
        assert len(mock_google_server.messages) == 11

    def test_e2e_restore_refuses_damaged_eml_and_exits_7(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        mock_google_server: MockGoogleServer,
        tmp_path: Path,
    ) -> None:
        """Reproduces #588 item 6: a damaged .eml whose bytes do not match the SHA-256
        in msg-db.sqlite must NOT be uploaded or marked restored, and restore must exit 7.
        """
        from gyb.config.constants import LabelType
        from gyb.storage.base import NewBackupMessage

        _seed_mock_credentials(isolated_env, TARGET_EMAIL, mock_google_server)
        folder = tmp_path / "damaged-eml-backup"
        good_raw = (
            b"From: sender@example.com\r\n"
            b"To: restore-target@pdl.jaylee.us\r\n"
            b"Subject: Intact Message\r\n"
            b"Date: Tue, 29 Dec 2026 10:00:00 +0000\r\n"
            b"Message-ID: <intact-1@example.com>\r\n\r\n"
            b"Intact body.\r\n"
        )
        orig_raw = (
            b"From: sender@example.com\r\n"
            b"To: restore-target@pdl.jaylee.us\r\n"
            b"Subject: Will Be Damaged\r\n"
            b"Date: Tue, 29 Dec 2026 10:01:00 +0000\r\n"
            b"Message-ID: <damaged-2@example.com>\r\n\r\n"
            b"Original undamaged body.\r\n"
        )
        with SqliteBackupRepository(folder, account_email="source@example.com") as repo:
            repo.store_messages(
                [
                    NewBackupMessage(
                        gmail_id="dddd000000000001",
                        thread_id=None,
                        internal_date_ms=1_704_067_200_000,
                        raw_bytes=good_raw,
                        labels=[("INBOX", LabelType.SYSTEM)],
                    ),
                    NewBackupMessage(
                        gmail_id="dddd000000000002",
                        thread_id=None,
                        internal_date_ms=1_704_067_300_000,
                        raw_bytes=orig_raw,
                        labels=[("INBOX", LabelType.SYSTEM)],
                    ),
                ]
            )
            by_gid = {m.gmail_id: m for m in repo.iter_messages_for_restore()}
            damaged_path = folder / by_gid["dddd000000000002"].rel_path
            damaged_path.write_bytes(orig_raw + b"CORRUPTED_BYTES\r\n")

        report_file = tmp_path / "damaged-report.html"
        res = cli_runner.invoke(
            cli,
            [
                "restore",
                "-e",
                TARGET_EMAIL,
                "-f",
                str(folder),
                "--report",
                str(report_file),
                "--no-update-check",
            ],
        )
        assert res.exit_code == 7, res.output
        assert "SHA-256 integrity mismatch" in res.output
        assert str(damaged_path.name) in res.output
        # Only the intact message was uploaded!
        assert len(mock_google_server.messages) == 1
        html_text = report_file.read_text(encoding="utf-8")
        assert "Corrupt File (SHA-256)" in html_text
        assert "SHA-256" in html_text

        # Explicit --skip-hash-check allows force-restoring the modified message
        res_skip = cli_runner.invoke(
            cli,
            [
                "restore",
                "-e",
                TARGET_EMAIL,
                "-f",
                str(folder),
                "--skip-hash-check",
                "--no-report",
                "--no-update-check",
            ],
        )
        assert res_skip.exit_code == 0, res_skip.output
        assert len(mock_google_server.messages) == 2
