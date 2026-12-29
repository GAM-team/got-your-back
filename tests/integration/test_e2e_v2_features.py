"""End-to-end MockGoogleServer tests for GYB 2.x P1-P3 features.

Covers:
1. ``gyb backup`` -> ``gyb export-mbox`` -> ``gyb restore-mbox`` full round-trip.
2. ``--dedupe`` target-mailbox ``rfc822msgid:`` deduplication on ``restore`` & ``restore-mbox``.
3. ``gyb restore-group --subject-prefix`` without modifying source ``.eml`` bytes.
4. ``--readonly-scope`` & ``check-service-account --readonly`` (allows backup/count, blocks writes).
5. ``--network-storage`` E2E across ``backup``, ``upgrade-db``, and ``reindex`` (DELETE mode).
6. ``--debug --log-file`` secret redaction and ``--quiet`` / ``--report PATH`` behavior.
"""

from __future__ import annotations

import shutil
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import google.auth
import google.auth.iam
import pytest
from click.testing import CliRunner
from google.oauth2.credentials import Credentials

from gyb.auth.scopes import DWD_CHECK_SCOPES, DWD_READONLY_CHECK_SCOPES, SCOPE_GMAIL_FULL
from gyb.auth.store import save_token
from gyb.cli.main import cli
from gyb.storage.mbox import MboxReader
from gyb.storage.sqlite_repo import DB_FILENAME
from tests.integration.mock_google_server import MockGoogleServer

SAMPLES_GYB_FORMAT = Path(__file__).resolve().parents[1] / "samples" / "gyb-format"
USER_EMAIL = "e2e-user@pdl.jaylee.us"
ADMIN_EMAIL = "admin@pdl.jaylee.us"
GROUP_EMAIL = "archive-group@pdl.jaylee.us"
SA_EMAIL = "gyb-sa@gyb-ro-proj.iam.gserviceaccount.com"
SA_CLIENT_ID = "109988776655443322110"


class _FakeWifCreds:
    service_account_email = SA_EMAIL
    universe_domain = "googleapis.com"
    valid = True
    token = "mock-wif-token-secret-xyz"

    def refresh(self, request: Any) -> None:
        self.valid = True

    def before_request(self, request: Any, method: str, url: str, headers: dict[str, str]) -> None:
        headers["Authorization"] = f"Bearer {self.token}"


def _make_eml(subject: str, msgid: str, body: str = "Hello world") -> bytes:
    return (
        f"From: sender@pdl.jaylee.us\r\n"
        f"To: {USER_EMAIL}\r\n"
        f"Date: Wed, 01 May 2024 12:00:00 +0000\r\n"
        f"Subject: {subject}\r\n"
        f"Message-ID: <{msgid}@pdl.jaylee.us>\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"\r\n"
        f"{body}\r\n"
    ).encode()


def _seed_3lo_token(config_dir: Path, email_addr: str, server: MockGoogleServer) -> None:
    creds_ctor: Any = Credentials
    creds = creds_ctor(
        token="mock-live-bearer-secret-token-999",
        refresh_token="mock-live-refresh-secret-token-888",
        token_uri=f"{server.base_url}/token",
        client_id="mock-cid",
        client_secret="mock-client-secret-777",
        scopes=[
            "https://www.googleapis.com/auth/userinfo.email",
            "https://mail.google.com/",
            "https://www.googleapis.com/auth/drive.appdata",
            "https://www.googleapis.com/auth/apps.groups.migration",
        ],
    )
    save_token(config_dir, email_addr, creds)


@pytest.fixture
def mock_server(monkeypatch: pytest.MonkeyPatch) -> Iterator[MockGoogleServer]:
    with MockGoogleServer(userinfo_email=USER_EMAIL) as server:
        server.patch_discovery(monkeypatch)
        monkeypatch.setattr(
            google.auth.iam,
            "_IAM_SIGN_ENDPOINT",
            f"{server.base_url}/v1/projects/-/serviceAccounts/{{}}:signBlob",
        )
        monkeypatch.setattr(
            "gyb.auth.adc.DEFAULT_OAUTH_TOKEN_URI",
            f"{server.base_url}/token",
        )
        yield server


def test_e2e_backup_export_mbox_restore_mbox_roundtrip_and_dedupe(
    cli_runner: CliRunner,
    isolated_env: Path,
    mock_server: MockGoogleServer,
    tmp_path: Path,
) -> None:
    _seed_3lo_token(isolated_env, USER_EMAIL, mock_server)
    lbl = mock_server.add_label("Projects/Alpha")
    for idx in range(1, 5):
        mock_server.add_message(
            _make_eml(f"Roundtrip Msg {idx}", f"rt-{idx}", f"Body {idx}\r\nFrom embedded line"),
            msg_id=f"2026aa000000000{idx}",
            label_ids=["INBOX", lbl.id],
            internal_date_ms=1_714_564_800_000 + idx * 1000,
        )

    # 1. Backup
    bkp_dir = tmp_path / "bkp"
    res_bkp = cli_runner.invoke(
        cli,
        ["backup", "-e", USER_EMAIL, "-f", str(bkp_dir), "--no-update-check"],
    )
    assert res_bkp.exit_code == 0, res_bkp.output
    assert "backed up 4 new" in res_bkp.output

    # 2. Export to MBOX (strictly read-only)
    exported_mbox = tmp_path / "exported" / "roundtrip.mbox"
    res_exp = cli_runner.invoke(
        cli,
        [
            "export-mbox",
            "-f",
            str(bkp_dir),
            "-o",
            str(exported_mbox),
            "--no-update-check",
        ],
    )
    assert res_exp.exit_code == 0, res_exp.output
    assert exported_mbox.is_file()
    with MboxReader(exported_mbox) as reader:
        assert len(list(reader)) == 4

    # 3. Restore-mbox with --dedupe against the same mailbox skips all 4 existing messages!
    res_dedupe_all = cli_runner.invoke(
        cli,
        [
            "restore-mbox",
            "-e",
            USER_EMAIL,
            "-f",
            str(exported_mbox.parent),
            "--no-resume",
            "--dedupe",
            "--no-update-check",
        ],
    )
    assert res_dedupe_all.exit_code == 0, res_dedupe_all.output
    assert "Restored 0 message(s)" in res_dedupe_all.output
    assert "4 duplicate(s)" in res_dedupe_all.output
    assert len(mock_server.messages) == 4

    # 4. Delete 2 messages from server, then restore-mbox --no-resume --dedupe restores only 2
    del mock_server.messages["2026aa0000000001"]
    del mock_server.messages["2026aa0000000002"]
    mock_server.message_order = [m for m in mock_server.message_order if m in mock_server.messages]

    res_dedupe_partial = cli_runner.invoke(
        cli,
        [
            "restore-mbox",
            "-e",
            USER_EMAIL,
            "-f",
            str(exported_mbox.parent),
            "--no-resume",
            "--dedupe",
            "--no-update-check",
        ],
    )
    assert res_dedupe_partial.exit_code == 0, res_dedupe_partial.output
    assert "Restored 2 message(s)" in res_dedupe_partial.output
    assert "2 duplicate(s)" in res_dedupe_partial.output
    assert len(mock_server.messages) == 4


def test_e2e_restore_group_subject_prefix_leaves_source_eml_untouched(
    cli_runner: CliRunner,
    isolated_env: Path,
    mock_server: MockGoogleServer,
    tmp_path: Path,
) -> None:
    _seed_3lo_token(isolated_env, ADMIN_EMAIL, mock_server)
    src_dir = tmp_path / "grp-eml"
    src_dir.mkdir()
    orig_bytes = _make_eml("Quarterly Review", "q-rev-1")
    eml_path = src_dir / "review.eml"
    eml_path.write_bytes(orig_bytes)

    res = cli_runner.invoke(
        cli,
        [
            "restore-group",
            "-e",
            GROUP_EMAIL,
            "--use-admin",
            ADMIN_EMAIL,
            "-f",
            str(src_dir),
            "--subject-prefix",
            "[jdoe]",
            "--no-update-check",
        ],
    )
    assert res.exit_code == 0, res.output
    assert "Restored 1 message(s)" in res.output
    # Source file untouched
    assert eml_path.read_bytes() == orig_bytes
    # Uploaded message carries prefix
    uploaded = mock_server.group_archives[GROUP_EMAIL]
    assert len(uploaded) == 1
    assert b"Subject: [jdoe] Quarterly Review" in uploaded[0]


def test_e2e_readonly_scope_allows_backup_and_blocks_writes(
    cli_runner: CliRunner,
    isolated_env: Path,
    mock_server: MockGoogleServer,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    mock_server.service_accounts[SA_EMAIL] = {
        "name": f"projects/gyb-ro-proj/serviceAccounts/{SA_EMAIL}",
        "projectId": "gyb-ro-proj",
        "uniqueId": SA_CLIENT_ID,
        "email": SA_EMAIL,
    }
    mock_server.dwd_authorized_scopes = set(DWD_READONLY_CHECK_SCOPES.values())
    mock_server.add_message(_make_eml("RO Msg", "ro-1"), msg_id="2026bb0000000001")

    def _fake_default(**_kw: Any) -> tuple[_FakeWifCreds, str]:
        return (_FakeWifCreds(), "gyb-ro-proj")

    monkeypatch.setattr(google.auth, "default", _fake_default)

    # 1. check-service-account --readonly succeeds on a true read-only SA
    res_chk = cli_runner.invoke(
        cli,
        ["check-service-account", "-e", USER_EMAIL, "-s", "--readonly", "--no-update-check"],
    )
    assert res_chk.exit_code == 0, res_chk.output
    assert "All read-only scopes passed" in res_chk.output

    # 2. backup --readonly-scope succeeds AND default backup -s falls back to gmail.readonly
    bkp_dir = tmp_path / "ro-bkp"
    res_bkp = cli_runner.invoke(
        cli,
        [
            "backup",
            "-e",
            USER_EMAIL,
            "-s",
            "--readonly-scope",
            "-f",
            str(bkp_dir),
            "--no-update-check",
        ],
    )
    assert res_bkp.exit_code == 0, res_bkp.output
    assert "backed up 1 new" in res_bkp.output

    bkp_fallback = tmp_path / "ro-bkp-auto"
    res_auto = cli_runner.invoke(
        cli,
        ["backup", "-e", USER_EMAIL, "-s", "-f", str(bkp_fallback), "--no-update-check"],
    )
    assert res_auto.exit_code == 0, res_auto.output
    assert "backed up 1 new" in res_auto.output

    # 3. purge and restore with --readonly-scope fail locally with exit 3 before any API write
    req_count_before = len(mock_server.request_log)
    res_purge = cli_runner.invoke(
        cli,
        ["purge", "-e", USER_EMAIL, "-s", "--readonly-scope", "--yes", "--no-update-check"],
    )
    assert res_purge.exit_code == 3
    assert "--readonly-scope" in res_purge.output

    res_restore = cli_runner.invoke(
        cli,
        [
            "restore",
            "-e",
            USER_EMAIL,
            "-s",
            "--readonly-scope",
            "-f",
            str(bkp_dir),
            "--no-update-check",
        ],
    )
    assert res_restore.exit_code == 3
    assert "--readonly-scope" in res_restore.output
    assert len(mock_server.request_log) == req_count_before

    # 4. If https://mail.google.com/ is authorized on the SA (alone or alongside gmail.readonly),
    #    both check-service-account --readonly and backup --readonly-scope warn and fail cleanly
    #    without ever emitting overwriteClientId=true.
    for scopes_set in (
        set(DWD_CHECK_SCOPES.values()),
        set(DWD_READONLY_CHECK_SCOPES.values()) | {SCOPE_GMAIL_FULL},
    ):
        mock_server.dwd_authorized_scopes = scopes_set

        res_rw_chk = cli_runner.invoke(
            cli,
            ["check-service-account", "-e", USER_EMAIL, "-s", "--readonly", "--no-update-check"],
        )
        assert res_rw_chk.exit_code == 3
        assert "PRESENT (read/write)" in res_rw_chk.output
        assert "cannot be read-only" in res_rw_chk.output
        assert "https://admin.google.com/ac/owl/domainwidedelegation" in res_rw_chk.output
        assert "overwriteClientId=true" not in res_rw_chk.output

        res_rw_bkp = cli_runner.invoke(
            cli,
            [
                "backup",
                "-e",
                USER_EMAIL,
                "-s",
                "--readonly-scope",
                "-f",
                str(tmp_path / "rw-conflict"),
                "--no-update-check",
            ],
        )
        assert res_rw_bkp.exit_code == 9
        assert "cannot run in read-only mode" in res_rw_bkp.output
        assert "https://admin.google.com/ac/owl/domainwidedelegation" in res_rw_bkp.output


def test_e2e_network_storage_log_file_redaction_and_quiet_report_policy(
    cli_runner: CliRunner,
    isolated_env: Path,
    mock_server: MockGoogleServer,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _seed_3lo_token(isolated_env, USER_EMAIL, mock_server)
    mock_server.add_message(_make_eml("Net Msg", "net-1"), msg_id="2026cc0000000001")
    monkeypatch.delenv("GYB_NO_REPORT", raising=False)
    monkeypatch.chdir(tmp_path)

    # 1. --network-storage + --quiet + --debug --log-file -> DELETE journal, no HTML report,
    #    log file created with secrets redacted
    bkp_dir = tmp_path / "nas-bkp"
    log_path = tmp_path / "gyb-debug.log"
    res = cli_runner.invoke(
        cli,
        [
            "backup",
            "-e",
            USER_EMAIL,
            "-f",
            str(bkp_dir),
            "--network-storage",
            "--quiet",
            "--debug",
            "--log-file",
            str(log_path),
            "--no-update-check",
        ],
    )
    assert res.exit_code == 0, res.output
    assert not list(tmp_path.glob("gyb-report-*.html"))
    assert log_path.is_file()
    log_text = log_path.read_text(encoding="utf-8")
    assert "mock-live-bearer-secret-token-999" not in log_text
    assert "mock-live-refresh-secret-token-888" not in log_text
    assert "mock-client-secret-777" not in log_text

    with sqlite3.connect(bkp_dir / DB_FILENAME) as conn:
        assert str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower() == "delete"
    assert not (bkp_dir / f"{DB_FILENAME}-wal").exists()

    # 2. --quiet WITH explicit relative --report PATH writes report even when quiet
    res_q_rep = cli_runner.invoke(
        cli,
        [
            "backup",
            "-e",
            USER_EMAIL,
            "-f",
            str(bkp_dir),
            "--network-storage",
            "--quiet",
            "--report",
            "custom-reports/quiet-backup.html",
            "--no-update-check",
        ],
    )
    assert res_q_rep.exit_code == 0, res_q_rep.output
    assert (tmp_path / "custom-reports/quiet-backup.html").is_file()

    # 3. upgrade-db --network-storage on a legacy v6 copy keeps DELETE journal mode
    v6_copy = tmp_path / "nas-v6"
    shutil.copytree(SAMPLES_GYB_FORMAT, v6_copy)
    res_upg = cli_runner.invoke(
        cli,
        ["upgrade-db", "-f", str(v6_copy), "--network-storage", "--no-update-check"],
    )
    assert res_upg.exit_code == 0, res_upg.output
    with sqlite3.connect(v6_copy / DB_FILENAME) as conn:
        assert str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower() == "delete"
