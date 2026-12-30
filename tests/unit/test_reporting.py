"""Unit and CLI tests for HTML run report generation and failure diagnostics."""

from __future__ import annotations

import datetime as dt
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from gyb.actions.backup import BackupOptions, run_backup
from gyb.actions.restore import RestoreOptions, run_restore, run_restore_mbox
from gyb.actions.restore_group import RestoreGroupOptions, run_restore_group
from gyb.cli.main import cli
from gyb.config.constants import LabelType
from gyb.config.settings import GlobalOptions
from gyb.exceptions import ApiError, ConfigError
from gyb.reporting import (
    MessageFailure,
    ReportOptions,
    ReportStat,
    RunReportData,
    build_default_report_path,
    collect_client_environment,
    detect_install_mode,
    diagnose_failure,
    extract_message_summary_headers,
    format_invoked_command,
    render_html_report,
    resolve_report_options,
    write_html_report,
)
from gyb.storage.base import NewBackupMessage
from gyb.storage.sqlite_repo import SqliteBackupRepository
from tests.unit.test_actions_backup_mailbox_labels import FakeGmailClient as BackupFakeGmailClient
from tests.unit.test_actions_restore_and_maintenance import (
    FakeGmailClient as RestoreFakeGmailClient,
)
from tests.unit.test_actions_restore_and_maintenance import FakeGroupsClient


class TestReportingCore:
    """Core option validation, header extraction, diagnosis, and HTML rendering tests."""

    def test_report_options_validation_and_env_override(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        with pytest.raises(ConfigError, match="Cannot combine --no-report with --report"):
            ReportOptions(enabled=False, report_path=tmp_path / "r.html")

        with pytest.raises(ConfigError, match="cannot be empty"):
            resolve_report_options(report="   ")

        monkeypatch.setenv("GYB_NO_REPORT", "1")
        assert resolve_report_options().enabled is False
        # Explicit --report overrides GYB_NO_REPORT
        explicit = resolve_report_options(report=tmp_path)
        assert explicit.enabled is True
        assert explicit.report_path == tmp_path

        # --quiet disables default reports unless --report is explicitly provided
        monkeypatch.delenv("GYB_NO_REPORT", raising=False)
        assert resolve_report_options(quiet=True).enabled is False
        quiet_explicit = resolve_report_options(report="sub/my-report.html", quiet=True)
        assert quiet_explicit.enabled is True
        assert quiet_explicit.report_path == Path("sub/my-report.html")

        # Trailing slash marks non-existent path as a directory target
        dir_hint = resolve_report_options(report=f"{tmp_path / 'future-dir'}/")
        assert dir_hint.enabled is True
        assert dir_hint.report_is_dir is True

        default_opts = resolve_report_options()
        assert default_opts.enabled is True
        assert default_opts.report_path is None

    def test_default_report_path_uses_cwd_and_avoids_collisions(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.chdir(tmp_path)
        ts = dt.datetime(2026, 12, 29, 9, 15, 30, tzinfo=dt.UTC)
        p1 = build_default_report_path(
            action="backup", target_email="alice@example.com", timestamp=ts
        )
        assert p1 == tmp_path / "gyb-report-backup-alice@example.com-20261229-091530.html"

        p1.write_text("existing", encoding="utf-8")
        p2 = build_default_report_path(
            action="backup", target_email="alice@example.com", timestamp=ts
        )
        assert p2 == tmp_path / "gyb-report-backup-alice@example.com-20261229-091530-2.html"

    def test_extract_message_summary_headers_decodes_rfc2047_and_latin1(self) -> None:
        raw = (
            b"From: =?UTF-8?B?Sm9zw6kgR2FyY8OtYQ==?= <jose@example.com>\r\n"
            b"Subject: Quarterly Report \xa325.10\r\n"
            b"Date: Tue, 29 Dec 2026 09:00:00 +0000\r\n"
            b"Message-ID: <rep-123@example.com>\r\n"
            b"\r\n"
            b"Body text\r\n"
        )
        msg_id, subject, sender, date_hdr = extract_message_summary_headers(raw)
        assert msg_id == "<rep-123@example.com>"
        assert subject is not None
        assert "Quarterly Report" in subject
        assert "£25.10" in subject
        assert sender is not None
        assert "José García" in sender
        assert date_hdr == "Tue, 29 Dec 2026 09:00:00 +0000"

    @pytest.mark.parametrize(
        ("kwargs", "expected_snippet"),
        [
            ({"category": "missing_file"}, "missing from disk"),
            ({"category": "decode_error"}, "empty or unreadable raw MIME"),
            (
                {
                    "category": "group_upload",
                    "status_code": 413,
                    "error_message": "exceeds Groups Migration limit",
                    "size_bytes": 30_000_000,
                    "max_bytes": 26_214_400,
                },
                "25 MB",
            ),
            (
                {
                    "category": "restore_import",
                    "status_code": 400,
                    "error_message": (
                        "400: Invalid attachment. See support.google.com/mail/answer/6590"
                    ),
                },
                "virus/malware scanner",
            ),
            (
                {
                    "category": "restore_import",
                    "status_code": 400,
                    "error_message": "Expected a single 'From' header",
                },
                "exactly one valid From: header",
            ),
            (
                {
                    "category": "restore_import",
                    "status_code": 400,
                    "error_message": "The size of the Bcc header value (76666 bytes) exceeds 32768",
                },
                "--cleanup",
            ),
            (
                {
                    "category": "restore_import",
                    "status_code": 400,
                    "error_message": (
                        "Messages must not exceed 512000 total header bytes or 5000 header fields. "
                        "https://support.google.com/a?p=header-limits"
                    ),
                },
                "512 KB total across all headers",
            ),
            (
                {
                    "category": "restore_import",
                    "status_code": 400,
                    "error_message": "Invalid label: IMPORTANT",
                },
                "--label-prefix",
            ),
            (
                {
                    "category": "restore_import",
                    "status_code": 400,
                    "error_message": "Malformed Date header in RFC822 message",
                },
                "--cleanup",
            ),
            (
                {
                    "category": "backup_download",
                    "status_code": 404,
                    "reason": "notFound",
                    "error_message": "Not Found",
                },
                "deleted or auto-purged",
            ),
            (
                {
                    "category": "backup_download",
                    "status_code": 429,
                    "reason": "rateLimitExceeded",
                    "error_message": "Quota exceeded",
                },
                "--batch-size",
            ),
            (
                {
                    "category": "backup_download",
                    "status_code": 503,
                    "reason": "backendError",
                    "error_message": "Backend Error",
                },
                "transient server error",
            ),
        ],
    )
    def test_diagnose_failure_patterns(
        self,
        kwargs: dict[str, Any],
        expected_snippet: str,
    ) -> None:
        result = diagnose_failure(**kwargs)
        assert expected_snippet.lower() in result.lower()

    def test_extract_message_summary_headers_picks_earliest_blank_line(self) -> None:
        raw = (
            b"From: real@example.com\n"
            b"Subject: Real Header\n"
            b"\n"
            b"Message-ID: <fake-in-body@example.com>\r\n"
            b"Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n"
            b"\r\n"
            b"Body text\r\n"
        )
        msg_id, subject, sender, date_hdr = extract_message_summary_headers(raw)
        assert sender == "real@example.com"
        assert subject == "Real Header"
        assert msg_id is None
        assert date_hdr is None

    def test_render_html_report_escapes_untrusted_content(self, tmp_path: Path) -> None:
        now = dt.datetime(2026, 12, 29, 9, 0, 0, tzinfo=dt.UTC)
        xss = '<script>alert("xss")</script>'
        data = RunReportData(
            action="restore",
            title=f"GYB Restore Report — {xss}",
            target_email="user@example.com",
            folder=tmp_path,
            started_at=now,
            finished_at=now + dt.timedelta(seconds=12),
            stats=(ReportStat("Newly Restored", "5", tone="ok"),),
            failures=(
                MessageFailure(
                    category="restore_import",
                    location=f"/tmp/{xss}.eml",
                    error_response=f"400: {xss}",
                    likely_cause="Check headers.",
                    status_code=400,
                    subject=xss,
                    sender=xss,
                    message_id=f"<{xss}@example.com>",
                    size_bytes=2048,
                ),
            ),
            exit_code=7,
        )
        rendered = render_html_report(data)
        assert "<script>alert" not in rendered
        assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in rendered
        assert "Failure Summary by Likely Cause" in rendered
        assert "Permanent Message Failures (1)" in rendered
        assert "<th>Command</th>" in rendered
        assert "<th>Client OS</th>" in rendered
        assert "<th>Python / TLS</th>" in rendered
        assert "without duplicating completed messages" not in rendered
        assert "incremental/resumable" not in rendered

        # Verify client environment & command formatting helpers
        assert detect_install_mode() in {
            "Compiled binary",
            "Compiled binary (staticx)",
            "Python source (editable)",
            "Python source",
            "Python source (VCS)",
            "PyPI / package install",
        }
        assert format_invoked_command(["gyb", "restore", "-f", "/tmp/my dir"]) == (
            "gyb restore -f '/tmp/my dir'"
        )
        env_map = dict(collect_client_environment())
        assert "GYB Version" in env_map
        assert "Client OS" in env_map
        assert "Python / TLS" in env_map

        out_file = tmp_path / "custom" / "report.html"
        written = write_html_report(data, ReportOptions(enabled=True, report_path=out_file))
        assert written == out_file.resolve()
        assert out_file.is_file()
        assert "GYB Restore Report" in out_file.read_text(encoding="utf-8")


class TestReportingActionIntegration:
    """Verify HTML report generation across backup, restore, restore-mbox, and restore-group."""

    def test_backup_writes_default_cwd_report_and_respects_no_report(
        self,
        isolated_env: Path,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.delenv("GYB_NO_REPORT", raising=False)
        work_cwd = tmp_path / "cwd"
        work_cwd.mkdir()
        monkeypatch.chdir(work_cwd)

        fake = BackupFakeGmailClient()
        fake.add_message(
            "1111111111111111",
            raw_bytes=b"From: a@example.com\r\nSubject: Ok\r\n\r\nBody",
        )
        fake.add_message(
            "2222222222222222",
            raw_bytes=b"From: b@example.com\r\nSubject: Gone\r\n\r\nBody",
        )
        fake.fail_raw_ids.add("2222222222222222")

        lines: list[str] = []
        opts = GlobalOptions(email="alice@example.com", config_dir=isolated_env)
        rep = run_backup(
            opts,
            BackupOptions(folder=tmp_path / "bkp"),
            gmail=fake,  # type: ignore[arg-type]
            output_fn=lines.append,
        )
        assert rep.report_path is not None
        assert rep.report_path.is_absolute()
        assert rep.report_path.parent == work_cwd.resolve()
        assert rep.report_path.is_file()
        assert any(f"HTML report written to: {rep.report_path}" in line for line in lines)
        assert len(rep.failures) == 1
        assert rep.failures[0].location == "Gmail message ID: 2222222222222222"

        html_text = rep.report_path.read_text(encoding="utf-8")
        assert "GYB Backup Report — alice@example.com" in html_text
        assert "Gmail message ID: 2222222222222222" in html_text
        assert "deleted or auto-purged" in html_text

        # --quiet disables default HTML report when no --report path is given
        quiet_opts = GlobalOptions(email="alice@example.com", config_dir=isolated_env, quiet=True)
        rep_quiet = run_backup(
            quiet_opts,
            BackupOptions(folder=tmp_path / "bkp"),
            gmail=fake,  # type: ignore[arg-type]
            output_fn=lambda _: None,
        )
        assert rep_quiet.report_path is None

        # --quiet with explicit relative --report PATH writes report and returns full resolved path
        rep_quiet_explicit = run_backup(
            quiet_opts,
            BackupOptions(
                folder=tmp_path / "bkp",
                report=resolve_report_options(report="rel-reports/quiet-out.html", quiet=True),
            ),
            gmail=fake,  # type: ignore[arg-type]
            output_fn=lambda _: None,
        )
        assert rep_quiet_explicit.report_path is not None
        assert rep_quiet_explicit.report_path == (work_cwd / "rel-reports/quiet-out.html").resolve()
        assert rep_quiet_explicit.report_path.is_file()

        # --no-report suppresses file creation
        rep_disabled = run_backup(
            opts,
            BackupOptions(folder=tmp_path / "bkp", report=ReportOptions(enabled=False)),
            gmail=fake,  # type: ignore[arg-type]
            output_fn=lambda _: None,
        )
        assert rep_disabled.report_path is None

    def test_restore_and_restore_mbox_capture_exact_location_headers_and_cause(
        self,
        isolated_env: Path,
        tmp_path: Path,
    ) -> None:
        # 1. SQLite restore with one missing file and one 400 blocked attachment
        bkp_dir = tmp_path / "sql-bkp"
        with SqliteBackupRepository(bkp_dir, account_email="src@example.com") as repo:
            repo.store_messages(
                [
                    NewBackupMessage(
                        gmail_id="aaaa000000000001",
                        thread_id=None,
                        internal_date_ms=1_700_000_001_000,
                        raw_bytes=(
                            b"From: sender@example.com\r\n"
                            b"Subject: Blocked Zip\r\n"
                            b"Date: Tue, 29 Dec 2026 09:00:00 +0000\r\n"
                            b"Message-ID: <blocked@example.com>\r\n\r\nHi\r\n"
                        ),
                        labels=[("INBOX", LabelType.SYSTEM)],
                    ),
                    NewBackupMessage(
                        gmail_id="aaaa000000000002",
                        thread_id=None,
                        internal_date_ms=1_700_000_002_000,
                        raw_bytes=(
                            b"From: sender@example.com\r\n"
                            b"Subject: Missing EML\r\n"
                            b"Message-ID: <missing@example.com>\r\n\r\nGone\r\n"
                        ),
                        labels=[("INBOX", LabelType.SYSTEM)],
                    ),
                ]
            )
            msgs = list(repo.iter_messages_for_restore())
            missing_msg = next(m for m in msgs if m.gmail_id == "aaaa000000000002")
            (bkp_dir / missing_msg.rel_path).unlink()

        fake_gmail = RestoreFakeGmailClient()

        def _reject_attachment(
            _raw: bytes, _lids: Any, _del: bool, _tid: str | None
        ) -> dict[str, Any] | None:
            raise ApiError(
                "400: Invalid attachment. Please check https://support.google.com/mail/answer/6590",
                status_code=400,
                reason="invalidArgument",
            )

        fake_gmail.single_hook = _reject_attachment

        report_file = tmp_path / "out" / "restore-report.html"
        rep = run_restore(
            GlobalOptions(email="dest@example.com", config_dir=isolated_env),
            RestoreOptions(
                folder=bkp_dir,
                report=ReportOptions(enabled=True, report_path=report_file),
            ),
            gmail=fake_gmail,  # type: ignore[arg-type]
        )
        assert rep.report_path == report_file.resolve()
        assert report_file.is_file()
        assert len(rep.failures) == 2

        html_text = report_file.read_text(encoding="utf-8")
        assert "aaaa000000000001.eml" in html_text
        assert "aaaa000000000002.eml" in html_text
        assert "Blocked Zip" in html_text
        assert "&lt;blocked@example.com&gt;" in html_text
        assert "virus/malware scanner" in html_text
        assert "missing from disk" in html_text

        # 2. MBOX restore records exact mbox path + message #index
        mbox_dir = tmp_path / "mbox-src"
        mbox_dir.mkdir()
        mbox_path = mbox_dir / "archive.mbox"
        mbox_path.write_bytes(
            b"From a@example.com Tue Dec 29 09:00:00 2026\n"
            b"From: a@example.com\n"
            b"Subject: First Mbox Msg\n"
            b"Message-ID: <mbox1@example.com>\n\nHello\n\n"
            b"From b@example.com Tue Dec 29 09:05:00 2026\n"
            b"From: b@example.com\n"
            b"Subject: Huge Bcc Header\n"
            b"Message-ID: <mbox2@example.com>\n\nWorld\n"
        )

        fake_gmail2 = RestoreFakeGmailClient()

        def _reject_second(
            raw: bytes, _lids: Any, _del: bool, _tid: str | None
        ) -> dict[str, Any] | None:
            if b"Huge Bcc Header" in raw:
                raise ApiError(
                    "The size of the Bcc header value (76666 bytes) exceeds 32768",
                    status_code=400,
                    reason="invalidArgument",
                )
            return {"id": "ok-1"}

        fake_gmail2.single_hook = _reject_second
        rep_dir = tmp_path / "reports-dir"
        rep_mbox = run_restore_mbox(
            GlobalOptions(email="dest@example.com", config_dir=isolated_env),
            RestoreOptions(
                folder=mbox_dir,
                report=ReportOptions(enabled=True, report_path=rep_dir, report_is_dir=True),
            ),
            gmail=fake_gmail2,  # type: ignore[arg-type]
        )
        assert rep_mbox.report_path is not None
        assert rep_mbox.report_path.parent == rep_dir.resolve()
        mbox_html = rep_mbox.report_path.read_text(encoding="utf-8")
        assert f"{mbox_path} (message #2)" in mbox_html
        assert "Huge Bcc Header" in mbox_html
        assert "32,768 bytes per individual header" in mbox_html

    def test_restore_group_report_option_and_cli_relative_path(
        self,
        isolated_env: Path,
        cli_runner: CliRunner,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        src = tmp_path / "grp-src"
        src.mkdir()
        big_eml = src / "oversized.eml"
        big_eml.write_bytes(
            b"From: big@example.com\r\n"
            b"Subject: Giant Video\r\n"
            b"Message-ID: <giant@example.com>\r\n\r\n" + b"X" * 5000
        )

        fake_groups = FakeGroupsClient(max_bytes=1024)
        rep_dir = tmp_path / "grp-reports"
        rep_dir.mkdir()
        rep = run_restore_group(
            GlobalOptions(
                email="team@example.com",
                use_admin="admin@example.com",
                config_dir=isolated_env,
            ),
            RestoreGroupOptions(
                folder=src,
                report=ReportOptions(enabled=True, report_path=rep_dir),
            ),
            groups_client=fake_groups,  # type: ignore[arg-type]
        )
        assert rep.report_path is not None
        assert rep.report_path.parent == rep_dir.resolve()
        grp_html = rep.report_path.read_text(encoding="utf-8")
        assert "Giant Video" in grp_html
        assert str(big_eml) in grp_html
        assert "25 MB" in grp_html

        # CLI validation rejects mutually exclusive --report + --no-report (exit 3)
        res_bad = cli_runner.invoke(
            cli,
            [
                "backup",
                "-e",
                "user@example.com",
                "--report",
                str(tmp_path / "a.html"),
                "--no-report",
                "--no-update-check",
            ],
        )
        assert res_bad.exit_code == 3
        assert "Cannot combine --no-report with --report" in res_bad.output

        # CLI relative --report PATH works even when GYB_NO_REPORT=1 and prints full resolved path
        def _fake_groups_builder(*_a: Any, **_kw: Any) -> FakeGroupsClient:
            return FakeGroupsClient(max_bytes=1024)

        monkeypatch.setattr("gyb.actions.restore_group.build_groups_client", _fake_groups_builder)
        monkeypatch.chdir(tmp_path)
        res_cli = cli_runner.invoke(
            cli,
            [
                "restore-group",
                "-e",
                "team@example.com",
                "--use-admin",
                "admin@example.com",
                "-f",
                str(src),
                "--report",
                "cli-reports/",
                "--no-update-check",
            ],
        )
        assert res_cli.exit_code == 7, res_cli.output
        cli_rep_dir = (tmp_path / "cli-reports").resolve()
        generated = list(cli_rep_dir.glob("gyb-report-restore-group-team@example.com-*.html"))
        assert len(generated) == 1
        assert f"HTML report written to: {generated[0]}" in res_cli.output
        assert "Giant Video" in generated[0].read_text(encoding="utf-8")
