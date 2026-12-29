"""Unit tests for backup, count, estimate, quota, purge, and labels actions and CLI."""

from __future__ import annotations

import base64
import json
import shutil
import sqlite3
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from gyb.actions import (
    default_backup_folder,
    require_email,
    resolve_credentials,
)
from gyb.actions.backup import BackupOptions, run_backup
from gyb.actions.inspect_mailbox import (
    CountOptions,
    EstimateOptions,
    run_count,
    run_estimate,
    run_quota,
)
from gyb.actions.labels import (
    LabelsPurgeOptions,
    run_labels_create,
    run_labels_list,
    run_labels_purge,
)
from gyb.actions.purge import PurgeOptions, run_purge
from gyb.api.concurrency import StreamItem, StreamResult
from gyb.api.drive import QuotaReport, ServiceQuotaUsage
from gyb.api.gmail import GmailLabel
from gyb.cli.main import cli
from gyb.config.constants import AuthMode, LabelType
from gyb.config.settings import GlobalOptions
from gyb.exceptions import AccountMismatchError, ApiError, ConfigError
from gyb.storage.sqlite_repo import SqliteBackupRepository

SAMPLES_GYB_FORMAT = Path(__file__).resolve().parents[2] / "samples" / "gyb-format"


def _make_raw_eml(subject: str, msgid: str) -> bytes:
    return (
        f"From: sender@example.com\r\n"
        f"To: alice@example.com\r\n"
        f"Subject: {subject}\r\n"
        f"Date: Tue, 16 Apr 2019 17:48:21 +0000\r\n"
        f"Message-ID: <{msgid}@example.com>\r\n"
        f"\r\n"
        f"Body for {subject}\r\n"
    ).encode()


class FakeGmailClient:
    """In-memory fake matching the ``GmailClient`` surface used by WP-04 actions."""

    def __init__(self) -> None:
        self.labels: list[GmailLabel] = [
            GmailLabel(id="INBOX", name="INBOX", label_type=LabelType.SYSTEM),
            GmailLabel(id="SENT", name="SENT", label_type=LabelType.SYSTEM),
            GmailLabel(id="STARRED", name="STARRED", label_type=LabelType.SYSTEM),
            GmailLabel(id="Label_1", name="Work", label_type=LabelType.USER),
        ]
        self.messages: dict[str, dict[str, Any]] = {}
        self.list_calls: list[dict[str, Any]] = []
        self.raw_stream_calls: list[tuple[list[str], int]] = []
        self.minimal_stream_calls: list[tuple[list[str], str]] = []
        self.deleted_batches: list[list[str]] = []
        self.created_labels: list[str] = []
        self.deleted_label_ids: list[str] = []
        self.fail_raw_ids: set[str] = set()
        self.fail_minimal_ids: set[str] = set()
        self.duplicate_on_create: set[str] = set()

    def add_message(
        self,
        msg_id: str,
        *,
        raw_bytes: bytes,
        label_ids: Sequence[str] = ("INBOX",),
        thread_id: str | None = None,
        internal_date_ms: int = 1_555_436_901_000,
    ) -> None:
        self.messages[msg_id] = {
            "id": msg_id,
            "threadId": thread_id or msg_id,
            "labelIds": list(label_ids),
            "internalDate": str(internal_date_ms),
            "sizeEstimate": len(raw_bytes),
            "raw": base64.urlsafe_b64encode(raw_bytes).decode("ascii"),
        }

    def list_message_ids(
        self,
        query: str = "",
        *,
        include_spam_trash: bool = False,
        max_results: int = 500,
        on_page: Callable[[int], None] | None = None,
    ) -> list[str]:
        self.list_calls.append(
            {
                "query": query,
                "include_spam_trash": include_spam_trash,
                "max_results": max_results,
            }
        )
        ids = list(self.messages.keys())
        if on_page is not None:
            on_page(len(ids))
        return ids

    def list_labels(self) -> list[GmailLabel]:
        return list(self.labels)

    def create_label(self, name: str) -> GmailLabel:
        if name.lower() in self.duplicate_on_create:
            raise ApiError("Label exists", status_code=409, reason="duplicate")
        self.created_labels.append(name)
        new_lbl = GmailLabel(
            id=f"Label_{len(self.labels) + 1}",
            name=name,
            label_type=LabelType.USER,
        )
        self.labels.append(new_lbl)
        return new_lbl

    def delete_label(self, label_id: str) -> None:
        self.deleted_label_ids.append(label_id)
        self.labels = [lbl for lbl in self.labels if lbl.id != label_id]

    def get_messages_raw(
        self,
        ids: Sequence[str],
        *,
        max_streams: int = 20,
        max_inflight_bytes: int = 8 * 1024 * 1024,
        estimated_sizes: Mapping[str, int] | None = None,
        collect_results: bool = True,
        on_success: Any = None,
        on_permanent_error: Any = None,
    ) -> StreamResult[str, dict[str, Any]]:
        _ = max_streams
        self.raw_stream_calls.append((list(ids), max_inflight_bytes))
        result: StreamResult[str, dict[str, Any]] = StreamResult()
        for msg_id in ids:
            item: StreamItem[str, str] = StreamItem(
                item_id=msg_id,
                payload=msg_id,
                metadata=msg_id,
                estimated_bytes=(estimated_sizes or {}).get(msg_id, 0),
            )
            if msg_id in self.fail_raw_ids:
                err = ApiError("not found", status_code=404, reason="notFound")
                result.failed_count += 1
                if collect_results:
                    result.failed.append((msg_id, err))
                if on_permanent_error is not None:
                    on_permanent_error(item, err)
            else:
                payload = dict(self.messages[msg_id])
                result.succeeded_count += 1
                if collect_results:
                    result.succeeded.append((msg_id, payload))
                if on_success is not None:
                    on_success(item, payload)
        return result

    def get_messages_minimal(
        self,
        ids: Sequence[str],
        *,
        fields: str = "id,labelIds,sizeEstimate",
        max_streams: int = 25,
        collect_results: bool = True,
        on_success: Any = None,
        on_permanent_error: Any = None,
    ) -> StreamResult[str, dict[str, Any]]:
        _ = max_streams
        self.minimal_stream_calls.append((list(ids), fields))
        result: StreamResult[str, dict[str, Any]] = StreamResult()
        for msg_id in ids:
            item: StreamItem[str, str] = StreamItem(
                item_id=msg_id,
                payload=msg_id,
                metadata=msg_id,
                estimated_bytes=1024,
            )
            if msg_id in self.fail_minimal_ids:
                err = ApiError("not found", status_code=404, reason="notFound")
                result.failed_count += 1
                if collect_results:
                    result.failed.append((msg_id, err))
                if on_permanent_error is not None:
                    on_permanent_error(item, err)
            else:
                msg = self.messages[msg_id]
                payload = {
                    "id": msg["id"],
                    "labelIds": list(msg["labelIds"]),
                    "sizeEstimate": msg["sizeEstimate"],
                }
                result.succeeded_count += 1
                if collect_results:
                    result.succeeded.append((msg_id, payload))
                if on_success is not None:
                    on_success(item, payload)
        return result

    def batch_delete_messages(self, ids: Sequence[str]) -> None:
        self.deleted_batches.append(list(ids))
        for msg_id in ids:
            self.messages.pop(msg_id, None)


class FakeDriveQuotaClient:
    """In-memory fake for ``DriveQuotaClient``."""

    def __init__(self, report: QuotaReport) -> None:
        self._report = report

    def get_storage_quota(self) -> QuotaReport:
        return self._report


class TestSharedActionHelpers:
    """Verify email validation, default folder naming, and auth mode dispatch."""

    def test_require_email_and_default_folder(self, isolated_env: Path) -> None:
        with pytest.raises(ConfigError, match="--email"):
            require_email(GlobalOptions(config_dir=isolated_env), command_name="backup")

        opts = GlobalOptions(email=" alice@example.com ", config_dir=isolated_env)
        assert require_email(opts) == "alice@example.com"
        assert default_backup_folder("alice@example.com") == Path(
            "GYB-GMail-Backup-alice@example.com"
        )

    def test_resolve_credentials_routes_adc_oauth_and_auto(
        self,
        isolated_env: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        calls: list[str] = []

        def fake_adc(*args: Any, **kwargs: Any) -> str:
            calls.append("adc")
            return "adc-creds"

        def fake_oauth(*args: Any, **kwargs: Any) -> str:
            calls.append("oauth")
            return "oauth-creds"

        monkeypatch.setattr("gyb.actions._common.get_adc_credentials", fake_adc)
        monkeypatch.setattr("gyb.actions._common.get_oauth_credentials", fake_oauth)

        # Explicit ADC
        captured_adc_scopes: list[tuple[str, ...]] = []

        def fake_adc_capture(email: str, scopes: Any, **kwargs: Any) -> str:
            calls.append("adc")
            captured_adc_scopes.append(tuple(scopes))
            return "adc-creds"

        monkeypatch.setattr("gyb.actions._common.get_adc_credentials", fake_adc_capture)

        res_adc = resolve_credentials(
            GlobalOptions(email="u@e.com", auth_mode=AuthMode.ADC, config_dir=isolated_env),
            ("https://www.googleapis.com/auth/gmail.readonly",),
            target_email="u@e.com",
            http=object(),  # type: ignore[arg-type]
        )
        assert res_adc == "adc-creds"
        assert captured_adc_scopes == [("https://mail.google.com/",)]

        # Explicit OAuth
        res_oauth = resolve_credentials(
            GlobalOptions(email="u@e.com", auth_mode=AuthMode.OAUTH, config_dir=isolated_env),
            ("s1",),
            target_email="u@e.com",
            http=object(),  # type: ignore[arg-type]
        )
        assert res_oauth == "oauth-creds"

        # Auto with service_account_email -> ADC
        res_auto_sa = resolve_credentials(
            GlobalOptions(
                email="u@e.com",
                auth_mode=AuthMode.AUTO,
                service_account_email="sa@proj.iam.gserviceaccount.com",
                config_dir=isolated_env,
            ),
            ("s1",),
            target_email="u@e.com",
            http=object(),  # type: ignore[arg-type]
        )
        assert res_auto_sa == "adc-creds"

        # Auto with client_secrets.json -> OAuth
        (isolated_env / "client_secrets.json").write_text("{}", encoding="utf-8")
        res_auto_oauth = resolve_credentials(
            GlobalOptions(email="u@e.com", auth_mode=AuthMode.AUTO, config_dir=isolated_env),
            ("s1",),
            target_email="u@e.com",
            http=object(),  # type: ignore[arg-type]
        )
        assert res_auto_oauth == "oauth-creds"
        assert calls == ["adc", "oauth", "adc", "oauth"]


class TestBackupActionUnit:
    """Unit tests for ``run_backup`` covering incremental, chat skip, memory limit & errors."""

    def test_backup_downloads_skips_chat_and_refreshes_labels(self, tmp_path: Path) -> None:
        folder = tmp_path / "backup"
        fake = FakeGmailClient()
        fake.add_message(
            "aaaaaaaaaaaaaaaa",
            raw_bytes=_make_raw_eml("Msg 1", "m1"),
            label_ids=("INBOX", "Label_1"),
        )
        fake.add_message(
            "bbbbbbbbbbbbbbbb", raw_bytes=_make_raw_eml("Chat", "m2"), label_ids=("CHAT",)
        )
        fake.add_message(
            "cccccccccccccccc", raw_bytes=_make_raw_eml("Fail", "m3"), label_ids=("INBOX",)
        )
        fake.fail_raw_ids.add("cccccccccccccccc")

        opts = GlobalOptions(email="alice@example.com", config_dir=tmp_path / "cfg")
        lines: list[str] = []
        report = run_backup(
            opts,
            BackupOptions(folder=folder, max_streams=5),
            gmail=fake,  # type: ignore[arg-type]
            output_fn=lines.append,
        )

        assert report.examined == 3
        assert report.already_backed_up == 0
        assert report.needed_backup == 3
        assert report.backed_up == 1
        assert report.skipped_chat == 1
        assert report.failed_backup == 1
        assert report.refreshed == 0
        assert any("GYB needs to examine 3 messages" in line for line in lines)

        # Second run: existing message gets refreshed unless --fast-incremental
        fake.messages["aaaaaaaaaaaaaaaa"]["labelIds"] = ["INBOX", "STARRED"]
        fake.fail_raw_ids.clear()
        del fake.messages["cccccccccccccccc"]

        report2 = run_backup(
            opts,
            BackupOptions(folder=folder, max_streams=5, fast_incremental=False),
            gmail=fake,  # type: ignore[arg-type]
            output_fn=lines.append,
        )
        assert report2.already_backed_up == 1
        assert report2.refreshed == 1

        with SqliteBackupRepository(folder, read_only=True) as repo:
            msgs = list(repo.iter_messages_for_restore())
            assert len(msgs) == 1
            assert set(msgs[0].labels) == {"INBOX", "STARRED"}

        # Third run with --fast-incremental skips refresh
        fake.messages["aaaaaaaaaaaaaaaa"]["labelIds"] = ["SENT"]
        report3 = run_backup(
            opts,
            BackupOptions(folder=folder, max_streams=5, fast_incremental=True),
            gmail=fake,  # type: ignore[arg-type]
            output_fn=lines.append,
        )
        assert report3.refreshed == 0
        with SqliteBackupRepository(folder, read_only=True) as repo:
            msgs = list(repo.iter_messages_for_restore())
            assert set(msgs[0].labels) == {"INBOX", "STARRED"}

    def test_backup_memory_limit_chunks_raw_downloads(self, tmp_path: Path) -> None:
        folder = tmp_path / "mem-backup"
        fake = FakeGmailClient()
        big_body = b"X" * (700 * 1024)  # ~700 KiB each
        fake.add_message("1111111111111111", raw_bytes=_make_raw_eml("Big 1", "b1") + big_body)
        fake.add_message("2222222222222222", raw_bytes=_make_raw_eml("Big 2", "b2") + big_body)
        fake.add_message("3333333333333333", raw_bytes=_make_raw_eml("Big 3", "b3") + big_body)

        opts = GlobalOptions(email="alice@example.com", config_dir=tmp_path / "cfg")
        report = run_backup(
            opts,
            BackupOptions(folder=folder, max_streams=10, memory_limit_mb=1),
            gmail=fake,  # type: ignore[arg-type]
            output_fn=lambda _: None,
        )
        assert report.backed_up == 3
        # Pre-flight minimal sizeEstimate call was executed and 1 MiB inflight cap forwarded
        assert any("sizeEstimate" in fields for _, fields in fake.minimal_stream_calls)
        assert fake.raw_stream_calls == [
            (["1111111111111111", "2222222222222222", "3333333333333333"], 1024 * 1024)
        ]

    def test_backup_rejects_mismatched_account_email(self, tmp_path: Path) -> None:
        folder = tmp_path / "owned"
        with SqliteBackupRepository(folder, account_email="owner@example.com"):
            pass

        fake = FakeGmailClient()
        opts = GlobalOptions(email="other@example.com", config_dir=tmp_path / "cfg")
        with pytest.raises(AccountMismatchError):
            run_backup(
                opts,
                BackupOptions(folder=folder),
                gmail=fake,  # type: ignore[arg-type]
                output_fn=lambda _: None,
            )


class TestMailboxInspectAndPurgeUnit:
    """Unit tests for count, estimate (strictly read-only), quota, and purge."""

    def test_count_prints_exact_csv_line(self, tmp_path: Path) -> None:
        fake = FakeGmailClient()
        fake.add_message("m1", raw_bytes=_make_raw_eml("A", "a"))
        fake.add_message("m2", raw_bytes=_make_raw_eml("B", "b"))

        lines: list[str] = []
        report = run_count(
            GlobalOptions(email="alice@example.com", config_dir=tmp_path),
            CountOptions(search="label:INBOX", spam_trash=True),
            gmail=fake,  # type: ignore[arg-type]
            output_fn=lines.append,
        )
        assert report.count == 2
        assert lines == ["alice@example.com,2"]
        assert fake.list_calls[0]["query"] == "label:INBOX"
        assert fake.list_calls[0]["include_spam_trash"] is True

    def test_estimate_never_creates_or_mutates_folder_or_legacy_db(self, tmp_path: Path) -> None:
        # Case 1: nonexistent folder must remain nonexistent
        nonexistent = tmp_path / "never-created"
        fake = FakeGmailClient()
        body1 = _make_raw_eml("One", "1")
        body2 = _make_raw_eml("Two", "2")
        fake.add_message("16a281f4eb2462ec", raw_bytes=body1)
        fake.add_message("9999999999999999", raw_bytes=body2)

        lines: list[str] = []
        report1 = run_estimate(
            GlobalOptions(email="gyb-travis-1@pdl.jaylee.us", config_dir=tmp_path),
            EstimateOptions(folder=nonexistent),
            gmail=fake,  # type: ignore[arg-type]
            output_fn=lines.append,
        )
        assert not nonexistent.exists()
        assert report1.estimated_messages == 2
        assert report1.total_bytes == len(body1) + len(body2)

        # Case 2: legacy v6 folder is read without upgrading or creating .v1.bak
        legacy_copy = tmp_path / "legacy"
        shutil.copytree(SAMPLES_GYB_FORMAT, legacy_copy)

        report2 = run_estimate(
            GlobalOptions(email="gyb-travis-1@pdl.jaylee.us", config_dir=tmp_path),
            EstimateOptions(folder=legacy_copy),
            gmail=fake,  # type: ignore[arg-type]
            output_fn=lambda _: None,
        )
        assert report2.already_backed_up == 1
        assert report2.estimated_messages == 1
        assert report2.total_bytes == len(body2)
        assert not (legacy_copy / "msg-db.sqlite.v1.bak").exists()
        conn = sqlite3.connect(legacy_copy / "msg-db.sqlite")
        try:
            assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
        finally:
            conn.close()

    def test_quota_formats_limited_and_unlimited_reports(self, tmp_path: Path) -> None:
        opts = GlobalOptions(email="alice@example.com", config_dir=tmp_path)
        limited = QuotaReport(
            quota_type="LIMITED",
            bytes_total=15 * 1024 * 1024 * 1024,
            bytes_used_in_trash=64 * 1024 * 1024,
            bytes_used_aggregate=2 * 1024 * 1024 * 1024,
            services=(
                ServiceQuotaUsage(service_name="GMAIL", bytes_used=1024 * 1024 * 1024),
                ServiceQuotaUsage(service_name="DRIVE", bytes_used=512 * 1024 * 1024),
            ),
        )
        lines: list[str] = []
        run_quota(
            opts,
            drive=FakeDriveQuotaClient(limited),  # type: ignore[arg-type]
            output_fn=lines.append,
        )
        text = "\n".join(lines)
        assert "Quota Type: LIMITED" in text
        assert "Total Quota: 15.00 GB" in text
        assert "Aggregate Used: 2.00 GB" in text
        assert "Used in Trash: 64.00 MB" in text
        assert "Gmail: 1.00 GB" in text
        assert "Drive: 512.00 MB" in text

        unlimited = QuotaReport(
            quota_type="UNLIMITED",
            bytes_total=None,
            bytes_used_in_trash=0,
            bytes_used_aggregate=1024,
            services=(),
        )
        ulines: list[str] = []
        run_quota(
            opts,
            drive=FakeDriveQuotaClient(unlimited),  # type: ignore[arg-type]
            output_fn=ulines.append,
        )
        assert any("Total Quota: Unlimited" in line for line in ulines)

    def test_purge_forces_spam_trash_and_respects_tty_confirmation(self, tmp_path: Path) -> None:
        opts = GlobalOptions(email="alice@example.com", config_dir=tmp_path)
        fake = FakeGmailClient()
        for idx in range(5):
            fake.add_message(f"msg_{idx}", raw_bytes=_make_raw_eml(f"M{idx}", f"id{idx}"))

        # Interactive TTY + declined confirmation -> aborts with 0 purged
        prompts: list[str] = []

        def _decline(prompt: str) -> bool:
            prompts.append(prompt)
            return False

        aborted = run_purge(
            opts,
            PurgeOptions(search="label:old", batch_size=2, yes=False),
            gmail=fake,  # type: ignore[arg-type]
            is_tty=True,
            confirm_fn=_decline,
            output_fn=lambda _: None,
        )
        assert aborted.aborted is True
        assert aborted.purged == 0
        assert fake.list_calls[0]["include_spam_trash"] is True
        assert "Permanently delete 5 messages from alice@example.com?" in prompts[0]
        assert fake.deleted_batches == []

        # --dry-run previews count without deleting (#577)
        dry_lines: list[str] = []
        dry_rep = run_purge(
            opts,
            PurgeOptions(search="label:old", batch_size=2, dry_run=True, yes=False),
            gmail=fake,  # type: ignore[arg-type]
            is_tty=False,
            output_fn=dry_lines.append,
        )
        assert dry_rep.dry_run is True
        assert dry_rep.matched == 5
        assert dry_rep.purged == 0
        assert fake.deleted_batches == []
        assert any("[dry-run] Would permanently delete 5" in line for line in dry_lines)

        # Non-TTY without --yes -> refuses destructive purge (#577)
        with pytest.raises(ConfigError, match="non-interactive mode without --yes"):
            run_purge(
                opts,
                PurgeOptions(search="label:old", batch_size=2, yes=False),
                gmail=fake,  # type: ignore[arg-type]
                is_tty=False,
                output_fn=lambda _: None,
            )
        assert fake.deleted_batches == []

        # Non-TTY WITH --yes -> proceeds and chunks by batch_size=2
        completed = run_purge(
            opts,
            PurgeOptions(search="label:old", batch_size=2, yes=True),
            gmail=fake,  # type: ignore[arg-type]
            is_tty=False,
            output_fn=lambda _: None,
        )
        assert completed.aborted is False
        assert completed.purged == 5
        assert [len(b) for b in fake.deleted_batches] == [2, 2, 1]


class TestLabelsActionsAndCliWiringUnit:
    """Unit tests for labels list/create/purge and CLI registration + aliases."""

    def test_labels_list_create_hierarchy_and_purge_regex(self, tmp_path: Path) -> None:
        opts = GlobalOptions(email="alice@example.com", config_dir=tmp_path)
        fake = FakeGmailClient()
        fake.labels.append(GmailLabel(id="Label_2", name="Alpha", label_type=LabelType.USER))

        # List text + JSON ordering (system sorted, then user sorted)
        text_lines: list[str] = []
        list_rep = run_labels_list(
            opts,
            as_json=False,
            gmail=fake,  # type: ignore[arg-type]
            output_fn=text_lines.append,
        )
        assert [lbl.name for lbl in list_rep.system_labels] == ["INBOX", "SENT", "STARRED"]
        assert [lbl.name for lbl in list_rep.user_labels] == ["Alpha", "Work"]
        assert text_lines == [
            "INBOX (INBOX)",
            "SENT (SENT)",
            "STARRED (STARRED)",
            "Alpha (Label_2)",
            "Work (Label_1)",
        ]

        json_lines: list[str] = []
        run_labels_list(
            opts,
            as_json=True,
            gmail=fake,  # type: ignore[arg-type]
            output_fn=json_lines.append,
        )
        parsed = json.loads("\n".join(json_lines))
        assert len(parsed) == 5
        assert parsed[0] == {"id": "INBOX", "name": "INBOX", "type": "system"}

        # Create nested hierarchy idempotently (including existing parent 'Work')
        fake.duplicate_on_create.add("raced")
        create_rep = run_labels_create(
            opts,
            ("Work/2026/Q1", "Raced"),
            gmail=fake,  # type: ignore[arg-type]
            output_fn=lambda _: None,
        )
        assert [lbl.name for lbl in create_rep.created] == ["Work/2026", "Work/2026/Q1"]
        assert set(create_rep.existing) == {"Work", "Raced"}

        # Empty label list raises ConfigError
        with pytest.raises(ConfigError):
            run_labels_create(opts, (), gmail=fake)  # type: ignore[arg-type]

        # Dry-run purge never deletes and never matches system labels
        dry_lines: list[str] = []
        dry_rep = run_labels_purge(
            opts,
            LabelsPurgeOptions(pattern="-is:chat", dry_run=True),
            gmail=fake,  # type: ignore[arg-type]
            output_fn=dry_lines.append,
        )
        assert dry_rep.pattern == ".*"
        assert all(lbl.label_type == LabelType.USER for lbl in dry_rep.matched)
        assert dry_rep.deleted == ()
        assert fake.deleted_label_ids == []

        # Invalid regex raises ConfigError
        with pytest.raises(ConfigError, match="Invalid regular expression"):
            run_labels_purge(
                opts,
                LabelsPurgeOptions(pattern="[unclosed"),
                gmail=fake,  # type: ignore[arg-type]
            )

        # Non-TTY without --yes refuses destructive label purge (#577)
        with pytest.raises(ConfigError, match="non-interactive mode without --yes"):
            run_labels_purge(
                opts,
                LabelsPurgeOptions(pattern=r"^Work/", yes=False),
                gmail=fake,  # type: ignore[arg-type]
                is_tty=False,
                output_fn=lambda _: None,
            )

        # Real purge with --yes deletes matching user labels only
        purge_rep = run_labels_purge(
            opts,
            LabelsPurgeOptions(pattern=r"^Work/", yes=True),
            gmail=fake,  # type: ignore[arg-type]
            is_tty=False,
            output_fn=lambda _: None,
        )
        assert [lbl.name for lbl in purge_rep.deleted] == ["Work/2026", "Work/2026/Q1"]
        assert all(
            lbl.label_type == LabelType.SYSTEM or lbl.name in {"Alpha", "Work"}
            for lbl in fake.labels
        )

    def test_cli_commands_and_aliases_registered_and_validate_options(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
    ) -> None:
        expected_top_level = {
            "backup",
            "count",
            "estimate",
            "quota",
            "purge",
            "labels",
            "print-labels",
            "create-label",
            "purge-labels",
        }
        assert expected_top_level.issubset(set(cli.commands.keys()))

        # Missing --email exits cleanly with ConfigError code 3
        res = cli_runner.invoke(cli, ["count", "--no-update-check"])
        assert res.exit_code == 3
        assert "ERROR:" in res.output

        # Invalid --max-streams / --batch-size (> 1000) rejected by Click IntRange (exit 2)
        bad_backup = cli_runner.invoke(cli, ["backup", "--max-streams", "1001"])
        assert bad_backup.exit_code == 2

        bad_backup_alias = cli_runner.invoke(cli, ["backup", "--batch-size", "1001"])
        assert bad_backup_alias.exit_code == 2

        bad_purge = cli_runner.invoke(cli, ["purge", "--batch-size", "1001"])
        assert bad_purge.exit_code == 2

        # Aliases accept 1.97 options in --help
        help_create = cli_runner.invoke(cli, ["create-label", "--help"])
        assert help_create.exit_code == 0
        assert "--label-restored" in help_create.output

        help_purge_lbl = cli_runner.invoke(cli, ["purge-labels", "--help"])
        assert help_purge_lbl.exit_code == 0
        assert "--search" in help_purge_lbl.output
        assert "--dry-run" in help_purge_lbl.output

    def test_cli_backup_and_estimate_partial_failure_exit_7_and_quiet_shows_errors(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        fake = FakeGmailClient()
        fake.add_message(
            "1111111111111111",
            raw_bytes=b"From: a@example.com\r\nSubject: Good\r\n\r\nHello",
        )
        fake.add_message(
            "2222222222222222",
            raw_bytes=b"From: b@example.com\r\nSubject: Broken\r\n\r\nBoom",
        )
        fake.fail_raw_ids.add("2222222222222222")
        fake.fail_minimal_ids.add("2222222222222222")

        def _fake_gmail_builder(*_a: Any, **_kw: Any) -> FakeGmailClient:
            return fake

        monkeypatch.setattr("gyb.actions.backup.build_gmail_client", _fake_gmail_builder)
        monkeypatch.setattr("gyb.actions.inspect_mailbox.build_gmail_client", _fake_gmail_builder)

        folder = tmp_path / "partial-bkp"
        res_bkp = cli_runner.invoke(
            cli,
            [
                "backup",
                "-e",
                "alice@example.com",
                "-f",
                str(folder),
                "--quiet",
                "--no-update-check",
            ],
        )
        assert res_bkp.exit_code == 7, res_bkp.output
        assert "ERROR: Failed to back up message 2222222222222222" in res_bkp.output

        # Non-quiet backup prints summary line
        fake.fail_raw_ids.clear()
        fake.fail_minimal_ids.clear()
        res_ok = cli_runner.invoke(
            cli,
            [
                "backup",
                "-e",
                "alice@example.com",
                "-f",
                str(folder),
                "--no-update-check",
            ],
        )
        assert res_ok.exit_code == 0, res_ok.output
        assert "Backup summary for alice@example.com:" in res_ok.output

        # Estimate partial failure under --quiet still prints error and exits 7
        fake.fail_minimal_ids.add("2222222222222222")
        res_est = cli_runner.invoke(
            cli,
            [
                "estimate",
                "-e",
                "alice@example.com",
                "-f",
                str(tmp_path / "empty-est"),
                "--quiet",
                "--no-update-check",
            ],
        )
        assert res_est.exit_code == 7, res_est.output
        assert "ERROR: Failed to estimate message 2222222222222222" in res_est.output
        assert "Failed: 1" in res_est.output

    def test_use_admin_rejected_on_backup_and_tilde_expanded_on_folder(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # --use-admin on backup gives clear Groups-cannot-be-backed-up guidance (#573)
        res_admin = cli_runner.invoke(
            cli,
            [
                "backup",
                "-e",
                "team@example.com",
                "--use-admin",
                "admin@example.com",
                "-f",
                str(tmp_path / "bkp"),
                "--no-update-check",
            ],
        )
        assert res_admin.exit_code == 3, res_admin.output
        assert "restore-group" in res_admin.output
        assert "back up Google Groups" in res_admin.output

        # Leading '~' in -f is expanded to user home dir (#574)
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("USERPROFILE", str(tmp_path))
        fake = FakeGmailClient()

        def _fake_builder(*_a: Any, **_kw: Any) -> FakeGmailClient:
            return fake

        monkeypatch.setattr("gyb.actions.backup.build_gmail_client", _fake_builder)
        res_tilde = cli_runner.invoke(
            cli,
            [
                "backup",
                "-e",
                "alice@example.com",
                "-f",
                "~/tilde-bkp",
                "--no-update-check",
            ],
        )
        assert res_tilde.exit_code == 0, res_tilde.output
        assert (tmp_path / "tilde-bkp" / "msg-db.sqlite").is_file()
