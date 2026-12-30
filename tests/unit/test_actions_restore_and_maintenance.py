"""Unit tests for WP-05 actions: restore, restore-mbox, restore-group, reindex, upgrade-db."""

from __future__ import annotations

import hashlib
import shutil
import sqlite3
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, cast

import pytest
from click.testing import CliRunner

from gyb.actions.maintenance import (
    ReindexOptions,
    UpgradeDbOptions,
    run_reindex,
    run_upgrade_db,
)
from gyb.actions.restore import (
    RestoreOptions,
    mbox_resume_keys,
    run_restore,
    run_restore_mbox,
)
from gyb.actions.restore_group import RestoreGroupOptions, run_restore_group
from gyb.api.concurrency import StreamItem, StreamResult, is_fatal_api_error
from gyb.api.gmail import GmailClient, GmailImportSpec, GmailLabel
from gyb.api.groups import GroupsMigrationClient
from gyb.cli.main import cli
from gyb.config.constants import SYSTEM_LABELS, LabelType
from gyb.config.settings import GlobalOptions
from gyb.exceptions import ApiError, ConfigError, PayloadTooLargeError
from gyb.storage.base import NewBackupMessage
from gyb.storage.resume import RestoreResumeStore, resolve_resume_db_path
from gyb.storage.sqlite_repo import DB_FILENAME, SqliteBackupRepository

SAMPLES_GYB_DIR = Path(__file__).resolve().parents[1] / "samples" / "gyb-format"


def _make_eml(
    subject: str,
    *,
    msgid: str | None = "<msg@example.com>",
    extra_headers: str = "",
    body: str = "Hello world",
) -> bytes:
    lines = [
        "From: sender@example.com",
        "To: user@example.com",
        "Date: Tue, 16 Apr 2019 17:48:21 +0000",
        f"Subject: {subject}",
    ]
    if msgid is not None:
        lines.append(f"Message-ID: {msgid}")
    if extra_headers:
        lines.append(extra_headers.rstrip("\r\n"))
    return ("\r\n".join(lines) + f"\r\n\r\n{body}\r\n").encode()


def _opts(
    config_dir: Path, email: str | None = "target@example.com", **kwargs: Any
) -> GlobalOptions:
    return GlobalOptions(
        email=email,
        config_dir=config_dir,
        no_update_check=True,
        **kwargs,
    )


class FakeGmailClient:
    """In-memory fake matching the subset of ``GmailClient`` used by restore actions."""

    def __init__(self) -> None:
        self.labels: dict[str, GmailLabel] = {
            lid: GmailLabel(id=lid, name=lid, label_type=LabelType.SYSTEM)
            for lid in sorted(SYSTEM_LABELS)
        }
        self._next_label = 1
        self._next_msg = 1
        self.imported: list[dict[str, Any]] = []
        self.existing_message_ids: dict[str, str] = {}
        self.fail_duplicate_once: set[str] = set()
        self.fail_invalid_labels: set[str] = set()
        self.fail_conflict_reserved: set[str] = set()
        self.single_hook: (
            Callable[[bytes, Sequence[str], bool, str | None], dict[str, Any] | None] | None
        ) = None
        self.stream_calls: list[int] = []

    def list_labels(self) -> list[GmailLabel]:
        return list(self.labels.values())

    def list_message_ids(
        self,
        *,
        query: str = "",
        include_spam_trash: bool = False,
        max_results: int = 500,
    ) -> list[str]:
        _ = (include_spam_trash, max_results)
        if query.startswith("rfc822msgid:"):
            key = query.split(":", 1)[1].strip()
            if key in self.existing_message_ids:
                return [self.existing_message_ids[key]]
        return []

    def create_label(self, name: str) -> GmailLabel:
        if name in self.fail_invalid_labels:
            raise ApiError(f"Invalid label name: {name}", status_code=400, reason="invalidArgument")
        if name in self.fail_conflict_reserved:
            raise ApiError(
                f"Label name exists or conflicts: {name}", status_code=409, reason="duplicate"
            )
        if name in self.fail_duplicate_once:
            self.fail_duplicate_once.remove(name)
            # Simulate concurrent creation on server before raising 409
            lid = f"Label_{self._next_label}"
            self._next_label += 1
            self.labels[lid] = GmailLabel(id=lid, name=name, label_type=LabelType.USER)
            raise ApiError(f"Duplicate label: {name}", status_code=409, reason="duplicate")

        for existing in self.labels.values():
            if existing.name.lower() == name.lower():
                raise ApiError(f"Duplicate label: {name}", status_code=409, reason="duplicate")
        lid = f"Label_{self._next_label}"
        self._next_label += 1
        lbl = GmailLabel(id=lid, name=name, label_type=LabelType.USER)
        self.labels[lid] = lbl
        return lbl

    def import_message_single(
        self,
        raw_bytes: bytes,
        label_ids: Sequence[str],
        *,
        deleted: bool = False,
    ) -> dict[str, Any]:
        if self.single_hook is not None:
            return self.single_hook(raw_bytes, label_ids, deleted, None) or {}
        mid = f"imp-{self._next_msg}"
        self._next_msg += 1
        self.imported.append(
            {
                "id": mid,
                "raw_bytes": raw_bytes,
                "label_ids": tuple(label_ids),
                "deleted": deleted,
            }
        )
        return {"id": mid}

    def import_messages(
        self,
        specs: Sequence[GmailImportSpec],
        *,
        max_streams: int = 10,
        max_inflight_bytes: int = 8 * 1024 * 1024,
        collect_results: bool = True,
        on_success: Any = None,
        on_permanent_error: Any = None,
    ) -> StreamResult[GmailImportSpec, dict[str, Any]]:
        _ = max_inflight_bytes
        self.stream_calls.append(max_streams)
        result: StreamResult[GmailImportSpec, dict[str, Any]] = StreamResult()
        for spec in specs:
            item: StreamItem[GmailImportSpec, GmailImportSpec] = StreamItem(
                item_id=spec.item_id,
                payload=spec,
                metadata=spec,
                estimated_bytes=len(spec.raw_bytes),
            )
            try:
                resp = self.import_message_single(
                    spec.raw_bytes,
                    spec.label_ids,
                    deleted=spec.deleted,
                )
            except ApiError as err:
                if is_fatal_api_error(err):
                    loc = spec.source_desc or spec.item_id
                    if loc and loc not in str(err):
                        raise ApiError(
                            f"{err} (while processing {loc})",
                            status_code=err.status_code,
                            reason=err.reason,
                            exit_code=err.exit_code,
                        ) from err
                    raise
                result.failed_count += 1
                if collect_results:
                    result.failed.append((spec, err))
                if on_permanent_error is not None:
                    on_permanent_error(item, err)
                continue

            payload = resp or {}
            result.succeeded_count += 1
            if collect_results:
                result.succeeded.append((spec, payload))
            if on_success is not None:
                on_success(item, payload)
        return result


class FakeGroupsClient:
    """In-memory fake matching ``GroupsMigrationClient``."""

    def __init__(self, *, max_bytes: int = 25 * 1024 * 1024) -> None:
        self._max_bytes = max_bytes
        self.inserted: list[tuple[str, bytes]] = []
        self.hook: Callable[[str, bytes], dict[str, Any] | None] | None = None

    def get_max_message_bytes(self) -> int:
        return self._max_bytes

    def insert_message(
        self,
        group_id: str,
        raw_bytes: bytes,
        *,
        soft_errors: bool = False,
    ) -> dict[str, Any] | None:
        _ = soft_errors
        if self.hook is not None:
            return self.hook(group_id, raw_bytes)
        if len(raw_bytes) > self._max_bytes:
            raise PayloadTooLargeError(
                "too large", payload_bytes=len(raw_bytes), max_bytes=self._max_bytes
            )
        self.inserted.append((group_id, raw_bytes))
        return {"responseCode": "SUCCESS"}


class TestCliValidationAndRegistration:
    """Verify CLI registration, option validation, aliases, and deterministic exit codes."""

    def test_wp05_commands_registered_and_help(
        self, cli_runner: CliRunner, isolated_env: Path
    ) -> None:
        for cmd in ("restore", "restore-mbox", "restore-group", "reindex", "upgrade-db"):
            res = cli_runner.invoke(cli, [cmd, "--help"])
            assert res.exit_code == 0, f"{cmd} --help failed: {res.output}"

    def test_restore_mutually_exclusive_label_prefix_and_strip_labels(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        tmp_path: Path,
    ) -> None:
        folder = tmp_path / "src"
        folder.mkdir()
        for cmd in ("restore", "restore-mbox"):
            res = cli_runner.invoke(
                cli,
                [
                    cmd,
                    "-e",
                    "user@example.com",
                    "-f",
                    str(folder),
                    "--label-prefix",
                    "Migrated",
                    "--strip-labels",
                    "--no-update-check",
                ],
            )
            assert res.exit_code == 3
            assert "Cannot combine --label-prefix with --strip-labels" in res.output

    def test_missing_folder_exits_3(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        tmp_path: Path,
    ) -> None:
        missing = tmp_path / "does-not-exist"
        for args in (
            ["restore", "-e", "u@e.com", "-f", str(missing), "--no-update-check"],
            ["restore-mbox", "-e", "u@e.com", "--local-folder", str(missing), "--no-update-check"],
            [
                "restore-group",
                "-e",
                "g@e.com",
                "--use-admin",
                "admin@e.com",
                "-f",
                str(missing),
                "--no-update-check",
            ],
            ["reindex", "-f", str(missing), "--no-update-check"],
            ["upgrade-db", "-f", str(missing), "--no-update-check"],
        ):
            res = cli_runner.invoke(cli, args)
            assert res.exit_code == 3, f"{args} -> {res.exit_code} {res.output}"

    def test_restore_without_sqlite_db_exits_3(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        tmp_path: Path,
    ) -> None:
        empty = tmp_path / "empty-dir"
        empty.mkdir()
        res = cli_runner.invoke(
            cli,
            ["restore", "-e", "u@e.com", "-f", str(empty), "--no-update-check"],
        )
        assert res.exit_code == 3
        assert "restore-mbox" in res.output

    def test_storage_commands_require_folder_or_email(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
    ) -> None:
        for cmd in ("reindex", "upgrade-db"):
            res = cli_runner.invoke(cli, [cmd, "--no-update-check"])
            assert res.exit_code == 3
            assert "--folder" in res.output


class TestRestoreActionUnit:
    """Isolated unit tests for ``run_restore``."""

    def test_cross_account_restore_missing_file_chat_label_and_409_race(
        self,
        isolated_env: Path,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        folder = tmp_path / "account-a-backup"
        with SqliteBackupRepository(folder, account_email="source-a@example.com") as repo:
            repo.store_messages(
                [
                    NewBackupMessage(
                        gmail_id="1111111111111111",
                        thread_id="t111",
                        internal_date_ms=1_700_000_001_000,
                        raw_bytes=_make_eml("Chat & Unread", msgid="<c1@example.com>"),
                        labels=[
                            ("CHAT", LabelType.SYSTEM),
                            ("UNREAD", LabelType.SYSTEM),
                            ("CustomReserved", LabelType.USER),
                            ("EXTRA_SYS", LabelType.USER),
                        ],
                    ),
                    NewBackupMessage(
                        gmail_id="2222222222222222",
                        thread_id="t222",
                        internal_date_ms=1_700_000_002_000,
                        raw_bytes=_make_eml("Will Be Deleted On Disk", msgid="<c2@example.com>"),
                        labels=[("INBOX", LabelType.SYSTEM)],
                    ),
                ]
            )
            # Delete second message's .eml to verify graceful warning + skip
            msgs = list(repo.iter_messages_for_restore())
            missing_msg = next(m for m in msgs if m.gmail_id == "2222222222222222")
            (folder / missing_msg.rel_path).unlink()

        fake = FakeGmailClient()
        fake.fail_duplicate_once.add("Imported2026/Chats_restored")

        report = run_restore(
            _opts(isolated_env, email="dest-b@example.com"),
            RestoreOptions(
                folder=folder,
                label_prefix="Imported2026",
                label_restored=("RestoredTag",),
                extra_reserved_labels=("customreserved",),
                extra_system_labels=("EXTRA_SYS",),
            ),
            gmail=cast(GmailClient, fake),
        )
        captured = capsys.readouterr()
        assert "ERROR: file" in captured.err
        assert "does not exist for message" in captured.err
        assert report.restored == 1
        assert report.skipped_missing_files == 1
        assert len(fake.imported) == 1

        id_to_name = {lbl.id: lbl.name for lbl in fake.labels.values()}
        imported_names = {id_to_name.get(lid, lid) for lid in fake.imported[0]["label_ids"]}
        assert "UNREAD" in imported_names
        assert "Imported2026/Chats_restored" in imported_names
        assert "RestoredTag" in imported_names

    def test_invalid_thread_id_retries_without_thread_id_single_and_batch(
        self,
        isolated_env: Path,
        tmp_path: Path,
    ) -> None:
        folder = tmp_path / "thread-retry"
        with SqliteBackupRepository(folder, account_email="a@example.com") as repo:
            repo.store_messages(
                [
                    NewBackupMessage(
                        gmail_id="aaaa000000000001",
                        thread_id="bad-thread-1",
                        internal_date_ms=1_700_000_001_000,
                        raw_bytes=_make_eml("Msg 1", msgid="<t1@example.com>"),
                        labels=[("INBOX", LabelType.SYSTEM)],
                    ),
                    NewBackupMessage(
                        gmail_id="aaaa000000000002",
                        thread_id="bad-thread-2",
                        internal_date_ms=1_700_000_002_000,
                        raw_bytes=_make_eml("Msg 2", msgid="<t2@example.com>"),
                        labels=[("INBOX", LabelType.SYSTEM)],
                    ),
                ]
            )

        fake = FakeGmailClient()
        attempts: list[str | None] = []

        def _single_hook(
            raw: bytes,
            lids: Sequence[str],
            deleted: bool,
            tid: str | None,
        ) -> dict[str, Any]:
            attempts.append(tid)
            if tid is not None:
                raise ApiError("Invalid thread_id value", status_code=400, reason="invalidArgument")
            fake.imported.append(
                {"raw_bytes": raw, "label_ids": tuple(lids), "deleted": deleted, "thread_id": None}
            )
            return {"id": f"ok-{len(fake.imported)}"}

        fake.single_hook = _single_hook

        # Multistream mode: run_restore omits threadId on messages.import (Gmail rejects it
        # with 400 "threadId not allowed") so every message succeeds on the first attempt!
        rep_multi = run_restore(
            _opts(isolated_env, email="b@example.com"),
            RestoreOptions(folder=folder, max_streams=5),
            gmail=cast(GmailClient, fake),
        )
        assert rep_multi.restored == 2
        assert rep_multi.skipped_errors == 0
        assert len(fake.imported) == 2
        assert attempts == [None, None]

        # --no-http2 mode forces effective_streams=1 even when max_streams=50!
        fake.imported.clear()
        attempts.clear()
        fake.stream_calls.clear()
        rep_no_h2 = run_restore(
            _opts(isolated_env, email="b@example.com", enable_http2=False),
            RestoreOptions(folder=folder, max_streams=50, no_resume=True),
            gmail=cast(GmailClient, fake),
        )
        assert rep_no_h2.restored == 2
        assert fake.stream_calls == [1, 1]
        assert attempts == [None, None]

    def test_soft_skip_400_and_413_but_propagate_403(
        self,
        isolated_env: Path,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        folder = tmp_path / "err-backup"
        with SqliteBackupRepository(folder, account_email="a@example.com") as repo:
            repo.store_messages(
                [
                    NewBackupMessage(
                        gmail_id="bbbb000000000001",
                        thread_id=None,
                        internal_date_ms=1_700_000_001_000,
                        raw_bytes=_make_eml("Bad MIME", msgid="<b1@example.com>"),
                        labels=[],
                    ),
                    NewBackupMessage(
                        gmail_id="bbbb000000000002",
                        thread_id=None,
                        internal_date_ms=1_700_000_002_000,
                        raw_bytes=_make_eml("Too Big", msgid="<b2@example.com>"),
                        labels=[],
                    ),
                ]
            )

        fake = FakeGmailClient()
        call_num = 0

        def _fail_soft(
            _raw: bytes,
            _lids: Sequence[str],
            _deleted: bool,
            _tid: str | None,
        ) -> dict[str, Any]:
            nonlocal call_num
            call_num += 1
            if call_num == 1:
                raise ApiError("Malformed MIME message", status_code=400, reason="invalidArgument")
            raise PayloadTooLargeError(
                "Exceeds 50MB", payload_bytes=60_000_000, max_bytes=50_000_000
            )

        fake.single_hook = _fail_soft
        rep = run_restore(
            _opts(isolated_env, email="b@example.com"),
            RestoreOptions(folder=folder),
            gmail=cast(GmailClient, fake),
        )
        assert rep.restored == 0
        assert rep.skipped_errors == 2
        assert "ERROR: Skipping message" in capsys.readouterr().err

        # Per-message 403 (e.g. policy/DLP 'forbidden') is isolated, named, and skipped (#588 #4)
        fake.imported.clear()
        msg_call = 0

        def _fail_one_403(
            raw: bytes,
            lids: Sequence[str],
            deleted: bool,
            _tid: str | None,
        ) -> dict[str, Any]:
            nonlocal msg_call
            msg_call += 1
            if msg_call == 1:
                raise ApiError(
                    "Message blocked by Workspace policy", status_code=403, reason="forbidden"
                )
            fake.imported.append(
                {"id": "imp-ok", "raw_bytes": raw, "label_ids": lids, "deleted": deleted}
            )
            return {"id": "imp-ok"}

        fake.single_hook = _fail_one_403
        rep_403 = run_restore(
            _opts(isolated_env, email="b@example.com"),
            RestoreOptions(folder=folder),
            gmail=cast(GmailClient, fake),
        )
        err_403 = capsys.readouterr().err
        assert rep_403.restored == 1
        assert rep_403.skipped_errors == 1
        assert "bbbb000000000002.eml" in err_403
        assert "HTTP 403" in err_403
        assert len(rep_403.failures) == 1
        assert rep_403.failures[0].status_code == 403
        assert "bbbb000000000002.eml" in rep_403.failures[0].location

        # Credential-level 403 (insufficientPermissions) still aborts immediately with path context
        def _fail_auth_403(*_args: Any) -> dict[str, Any]:
            raise ApiError(
                "Insufficient Permission", status_code=403, reason="insufficientPermissions"
            )

        fake.single_hook = _fail_auth_403
        with pytest.raises(ApiError, match=r"Insufficient Permission.*bbbb000000000002\.eml"):
            run_restore(
                _opts(isolated_env, email="b@example.com"),
                RestoreOptions(folder=folder),
                gmail=cast(GmailClient, fake),
            )

    def test_legacy_v1_resume_db_ignored_by_default_and_trusted_with_flag(
        self,
        isolated_env: Path,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        folder = tmp_path / "legacy-resume"
        shutil.copytree(SAMPLES_GYB_DIR, folder)
        target = "dest@example.com"

        # Seed a legacy 1.9x <target>-restored.sqlite (which in 1.98 could include failed 403s)
        legacy_resume = folder / f"{target}-restored.sqlite"
        with sqlite3.connect(legacy_resume) as conn:
            conn.execute("CREATE TABLE restored_messages (message_num INTEGER PRIMARY KEY)")
            conn.executemany(
                "INSERT INTO restored_messages (message_num) VALUES (?)",
                [(i,) for i in range(1, 10)],
            )

        # Default (#588 item 2): warns and re-verifies all 11 messages instead of trusting 1.9x
        fake = FakeGmailClient()
        rep = run_restore(
            _opts(isolated_env, email=target),
            RestoreOptions(folder=folder),
            gmail=cast(GmailClient, fake),
        )
        assert rep.skipped_already_restored == 0
        assert rep.restored == 11
        err_out = capsys.readouterr().err
        assert "Ignoring 9 legacy 1.9x" in err_out
        assert "--trust-v1-resume" in err_out

        # Subsequent v200 run skips all 11 normally; --no-resume resets and re-imports all 11
        fake.imported.clear()
        rep_resumed = run_restore(
            _opts(isolated_env, email=target),
            RestoreOptions(folder=folder),
            gmail=cast(GmailClient, fake),
        )
        assert rep_resumed.skipped_already_restored == 11
        assert rep_resumed.restored == 0

        fake.imported.clear()
        rep2 = run_restore(
            _opts(isolated_env, email=target),
            RestoreOptions(folder=folder, no_resume=True),
            gmail=cast(GmailClient, fake),
        )
        assert rep2.skipped_already_restored == 0
        assert rep2.restored == 11

        # Explicit opt-in (--trust-v1-resume) honors the 9 legacy entries
        folder_trusted = tmp_path / "legacy-resume-trusted"
        shutil.copytree(SAMPLES_GYB_DIR, folder_trusted)
        with sqlite3.connect(folder_trusted / f"{target}-restored.sqlite") as conn:
            conn.execute("CREATE TABLE restored_messages (message_num INTEGER PRIMARY KEY)")
            conn.executemany(
                "INSERT INTO restored_messages (message_num) VALUES (?)",
                [(i,) for i in range(1, 10)],
            )
        fake.imported.clear()
        rep_trusted = run_restore(
            _opts(isolated_env, email=target),
            RestoreOptions(folder=folder_trusted, trust_v1_resume=True),
            gmail=cast(GmailClient, fake),
        )
        assert rep_trusted.skipped_already_restored == 9
        assert rep_trusted.restored == 2

        with pytest.raises(ConfigError, match="Cannot combine --no-resume with --trust-v1-resume"):
            run_restore(
                _opts(isolated_env, email=target),
                RestoreOptions(folder=folder_trusted, no_resume=True, trust_v1_resume=True),
                gmail=cast(GmailClient, fake),
            )


class TestRestoreMboxUnit:
    """Isolated unit tests for ``run_restore_mbox``."""

    def test_vault_csv_labels_deleted_flag_and_legacy_md5_resume_skip(
        self,
        isolated_env: Path,
        tmp_path: Path,
    ) -> None:
        mbox_dir = tmp_path / "vault-csv"
        mbox_dir.mkdir()
        mbox_file = mbox_dir / "export.mbox"

        m1 = _make_eml("First", msgid="<id-one@example.com>")
        m2 = _make_eml("Second Deleted", msgid="<id-two@example.com>")
        m3 = _make_eml(
            "Third Header Fallback",
            msgid="<id-three@example.com>",
            extra_headers="X-Gmail-Labels: Inbox,FromHeader",
        )
        mbox_file.write_bytes(
            b"From a@x Tue Apr 16 12:00:00 2019\n"
            + m1
            + b"From b@x Tue Apr 16 12:01:00 2019\n"
            + m2
            + b"From c@x Tue Apr 16 12:02:00 2019\n"
            + m3
        )

        # Vault CSV maps id-one and id-two (with ^DELETED + ^OPENED)
        (mbox_dir / "meta.csv").write_text(
            "Rfc822MessageId,Labels\n"
            '<id-one@example.com>,"^INBOX,^OPENED,CsvLabel"\n'
            '<id-two@example.com>,"^DELETED,^SENT,VaultOnly"\n',
            encoding="utf-8",
        )

        target = "u@example.com"
        # Pre-seed a 1.97 absolute-path MD5 resume key for message #1 so it is skipped via skip()
        _, legacy_keys = mbox_resume_keys(mbox_dir, mbox_file, 1)
        resume_path = resolve_resume_db_path(mbox_dir, target)
        with RestoreResumeStore(resume_path) as store:
            store.mark_restored(legacy_keys[0], "already-done-1")

        fake = FakeGmailClient()
        rep = run_restore_mbox(
            _opts(isolated_env, email=target),
            RestoreOptions(folder=mbox_dir, vault=False),
            gmail=cast(GmailClient, fake),
        )
        assert rep.total_examined == 3
        assert rep.skipped_already_restored == 1
        assert rep.restored == 2

        id_to_name = {lbl.id: lbl.name for lbl in fake.labels.values()}
        # Msg #2 had ^DELETED -> deleted=True even with --vault=False!
        imp2 = fake.imported[0]
        assert imp2["deleted"] is True
        assert {id_to_name[lid] for lid in imp2["label_ids"]} == {"SENT", "VaultOnly"}

        # Msg #3 fell back to X-Gmail-Labels
        imp3 = fake.imported[1]
        assert imp3["deleted"] is False
        assert {id_to_name[lid] for lid in imp3["label_ids"]} == {"INBOX", "FromHeader"}

        # Moving the folder to a new path still resumes cleanly via relative POSIX MD5 keys!
        moved_dir = tmp_path / "vault-csv-moved"
        shutil.move(str(mbox_dir), str(moved_dir))
        fake.imported.clear()
        rep_moved = run_restore_mbox(
            _opts(isolated_env, email=target),
            RestoreOptions(folder=moved_dir),
            gmail=cast(GmailClient, fake),
        )
        # Msg #2 and #3 skipped by relative key; Msg #1 had only old absolute key so re-imports
        assert rep_moved.skipped_already_restored == 2
        assert rep_moved.restored == 1


class TestRestoreGroupUnit:
    """Isolated unit tests for ``run_restore_group``."""

    def test_group_restore_use_admin_oversized_soft_skip_and_read_only(
        self,
        isolated_env: Path,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        folder = tmp_path / "grp-backup"
        with SqliteBackupRepository(folder, account_email="source@example.com") as repo:
            repo.store_messages(
                [
                    NewBackupMessage(
                        gmail_id="cccc000000000001",
                        thread_id=None,
                        internal_date_ms=1_700_000_001_000,
                        raw_bytes=_make_eml("Small OK", body="tiny"),
                        labels=[],
                    ),
                    NewBackupMessage(
                        gmail_id="cccc000000000002",
                        thread_id=None,
                        internal_date_ms=1_700_000_002_000,
                        raw_bytes=_make_eml("Oversized", body="X" * 5000),
                        labels=[],
                    ),
                ]
            )

        fake_groups = FakeGroupsClient(max_bytes=1024)
        rep = run_restore_group(
            _opts(isolated_env, email="team@example.com", use_admin="admin@example.com"),
            RestoreGroupOptions(folder=folder, read_only=True),
            groups_client=cast(GroupsMigrationClient, fake_groups),
        )
        assert rep.source_format == "sqlite"
        assert rep.group_email == "team@example.com"
        assert rep.actor_email == "admin@example.com"
        assert rep.restored == 1
        assert rep.skipped_oversized == 1
        assert len(fake_groups.inserted) == 1
        assert fake_groups.inserted[0][0] == "team@example.com"
        assert "exceeds Groups Migration limit" in capsys.readouterr().err
        # Read-only stored resume DB under config_dir/resume/, NOT in source folder
        assert not (folder / "team@example.com-restored.sqlite").exists()
        assert list((isolated_env / "resume").glob("*team@example.com-restored.sqlite"))

    def test_group_restore_mbox_soft_skips_400_and_resumes(
        self,
        isolated_env: Path,
        tmp_path: Path,
    ) -> None:
        mbox_dir = tmp_path / "grp-mbox"
        mbox_dir.mkdir()
        (mbox_dir / "a.eml").write_bytes(_make_eml("Good Post"))
        (mbox_dir / "b.eml").write_bytes(_make_eml("Bad Post"))

        fake_groups = FakeGroupsClient()

        def _hook(group_id: str, raw: bytes) -> dict[str, Any]:
            if b"Bad Post" in raw:
                raise ApiError("Invalid RFC822", status_code=400, reason="invalidArgument")
            fake_groups.inserted.append((group_id, raw))
            return {"responseCode": "SUCCESS"}

        fake_groups.hook = _hook
        rep = run_restore_group(
            _opts(isolated_env, email="grp@example.com", use_admin="admin@example.com"),
            RestoreGroupOptions(folder=mbox_dir),
            groups_client=cast(GroupsMigrationClient, fake_groups),
        )
        assert rep.source_format == "mbox"
        assert rep.actor_email == "admin@example.com"
        assert rep.restored == 1
        assert rep.skipped_errors == 1

        # Resume skips a.eml and retries b.eml (now succeeding when hook removed)
        fake_groups.hook = None
        rep2 = run_restore_group(
            _opts(isolated_env, email="grp@example.com", use_admin="admin@example.com"),
            RestoreGroupOptions(folder=mbox_dir),
            groups_client=cast(GroupsMigrationClient, fake_groups),
        )
        assert rep2.skipped_already_restored == 1
        assert rep2.restored == 1

    def test_restore_group_requires_use_admin_issue_364(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        tmp_path: Path,
    ) -> None:
        # Regression (#364): omitting --use-admin fails immediately with exit 3
        # instead of prompting OAuth login as the Google Group address.
        mbox_dir = tmp_path / "grp-no-admin"
        mbox_dir.mkdir()
        (mbox_dir / "a.eml").write_bytes(_make_eml("Post"))
        res = cli_runner.invoke(
            cli,
            [
                "restore-group",
                "--email",
                "group@example.com",
                "--folder",
                str(mbox_dir),
                "--no-update-check",
            ],
        )
        assert res.exit_code == 3, res.output
        assert "--use-admin" in res.output


class TestMaintenanceUnit:
    """Isolated unit tests for ``run_reindex`` and ``run_upgrade_db``."""

    def test_reindex_dummy_msgid_and_null_gmail_id_backfill(
        self,
        isolated_env: Path,
        tmp_path: Path,
    ) -> None:
        folder = tmp_path / "reindex-unit"
        with SqliteBackupRepository(folder, account_email="u@example.com"):
            pass
        # Write an .eml with NO Message-ID and a 16-hex filename, inserted with gmail_id=NULL
        rel = "2024/01/02/fedcba9876543210.eml"
        eml_path = folder / rel
        eml_path.parent.mkdir(parents=True, exist_ok=True)
        raw = _make_eml("No Message-ID", msgid=None)
        eml_path.write_bytes(raw)
        with sqlite3.connect(folder / DB_FILENAME) as conn:
            conn.execute(
                """
                INSERT INTO messages (
                    gmail_id, thread_id, rfc822_msgid, internal_date_ms,
                    size_bytes, sha256, rel_path, is_chat, backed_up_at_ms
                ) VALUES (NULL, NULL, NULL, 1700000000000, NULL, NULL, ?, 0, 1700000000000)
                """,
                (rel,),
            )
            conn.commit()

        lines: list[str] = []
        rep = run_reindex(
            _opts(isolated_env, email=None),
            ReindexOptions(folder=folder, verify_hashes=True),
            output_fn=lines.append,
        )
        assert rep.updated_metadata == 1
        assert rep.total_db_messages == 1

        with SqliteBackupRepository(folder, read_only=True) as ro:
            msg = next(ro.iter_messages_for_restore())
            assert msg.gmail_id == "fedcba9876543210"
            assert msg.rfc822_msgid == "<DummyMsgID>"
            assert msg.size_bytes == len(raw)
            assert msg.sha256 == hashlib.sha256(raw).hexdigest()

    def test_upgrade_db_dry_run_no_keep_backup_idempotent_and_empty(
        self,
        isolated_env: Path,
        tmp_path: Path,
    ) -> None:
        # 1. Dry-run on v6 copy writes nothing
        work = tmp_path / "upg-v6"
        shutil.copytree(SAMPLES_GYB_DIR, work)
        before_sha = hashlib.sha256((work / DB_FILENAME).read_bytes()).hexdigest()

        dry_lines: list[str] = []
        dry_rep = run_upgrade_db(
            _opts(isolated_env, email=None),
            UpgradeDbOptions(folder=work, dry_run=True, keep_backup=False),
            output_fn=dry_lines.append,
        )
        assert dry_rep.current_schema == "1.9x v6"
        assert dry_rep.dry_run is True
        assert dry_rep.migrated is False
        assert dry_rep.messages_count == 11
        assert not (work / f"{DB_FILENAME}.v1.bak").exists()
        assert hashlib.sha256((work / DB_FILENAME).read_bytes()).hexdigest() == before_sha

        # 2. Real upgrade with --no-keep-backup removes .v1.bak
        upg_lines: list[str] = []
        upg_rep = run_upgrade_db(
            _opts(isolated_env, email=None),
            UpgradeDbOptions(folder=work, dry_run=False, keep_backup=False),
            output_fn=upg_lines.append,
        )
        assert upg_rep.migrated is True
        assert upg_rep.backup_path is None
        assert upg_rep.messages_count == 11
        assert not (work / f"{DB_FILENAME}.v1.bak").exists()

        # 3. Re-running on v200 is idempotent
        idem_rep = run_upgrade_db(
            _opts(isolated_env, email=None),
            UpgradeDbOptions(folder=work),
            output_fn=lambda _: None,
        )
        assert idem_rep.current_schema == "2.0 v200"
        assert idem_rep.migrated is False
        assert idem_rep.messages_count == 11

        # 4. Empty SQLite DB dry-run & real initialization
        empty_dir = tmp_path / "upg-empty"
        empty_dir.mkdir()
        sqlite3.connect(empty_dir / DB_FILENAME).close()
        empty_dry = run_upgrade_db(
            _opts(isolated_env, email="owner@example.com"),
            UpgradeDbOptions(folder=empty_dir, dry_run=True),
            output_fn=lambda _: None,
        )
        assert empty_dry.current_schema == "empty"
        empty_real = run_upgrade_db(
            _opts(isolated_env, email="owner@example.com"),
            UpgradeDbOptions(folder=empty_dir, dry_run=False),
            output_fn=lambda _: None,
        )
        assert empty_real.current_schema == "empty"
        with sqlite3.connect(empty_dir / DB_FILENAME) as conn:
            assert conn.execute("PRAGMA user_version").fetchone()[0] == 200

    def test_upgrade_db_special_uri_chars_in_path(
        self,
        isolated_env: Path,
        tmp_path: Path,
    ) -> None:
        # Regression (#568): '#' and '%' in folder paths require RFC 3986 sqlite_ro_uri()
        work = tmp_path / "Backup #1 & 100%Test"
        shutil.copytree(SAMPLES_GYB_DIR, work)
        rep = run_upgrade_db(
            _opts(isolated_env, email=None),
            UpgradeDbOptions(folder=work, dry_run=True),
            output_fn=lambda _: None,
        )
        assert rep.current_schema == "1.9x v6"
        assert rep.messages_count == 11

    def test_cli_restore_and_reindex_partial_failure_exit_7_even_when_quiet(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # 1. Reindex --verify-hashes exits 7 even with --quiet and preserves original hash
        work = tmp_path / "reidx-corrupt"
        shutil.copytree(SAMPLES_GYB_DIR, work)
        res_init = cli_runner.invoke(cli, ["reindex", "-f", str(work), "--no-update-check"])
        assert res_init.exit_code == 0, res_init.output

        target = work / "2019/4/16/16a281f4eb2462ec.eml"
        target.write_bytes(target.read_bytes() + b"\nTAMPERED")

        res_v1 = cli_runner.invoke(
            cli,
            ["reindex", "-f", str(work), "--verify-hashes", "--quiet", "--no-update-check"],
        )
        assert res_v1.exit_code == 7, res_v1.output
        assert "ERROR: SHA-256 hash mismatch for 2019/4/16/16a281f4eb2462ec.eml" in res_v1.output

        res_v2 = cli_runner.invoke(
            cli,
            ["reindex", "-f", str(work), "--verify-hashes", "--no-update-check"],
        )
        assert res_v2.exit_code == 7, res_v2.output
        assert "SHA-256 hash mismatches: 1" in res_v2.output

        # 2. Restore with soft-skipped 400 error under --quiet prints ERROR and exits 7
        mbox_dir = tmp_path / "mbox-partial"
        mbox_dir.mkdir()
        (mbox_dir / "bad.eml").write_bytes(_make_eml("Bad Attachment"))

        fake_gmail = FakeGmailClient()

        def _bad_hook(
            _raw: bytes, _lids: Sequence[str], _del: bool, _tid: str | None
        ) -> dict[str, Any] | None:
            raise ApiError("Invalid attachment", status_code=400, reason="invalidArgument")

        def _fake_restore_gmail(*_a: Any, **_kw: Any) -> FakeGmailClient:
            return fake_gmail

        fake_gmail.single_hook = _bad_hook
        monkeypatch.setattr("gyb.actions.restore.build_gmail_client", _fake_restore_gmail)

        res_mbox = cli_runner.invoke(
            cli,
            [
                "restore-mbox",
                "-e",
                "user@example.com",
                "-f",
                str(mbox_dir),
                "--quiet",
                "--no-update-check",
            ],
        )
        assert res_mbox.exit_code == 7, res_mbox.output
        assert "ERROR: Skipping message" in res_mbox.output

    def test_restore_invalid_label_400_falls_back_to_underscore_prefix(
        self,
        isolated_env: Path,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        # Regression (#569): Gmail 400 Invalid label & 409 hidden-reserved conflict
        # both fall back to _{name} instead of aborting the restore.
        mbox_dir = tmp_path / "invalid-label-mbox"
        mbox_dir.mkdir()
        (mbox_dir / "msg.eml").write_bytes(
            _make_eml(
                "Invalid Label Test",
                extra_headers="X-Gmail-Labels: Inbox,WeirdReserved,HiddenConflict",
            )
        )
        fake = FakeGmailClient()
        fake.fail_invalid_labels.add("WeirdReserved")
        fake.fail_conflict_reserved.add("HiddenConflict")

        rep = run_restore_mbox(
            _opts(isolated_env, email="u@example.com"),
            RestoreOptions(folder=mbox_dir),
            gmail=cast(GmailClient, fake),
        )
        assert rep.restored == 1
        assert rep.skipped_errors == 0
        id_to_name = {lbl.id: lbl.name for lbl in fake.labels.values()}
        applied = {id_to_name[lid] for lid in fake.imported[0]["label_ids"]}
        assert applied == {"INBOX", "_WeirdReserved", "_HiddenConflict"}
        stderr_out = capsys.readouterr().err
        assert "retrying as '_WeirdReserved'" in stderr_out
        assert "retrying as '_HiddenConflict'" in stderr_out

    def test_restore_missing_or_rejected_system_labels_issue_452(
        self,
        isolated_env: Path,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        # Regression (#452):
        # 1) Uninitialized target mailbox missing IMPORTANT and SENT in labels.list()
        #    omits unavailable system labels up front with a one-time warning.
        # 2) If messages.import still returns 400 "Invalid label: DRAFT" on an
        #    incompatible label combination, _RestoreUploader strips DRAFT and retries
        #    so the message restores with its remaining labels instead of being skipped.
        mbox_dir = tmp_path / "issue-452-mbox"
        mbox_dir.mkdir()
        (mbox_dir / "01_imp.eml").write_bytes(
            _make_eml(
                "Msg 1",
                msgid="<m1@example.com>",
                extra_headers="X-Gmail-Labels: Inbox,Important,Sent,ProjectX",
            )
        )
        (mbox_dir / "02_draft_combo.eml").write_bytes(
            _make_eml(
                "Msg 2",
                msgid="<m2@example.com>",
                extra_headers="X-Gmail-Labels: Inbox,Important,Draft,ProjectX",
            )
        )

        fake = FakeGmailClient()
        # Simulate uninitialized mailbox lacking IMPORTANT and SENT
        fake.labels.pop("IMPORTANT", None)
        fake.labels.pop("SENT", None)

        seq = 0

        def _reject_draft_combo(
            raw_bytes: bytes,
            label_ids: Sequence[str],
            deleted: bool,
            _unused: str | None,
        ) -> dict[str, Any]:
            nonlocal seq
            if "DRAFT" in label_ids and "INBOX" in label_ids:
                raise ApiError(
                    "Invalid label: DRAFT",
                    status_code=400,
                    reason="invalidArgument",
                )
            seq += 1
            mid = f"imp-{seq}"
            fake.imported.append(
                {
                    "id": mid,
                    "raw_bytes": raw_bytes,
                    "label_ids": tuple(label_ids),
                    "deleted": deleted,
                }
            )
            return {"id": mid}

        fake.single_hook = _reject_draft_combo

        rep = run_restore_mbox(
            _opts(isolated_env, email="newuser@example.com"),
            RestoreOptions(folder=mbox_dir),
            gmail=cast(GmailClient, fake),
        )
        assert rep.restored == 2
        assert rep.skipped_errors == 0
        id_to_name = {lbl.id: lbl.name for lbl in fake.labels.values()}
        for imp in fake.imported:
            names = {id_to_name[lid] for lid in imp["label_ids"]}
            assert names == {"INBOX", "ProjectX"}

        stderr_out = capsys.readouterr().err
        assert stderr_out.count("does not have system label 'IMPORTANT'") == 1
        assert stderr_out.count("does not have system label 'SENT'") == 1
        assert stderr_out.count("Gmail rejected label 'DRAFT' during message import") == 1

    def test_restore_mbox_and_group_survive_unreadable_eml_file(
        self,
        isolated_env: Path,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        # Regression (PR #517): an unreadable/corrupt .eml raising OSError/EIO must
        # record a read_error failure and continue restoring sibling files.
        mbox_dir = tmp_path / "io-err-mbox"
        mbox_dir.mkdir()
        good_a = mbox_dir / "01_good.eml"
        bad_b = mbox_dir / "02_bad.eml"
        good_c = mbox_dir / "03_good.eml"
        good_a.write_bytes(_make_eml("Good A", msgid="<ga@example.com>"))
        bad_b.write_bytes(_make_eml("Bad B", msgid="<bb@example.com>"))
        good_c.write_bytes(_make_eml("Good C", msgid="<gc@example.com>"))

        orig_open: Any = Path.open

        def _failing_open(self_path: Path, *args: Any, **kwargs: Any) -> Any:
            if self_path.resolve() == bad_b.resolve() and args and args[0] == "rb":
                raise OSError(5, "Input/output error")
            return orig_open(self_path, *args, **kwargs)

        monkeypatch.setattr(Path, "open", _failing_open)

        fake_gmail = FakeGmailClient()
        rep_mbox = run_restore_mbox(
            _opts(isolated_env, email="dest@example.com"),
            RestoreOptions(folder=mbox_dir),
            gmail=cast(GmailClient, fake_gmail),
        )
        assert rep_mbox.restored == 2
        assert rep_mbox.skipped_errors == 1
        assert len(rep_mbox.failures) == 1
        assert rep_mbox.failures[0].category == "read_error"
        assert "02_bad.eml" in rep_mbox.failures[0].location

        fake_groups = FakeGroupsClient()
        rep_grp = run_restore_group(
            _opts(isolated_env, email="grp@example.com", use_admin="admin@example.com"),
            RestoreGroupOptions(folder=mbox_dir),
            groups_client=cast(GroupsMigrationClient, fake_groups),
        )
        assert rep_grp.restored == 2
        assert rep_grp.skipped_errors == 1
        assert len(rep_grp.failures) == 1
        assert rep_grp.failures[0].category == "read_error"
        assert "Input/output error" in capsys.readouterr().err

    def test_restore_mbox_empty_folder_and_visibility_and_resume_hints(
        self,
        isolated_env: Path,
        tmp_path: Path,
        cli_runner: CliRunner,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        # 1. Empty folder raises explicit ConfigError (#573)
        empty_dir = tmp_path / "no-mboxes"
        empty_dir.mkdir()
        with pytest.raises(ConfigError, match=r"No \.mbox, \.mbx, or \.eml files found"):
            run_restore_mbox(
                _opts(isolated_env, email="u@example.com"),
                RestoreOptions(folder=empty_dir),
                gmail=cast(GmailClient, FakeGmailClient()),
            )

        # 2. --vault and --strip-labels emit visibility notices, and re-run prints --no-resume hint
        mbox_dir = tmp_path / "vis-mbox"
        mbox_dir.mkdir()
        (mbox_dir / "one.eml").write_bytes(_make_eml("Hidden Msg"))
        fake = FakeGmailClient()
        lines_vault: list[str] = []
        rep_vault = run_restore_mbox(
            _opts(isolated_env, email="u@example.com"),
            RestoreOptions(folder=mbox_dir, vault=True),
            gmail=cast(GmailClient, fake),
            output_fn=lines_vault.append,
        )
        assert rep_vault.restored == 1
        assert "--vault enabled" in "\n".join(lines_vault)

        lines_strip: list[str] = []
        rep_strip = run_restore_mbox(
            _opts(isolated_env, email="u@example.com"),
            RestoreOptions(folder=mbox_dir, strip_labels=True, no_resume=True),
            gmail=cast(GmailClient, fake),
            output_fn=lines_strip.append,
        )
        assert rep_strip.restored == 1
        assert "--strip-labels" in "\n".join(lines_strip)
        capsys.readouterr()

        lines2: list[str] = []
        rep2 = run_restore_mbox(
            _opts(isolated_env, email="u@example.com"),
            RestoreOptions(folder=mbox_dir),
            gmail=cast(GmailClient, fake),
            output_fn=lines2.append,
        )
        assert rep2.restored == 0
        assert rep2.skipped_already_restored == 1
        assert "--no-resume" in capsys.readouterr().err

        # 3. CLI expands leading '~' on -f (#574)
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("USERPROFILE", str(tmp_path))

        def _fake_builder(*_a: Any, **_kw: Any) -> FakeGmailClient:
            return fake

        monkeypatch.setattr("gyb.actions.restore.build_gmail_client", _fake_builder)
        res = cli_runner.invoke(
            cli,
            [
                "restore-mbox",
                "-e",
                "u@example.com",
                "-f",
                "~/vis-mbox",
                "--no-update-check",
            ],
        )
        assert res.exit_code == 0, res.output
        assert "1 already restored" in res.output

    def test_restore_group_non_success_response_code_and_empty_folder(
        self,
        isolated_env: Path,
        tmp_path: Path,
    ) -> None:
        # 1. Empty folder raises ConfigError (#573)
        empty_dir = tmp_path / "empty-grp"
        empty_dir.mkdir()
        with pytest.raises(ConfigError, match=r"No \.mbox, \.mbx, or \.eml files found"):
            run_restore_group(
                _opts(isolated_env, email="grp@example.com", use_admin="admin@example.com"),
                RestoreGroupOptions(folder=empty_dir),
                groups_client=cast(GroupsMigrationClient, FakeGroupsClient()),
            )

        # 2. Non-SUCCESS responseCode records failure and does NOT mark restored (#571)
        mbox_dir = tmp_path / "grp-fail-code"
        mbox_dir.mkdir()
        (mbox_dir / "post.eml").write_bytes(_make_eml("Needs Retry"))
        fake_groups = FakeGroupsClient()

        def _fail_code(_gid: str, _raw: bytes) -> dict[str, Any]:
            return {"responseCode": "ERROR"}

        fake_groups.hook = _fail_code
        rep1 = run_restore_group(
            _opts(isolated_env, email="grp@example.com", use_admin="admin@example.com"),
            RestoreGroupOptions(folder=mbox_dir),
            groups_client=cast(GroupsMigrationClient, fake_groups),
        )
        assert rep1.restored == 0
        assert rep1.skipped_errors == 1

        # Next run retries because failed responseCode was NOT marked restored
        fake_groups.hook = None
        rep2 = run_restore_group(
            _opts(isolated_env, email="grp@example.com", use_admin="admin@example.com"),
            RestoreGroupOptions(folder=mbox_dir),
            groups_client=cast(GroupsMigrationClient, fake_groups),
        )
        assert rep2.skipped_already_restored == 0
        assert rep2.restored == 1

    def test_restore_incremental_resume_commits_and_target_dedupe(
        self,
        isolated_env: Path,
        tmp_path: Path,
    ) -> None:
        # 1. Incremental resume commits (#578): crash mid-window preserves already-uploaded items
        mbox_dir = tmp_path / "crash-mbox"
        mbox_dir.mkdir()
        (mbox_dir / "1.eml").write_bytes(_make_eml("Msg 1", msgid="<m1@example.com>"))
        (mbox_dir / "2.eml").write_bytes(_make_eml("Msg 2", msgid="<m2@example.com>"))
        (mbox_dir / "3.eml").write_bytes(_make_eml("Msg 3", msgid="<m3@example.com>"))

        fake_crash = FakeGmailClient()

        def _crash_on_second(
            raw: bytes, _lids: Sequence[str], _del: bool, _tid: str | None
        ) -> dict[str, Any] | None:
            if b"Msg 2" in raw:
                raise ApiError("Fatal auth expired", status_code=401, reason="authError")
            return None

        fake_crash.single_hook = _crash_on_second
        with pytest.raises(ApiError, match="Fatal auth expired"):
            run_restore_mbox(
                _opts(isolated_env, email="u@example.com"),
                RestoreOptions(folder=mbox_dir, max_streams=4),
                gmail=cast(GmailClient, fake_crash),
            )
        resume_path = resolve_resume_db_path(mbox_dir, "u@example.com")
        with RestoreResumeStore(resume_path) as store:
            assert len(store.completed_keys()) == 1

        # 2. --dedupe skips messages whose Message-ID already exists in target mailbox (#578)
        dedupe_dir = tmp_path / "dedupe-mbox"
        dedupe_dir.mkdir()
        (dedupe_dir / "a.eml").write_bytes(_make_eml("Dup", msgid="<already-there@example.com>"))
        (dedupe_dir / "b.eml").write_bytes(_make_eml("Fresh", msgid="<brand-new@example.com>"))
        fake_dedupe = FakeGmailClient()
        fake_dedupe.existing_message_ids["already-there@example.com"] = "gmail_existing_99"

        rep = run_restore_mbox(
            _opts(isolated_env, email="u@example.com"),
            RestoreOptions(folder=dedupe_dir, dedupe=True),
            gmail=cast(GmailClient, fake_dedupe),
        )
        assert rep.total_examined == 2
        assert rep.skipped_duplicates == 1
        assert rep.restored == 1
        assert len(fake_dedupe.imported) == 1
        assert b"Fresh" in fake_dedupe.imported[0]["raw_bytes"]

    def test_restore_group_subject_prefix_in_memory_only(
        self,
        isolated_env: Path,
        tmp_path: Path,
    ) -> None:
        # Regression (#581): --subject-prefix transforms uploaded Subject without altering .eml
        mbox_dir = tmp_path / "grp-prefix"
        mbox_dir.mkdir()
        orig_eml = _make_eml("Status Report", msgid="<sr@example.com>")
        eml_file = mbox_dir / "post.eml"
        eml_file.write_bytes(orig_eml)

        fake_groups = FakeGroupsClient()
        rep = run_restore_group(
            _opts(isolated_env, email="archive@example.com", use_admin="admin@example.com"),
            RestoreGroupOptions(folder=mbox_dir, subject_prefix="[jdoe]"),
            groups_client=cast(GroupsMigrationClient, fake_groups),
        )
        assert rep.restored == 1
        assert b"Subject: [jdoe] Status Report" in fake_groups.inserted[0][1]
        # On-disk .eml remains byte-for-byte unchanged
        assert eml_file.read_bytes() == orig_eml

    def test_restore_compression_and_import_mode_cli_flag_validation(
        self,
        cli_runner: CliRunner,
        isolated_env: Path,
        tmp_path: Path,
    ) -> None:
        folder = tmp_path / "src-flags"
        folder.mkdir()
        for bad_args in (
            ["-z", "--no-compress-uploads"],
            ["--compress-uploads", "--upload-compression", "off"],
            ["--no-compress-uploads", "--upload-compression", "on"],
        ):
            res = cli_runner.invoke(
                cli,
                [
                    "restore-mbox",
                    "-e",
                    "u@example.com",
                    "-f",
                    str(folder),
                    *bad_args,
                    "--no-update-check",
                ],
            )
            assert res.exit_code == 3, res.output
            assert "Cannot combine" in res.output
