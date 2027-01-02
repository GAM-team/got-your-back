"""Live Google Workspace integration suite for GYB 2.0.

Gated by ``GYB_LIVE_TESTS=1`` so local and PR unit/mock test runs never hit live APIs.

Environment variables:
- ``GYB_LIVE_TESTS``: must be ``"1"`` to execute this suite.
- ``GYB_ITEST_JID`` / ``JID``: matrix job ID (default ``"1"``) isolating concurrent
  mailboxes (``gyb-gha-<jid>@pdl.jaylee.us`` / ``gyb-travis-group-<jid>@pdl.jaylee.us``).
- ``GYB_ITEST_GMAIL_USER``: optional override for the test Gmail address.
- ``GYB_ITEST_GROUP_EMAIL``: optional override for the test Workspace Group address.
- ``GYB_ITEST_BIN``: optional path to a compiled PyInstaller ``gyb`` binary; defaults to
  ``sys.executable -m gyb``.
- ``GYB_ITEST_ADC_MODE``: ``"wif"`` (enforces ``external_account`` assertion on
  ``GOOGLE_APPLICATION_CREDENTIALS``) or ``"adc"``.
- ``GYB_ITEST_LEGACY_CREDS_DIR``: optional directory containing decrypted legacy
  ``creds.tar.gpg`` files (``client_secrets.json``, ``<user>.cfg``)
  for GHA-only Track B 3LO compatibility tests.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from tests.problem_mbox_helper import (
    EXPECTED_GOOD_COUNT,
    assert_problem_mbox_html_report_valid,
    generate_problem_mbox,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("GYB_LIVE_TESTS") != "1",
    reason="Live Google Workspace tests require GYB_LIVE_TESTS=1",
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SAMPLES_DIR = REPO_ROOT / "tests" / "samples"


def _resolve_jid() -> str:
    return (os.environ.get("GYB_ITEST_JID") or os.environ.get("JID") or "1").strip()


def _resolve_gmail_user() -> str:
    override = os.environ.get("GYB_ITEST_GMAIL_USER", "").strip()
    if override:
        return override
    return f"gyb-gha-{_resolve_jid()}@pdl.jaylee.us"


def _resolve_group_email() -> str:
    override = os.environ.get("GYB_ITEST_GROUP_EMAIL", "").strip()
    if override:
        return override
    return f"gyb-travis-group-{_resolve_jid()}@pdl.jaylee.us"


def _gyb_command_prefix() -> list[str]:
    binary = os.environ.get("GYB_ITEST_BIN", "").strip()
    if binary:
        return [binary]
    return [sys.executable, "-m", "gyb"]


def _run_gyb(
    args: Sequence[str],
    *,
    env_overrides: Mapping[str, str | None] | None = None,
    cwd: Path | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env.setdefault("GYB_NO_UPDATE_CHECK", "1")
    if env_overrides:
        for key, value in env_overrides.items():
            if value is None:
                env.pop(key, None)
            else:
                env[key] = value

    cmd = [*_gyb_command_prefix(), *args]
    result = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"GYB command failed (exit {result.returncode}): {cmd}\n"
            f"--- STDOUT ---\n{result.stdout}\n"
            f"--- STDERR ---\n{result.stderr}"
        )
    return result


def _copy_sample(sample_name: str, dest_root: Path) -> Path:
    src = SAMPLES_DIR / sample_name
    assert src.is_dir(), f"Missing sample directory: {src}"
    dst = dest_root / sample_name
    shutil.copytree(src, dst)
    return dst


def _parse_count_output(stdout: str, email: str) -> int:
    for line in reversed(stdout.splitlines()):
        stripped = line.strip()
        if stripped.lower().startswith(f"{email.lower()},"):
            _, count_str = stripped.rsplit(",", 1)
            return int(count_str.strip())
    raise AssertionError(f"Expected '<email>,<count>' line for {email} in stdout:\n{stdout}")


def _legacy_creds_dir() -> Path | None:
    raw = os.environ.get("GYB_ITEST_LEGACY_CREDS_DIR", "").strip()
    if not raw:
        return None
    path = Path(raw)
    return path if path.is_dir() else None


class TestLiveTrackAKeylessWifAdc:
    """Track A — Keyless WIF / ADC Domain-Wide Delegation end-to-end Workspace tests."""

    def test_track_a_keyless_wif_end_to_end(self, tmp_path: Path) -> None:
        user_email = _resolve_gmail_user()
        group_email = _resolve_group_email()
        adc_mode = os.environ.get("GYB_ITEST_ADC_MODE", "").strip().lower()
        isolated_cfg = tmp_path / "wif-config"
        isolated_cfg.mkdir()

        # 1. Prove keyless WIF credentials (zero static private keys)
        if adc_mode == "wif":
            cred_file_raw = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
            assert cred_file_raw, (
                "GOOGLE_APPLICATION_CREDENTIALS must be set when GYB_ITEST_ADC_MODE=wif"
            )
            cred_path = Path(cred_file_raw)
            assert cred_path.is_file(), f"ADC file not found: {cred_path}"
            info = json.loads(cred_path.read_text(encoding="utf-8"))
            assert info.get("type") == "external_account", (
                f"Expected keyless WIF 'external_account' credentials, got {info.get('type')!r}"
            )
            assert "private_key" not in info

        cfg_args = ["--config-dir", str(isolated_cfg)]

        # 2. Verify Domain-Wide Delegation across all required full-access scopes,
        # confirm --readonly detects the active RW scope (warns without overwriteClientId=true),
        # and confirm --readonly-scope blocks destructive commands before hitting Google.
        check_res = _run_gyb(["check-service-account", "-e", user_email, "-s", *cfg_args])
        assert "All scopes passed" in check_res.stdout

        ro_check_res = _run_gyb(
            ["check-service-account", "-e", user_email, "-s", "--readonly", *cfg_args],
            check=False,
        )
        assert ro_check_res.returncode == 3
        assert "PRESENT (read/write)" in ro_check_res.stdout
        assert "cannot be read-only" in ro_check_res.stdout
        assert "https://admin.google.com/ac/owl/domainwidedelegation" in ro_check_res.stdout
        assert "overwriteClientId=true" not in ro_check_res.stdout

        ro_block_res = _run_gyb(
            ["purge", "-e", user_email, "-s", "--readonly-scope", "--dry-run", *cfg_args],
            check=False,
        )
        assert ro_block_res.returncode == 3

        # 3. Clean slate: purge existing messages and user labels
        _run_gyb(["purge", "-e", user_email, "-s", "--yes", *cfg_args])
        _run_gyb(["purge-labels", "-e", user_email, "-s", "--yes", *cfg_args])

        # 4. Restore 1.9x gyb-format fixture (auto-upgrade + .eml + nested/Unicode labels)
        gyb_format_copy = _copy_sample("gyb-format", tmp_path / "restore-1")
        _run_gyb(
            [
                "restore",
                "-e",
                user_email,
                "-s",
                "-f",
                str(gyb_format_copy),
                "--cleanup",
                *cfg_args,
            ]
        )
        assert (gyb_format_copy / "msg-db.sqlite.v1.bak").is_file()
        with sqlite3.connect(gyb_format_copy / "msg-db.sqlite") as conn:
            user_version = conn.execute("PRAGMA user_version").fetchone()[0]
        assert user_version == 200

        labels_after_restore = _run_gyb(["print-labels", "-e", user_email, "-s", *cfg_args])
        assert "top/nested" in labels_after_restore.stdout
        assert "señor" in labels_after_restore.stdout

        # 5. Restore with --vault --no-resume (deleted=True Vault-only import semantics)
        _run_gyb(
            [
                "restore",
                "-e",
                user_email,
                "-s",
                "-f",
                str(gyb_format_copy),
                "--vault",
                "--no-resume",
                "--cleanup",
                *cfg_args,
            ]
        )

        # 6. Restore historic public mbox with --cleanup
        historic_copy = _copy_sample("historic-public-mbox", tmp_path / "restore-mbox-historic")
        _run_gyb(
            [
                "restore-mbox",
                "-e",
                user_email,
                "-s",
                "-f",
                str(historic_copy),
                "--cleanup",
                *cfg_args,
            ]
        )

        # 7. Restore Google Takeout mbox with custom --cleanup-from
        takeout_copy = _copy_sample("google-takeout", tmp_path / "restore-mbox-takeout")
        _run_gyb(
            [
                "restore-mbox",
                "-e",
                user_email,
                "-s",
                "-f",
                str(takeout_copy),
                "--cleanup",
                "--cleanup-from",
                "God of Thunder <thor@avengers.com>",
                *cfg_args,
            ]
        )

        # 8. Restore Google Vault export mbox (XML metadata + pseudo-labels)
        vault_copy = _copy_sample("vault-export-mbox", tmp_path / "restore-mbox-vault")
        _run_gyb(
            [
                "restore-mbox",
                "-e",
                user_email,
                "-s",
                "-f",
                str(vault_copy),
                *cfg_args,
            ]
        )

        # 9. Restore into Workspace Group from both GYB SQLite backup and Vault mbox
        group_gyb_copy = _copy_sample("gyb-format", tmp_path / "restore-group-gyb")
        _run_gyb(
            [
                "restore-group",
                "-e",
                group_email,
                "--use-admin",
                user_email,
                "-s",
                "-f",
                str(group_gyb_copy),
                "--cleanup",
                "--subject-prefix",
                "[gyb-live]",
                *cfg_args,
            ]
        )
        group_vault_copy = _copy_sample("vault-export-mbox", tmp_path / "restore-group-vault")
        _run_gyb(
            [
                "restore-group",
                "-e",
                group_email,
                "--use-admin",
                user_email,
                "-s",
                "-f",
                str(group_vault_copy),
                *cfg_args,
            ]
        )

        # 10. Mailbox inspection & label management
        count_res = _run_gyb(["count", "-e", user_email, "-s", *cfg_args])
        msg_count = _parse_count_output(count_res.stdout, user_email)
        assert msg_count > 0

        quota_res = _run_gyb(["quota", "-e", user_email, "-s", *cfg_args])
        assert "Storage" in quota_res.stdout or "Quota" in quota_res.stdout

        fresh_estimate_dir = tmp_path / "estimate-empty"
        est_res = _run_gyb(
            ["estimate", "-e", user_email, "-s", "-f", str(fresh_estimate_dir), *cfg_args]
        )
        assert not fresh_estimate_dir.exists()
        assert est_res.stdout.strip()

        _run_gyb(["labels", "create", "-e", user_email, "-s", "gyb2-live-test/child", *cfg_args])
        labels_res = _run_gyb(["print-labels", "-e", user_email, "-s", *cfg_args])
        assert "gyb2-live-test/child" in labels_res.stdout

        # 11. Full backup -> label modification -> incremental backup -> fast-incremental -> reindex
        backup_dir = tmp_path / "live-backup"
        _run_gyb(["backup", "-e", user_email, "-s", "-f", str(backup_dir), *cfg_args])
        assert (backup_dir / "msg-db.sqlite").is_file()

        _run_gyb(
            ["labels", "create", "-e", user_email, "-s", "gyb2-live-test/refresh-check", *cfg_args]
        )
        _run_gyb(["backup", "-e", user_email, "-s", "-f", str(backup_dir), *cfg_args])
        _run_gyb(
            [
                "backup",
                "-e",
                user_email,
                "-s",
                "-f",
                str(backup_dir),
                "--fast-incremental",
                *cfg_args,
            ]
        )
        _run_gyb(["reindex", "-f", str(backup_dir), "--verify-hashes", *cfg_args])

        # 11b. Offline export-mbox round-trip + restore-mbox --dedupe (skips existing messages)
        exported_dir = tmp_path / "live-exported-mbox"
        exported_dir.mkdir()
        exported_file = exported_dir / "live-export.mbox"
        _run_gyb(
            [
                "export-mbox",
                "-f",
                str(backup_dir),
                "-o",
                str(exported_file),
                *cfg_args,
            ]
        )
        assert exported_file.is_file()
        assert exported_file.stat().st_size > 0
        dedupe_res = _run_gyb(
            [
                "restore-mbox",
                "-e",
                user_email,
                "-s",
                "-f",
                str(exported_dir),
                "--no-resume",
                "--dedupe",
                "--cleanup",
                *cfg_args,
            ]
        )
        assert "duplicate(s)" in dedupe_res.stderr or "duplicate(s)" in dedupe_res.stdout

        # 12. Mixed good + problem MBOX restore -> exit 7 + verified HTML report (< 2 min)
        problem_dir = tmp_path / "problem-mbox"
        problem_label = "gyb2-live-report-test"
        mbox_path = generate_problem_mbox(
            problem_dir,
            target_email=user_email,
            label_prefix=problem_label,
        )
        report_file = tmp_path / "live-problem-report.html"
        prob_res = _run_gyb(
            [
                "restore-mbox",
                "-e",
                user_email,
                "-s",
                "-f",
                str(problem_dir),
                "--label-restored",
                problem_label,
                "--no-resume",
                "--report",
                str(report_file),
                *cfg_args,
            ],
            check=False,
        )
        assert prob_res.returncode == 7, (
            f"Expected exit code 7 on mixed problem MBOX restore, got {prob_res.returncode}\n"
            f"STDOUT:\n{prob_res.stdout}\nSTDERR:\n{prob_res.stderr}"
        )
        assert f"Restored {EXPECTED_GOOD_COUNT} message(s)" in prob_res.stderr
        assert_problem_mbox_html_report_valid(
            report_file,
            mbox_path=mbox_path,
            target_email=user_email,
        )
        # Clean up test messages and labels created by this step
        _run_gyb(
            ["purge", "-e", user_email, "-s", "-q", f"label:{problem_label}", "--yes", *cfg_args]
        )
        _run_gyb(
            [
                "labels",
                "purge",
                "-e",
                user_email,
                "-s",
                "--pattern",
                f"^{problem_label}(/.*)?$",
                "--yes",
                *cfg_args,
            ]
        )

    def test_track_a_live_data_fidelity_round_trip(self, tmp_path: Path) -> None:
        """Prove byte, attachment, label, and timestamp fidelity through real Gmail servers."""
        import hashlib

        from gyb.actions._common import build_gmail_client
        from gyb.config.constants import AuthMode
        from gyb.config.settings import GlobalOptions
        from tests.fidelity_helper import (
            FIDELITY_LABEL_PREFIX,
            assert_canonical_messages_equal,
            build_golden_corpus,
            decode_gmail_raw_b64,
            load_backup_messages_by_msgid,
            parse_mbox_messages_by_msgid,
            write_golden_gyb_backup,
        )

        user_email = _resolve_gmail_user()
        jid = _resolve_jid()
        isolated_cfg = tmp_path / "fidelity-config"
        isolated_cfg.mkdir()
        cfg_args = ["--config-dir", str(isolated_cfg)]

        # 1. Clean slate
        _run_gyb(["purge", "-e", user_email, "-s", "--yes", *cfg_args])
        _run_gyb(["purge-labels", "-e", user_email, "-s", "--yes", *cfg_args])

        try:
            # 2. Build golden corpus (UTF-8, 0x00-0xFF binary, From-lines, 1.5 MiB, 5.5 MiB)
            corpus = build_golden_corpus(user_email, run_tag=f"jid{jid}", include_large_tiers=True)
            golden_by_id = {m.message_id: m for m in corpus}
            all_custom_labels = {
                lbl
                for m in corpus
                for lbl in m.expected_labels
                if lbl.startswith(FIDELITY_LABEL_PREFIX)
            }

            golden_dir = tmp_path / "golden-backup"
            write_golden_gyb_backup(golden_dir, user_email, corpus)

            # 3. Restore golden corpus to real Gmail, then back up to a fresh directory
            _run_gyb(["restore", "-e", user_email, "-s", "-f", str(golden_dir), *cfg_args])
            backup_a = tmp_path / "backup-a"
            _run_gyb(["backup", "-e", user_email, "-s", "-f", str(backup_a), *cfg_args])

            # 4. Verify golden corpus presence, canonical MIME/attachment parity, labels, & dates
            # (Live Workspace super-admin test accounts may asynchronously receive @google.com
            # Admin Console alert notifications mid-run; assert exact @gyb.test membership.)
            records_a = load_backup_messages_by_msgid(backup_a)
            unexpected_gyb_a = {
                mid for mid in records_a if mid.endswith("@gyb.test>") and mid not in golden_by_id
            }
            assert not unexpected_gyb_a, (
                f"Unexpected @gyb.test messages in backup-a: {unexpected_gyb_a}"
            )
            assert set(golden_by_id).issubset(records_a), (
                f"Missing golden messages in backup-a: {set(golden_by_id) - set(records_a)}"
            )
            for msg_id, golden in golden_by_id.items():
                assert msg_id in records_a, f"Missing golden message after round-trip: {msg_id}"
                rec = records_a[msg_id]
                assert_canonical_messages_equal(
                    golden.raw_bytes,
                    rec.raw_bytes,
                    context=f"backup-a {msg_id}",
                )
                assert golden.expected_labels.issubset(rec.labels), (
                    f"Missing labels on {msg_id}: expected {golden.expected_labels}, "
                    f"got {rec.labels}"
                )
                unexpected_custom = (rec.labels & all_custom_labels) - golden.expected_labels
                assert not unexpected_custom, (
                    f"Unexpected custom labels leaked onto {msg_id}: {unexpected_custom}"
                )
                # internalDateSource=dateHeader preserves historical Date timestamps
                actual_epoch_s = rec.internal_date_ms // 1000
                assert abs(actual_epoch_s - golden.expected_epoch_s) <= 5, (
                    f"internalDate drift on {msg_id}: "
                    f"expected {golden.expected_epoch_s}, got {actual_epoch_s}"
                )

            # 5. Direct server raw byte-for-byte parity (Google raw API == .eml file on disk)
            opts = GlobalOptions(
                email=user_email,
                auth_mode=AuthMode.ADC,
                config_dir=isolated_cfg,
                no_update_check=True,
            )
            gmail_client = build_gmail_client(
                opts,
                command_name="restore",
                target_email=user_email,
            )
            sample_rec = records_a[corpus[0].message_id]
            raw_res = gmail_client.get_messages_raw([sample_rec.gmail_id], max_streams=1)
            assert len(raw_res.succeeded) == 1
            server_raw = decode_gmail_raw_b64(str(raw_res.succeeded[0][1]["raw"]))
            assert (
                hashlib.sha256(server_raw).hexdigest()
                == hashlib.sha256(sample_rec.raw_bytes).hexdigest()
            ), "Backed-up .eml bytes on disk differed from Google server raw bytes!"

            # 6. Live server-side per-message label mutation -> incremental backup refresh
            mutated_label_name = f"{FIDELITY_LABEL_PREFIX}/mutated"
            created_lbl = gmail_client.create_label(mutated_label_name)
            label_by_name = {lbl.name: lbl.id for lbl in gmail_client.list_labels()}
            nested_lbl_id = label_by_name[f"{FIDELITY_LABEL_PREFIX}/nested"]
            from typing import Any

            gmail_svc: Any = gmail_client._service  # pyright: ignore[reportPrivateUsage]
            gmail_svc.users().messages().modify(
                userId="me",
                id=sample_rec.gmail_id,
                body={
                    "addLabelIds": [created_lbl.id],
                    "removeLabelIds": [nested_lbl_id],
                },
            ).execute()

            _run_gyb(["backup", "-e", user_email, "-s", "-f", str(backup_a), *cfg_args])
            records_a_refreshed = load_backup_messages_by_msgid(backup_a)
            refreshed_labels = records_a_refreshed[corpus[0].message_id].labels
            assert mutated_label_name in refreshed_labels, (
                f"Incremental backup failed to record added label {mutated_label_name!r}: "
                f"{refreshed_labels}"
            )
            assert f"{FIDELITY_LABEL_PREFIX}/nested" not in refreshed_labels, (
                f"Incremental backup failed to remove deleted label: {refreshed_labels}"
            )

            # 7. export-mbox -> independent stdlib mailbox.mbox parse & byte/label verification
            export_dir = tmp_path / "fidelity-export"
            export_dir.mkdir()
            mbox_file = export_dir / "fidelity.mbox"
            _run_gyb(["export-mbox", "-f", str(backup_a), "-o", str(mbox_file), *cfg_args])

            mbox_records = parse_mbox_messages_by_msgid(mbox_file)
            assert set(golden_by_id).issubset(mbox_records), (
                f"Missing golden messages in exported mbox: {set(golden_by_id) - set(mbox_records)}"
            )
            for msg_id in golden_by_id:
                rec_a = records_a_refreshed[msg_id]
                assert msg_id in mbox_records, f"Missing message in exported mbox: {msg_id}"
                mrec = mbox_records[msg_id]
                assert_canonical_messages_equal(
                    rec_a.raw_bytes,
                    mrec.raw_bytes,
                    context=f"export-mbox {msg_id}",
                )
                expected_user_lbls = {
                    lbl for lbl in rec_a.labels if lbl.startswith(FIDELITY_LABEL_PREFIX)
                }
                assert expected_user_lbls.issubset(mrec.x_gmail_labels), (
                    f"Missing X-Gmail-Labels in mbox for {msg_id}: "
                    f"expected {expected_user_lbls}, got {mrec.x_gmail_labels}"
                )

            # 8. Purge -> restore-mbox from exported mbox -> fresh backup-b -> full parity
            _run_gyb(["purge", "-e", user_email, "-s", "--yes", *cfg_args])
            _run_gyb(["purge-labels", "-e", user_email, "-s", "--yes", *cfg_args])
            _run_gyb(
                [
                    "restore-mbox",
                    "-e",
                    user_email,
                    "-s",
                    "-f",
                    str(export_dir),
                    "--no-resume",
                    *cfg_args,
                ]
            )
            backup_b = tmp_path / "backup-b"
            _run_gyb(["backup", "-e", user_email, "-s", "-f", str(backup_b), *cfg_args])

            records_b = load_backup_messages_by_msgid(backup_b)
            assert set(golden_by_id).issubset(records_b), (
                f"Missing golden messages after mbox round-trip: "
                f"{set(golden_by_id) - set(records_b)}"
            )
            for msg_id, golden in golden_by_id.items():
                assert msg_id in records_b, f"Missing message after mbox round-trip: {msg_id}"
                rec_b = records_b[msg_id]
                assert_canonical_messages_equal(
                    golden.raw_bytes,
                    rec_b.raw_bytes,
                    context=f"backup-b {msg_id}",
                )
                expected_after_mutation = (
                    (golden.expected_labels - {f"{FIDELITY_LABEL_PREFIX}/nested"})
                    | {mutated_label_name}
                    if msg_id == corpus[0].message_id
                    else golden.expected_labels
                )
                expected_custom_b = {
                    lbl for lbl in expected_after_mutation if lbl.startswith(FIDELITY_LABEL_PREFIX)
                }
                assert expected_custom_b.issubset(rec_b.labels), (
                    f"Labels lost across mbox round-trip for {msg_id}: "
                    f"expected {expected_custom_b}, got {rec_b.labels}"
                )
        finally:
            _run_gyb(["purge", "-e", user_email, "-s", "--yes", *cfg_args], check=False)
            _run_gyb(["purge-labels", "-e", user_email, "-s", "--yes", *cfg_args], check=False)


class TestLiveTrackBLegacyCredsCompatibility:
    """Track B — GHA-only legacy creds.tar.gpg 3LO .cfg import & SA file ADC compatibility."""

    def test_track_b_legacy_3lo_cfg_auto_import_and_refresh(self, tmp_path: Path) -> None:
        creds_dir = _legacy_creds_dir()
        if creds_dir is None:
            pytest.skip("GYB_ITEST_LEGACY_CREDS_DIR not set (Track B runs only when decrypted)")

        user_email = _resolve_gmail_user()
        group_email = _resolve_group_email()
        client_secrets = creds_dir / "client_secrets.json"
        legacy_cfg = creds_dir / f"{user_email}.cfg"
        if not legacy_cfg.is_file():
            pytest.skip(f"Missing legacy 3LO {user_email}.cfg in {creds_dir}")

        cfg_copy = tmp_path / "legacy-3lo-config"
        cfg_copy.mkdir()
        if client_secrets.is_file():
            shutil.copy2(client_secrets, cfg_copy / "client_secrets.json")
        shutil.copy2(legacy_cfg, cfg_copy / f"{user_email}.cfg")

        # Strip GOOGLE_APPLICATION_CREDENTIALS so this track strictly tests 3LO OAuth
        env_3lo: dict[str, str | None] = {"GOOGLE_APPLICATION_CREDENTIALS": None}
        cfg_args = ["--config-dir", str(cfg_copy)]

        count_res = _run_gyb(["count", "-e", user_email, *cfg_args], env_overrides=env_3lo)
        _parse_count_output(count_res.stdout, user_email)

        # Verify non-destructive auto-import created tokens/<email>.json and preserved <email>.cfg
        imported_token = cfg_copy / "tokens" / f"{user_email.lower()}.json"
        assert imported_token.is_file()
        assert (cfg_copy / f"{user_email}.cfg").is_file()

        _run_gyb(["quota", "-e", user_email, *cfg_args], env_overrides=env_3lo)

        backup_dir = tmp_path / "backup-3lo"
        _run_gyb(
            ["backup", "-e", user_email, "-f", str(backup_dir), *cfg_args],
            env_overrides=env_3lo,
        )
        assert (backup_dir / "msg-db.sqlite").is_file()

        group_copy = _copy_sample("gyb-format", tmp_path / "group-3lo")
        _run_gyb(
            [
                "restore-group",
                "-e",
                group_email,
                "--use-admin",
                user_email,
                "-f",
                str(group_copy),
                "--cleanup",
                "--no-resume",
                *cfg_args,
            ],
            env_overrides=env_3lo,
        )
