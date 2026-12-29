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
  ``creds.tar.gpg`` files (``client_secrets.json``, ``<user>.cfg``, ``oauth2service.json``)
  for GHA-only Track B compatibility tests.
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

    def test_track_b_legacy_oauth2service_json_via_google_application_credentials(
        self,
        tmp_path: Path,
    ) -> None:
        creds_dir = _legacy_creds_dir()
        if creds_dir is None:
            pytest.skip("GYB_ITEST_LEGACY_CREDS_DIR not set (Track B runs only when decrypted)")

        sa_json = creds_dir / "oauth2service.json"
        if not sa_json.is_file():
            pytest.skip(f"Missing oauth2service.json in {creds_dir}")

        user_email = _resolve_gmail_user()
        isolated_cfg = tmp_path / "adc-file-config"
        isolated_cfg.mkdir()

        count_res = _run_gyb(
            ["count", "-e", user_email, "-s", "--config-dir", str(isolated_cfg)],
            env_overrides={"GOOGLE_APPLICATION_CREDENTIALS": str(sa_json)},
        )
        _parse_count_output(count_res.stdout, user_email)
