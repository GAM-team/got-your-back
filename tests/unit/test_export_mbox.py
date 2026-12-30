"""Unit tests for offline ``gyb export-mbox`` (#582)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from click.testing import CliRunner

from gyb.actions.export_mbox import (
    MBOX_EXPORT_WARNING,
    ExportMboxOptions,
    run_export_mbox,
)
from gyb.cli.main import cli
from gyb.config.constants import LabelType
from gyb.config.settings import GlobalOptions
from gyb.exceptions import ConfigError
from gyb.storage.base import NewBackupMessage
from gyb.storage.mbox import MboxReader
from gyb.storage.sqlite_repo import DB_FILENAME, SqliteBackupRepository

SAMPLES_GYB_DIR = Path(__file__).resolve().parents[1] / "samples" / "gyb-format"


def _make_eml(subject: str, sender: str, body: str) -> bytes:
    return (
        f"From: {sender}\r\n"
        f"To: target@example.com\r\n"
        f"Date: Tue, 16 Apr 2019 12:00:00 +0000\r\n"
        f"Subject: {subject}\r\n"
        f"\r\n"
        f"{body}\r\n"
    ).encode()


def test_export_mbox_roundtrip_escaping_labels_filters_splitting_and_warning(
    isolated_env: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    folder = tmp_path / "bkp-v200"
    with SqliteBackupRepository(folder, account_email="alice@example.com") as repo:
        repo.store_messages(
            [
                NewBackupMessage(
                    gmail_id="aaaa000000000001",
                    thread_id=None,
                    internal_date_ms=1_577_836_800_000,  # 2020-01-01T00:00:00Z
                    raw_bytes=_make_eml(
                        "First Old",
                        "Alice <alice@example.com>",
                        (
                            "Body line\r\n"
                            "From body@example.com Tue Apr 16 12:00:00 2019\r\n"
                            ">From nested"
                        ),
                    ),
                    labels=[
                        ("INBOX", LabelType.SYSTEM),
                        ("Work, Urgent", LabelType.USER),
                        ("Organizační", LabelType.USER),
                    ],
                ),
                NewBackupMessage(
                    gmail_id="aaaa000000000002",
                    thread_id=None,
                    internal_date_ms=1_704_067_200_000,  # 2024-01-01T00:00:00Z
                    raw_bytes=_make_eml(
                        "Second New", "bob@example.com", "Second body " + "X" * 500
                    ),
                    labels=[("SENT", LabelType.SYSTEM), ("Finance", LabelType.USER)],
                ),
            ]
        )

    out_mbox = tmp_path / "out.mbox"
    opts = GlobalOptions(email="alice@example.com", config_dir=isolated_env)
    rep = run_export_mbox(opts, ExportMboxOptions(folder=folder, output=out_mbox))

    # Emits MBOX caution warning on stderr
    assert MBOX_EXPORT_WARNING in capsys.readouterr().err
    assert rep.exported == 2
    assert rep.output_files == (out_mbox,)

    # Round-trips losslessly through MboxReader in chronological order (oldest first!)
    with MboxReader(out_mbox) as reader:
        msgs = list(reader)
    assert len(msgs) == 2
    assert msgs[0].get_header("Subject") == "First Old"
    assert msgs[1].get_header("Subject") == "Second New"
    assert b"\nFrom body@example.com Tue Apr 16 12:00:00 2019\n" in msgs[0].raw_bytes
    assert b"\n>From nested\n" in msgs[0].raw_bytes
    # Takeout-compatible X-Gmail-Labels injected with quoted comma & decoded UTF-8
    lbl_hdr = msgs[0].get_header("X-Gmail-Labels", decode=True)
    assert "INBOX" in lbl_hdr
    assert '"Work, Urgent"' in lbl_hdr
    assert "Organizační" in lbl_hdr

    # Refuses to overwrite without --overwrite
    with pytest.raises(ConfigError, match="already exists"):
        run_export_mbox(opts, ExportMboxOptions(folder=folder, output=out_mbox, overwrite=False))

    # Label and date filters work with --overwrite
    rep_filtered = run_export_mbox(
        opts,
        ExportMboxOptions(
            folder=folder,
            output=out_mbox,
            labels=("Finance",),
            after="2023-01-01",
            before="2025-01-01",
            overwrite=True,
        ),
    )
    assert rep_filtered.exported == 1
    assert rep_filtered.skipped_filtered == 1
    with MboxReader(out_mbox) as reader2:
        filtered_msgs = list(reader2)
    assert [m.get_header("Subject") for m in filtered_msgs] == ["Second New"]


def test_export_mbox_reads_legacy_v6_strictly_read_only_and_cli_works(
    isolated_env: Path,
    tmp_path: Path,
    cli_runner: CliRunner,
) -> None:
    legacy_copy = tmp_path / "legacy-v6"
    shutil.copytree(SAMPLES_GYB_DIR, legacy_copy)
    out_path = tmp_path / "legacy-export.mbox"

    res = cli_runner.invoke(
        cli,
        [
            "export-mbox",
            "-f",
            str(legacy_copy),
            "-o",
            str(out_path),
            "--no-update-check",
        ],
    )
    assert res.exit_code == 0, res.output
    assert "not recommended unless MBOX format is strictly required" in res.output
    # Source legacy v6 backup was NOT upgraded or mutated
    assert not (legacy_copy / f"{DB_FILENAME}.v1.bak").exists()
    with MboxReader(out_path) as reader:
        assert len(list(reader)) == 11


def test_export_mbox_rejects_corrupt_eml_with_exit_7(
    isolated_env: Path,
    tmp_path: Path,
    cli_runner: CliRunner,
) -> None:
    folder = tmp_path / "bkp-corrupt-export"
    with SqliteBackupRepository(folder, account_email="alice@example.com") as repo:
        repo.store_messages(
            [
                NewBackupMessage(
                    gmail_id="cccc000000000001",
                    thread_id=None,
                    internal_date_ms=1_704_067_200_000,
                    raw_bytes=_make_eml("Good", "alice@example.com", "Good body"),
                    labels=[("INBOX", LabelType.SYSTEM)],
                ),
                NewBackupMessage(
                    gmail_id="cccc000000000002",
                    thread_id=None,
                    internal_date_ms=1_704_067_300_000,
                    raw_bytes=_make_eml("Will Corrupt", "alice@example.com", "Original body"),
                    labels=[("INBOX", LabelType.SYSTEM)],
                ),
            ]
        )
        msgs = {m.gmail_id: m for m in repo.iter_messages_for_restore()}
        bad_eml = folder / msgs["cccc000000000002"].rel_path
        bad_eml.write_bytes(b"From: x@y\r\nSubject: Damaged\r\n\r\nbit-rot\r\n")

    out_mbox = tmp_path / "corrupt-test.mbox"
    res = cli_runner.invoke(
        cli,
        [
            "export-mbox",
            "-f",
            str(folder),
            "-o",
            str(out_mbox),
            "--no-report",
            "--no-update-check",
        ],
    )
    assert res.exit_code == 7, res.output
    assert "SHA-256 integrity mismatch" in res.output
    with MboxReader(out_mbox) as reader:
        exported = list(reader)
    assert len(exported) == 1
    assert exported[0].get_header("Subject") == "Good"
