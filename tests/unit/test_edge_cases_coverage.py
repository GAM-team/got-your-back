"""Targeted unit tests covering error branches across export_mbox, check_sa, project, adc,
backup, migrations, and the ``python -m gyb`` entrypoint.
"""

from __future__ import annotations

import errno
import json
import runpy
import sys
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import google.auth.exceptions
import pytest
from click.testing import CliRunner

from gyb import __version__
from gyb.actions.backup import BackupOptions, run_backup
from gyb.actions.check_sa import (
    _classify_adc_credentials,  # pyright: ignore[reportPrivateUsage]
    _resolve_sa_client_id,  # pyright: ignore[reportPrivateUsage]
    run_auth_status,
    run_check_service_account,
)
from gyb.actions.export_mbox import (
    ExportMboxOptions,
    format_message_for_mbox,
    run_export_mbox,
)
from gyb.actions.project import (
    ProjectCreateOptions,
    ProjectDeleteOptions,
    run_project_create,
    run_project_delete,
    validate_oauth_client_credentials,
)
from gyb.api.cloud_setup import CloudSetupClient, ServiceAccountInfo
from gyb.api.rate_limit import (
    _extract_status_from_resp,  # pyright: ignore[reportPrivateUsage]
    extract_http_error_info,
)
from gyb.auth.adc import load_adc_source_credentials, resolve_service_account_email
from gyb.cli.main import cli
from gyb.config.constants import LabelType
from gyb.config.settings import (
    GlobalOptions,
    ProjectConfig,
    load_project_config,
    save_project_config,
)
from gyb.exceptions import (
    ApiError,
    AuthError,
    ConfigError,
    DelegationCheckFailedError,
    StorageError,
    TokenRefreshError,
)
from gyb.storage.base import NewBackupMessage
from gyb.storage.mbox import MboxMessage, MboxReader, decode_rfc2047
from gyb.storage.migrations import create_v1_backup
from gyb.storage.sqlite_repo import SqliteBackupRepository
from tests.unit.test_actions_backup_mailbox_labels import FakeGmailClient


def test_python_dash_m_gyb_entrypoint(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(sys, "argv", ["gyb", "--short-version"])
    with pytest.raises(SystemExit) as exc_info:
        runpy.run_module("gyb", run_name="__main__")
    assert exc_info.value.code == 0
    assert capsys.readouterr().out.strip() == __version__


class TestExportMboxEdgeCases:
    """Cover validation errors, splitting, missing .eml files, and abort cleanup."""

    def test_validation_errors_and_missing_eml_and_multipart_split(
        self,
        isolated_env: Path,
        tmp_path: Path,
        cli_runner: CliRunner,
    ) -> None:
        opts = GlobalOptions(email="alice@example.com", config_dir=isolated_env)

        # Missing folder / DB / bad dates / output is directory / negative max_size_mb
        with pytest.raises(ConfigError, match="does not exist"):
            run_export_mbox(
                opts,
                ExportMboxOptions(folder=tmp_path / "nope", output=tmp_path / "o.mbox"),
            )

        empty_dir = tmp_path / "empty-dir"
        empty_dir.mkdir()
        with pytest.raises(ConfigError, match="Backup database not found"):
            run_export_mbox(opts, ExportMboxOptions(folder=empty_dir, output=tmp_path / "o.mbox"))

        bkp = tmp_path / "bkp"
        with SqliteBackupRepository(bkp, account_email="alice@example.com") as repo:
            big_payload = b"From: alice@example.com\r\nSubject: Big\r\n\r\n" + (b"A" * (600 * 1024))
            repo.store_messages(
                [
                    NewBackupMessage(
                        gmail_id="1000000000000001",
                        thread_id=None,
                        internal_date_ms=1_700_000_001_000,
                        raw_bytes=big_payload,
                        labels=[("INBOX", LabelType.SYSTEM)],
                    ),
                    NewBackupMessage(
                        gmail_id="1000000000000002",
                        thread_id=None,
                        internal_date_ms=1_700_000_002_000,
                        raw_bytes=big_payload,
                        labels=[("INBOX", LabelType.SYSTEM)],
                    ),
                    NewBackupMessage(
                        gmail_id="1000000000000003",
                        thread_id=None,
                        internal_date_ms=1_700_000_003_000,
                        raw_bytes=b"From: alice@example.com\r\nSubject: Missing\r\n\r\nGone",
                        labels=[("INBOX", LabelType.SYSTEM)],
                    ),
                ]
            )
            msgs = list(repo.iter_messages_for_restore())
            missing_msg = next(m for m in msgs if m.gmail_id == "1000000000000003")
            (bkp / missing_msg.rel_path).unlink()

        with pytest.raises(ConfigError, match="non-negative"):
            run_export_mbox(
                opts, ExportMboxOptions(folder=bkp, output=tmp_path / "o.mbox", max_size_mb=-1)
            )
        with pytest.raises(ConfigError, match="YYYY-MM-DD"):
            run_export_mbox(
                opts, ExportMboxOptions(folder=bkp, output=tmp_path / "o.mbox", after="2025/01/01")
            )
        with pytest.raises(ConfigError, match="later than --before"):
            run_export_mbox(
                opts,
                ExportMboxOptions(
                    folder=bkp,
                    output=tmp_path / "o.mbox",
                    after="2026-01-01",
                    before="2025-01-01",
                ),
            )
        with pytest.raises(ConfigError, match="must be a file"):
            run_export_mbox(opts, ExportMboxOptions(folder=bkp, output=empty_dir))

        # No folder and no email -> ConfigError
        with pytest.raises(ConfigError, match="Missing backup folder"):
            run_export_mbox(
                GlobalOptions(email=None, config_dir=isolated_env),
                ExportMboxOptions(folder=None, output=tmp_path / "o.mbox"),
            )

        # Split at 1 MiB across 2x 600 KiB messages + 1 missing .eml -> 2 parts + exit 7 via CLI
        split_base = tmp_path / "split.mbox"
        rep_file = tmp_path / "export-rep.html"
        res = cli_runner.invoke(
            cli,
            [
                "export-mbox",
                "-f",
                str(bkp),
                "-o",
                str(split_base),
                "--max-size-mb",
                "1",
                "--report",
                str(rep_file),
                "--no-update-check",
            ],
        )
        assert res.exit_code == 7, res.output
        part1 = tmp_path / "split-001.mbox"
        part2 = tmp_path / "split-002.mbox"
        assert part1.is_file()
        assert part2.is_file()
        assert rep_file.is_file()
        with MboxReader(part1) as r1, MboxReader(part2) as r2:
            assert len(list(r1)) == 1
            assert len(list(r2)) == 1

        # Existing X-Gmail-Labels is preserved; header-only/no-From/non-ASCII/mboxrd escaping works
        preserved = format_message_for_mbox(
            b"X-Gmail-Labels: Old\r\nSubject: NoFrom\r\n\r\nBody",
            labels=("INBOX",),
            internal_date_ms=0,
        )
        assert preserved.startswith(b"From MAILER-DAEMON ")
        assert b"X-Gmail-Labels: Old" in preserved

        injected = format_message_for_mbox(
            b"From: bad address\r\nSubject: HeaderOnly",
            labels=('Work, "Q1"', "Café", "   "),
            internal_date_ms=999_999_999_999_999_999,
        )
        assert injected.startswith(b"From MAILER-DAEMON Fri Jan 02")
        assert b"X-Gmail-Labels: =?utf-8?" in injected

        escaped = format_message_for_mbox(
            b"From: a@example.com\nSubject: Esc\n\nFrom body line\n>From quoted",
            labels=(),
            internal_date_ms=1_700_000_000_000,
        )
        assert b"\n>From body line\n>>From quoted\n" in escaped


class TestCheckSaAndAdcEdgeCases:
    """Cover check_sa pre-ADC DwD links, client_id fallbacks, mismatch handling, and GCE ADC."""

    def test_pre_adc_dwd_link_and_client_id_fallbacks_and_classifiers(
        self,
        isolated_env: Path,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        save_project_config(
            isolated_env,
            ProjectConfig(
                project_id="my-proj",
                service_account_email="gyb-sa@my-proj.iam.gserviceaccount.com",
                service_account_client_id="123456789012345678901",
            ),
        )

        def _no_adc(*_a: Any, **_kw: Any) -> Any:
            err_cls: Any = google.auth.exceptions.DefaultCredentialsError
            raise err_cls("no adc")

        monkeypatch.setattr("gyb.actions.check_sa.load_adc_source_credentials", _no_adc)

        with pytest.raises(AuthError) as exc_info:
            run_check_service_account(
                GlobalOptions(email="u@example.com", config_dir=isolated_env),
                cwd=tmp_path,
                exe_dir=tmp_path,
            )
        err_msg = str(exc_info.value)
        assert "impersonate-service-account=gyb-sa@my-proj.iam.gserviceaccount.com" in err_msg
        assert "clientIdToAdd=123456789012345678901" in err_msg

        # _resolve_sa_client_id falls back from IAM failure -> config.toml -> sa_email -> unknown
        bad_iam = MagicMock()
        iam_exec = bad_iam.projects.return_value.serviceAccounts.return_value.get.return_value
        iam_exec.execute.side_effect = RuntimeError("iam down")
        assert (
            _resolve_sa_client_id(
                object(),
                sa_email="gyb-sa@my-proj.iam.gserviceaccount.com",
                config_dir=isolated_env,
                http=MagicMock(),
                iam_service=bad_iam,
            )
            == "123456789012345678901"
        )

        empty_cfg = tmp_path / "empty-cfg"
        empty_cfg.mkdir()
        assert (
            _resolve_sa_client_id(
                object(),
                sa_email="sa@p.iam.gserviceaccount.com",
                config_dir=empty_cfg,
                http=MagicMock(),
                iam_service=bad_iam,
            )
            == "sa@p.iam.gserviceaccount.com"
        )
        assert (
            _resolve_sa_client_id(
                object(),
                sa_email=None,
                config_dir=empty_cfg,
                http=MagicMock(),
                iam_service=bad_iam,
            )
            == "unknown-service-account"
        )

        # _classify_adc_credentials covers WIF, impersonated, compute_engine, and custom
        for cls_name, mod_name, expected in (
            ("IdentityPoolCredentials", "google.auth.external_account", "external_account (WIF)"),
            ("Credentials", "google.auth.impersonated_credentials", "impersonated_credentials"),
            ("Credentials", "google.auth.compute_engine", "compute_engine"),
            ("CustomCred", "custom.mod", "custom.mod.CustomCred"),
        ):
            dyn_cls = type(cls_name, (), {"__module__": mod_name})
            assert _classify_adc_credentials(dyn_cls()) == expected

    def test_check_sa_scope_mismatch_and_refresh_error_and_status_mismatch_warning(
        self,
        isolated_env: Path,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        fake_src = MagicMock()
        fake_src.service_account_email = "gyb-sa@p.iam.gserviceaccount.com"
        fake_src.client_id = "555666777"

        def _fake_load_src(*_a: Any, **_kw: Any) -> MagicMock:
            return fake_src

        monkeypatch.setattr("gyb.actions.check_sa.load_adc_source_credentials", _fake_load_src)

        call_num = [0]

        def _fake_delegated(_src: Any, **kw: Any) -> Any:
            call_num[0] += 1
            if call_num[0] == 1:
                raise TokenRefreshError("unauthorized_client")
            m = MagicMock()
            m.token = "tok"
            return m

        monkeypatch.setattr("gyb.actions.check_sa.create_delegated_credentials", _fake_delegated)
        oa2 = MagicMock()
        oa2.tokeninfo.return_value.execute.return_value = {
            "email": "wrong@example.com",
            "scope": "",
        }
        lines: list[str] = []
        with pytest.raises(DelegationCheckFailedError):
            run_check_service_account(
                GlobalOptions(email="u@example.com", config_dir=isolated_env),
                oauth2_service=oa2,
                output_fn=lines.append,
            )
        assert any("FAIL" in line for line in lines)
        assert any("domainwidedelegation" in line for line in lines)

        # auth status warns when config.toml project != client_secrets.json project
        save_project_config(isolated_env, ProjectConfig(project_id="proj-a"))
        (isolated_env / "client_secrets.json").write_text(
            json.dumps({"installed": {"client_id": "cid", "project_id": "proj-b"}}),
            encoding="utf-8",
        )
        (isolated_env / "u@example.com.cfg").write_text(
            json.dumps({"token": "t", "refresh_token": "r", "client_id": "cid"}),
            encoding="utf-8",
        )
        status_lines: list[str] = []
        run_auth_status(
            GlobalOptions(email="u@example.com", config_dir=isolated_env),
            cwd=tmp_path,
            exe_dir=tmp_path,
            output_fn=status_lines.append,
        )
        assert any("differs from client_secrets.json project" in line for line in status_lines)
        assert any("legacy .cfg" in line for line in status_lines)

    def test_adc_gce_default_sa_refresh_and_gac_file_errors(
        self,
        isolated_env: Path,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        class _GceMetaCreds:
            service_account_email = "default"

            def refresh(self, _req: Any) -> None:
                self.service_account_email = "12345-compute@developer.gserviceaccount.com"

        sa = resolve_service_account_email(
            _GceMetaCreds(),
            explicit_sa_email=None,
            config_dir=isolated_env,
            auth_request=MagicMock(),
            allow_refresh=True,
        )
        assert sa == "12345-compute@developer.gserviceaccount.com"

        # GOOGLE_APPLICATION_CREDENTIALS missing / corrupt / non-object JSON
        monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(tmp_path / "missing.json"))
        with pytest.raises(google.auth.exceptions.DefaultCredentialsError, match="not found"):
            load_adc_source_credentials(["https://www.googleapis.com/auth/iam"], auth_request=None)

        bad_json = tmp_path / "bad.json"
        bad_json.write_text("{not-json", encoding="utf-8")
        monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(bad_json))
        with pytest.raises(google.auth.exceptions.DefaultCredentialsError, match="Failed to parse"):
            load_adc_source_credentials(["https://www.googleapis.com/auth/iam"], auth_request=None)

        list_json = tmp_path / "list.json"
        list_json.write_text("[]", encoding="utf-8")
        monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(list_json))
        with pytest.raises(google.auth.exceptions.DefaultCredentialsError, match="Invalid JSON"):
            load_adc_source_credentials(["https://www.googleapis.com/auth/iam"], auth_request=None)


class TestProjectBackupAndMigrationEdgeCases:
    """Cover project recovery/validation, backup decode/refresh errors, and RO migration hint."""

    def test_project_create_recovery_preserves_adc_readonly_and_oauth_validation_errors(
        self,
        isolated_env: Path,
    ) -> None:
        save_project_config(isolated_env, ProjectConfig(adc_readonly=True))

        client = MagicMock(spec=CloudSetupClient)
        client.list_projects.return_value = [
            {"projectId": "gyb-project-old-111-222", "lifecycleState": "ACTIVE"}
        ]
        client.create_project.return_value = {"name": "operations/op-1"}
        client.get_operation.side_effect = [
            {"error": {"message": "No permission to create project in organization"}},
            {
                "error": {
                    "message": "failed",
                    "details": [
                        {"violations": [{"description": "Callers must accept Terms of Service"}]}
                    ],
                }
            },
            {"done": False},
            {"done": True},
        ]
        client.search_organizations.return_value = [{"name": "organizations/999"}]
        client.get_organization_iam_policy.return_value = {"bindings": []}
        client.enable_service.side_effect = [
            ApiError("billing needed", status_code=400, reason="failedPrecondition"),
            {},
            {},
            {},
            {},
            {},
            {},
            {},
        ]
        client.create_service_account.side_effect = ApiError(
            "exists", status_code=409, reason="alreadyExists"
        )
        client.get_service_account.return_value = ServiceAccountInfo(
            name="projects/gyb-project-aaa-bbb-ccc/serviceAccounts/gyb-sa@gyb-project-aaa-bbb-ccc.iam.gserviceaccount.com",
            email="gyb-sa@gyb-project-aaa-bbb-ccc.iam.gserviceaccount.com",
            unique_id="777888999",
            project_id="gyb-project-aaa-bbb-ccc",
        )
        client.create_oauth_brand.side_effect = ApiError(
            "bad", status_code=400, reason="badRequest"
        )

        fake_http = MagicMock()
        fake_http.request.return_value = (
            MagicMock(status=400),
            json.dumps({"error": "invalid_grant"}).encode(),
        )

        answers = iter(["", "", "cid-123", "csec-456"])
        lines: list[str] = []
        rep = run_project_create(
            GlobalOptions(email="admin@example.com", config_dir=isolated_env, debug=True),
            ProjectCreateOptions(force=True),
            cloud_client=client,
            http=fake_http,
            project_id="gyb-project-aaa-bbb-ccc",
            is_tty=True,
            sleeper=lambda _s: None,
            input_fn=lambda _p: next(answers),
            output_fn=lines.append,
        )
        assert rep.project_id == "gyb-project-aaa-bbb-ccc"
        # Regression: [auth].adc_readonly preserved across project create --force!
        assert load_project_config(isolated_env).adc_readonly is True
        client.set_organization_iam_policy.assert_called_once()
        assert any("existing GYB GCP project(s)" in line for line in lines)

        # validate_oauth_client_credentials failure messages
        for body_bytes, expected_out in (
            (b"not-json", "Unexpected response"),
            (b"[]", "Unexpected response"),
            (
                json.dumps(
                    {
                        "error": "invalid_client",
                        "error_description": "The OAuth client was not found.",
                    }
                ).encode(),
                "Invalid Client ID",
            ),
            (
                json.dumps(
                    {"error": "invalid_client", "error_description": "Unauthorized"}
                ).encode(),
                "Invalid Client Secret",
            ),
            (
                json.dumps({"error": "other_err", "error_description": "boom"}).encode(),
                "other_err",
            ),
        ):
            bad_http = MagicMock()
            bad_http.request.return_value = (MagicMock(status=400), body_bytes)
            out: list[str] = []
            assert (
                validate_oauth_client_credentials("cid", "sec", http=bad_http, output_fn=out.append)
                is False
            )
            assert any(expected_out in line for line in out)

        # Invalid --project-id and invalid project delete filter
        with pytest.raises(ConfigError, match="Invalid --project-id"):
            run_project_create(
                GlobalOptions(email="admin@example.com", config_dir=isolated_env),
                ProjectCreateOptions(force=True, project_id="BAD_ID!"),
                cloud_client=client,
            )
        with pytest.raises(ConfigError, match="Invalid project filter"):
            run_project_delete(
                GlobalOptions(email="admin@example.com", config_dir=isolated_env),
                ProjectDeleteOptions(project_filter="BAD_FILTER!"),
                cloud_client=client,
            )

    def test_backup_decode_and_refresh_error_paths(
        self,
        isolated_env: Path,
        tmp_path: Path,
    ) -> None:
        folder = tmp_path / "bkp-errs"
        fake = FakeGmailClient()
        fake.messages["1111111111111111"] = {
            "id": "1111111111111111",
            "labelIds": ["INBOX"],
            "raw": "",
        }
        fake.messages["2222222222222222"] = {
            "id": "2222222222222222",
            "labelIds": ["INBOX"],
            "raw": "A",  # Invalid length (mod 4 == 1) -> binascii.Error
        }
        fake.add_message(
            "3333333333333333",
            raw_bytes=b"From: a@example.com\r\nSubject: Good\r\n\r\nBody",
        )

        opts = GlobalOptions(email="alice@example.com", config_dir=isolated_env)
        rep1 = run_backup(
            opts,
            BackupOptions(folder=folder),
            gmail=fake,  # type: ignore[arg-type]
            output_fn=lambda _: None,
        )
        assert rep1.backed_up == 1
        assert rep1.failed_backup == 2
        assert all(f.category == "decode_error" for f in rep1.failures)

        # Second run triggers label refresh error on existing message 3333333333333333
        del fake.messages["1111111111111111"]
        del fake.messages["2222222222222222"]

        def _fail_minimal(
            ids: Any,
            *,
            fields: str = "id,labelIds",
            max_streams: int = 10,
            collect_results: bool = True,
            on_success: Any = None,
            on_permanent_error: Any = None,
        ) -> Any:
            from gyb.api.concurrency import StreamItem, StreamResult

            _ = (fields, max_streams, collect_results, on_success)
            for mid in ids:
                if on_permanent_error is not None:
                    on_permanent_error(
                        StreamItem(mid, mid, mid),
                        ApiError("gone", status_code=404, reason="notFound"),
                    )
            empty_res: StreamResult[str, dict[str, Any]] = StreamResult()
            return empty_res

        fake.get_messages_minimal = _fail_minimal  # type: ignore[method-assign]
        rep2 = run_backup(
            opts,
            BackupOptions(folder=folder),
            gmail=fake,  # type: ignore[arg-type]
            output_fn=lambda _: None,
        )
        assert rep2.failed_refresh == 1
        assert rep2.failures[0].category == "label_refresh"

    def test_create_v1_backup_read_only_error_suggests_flag(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        db_path = tmp_path / "msg-db.sqlite"
        db_path.write_bytes(b"placeholder")

        def _ro_replace(_src: Any, _dst: Any) -> None:
            raise OSError(errno.EROFS, "Read-only file system")

        monkeypatch.setattr("gyb.storage.migrations.os.replace", _ro_replace)
        monkeypatch.setattr("gyb.storage.migrations.sqlite3.connect", MagicMock())

        # Trigger PermissionError inside mkstemp -> StorageError includes --read-only tip
        def _ro_mkstemp(**_kw: Any) -> tuple[int, str]:
            raise PermissionError("Read-only file system")

        monkeypatch.setattr("gyb.storage.migrations.tempfile.mkstemp", _ro_mkstemp)
        with pytest.raises(StorageError, match="--read-only"):
            create_v1_backup(db_path)

        # Now test when mkstemp succeeds and inner sqlite/replace raises EROFS
        monkeypatch.undo()
        fake_conn = MagicMock()
        fake_conn.execute.return_value.fetchone.return_value = ("ok",)

        def _fake_connect(*_a: Any, **_kw: Any) -> MagicMock:
            return fake_conn

        monkeypatch.setattr("gyb.storage.migrations.sqlite3.connect", _fake_connect)
        monkeypatch.setattr("gyb.storage.migrations.os.replace", _ro_replace)
        with pytest.raises(StorageError, match="--read-only"):
            create_v1_backup(db_path)

    def test_rate_limit_http_error_parsing_and_mbox_header_decoding(self) -> None:
        # _extract_status_from_resp variants
        assert _extract_status_from_resp(type("R", (), {"status": "429"})()) == 429
        assert _extract_status_from_resp({"status": 503}) == 503
        assert _extract_status_from_resp({"status": "404"}) == 404
        assert _extract_status_from_resp(object()) == 0

        class _FakeErr:
            def __init__(self, resp: Any, content: bytes | str) -> None:
                self.resp = resp
                self.content = content

        # details[].reason + string code
        e1: Any = _FakeErr(
            {"status": "403"},
            json.dumps(
                {
                    "error": {
                        "code": "403",
                        "message": "quota",
                        "details": ["skip", {"reason": "RATE_LIMIT_EXCEEDED"}],
                    }
                }
            ).encode(),
        )
        info1 = extract_http_error_info(e1)
        assert info1.status_code == 403
        assert info1.reason == "RATE_LIMIT_EXCEEDED"

        # details[].violations[].type
        e2: Any = _FakeErr(
            {"status": 400},
            json.dumps(
                {
                    "error": {
                        "code": 400,
                        "message": "bad",
                        "details": [{"violations": [{"type": "QUOTA_EXCEEDED"}]}],
                    }
                }
            ).encode(),
        )
        info2 = extract_http_error_info(e2)
        assert info2.reason == "QUOTA_EXCEEDED"

        # error.status fallback + plain-text non-JSON body
        e3: Any = _FakeErr(
            {"status": 500},
            json.dumps({"error": {"status": "INTERNAL", "message": "oops"}}).encode(),
        )
        assert extract_http_error_info(e3).reason == "INTERNAL"

        e4: Any = _FakeErr({"status": 502}, "Bad Gateway plain text")
        assert extract_http_error_info(e4).message == "Bad Gateway plain text"

        # RFC 2047 charset normalization + latin-1 fallback
        assert decode_rfc2047("=?unknown-8bit?Q?caf=E9?=") == "café"
        assert decode_rfc2047("=?bogus-charset-999?Q?hi?=") == "hi"
        msg = MboxMessage(envelope_from="", raw_bytes=b"Subject: caf\xe9\n\nbody")
        assert msg.get_header("Subject") == "café"
        assert MboxMessage(envelope_from="", raw_bytes=b"\n\nbody").get_header("Subject") == ""
