"""Unit tests for ``scripts/refresh_labellang.py`` IMAP/API label refresh automation."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest.mock import MagicMock

import googleapiclient.errors
import modern_httplib2
import pytest

SCRIPT_PATH = Path(__file__).resolve().parents[2] / "scripts" / "refresh_labellang.py"


def _load_script_module() -> ModuleType:
    mod_name = "gyb_test_refresh_labellang"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, SCRIPT_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


def test_decode_imap_utf7_and_parse_list_lines() -> None:
    mod: Any = _load_script_module()

    # Modified UTF-7 decoding: ASCII, literal '&-', accented Latin, CJK
    assert mod.decode_imap_utf7("[Gmail]/Sent Mail") == "[Gmail]/Sent Mail"
    assert mod.decode_imap_utf7("A &- B") == "A & B"
    assert mod.decode_imap_utf7("[Gmail]/Entw&APw-rfe") == "[Gmail]/Entwürfe"
    assert mod.decode_imap_utf7("[Gmail]/&U9dP4TDIMOwwpA-") == "[Gmail]/受信トレイ"

    # Quoted Modified UTF-7 line
    e1 = mod.parse_imap_list_item(b'(\\HasNoChildren \\Drafts) "/" "[Gmail]/Entw&APw-rfe"')
    assert e1 is not None
    assert "\\drafts" in e1.flags
    assert e1.delimiter == "/"
    assert e1.mailbox_name == "[Gmail]/Entwürfe"
    assert e1.leaf_name == "Entwürfe"

    # UTF-8 literal tuple from imaplib when UTF8=ACCEPT is active
    e2 = mod.parse_imap_list_item(
        (b'(\\HasNoChildren \\All) "/" {25}', b"[Gmail]/Alle Nachrichten"),
        utf8_enabled=True,
    )
    assert e2 is not None
    assert "\\all" in e2.flags
    assert e2.leaf_name == "Alle Nachrichten"

    # Extract system labels + reserved candidates
    localized, reserved = mod.extract_labels_from_imap_entries([e1, e2])
    assert localized == {"ENTWÜRFE": "DRAFT"}
    assert "Alle Nachrichten" in reserved
    assert "[Gmail]" in reserved


def test_merge_labellang_and_reserved_sources_additive_and_idempotent() -> None:
    mod: Any = _load_script_module()

    sample_ll = (
        "LOCALIZED_SYSTEM_LABELS = MappingProxyType(\n"
        "    {\n"
        "        # de (9/73)\n"
        '        "POSTEINGANG": "INBOX",\n'
        "        # fr (17/73)\n"
        '        "BROUILLONS": "DRAFT",\n'
        "    }\n"
        ")\n"
    )
    updated, added = mod.merge_labellang_source(
        sample_ll,
        {
            "de": [("NEUER_ENTWURF", "DRAFT"), ("POSTEINGANG", "INBOX"), ("SPAM", "SPAM")],
            "be": [("ЧАРНАВІКІ", "DRAFT")],
        },
    )
    assert added == {"de": [("NEUER_ENTWURF", "DRAFT")], "be": [("ЧАРНАВІКІ", "DRAFT")]}
    assert '"NEUER_ENTWURF": "DRAFT",' in updated
    assert "# be\n" in updated
    assert '"ЧАРНАВІКІ": "DRAFT",' in updated
    # Existing entries preserved
    assert '"POSTEINGANG": "INBOX",' in updated

    # Re-running with the same additions is a strict no-op (idempotent)
    updated_again, added_again = mod.merge_labellang_source(
        updated,
        {"de": [("NEUER_ENTWURF", "DRAFT")], "be": [("ЧАРНАВІКІ", "DRAFT")]},
    )
    assert added_again == {}
    assert updated_again == updated

    sample_const = (
        "RESERVED_LABELS: frozenset[str] = frozenset(\n"
        "    {\n"
        '        "inbox",\n'
        '        "archived",\n'
        "    }\n"
        ")\n"
    )
    const_updated, added_res = mod.merge_reserved_labels_source(
        sample_const,
        ["Archived", "Alle Nachrichten", "alle nachrichten"],
    )
    assert added_res == ("alle nachrichten",)
    assert '"alle nachrichten",' in const_updated
    assert '"inbox",' in const_updated

    const_again, added_res_again = mod.merge_reserved_labels_source(
        const_updated,
        ["alle nachrichten"],
    )
    assert added_res_again == ()
    assert const_again == const_updated


def test_run_refresh_restores_language_and_probes_reserved_labels(tmp_path: Path) -> None:
    mod: Any = _load_script_module()

    ll_file = tmp_path / "labellang.py"
    ll_file.write_text(
        "LOCALIZED_SYSTEM_LABELS = MappingProxyType(\n"
        "    {\n"
        "        # de (9/73)\n"
        '        "POSTEINGANG": "INBOX",\n'
        "    }\n"
        ")\n",
        encoding="utf-8",
    )
    const_file = tmp_path / "constants.py"
    const_file.write_text(
        'RESERVED_LABELS: frozenset[str] = frozenset(\n    {\n        "inbox",\n    }\n)\n',
        encoding="utf-8",
    )

    updated_langs: list[str] = []
    deleted_label_ids: list[str] = []

    svc = MagicMock()
    svc.users.return_value.settings.return_value.getLanguage.return_value.execute.return_value = {
        "displayLanguage": "en-US"
    }

    def _update_lang(userId: str, body: dict[str, str]) -> Any:
        _ = userId
        lang = body["displayLanguage"]
        req = MagicMock()
        if lang == "zz-BAD":
            err = googleapiclient.errors.HttpError(
                modern_httplib2.Response({"status": "400"}),
                b'{"error": {"code": 400, "message": "Invalid language"}}',
            )
            req.execute.side_effect = err
        else:
            updated_langs.append(lang)
            req.execute.return_value = {"displayLanguage": lang}
        return req

    svc.users.return_value.settings.return_value.updateLanguage.side_effect = _update_lang

    def _create_label(userId: str, body: dict[str, str]) -> Any:
        _ = userId
        name = body["name"]
        req = MagicMock()
        if name == "SyntheticReservedAllMail":
            err = googleapiclient.errors.HttpError(
                modern_httplib2.Response({"status": "400"}),
                b'{"error": {"code": 400, "message": "Invalid label name"}}',
            )
            req.execute.side_effect = err
        else:
            req.execute.return_value = {"id": f"Label_temp_{name}", "name": name}
        return req

    def _delete_label(userId: str, id: str) -> Any:
        _ = userId
        deleted_label_ids.append(id)
        req = MagicMock()
        req.execute.return_value = {}
        return req

    svc.users.return_value.labels.return_value.create.side_effect = _create_label
    svc.users.return_value.labels.return_value.delete.side_effect = _delete_label

    def _fake_imap(_email: str, _token: str) -> list[Any]:
        return [
            mod.ImapMailboxEntry(
                flags=frozenset({"\\sent"}),
                delimiter="/",
                mailbox_name="[Gmail]/NeuesGesendet",
            ),
            mod.ImapMailboxEntry(
                flags=frozenset({"\\all"}),
                delimiter="/",
                mailbox_name="[Gmail]/SyntheticReservedAllMail",
            ),
        ]

    def _noop_sleep(_seconds: float) -> None:
        return None

    fake_creds = MagicMock(valid=True, token="tok-123", refresh_token=None)
    lines: list[str] = []
    res = mod.run_refresh(
        email="bot@example.com",
        credentials=fake_creds,
        languages=("de", "zz-BAD"),
        labellang_path=ll_file,
        constants_path=const_file,
        probe_reserved=True,
        dry_run=False,
        propagation_delay=0.0,
        max_imap_polls=1,
        gmail_service=svc,
        imap_fetcher=_fake_imap,
        sleeper=_noop_sleep,
        output_fn=lines.append,
    )

    assert res.languages_processed == 1
    assert res.languages_skipped == ("zz-BAD",)
    assert res.labellang_changed is True
    assert res.constants_changed is True
    assert res.new_localized_labels == {"de": [("NEUESGESENDET", "SENT")]}
    assert res.new_reserved_labels == ("syntheticreservedallmail",)
    # Original language restored in finally block
    assert updated_langs == ["de", "en-US"]
    # Non-reserved candidate ('[Gmail]') was cleaned up immediately
    assert deleted_label_ids == ["Label_temp_[Gmail]"]
    assert '"NEUESGESENDET": "SENT",' in ll_file.read_text(encoding="utf-8")
    assert '"syntheticreservedallmail",' in const_file.read_text(encoding="utf-8")


def test_minimal_scopes_constant() -> None:
    mod: Any = _load_script_module()
    assert mod.MINIMAL_REFRESH_SCOPES == (
        "https://mail.google.com/",
        "https://www.googleapis.com/auth/gmail.settings.basic",
    )
    with pytest.raises(ValueError, match="JSON object"):
        mod.load_token_json_credentials("[]")
