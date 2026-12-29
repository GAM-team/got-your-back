"""Unit tests for ``gyb.storage.mbox``."""

from __future__ import annotations

from pathlib import Path

import pytest

from gyb.exceptions import StorageError
from gyb.storage.mbox import MboxMessage, MboxReader, iter_mbox_or_eml_files

SAMPLES_DIR = Path(__file__).resolve().parents[2] / "samples"


@pytest.mark.parametrize(
    ("rel_path", "expected_count"),
    [
        ("vault-export-mbox/ubuntu_me@u.jaylee.us_0.mbox", 53),
        ("google-takeout/takeout.mbox", 39),
        ("historic-public-mbox/mozillaes.mbox", 35),
        ("historic-public-mbox/odd-mails.mbox", 6),
        ("historic-public-mbox/rfc2047-samples.mbox", 11),
        ("historic-public-mbox/sample.mbox", 15),
    ],
)
def test_mbox_reader_counts_and_progress_on_real_samples(
    rel_path: str, expected_count: int
) -> None:
    path = SAMPLES_DIR / rel_path
    with MboxReader(path) as reader:
        prev_progress = 0.0
        messages: list[MboxMessage] = []
        for msg in reader:
            messages.append(msg)
            assert prev_progress <= reader.progress_fraction <= 1.0
            prev_progress = reader.progress_fraction
            assert msg.envelope_from != ""
            assert msg.raw_bytes != b""
        assert len(messages) == expected_count
        assert reader.progress_fraction == 1.0


def test_get_header_stops_at_header_body_boundary() -> None:
    # Regression test for 1.97's bytes-vs-str `line == ''` bug that scanned bodies!
    raw = (
        b"From: alice@example.com\n"
        b"Subject: Real Subject\n"
        b"\n"
        b"X-Gmail-Labels: FAKE_IN_BODY\n"
        b"Message-ID: <fake-body-id@example.com>\n"
    )
    msg = MboxMessage(envelope_from="alice@example.com", raw_bytes=raw)
    assert msg.get_header("Subject") == "Real Subject"
    assert msg.get_header("X-Gmail-Labels") == ""
    assert msg.get_header("Message-ID") == ""


def test_get_header_unfolds_and_decodes_takeout_rfc2047() -> None:
    path = SAMPLES_DIR / "google-takeout" / "takeout.mbox"
    with MboxReader(path) as reader:
        msgs = list(reader)
    assert (
        msgs[1].get_header("X-Gmail-Labels")
        == '1.Organizační,"3. Culture, Hledání ztraceného času",Important'
    )
    assert (
        msgs[6].get_header("X-Gmail-Labels")
        == '1.Organizační,"X/@s-itsolution.cz (2011-2015)/Procesy/Resource Man. (PLAKA,CLARA2)"'
    )
    # Case-insensitive lookup works
    assert msgs[0].get_header("x-gmail-labels") == "Inbox,Important,Unread,takeout"


def test_skip_matches_sequential_iteration() -> None:
    path = SAMPLES_DIR / "historic-public-mbox" / "odd-mails.mbox"
    with MboxReader(path) as full_reader:
        all_msgs = list(full_reader)

    with MboxReader(path) as skip_reader:
        skip_reader.skip()
        skip_reader.skip()
        third = next(skip_reader)
        assert third == all_msgs[2]
        skip_reader.skip()
        skip_reader.skip()
        sixth = next(skip_reader)
        assert sixth == all_msgs[5]
        with pytest.raises(StopIteration):
            skip_reader.skip()


def test_standalone_eml_file_read_as_single_message() -> None:
    eml_path = SAMPLES_DIR / "gyb-format" / "2019" / "4" / "16" / "baddate.eml"
    with MboxReader(eml_path) as reader:
        msgs = list(reader)
        assert len(msgs) == 1
        assert msgs[0].envelope_from == ""
        assert (
            msgs[0].get_header("Message-ID")
            == "<CAM8C-xwzZ9=qaYFZxOeUJniKqowMCFsDduU-4YX3=rY43rQJ-A@mail.gmail.com>"
        )
        assert reader.progress_fraction == 1.0


def test_preserves_raw_8bit_bytes_without_corruption() -> None:
    path = SAMPLES_DIR / "historic-public-mbox" / "mozillaes.mbox"
    with MboxReader(path) as reader:
        combined = b"".join(m.raw_bytes for m in reader)
    assert any(byte > 127 for byte in combined)


def test_empty_mbox_and_missing_file(tmp_path: Path) -> None:
    empty = tmp_path / "empty.mbox"
    empty.write_bytes(b"")
    with MboxReader(empty) as reader:
        assert list(reader) == []
        assert reader.progress_fraction == 1.0

    with pytest.raises(StorageError, match="Unable to open"):
        MboxReader(tmp_path / "missing.mbox")


def test_iter_mbox_or_eml_files_deterministic(tmp_path: Path) -> None:
    (tmp_path / "b_dir").mkdir()
    (tmp_path / "a_dir").mkdir()
    (tmp_path / "b_dir" / "two.mbox").write_bytes(b"")
    (tmp_path / "a_dir" / "one.EML").write_bytes(b"")
    (tmp_path / "a_dir" / "three.mbx").write_bytes(b"")
    (tmp_path / "a_dir" / "ignore.txt").write_text("nope", encoding="utf-8")

    found = [p.relative_to(tmp_path).as_posix() for p in iter_mbox_or_eml_files(tmp_path)]
    assert found == ["a_dir/one.EML", "a_dir/three.mbx", "b_dir/two.mbox"]

    # Single file works
    single = list(iter_mbox_or_eml_files(tmp_path / "b_dir" / "two.mbox"))
    assert single == [tmp_path / "b_dir" / "two.mbox"]

    with pytest.raises(StorageError, match="does not exist"):
        list(iter_mbox_or_eml_files(tmp_path / "nope"))


def test_mbox_reader_ignores_prose_from_lines_unescapes_mboxrd_and_handles_eml_fallback(
    tmp_path: Path,
) -> None:
    # Regression (#578): prose lines starting with 'From ' must not split messages;
    # '>From ' / '>>From ' in body unescape per mboxrd; headerless .mbox falls back to single .eml.
    mbox_path = tmp_path / "tricky.mbox"
    mbox_path.write_bytes(
        b"From alice@example.com Tue Apr 16 12:00:00 +0000 2019\r\n"
        b"From: alice@example.com\r\n"
        b"Subject: Tricky Body\r\n"
        b"\r\n"
        b"From the desk of Alice:\r\n"
        b"From now on we keep going.\r\n"
        b">From quoted@example.com Tue Apr 16 12:05:00 2019\r\n"
        b">>From double-escaped line\r\n"
        b"\r\n"
        b"From bob@example.com Wed Apr 17 08:30:15 2019\r\n"
        b"From: bob@example.com\r\n"
        b"Subject: Second Real Message\r\n"
        b"\r\n"
        b"Body two.\r\n"
    )
    with MboxReader(mbox_path) as reader:
        msgs = list(reader)
    assert len(msgs) == 2
    assert msgs[0].get_header("Subject") == "Tricky Body"
    assert b"From the desk of Alice:\n" in msgs[0].raw_bytes
    assert b"From now on we keep going.\n" in msgs[0].raw_bytes
    assert b"\nFrom quoted@example.com Tue Apr 16 12:05:00 2019\n" in msgs[0].raw_bytes
    assert b"\n>From double-escaped line\n" in msgs[0].raw_bytes
    assert msgs[1].get_header("Subject") == "Second Real Message"

    # Skip matches exact message boundaries with prose 'From ' lines
    with MboxReader(mbox_path) as skip_reader:
        skip_reader.skip()
        second = next(skip_reader)
        assert second.get_header("Subject") == "Second Real Message"

    # .mbox without any 'From ' envelope falls back cleanly to single-message .eml mode
    no_env = tmp_path / "actually_an_eml.mbox"
    no_env.write_bytes(b"From: solo@example.com\r\nSubject: No Envelope\r\n\r\nHello\r\n")
    with MboxReader(no_env) as solo_reader:
        solo_msgs = list(solo_reader)
    assert len(solo_msgs) == 1
    assert solo_msgs[0].envelope_from == ""
    assert solo_msgs[0].get_header("Subject") == "No Envelope"
