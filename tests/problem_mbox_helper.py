"""Shared mixed good/problem MBOX generator and HTML report validator for integration tests."""

from __future__ import annotations

import base64
import email.utils
from html.parser import HTMLParser
from pathlib import Path

EICAR_TEST_STRING = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

EXPECTED_GOOD_COUNT = 5
EXPECTED_FAILURE_COUNT = 8
EXPECTED_TOTAL_COUNT = EXPECTED_GOOD_COUNT + EXPECTED_FAILURE_COUNT

# Ordered list of (1-based mbox index, subject snippet, message_id, expected cause snippet)
EXPECTED_PROBLEM_SPECS: tuple[tuple[int, str, str, str], ...] = (
    (
        6,
        "Problem 1 - Oversized Bcc Header",
        "<prob-huge-bcc@pdl.jaylee.us>",
        "32,768 bytes per individual header",
    ),
    (
        7,
        "Problem 2 - Excessive Headers",
        "<prob-too-many-hdrs@pdl.jaylee.us>",
        "512 KB total across all headers",
    ),
    (
        8,
        "Problem 3 - Duplicate From Headers",
        "<prob-two-froms@pdl.jaylee.us>",
        "exactly one valid From: header",
    ),
    (
        9,
        "Problem 4 - Invalid RFC Format & Missing From",
        "<prob-invalid-rfc@pdl.jaylee.us>",
        "exactly one valid From: header",
    ),
    (
        10,
        "Problem 5 - EICAR AV Test Attachment",
        "<prob-eicar@pdl.jaylee.us>",
        "virus/malware scanner",
    ),
    (
        11,
        "Problem 6 - Blocked Executable Attachment",
        "<prob-blocked-exe@pdl.jaylee.us>",
        "blocked file type",
    ),
    (
        12,
        "Problem 7 - Blocked Script Attachment",
        "<prob-blocked-js@pdl.jaylee.us>",
        "blocked file type",
    ),
    (
        13,
        "Problem 8 - Oversized Message",
        "<prob-oversized@pdl.jaylee.us>",
        "maximum upload size limit",
    ),
)


def generate_problem_mbox(
    dest_dir: Path,
    *,
    target_email: str = "admin@pdl.jaylee.us",
    label_prefix: str = "gyb-report-test",
    filename: str = "mixed-problems.mbox",
) -> Path:
    """Create a 13-message MBOX (5 good + 8 Gmail-rejected problem messages)."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    mbox_path = dest_dir / filename
    now_rfc = email.utils.formatdate(localtime=True)
    from_env = b"From sender@pdl.jaylee.us Tue Dec 29 08:55:00 2026\n"

    messages: list[bytes] = []

    # 1-5: Good messages (UTF-8/RFC2047, HTML+attachment, Latin-1 8-bit, threaded reply, plain)
    messages.append(
        (
            f"From: Alice <alice@pdl.jaylee.us>\n"
            f"To: {target_email}\n"
            f"Subject: =?UTF-8?B?V2VsY29tZSDwn5qA?= Plain Text Good Message\n"
            f"Date: {now_rfc}\n"
            f"Message-ID: <good-1@pdl.jaylee.us>\n"
            f"X-Gmail-Labels: Inbox,{label_prefix}/Good\n"
            f"Content-Type: text/plain; charset=utf-8\n\n"
            f"Hello! This is a clean plain-text test message.\n"
        ).encode()
    )
    messages.append(
        (
            f"From: Bob <bob@pdl.jaylee.us>\n"
            f"To: {target_email}\n"
            f"Subject: Good HTML + Text Attachment\n"
            f"Date: {now_rfc}\n"
            f"Message-ID: <good-2@pdl.jaylee.us>\n"
            f"MIME-Version: 1.0\n"
            f'Content-Type: multipart/mixed; boundary="bnd_good2"\n\n'
            f"--bnd_good2\n"
            f"Content-Type: text/html; charset=utf-8\n\n"
            f"<html><body><p>Clean <b>HTML</b> message.</p></body></html>\n"
            f"--bnd_good2\n"
            f'Content-Type: text/plain; name="notes.txt"\n'
            f'Content-Disposition: attachment; filename="notes.txt"\n\n'
            f"Just a small benign text attachment.\n"
            f"--bnd_good2--\n"
        ).encode()
    )
    messages.append(
        b"From: Billing <billing@pdl.jaylee.us>\n"
        + f"To: {target_email}\n".encode("ascii")
        + b"Subject: Latin-1 Pound Sign \xa325.10 Good Message\n"
        + f"Date: {now_rfc}\nMessage-ID: <good-3@pdl.jaylee.us>\n\n".encode("ascii")
        + b"You earned \xa325.10 credit.\n"
    )
    messages.append(
        (
            f"From: Carol <carol@pdl.jaylee.us>\n"
            f"To: {target_email}\n"
            f"Subject: Re: Clean Thread Message\n"
            f"Date: {now_rfc}\n"
            f"Message-ID: <good-4@pdl.jaylee.us>\n"
            f"In-Reply-To: <good-1@pdl.jaylee.us>\n"
            f"References: <good-1@pdl.jaylee.us>\n\n"
            f"Threaded reply body.\n"
        ).encode()
    )
    messages.append(
        (
            f"From: Dave <dave@pdl.jaylee.us>\n"
            f"To: {target_email}\n"
            f"Subject: Good Message #5\n"
            f"Date: {now_rfc}\n"
            f"Message-ID: <good-5@pdl.jaylee.us>\n\n"
            f"All good here.\n"
        ).encode()
    )

    # 6: Oversized single Bcc header (>32,768 bytes)
    huge_bcc = ", ".join(f"recipient{i:04d}@example-domain.invalid" for i in range(1300))
    messages.append(
        (
            f"From: Bulk Mailer <bulk@pdl.jaylee.us>\n"
            f"To: {target_email}\n"
            f"Bcc: {huge_bcc}\n"
            f"Subject: Problem 1 - Oversized Bcc Header (>32KB)\n"
            f"Date: {now_rfc}\n"
            f"Message-ID: <prob-huge-bcc@pdl.jaylee.us>\n\n"
            f"Oversized Bcc header body.\n"
        ).encode()
    )

    # 7: Excessive headers (>512,000 bytes / >5,000 fields)
    many_hdrs = "".join(f"X-Custom-Trace-{i:04d}: {'v' * 70}-{i}\n" for i in range(6500))
    messages.append(
        (
            f"From: Loop Relay <relay@pdl.jaylee.us>\n"
            f"To: {target_email}\n"
            f"Subject: Problem 2 - Excessive Headers (>512KB / 6500 headers)\n"
            f"Date: {now_rfc}\n"
            f"Message-ID: <prob-too-many-hdrs@pdl.jaylee.us>\n"
            f"{many_hdrs}\n"
            f"Body after 6500 custom headers.\n"
        ).encode()
    )

    # 8: Two From headers
    messages.append(
        (
            f"From: First Sender <first@pdl.jaylee.us>\n"
            f"From: Second Sender <second@pdl.jaylee.us>\n"
            f"To: {target_email}\n"
            f"Subject: Problem 3 - Duplicate From Headers\n"
            f"Date: {now_rfc}\n"
            f"Message-ID: <prob-two-froms@pdl.jaylee.us>\n\n"
            f"Contains two From headers.\n"
        ).encode()
    )

    # 9: Invalid RFC 5322 format (garbage line, missing From, NUL byte, invalid Date)
    messages.append(
        b"THIS IS NOT A VALID RFC5322 HEADER LINE AT ALL\n"
        b"Subject: Problem 4 - Invalid RFC Format & Missing From\n"
        b"X-Broken\x00Header: bad\x00value\n"
        b"Date: NOT-A-VALID-DATE-99999\n"
        b"Message-ID: <prob-invalid-rfc@pdl.jaylee.us>\n\n"
        b"Body with \x00 NUL bytes and broken headers.\n"
    )

    # 10: EICAR antivirus test attachment
    eicar_b64 = base64.b64encode(EICAR_TEST_STRING.encode("ascii")).decode("ascii")
    messages.append(
        (
            f"From: Security Test <sec@pdl.jaylee.us>\n"
            f"To: {target_email}\n"
            f"Subject: Problem 5 - EICAR AV Test Attachment (eicar.txt)\n"
            f"Date: {now_rfc}\n"
            f"Message-ID: <prob-eicar@pdl.jaylee.us>\n"
            f"MIME-Version: 1.0\n"
            f'Content-Type: multipart/mixed; boundary="bnd_eicar"\n\n'
            f"--bnd_eicar\n"
            f"Content-Type: text/plain\n\n"
            f"Standard EICAR antivirus test string attachment.\n"
            f"--bnd_eicar\n"
            f'Content-Type: application/octet-stream; name="eicar.txt"\n'
            f"Content-Transfer-Encoding: base64\n"
            f'Content-Disposition: attachment; filename="eicar.txt"\n\n'
            f"{eicar_b64}\n"
            f"--bnd_eicar--\n"
        ).encode()
    )

    # 11: Blocked executable attachment (.exe)
    exe_b64 = base64.b64encode(b"MZ" + b"\x00" * 64 + b"Dummy PE stub").decode("ascii")
    messages.append(
        (
            f"From: Software Dist <dist@pdl.jaylee.us>\n"
            f"To: {target_email}\n"
            f"Subject: Problem 6 - Blocked Executable Attachment (setup.exe)\n"
            f"Date: {now_rfc}\n"
            f"Message-ID: <prob-blocked-exe@pdl.jaylee.us>\n"
            f"MIME-Version: 1.0\n"
            f'Content-Type: multipart/mixed; boundary="bnd_exe"\n\n'
            f"--bnd_exe\n"
            f"Content-Type: text/plain\n\n"
            f"Attached is a blocked .exe file.\n"
            f"--bnd_exe\n"
            f'Content-Type: application/x-msdownload; name="setup.exe"\n'
            f"Content-Transfer-Encoding: base64\n"
            f'Content-Disposition: attachment; filename="setup.exe"\n\n'
            f"{exe_b64}\n"
            f"--bnd_exe--\n"
        ).encode()
    )

    # 12: Blocked script attachment (.js)
    js_b64 = base64.b64encode(b"console.log('blocked js');\n").decode("ascii")
    messages.append(
        (
            f"From: Dev <dev@pdl.jaylee.us>\n"
            f"To: {target_email}\n"
            f"Subject: Problem 7 - Blocked Script Attachment (script.js)\n"
            f"Date: {now_rfc}\n"
            f"Message-ID: <prob-blocked-js@pdl.jaylee.us>\n"
            f"MIME-Version: 1.0\n"
            f'Content-Type: multipart/mixed; boundary="bnd_js"\n\n'
            f"--bnd_js\n"
            f"Content-Type: text/plain\n\n"
            f"Attached is a blocked .js script.\n"
            f"--bnd_js\n"
            f'Content-Type: application/javascript; name="script.js"\n'
            f"Content-Transfer-Encoding: base64\n"
            f'Content-Disposition: attachment; filename="script.js"\n\n'
            f"{js_b64}\n"
            f"--bnd_js--\n"
        ).encode()
    )

    # 13: Oversized message (>150 MiB Gmail discovery maxSize, pre-flight rejection)
    big_chunk = (b"A" * 79 + b"\n") * 2_000_000
    messages.append(
        (
            f"From: Video Team <video@pdl.jaylee.us>\n"
            f"To: {target_email}\n"
            f"Subject: Problem 8 - Oversized Message (>150 MiB)\n"
            f"Date: {now_rfc}\n"
            f"Message-ID: <prob-oversized@pdl.jaylee.us>\n\n"
        ).encode()
        + big_chunk
    )

    with mbox_path.open("wb") as handle:
        for msg in messages:
            handle.write(from_env)
            handle.write(msg)
            if not msg.endswith(b"\n"):
                handle.write(b"\n")
            handle.write(b"\n")

    return mbox_path


class _ReportStructureParser(HTMLParser):
    """Lightweight HTML5 structure parser verifying balanced tags and extracting tables."""

    _VOID_TAGS = frozenset({"meta", "input", "br", "hr", "img", "link"})

    def __init__(self) -> None:
        super().__init__()
        self.stack: list[str] = []
        self.tag_errors: list[str] = []
        self.title: str = ""
        self._in_title = False
        self._in_failures_tbody = False
        self._in_failures_table = False
        self.failure_rows: list[str] = []
        self._cur_row_text: list[str] = []
        self._in_row = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if tag not in self._VOID_TAGS:
            self.stack.append(tag)
        if tag == "title":
            self._in_title = True
        if tag == "table" and attr_map.get("id") == "failures-table":
            self._in_failures_table = True
        if self._in_failures_table and tag == "tbody":
            self._in_failures_tbody = True
        if self._in_failures_tbody and tag == "tr":
            self._in_row = True
            self._cur_row_text = []

    def handle_endtag(self, tag: str) -> None:
        if tag in self._VOID_TAGS:
            return
        if not self.stack or self.stack[-1] != tag:
            self.tag_errors.append(f"Mismatched closing tag </{tag}>; stack={self.stack[-5:]}")
        else:
            self.stack.pop()
        if tag == "title":
            self._in_title = False
        if self._in_failures_tbody and tag == "tr":
            self._in_row = False
            self.failure_rows.append(" ".join("".join(self._cur_row_text).split()))
        if self._in_failures_table and tag == "tbody":
            self._in_failures_tbody = False
        if self._in_failures_table and tag == "table":
            self._in_failures_table = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data
        if self._in_row:
            self._cur_row_text.append(data)


def assert_problem_mbox_html_report_valid(
    report_path: Path,
    *,
    mbox_path: Path,
    target_email: str,
) -> None:
    """Validate structure, metadata, KPI counts, and all 8 failure rows of the HTML report."""
    assert report_path.is_file(), f"Expected HTML report at {report_path}"
    raw_html = report_path.read_text(encoding="utf-8")
    assert raw_html.startswith("<!DOCTYPE html>")

    parser = _ReportStructureParser()
    parser.feed(raw_html)
    parser.close()
    assert not parser.tag_errors, f"HTML tag errors: {parser.tag_errors}"
    assert not parser.stack, f"Unclosed HTML tags: {parser.stack}"
    assert target_email in parser.title

    # Run Details must include exact Command and Client Environment metadata
    for required_heading in (
        "<th>Action</th>",
        "<th>Command</th>",
        "<th>GYB Version</th>",
        "<th>Client OS</th>",
        "<th>Python / TLS</th>",
        "<th>Exit Code</th><td><code>7</code></td>",
    ):
        assert required_heading in raw_html, f"Missing Run Details field: {required_heading}"

    # Footer must NOT define duplicate-handling behavior
    assert "without duplicating completed messages" not in raw_html
    assert "incremental/resumable" not in raw_html

    # Summary KPIs and breakdown section
    assert f"Completed with {EXPECTED_FAILURE_COUNT} Permanent Failure(s)" in raw_html
    assert "Failure Summary by Likely Cause" in raw_html
    assert f"Permanent Message Failures ({EXPECTED_FAILURE_COUNT})" in raw_html

    # Every problem message appears in exact source order (#6..#13) with full details & diagnosis
    assert len(parser.failure_rows) == EXPECTED_FAILURE_COUNT, (
        f"Expected {EXPECTED_FAILURE_COUNT} failure rows, got {len(parser.failure_rows)}"
    )
    for row_text, (msg_idx, subj, msgid, cause_snippet) in zip(
        parser.failure_rows, EXPECTED_PROBLEM_SPECS, strict=True
    ):
        assert f"{mbox_path} (message #{msg_idx})" in row_text, row_text
        assert subj in row_text, row_text
        assert msgid in row_text, row_text
        assert cause_snippet.lower() in row_text.lower(), row_text
