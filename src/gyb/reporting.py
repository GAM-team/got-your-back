"""Human-readable HTML run report generation and permanent failure diagnostics."""

from __future__ import annotations

import datetime as dt
import html
import json
import os
import platform
import re
import shlex
import ssl
import sys
import tempfile
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, distribution
from pathlib import Path
from typing import Any, cast

from gyb import __version__
from gyb.config.paths import is_frozen
from gyb.exceptions import ConfigError
from gyb.formatting import format_bytes
from gyb.storage.mbox import decode_rfc2047

_UNSAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._@-]+")
_HEADER_BOUNDARY_CRLF = b"\r\n\r\n"
_HEADER_BOUNDARY_LF = b"\n\n"
_HEADER_SPLIT_RE = re.compile(rb"\r?\n(?![ \t])")
_MAX_HEADER_PREVIEW = 160


@dataclass(slots=True, frozen=True)
class ReportOptions:
    """User-configurable HTML report output controls."""

    enabled: bool = True
    report_path: Path | None = None
    report_is_dir: bool = False

    def __post_init__(self) -> None:
        if not self.enabled and self.report_path is not None:
            raise ConfigError("Cannot combine --no-report with --report.")


@dataclass(slots=True, frozen=True)
class MessageFailure:
    """Detailed record of a permanent per-message failure or skip."""

    category: str
    location: str
    error_response: str
    likely_cause: str
    status_code: int | None = None
    reason: str | None = None
    message_id: str | None = None
    subject: str | None = None
    sender: str | None = None
    date: str | None = None
    size_bytes: int | None = None


@dataclass(slots=True, frozen=True)
class ReportStat:
    """Single KPI statistic card displayed in the HTML report."""

    label: str
    value: str
    tone: str = "neutral"  # neutral | ok | warn | error


@dataclass(slots=True, frozen=True)
class RunReportData:
    """Structured data rendered into a standalone HTML report."""

    action: str
    title: str
    target_email: str
    folder: Path
    started_at: dt.datetime
    finished_at: dt.datetime
    stats: tuple[ReportStat, ...]
    metadata: tuple[tuple[str, str], ...] = ()
    failures: tuple[MessageFailure, ...] = ()
    notes: tuple[str, ...] = ()
    exit_code: int = 0
    command: str | None = None


def detect_install_mode() -> str:
    """Detect how GYB is being executed (compiled binary, Python source, or PyPI install)."""
    if is_frozen():
        if os.environ.get("STATICX_PROG_PATH"):
            return "Compiled binary (staticx)"
        return "Compiled binary"

    try:
        dist = distribution("gyb")
        direct_url_raw = dist.read_text("direct_url.json")
        if direct_url_raw:
            direct_info = json.loads(direct_url_raw)
            if isinstance(direct_info, dict):
                info_dict = cast(dict[str, Any], direct_info)
                dir_info = info_dict.get("dir_info")
                if isinstance(dir_info, dict) and cast(dict[str, Any], dir_info).get("editable"):
                    return "Python source (editable)"
                url = str(info_dict.get("url", ""))
                if url.startswith("file://"):
                    return "Python source"
                if "vcs_info" in info_dict:
                    return "Python source (VCS)"
            return "PyPI / package install"
        return "PyPI / package install"
    except (PackageNotFoundError, OSError, ValueError):
        return "Python source"


def format_invoked_command(argv: Sequence[str] | None = None) -> str:
    """Format the invoked CLI command line safely using shell quoting."""
    args = list(sys.argv if argv is None else argv)
    if not args:
        return "gyb"
    return shlex.join(args)


def collect_client_environment() -> tuple[tuple[str, str], ...]:
    """Collect concise, report-relevant executing client environment metadata."""
    install_mode = detect_install_mode()
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    os_desc = f"{platform.platform()} ({platform.machine()})"
    return (
        ("GYB Version", f"{__version__} ({install_mode})"),
        ("Client OS", os_desc),
        ("Python / TLS", f"Python {py_ver} ({ssl.OPENSSL_VERSION})"),
    )


def is_env_report_disabled() -> bool:
    """Return True when ``GYB_NO_REPORT`` disables automatic report generation."""
    raw = os.environ.get("GYB_NO_REPORT", "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def resolve_report_options(
    *,
    report: str | Path | None = None,
    no_report: bool = False,
    quiet: bool = False,
) -> ReportOptions:
    """Build validated ``ReportOptions`` respecting ``--report``, ``--no-report``, ``--quiet``,
    and ``GYB_NO_REPORT``.

    - ``--quiet`` and ``GYB_NO_REPORT=1`` suppress automatic HTML report generation unless
      ``--report PATH`` is explicitly supplied.
    - ``--report PATH`` accepts an absolute or relative file path, or a directory path
      (existing directory or trailing ``/`` / ``\\``).
    """
    explicit_path: Path | None = None
    is_dir_hint = False
    if report is not None:
        raw_str = str(report)
        if not raw_str.strip():
            raise ConfigError("--report path cannot be empty.")
        is_dir_hint = raw_str.endswith(("/", "\\"))
        explicit_path = Path(raw_str).expanduser()

    if no_report:
        return ReportOptions(
            enabled=False,
            report_path=explicit_path,
            report_is_dir=is_dir_hint,
        )
    if explicit_path is not None:
        return ReportOptions(
            enabled=True,
            report_path=explicit_path,
            report_is_dir=is_dir_hint,
        )
    if quiet or is_env_report_disabled():
        return ReportOptions(enabled=False)
    return ReportOptions(enabled=True)


def _truncate(text: str, limit: int = _MAX_HEADER_PREVIEW) -> str:
    cleaned = " ".join(text.split())
    if len(cleaned) <= limit:
        return cleaned
    return f"{cleaned[: limit - 1]}…"


def extract_message_summary_headers(
    raw_bytes: bytes,
) -> tuple[str | None, str | None, str | None, str | None]:
    """Extract ``(message_id, subject, sender, date)`` safely from raw RFC 5322 bytes."""
    crlf_idx = raw_bytes.find(_HEADER_BOUNDARY_CRLF)
    lf_idx = raw_bytes.find(_HEADER_BOUNDARY_LF)
    if crlf_idx != -1 and (lf_idx == -1 or crlf_idx < lf_idx):
        header_block = raw_bytes[:crlf_idx]
    elif lf_idx != -1:
        header_block = raw_bytes[:lf_idx]
    else:
        header_block = raw_bytes[:65536]

    wanted: dict[str, str | None] = {
        "message-id": None,
        "subject": None,
        "from": None,
        "date": None,
    }
    for raw_line in _HEADER_SPLIT_RE.split(header_block):
        colon = raw_line.find(b":")
        if colon <= 0:
            continue
        name = raw_line[:colon].strip().decode("ascii", errors="ignore").lower()
        if name not in wanted or wanted[name] is not None:
            continue
        raw_val = raw_line[colon + 1 :].strip()
        try:
            text = raw_val.decode("utf-8")
        except UnicodeDecodeError:
            text = raw_val.decode("latin-1", errors="replace")
        decoded = text if name == "message-id" else decode_rfc2047(text)
        wanted[name] = _truncate(decoded)
        if all(val is not None for val in wanted.values()):
            break

    return (wanted["message-id"], wanted["subject"], wanted["from"], wanted["date"])


def diagnose_failure(
    *,
    category: str,
    status_code: int | None = None,
    reason: str | None = None,
    error_message: str = "",
    size_bytes: int | None = None,
    max_bytes: int | None = None,
) -> str:
    """Infer a plain-English likely cause and suggested remediation for a message failure."""
    msg_lower = error_message.lower()
    reason_lower = (reason or "").lower()

    if category == "corrupt_file":
        return (
            "The .eml file on disk failed SHA-256 verification against the hash recorded in "
            "msg-db.sqlite (for example due to disk bit-rot, file truncation, incomplete sync, "
            "or antivirus modification). Run 'gyb reindex --verify-hashes' to audit the backup, "
            "restore an intact copy of the file, or pass '--skip-hash-check' only if the file "
            "was intentionally edited."
        )

    if category == "read_error":
        return (
            "The local message file could not be opened or read (for example due to filesystem "
            "permissions, antivirus quarantine, or an I/O error). Check file permissions and "
            "storage health, then re-run to resume."
        )

    if category == "missing_file":
        return (
            "The .eml file referenced in msg-db.sqlite is missing from disk (it may have been "
            "moved, deleted, or omitted during a copy/sync). Run 'gyb reindex' to audit missing "
            "files, or restore from an intact backup copy."
        )

    if category == "decode_error":
        return (
            "Gmail returned an empty or unreadable raw MIME payload for this message. Re-run "
            "'gyb backup' to retry; if the error persists, the message may be corrupted in Gmail."
        )

    if (
        category == "oversized"
        or status_code == 413
        or "larger than" in msg_lower
        or (
            "exceeds" in msg_lower
            and ("limit" in msg_lower or "maximum" in msg_lower)
            and "header" not in msg_lower
        )
    ):
        size_note = f" ({format_bytes(size_bytes)})" if size_bytes is not None else ""
        limit_note = f" of {format_bytes(max_bytes)}" if max_bytes is not None else ""
        if category == "group_upload" or "groups migration" in msg_lower:
            return (
                f"Message{size_note} exceeds the Google Groups Migration API size limit"
                f"{limit_note} (25 MB). Restore oversized messages into a regular Gmail mailbox "
                "instead, or filter them out with '--search smaller:25M'."
            )
        return (
            f"Message{size_note} exceeds Gmail's maximum upload size limit{limit_note}. "
            "Inspect the attachment(s) in the source file or archive this message outside Gmail."
        )

    if status_code == 400:
        if "invalid attachment" in msg_lower or "mail/answer/6590" in msg_lower:
            return (
                "Gmail rejected an attachment as either a blocked file type (executables such as "
                ".exe/.bat, scripts like .js, or password-protected/nested archives — see "
                "support.google.com/mail/answer/6590) or a file flagged by Google's virus/malware "
                "scanner (e.g., EICAR). Inspect the source file if you need the attachment locally."
            )
        if "expected a single 'from' header" in msg_lower:
            return (
                "Gmail requires every message to have exactly one valid From: header. This message "
                "either has duplicate From: headers, is missing a From: header, or has malformed "
                "lines ahead of the header block. Re-run with '--cleanup' (or remove duplicate "
                "From: headers in the source file)."
            )
        if "header-limits" in msg_lower or (
            "header" in msg_lower
            and ("32768" in msg_lower or "exceeds" in msg_lower or "limit" in msg_lower)
        ):
            return (
                "The message exceeds Google's email header size limits (32,768 bytes per "
                "individual header such as Bcc:/To:, or 512 KB total across all headers — see "
                "support.google.com/a?p=header-limits). Re-run with '--cleanup' to automatically "
                "remove oversized Bcc: headers or truncate oversized individual headers, or trim "
                "excessive headers in the source file before retrying."
            )
        if "invalid label" in msg_lower:
            return (
                "One or more labels on this message are reserved or invalid in the target Gmail "
                "account (common with localized Google Takeout exports). Retry with "
                "'--label-prefix', '--extra-reserved-labels', or '--strip-labels'."
            )
        if any(
            kw in msg_lower
            for kw in ("date", "from", "message-id", "rfc822", "mime", "malformed", "parse")
        ):
            return (
                "The message has missing or malformed RFC 5322 headers (such as Date, From, or "
                "Message-ID) or invalid MIME formatting. Re-run with '--cleanup' to repair "
                "common header issues automatically."
            )
        return (
            "Google rejected the message payload with HTTP 400 Bad Request (malformed MIME, "
            "blocked attachment, or invalid header). Inspect the source file and try re-running "
            "with '--cleanup'."
        )

    if status_code == 403 and reason_lower not in {
        "ratelimitexceeded",
        "userratelimitexceeded",
        "quotaexceeded",
    }:
        return (
            "Google refused to import this message with HTTP 403 Forbidden (for example due to a "
            "Google Workspace compliance/DLP rule, sender or domain policy restriction, or "
            "mailbox policy). Inspect the message headers/attachments and Workspace admin logs."
        )

    if status_code == 404 or reason_lower == "notfound":
        return (
            "The message was no longer found in Gmail when GYB fetched it (it was likely deleted "
            "or auto-purged from Spam/Trash between listing IDs and downloading)."
        )

    if status_code == 429 or reason_lower in {
        "ratelimitexceeded",
        "userratelimitexceeded",
        "quotaexceeded",
    }:
        return (
            "Google API per-user rate limit or quota was still exceeded after all automatic "
            "retries and backoff. Re-run the command to pick up remaining messages, or lower "
            "'--batch-size' (e.g. '--batch-size 4')."
        )

    if status_code in {500, 502, 503, 504} or reason_lower in {"backenderror", "internalerror"}:
        return (
            "Google's servers returned a persistent transient server error after all retry "
            "attempts. Re-run the command to retry only the remaining messages."
        )

    return (
        "Permanent error returned while processing this message. Review the exact error "
        "response and message location, then re-run (already completed messages are skipped)."
    )


def build_default_report_path(
    *,
    action: str,
    target_email: str,
    timestamp: dt.datetime,
    report_location: Path | None = None,
) -> Path:
    """Build a collision-safe timestamped HTML report path in ``report_location`` or CWD."""
    base_dir = report_location if report_location is not None else Path.cwd()
    safe_action = _UNSAFE_FILENAME_RE.sub("-", action.strip().lower()).strip("-") or "run"
    safe_email = _UNSAFE_FILENAME_RE.sub("_", target_email.strip().lower()).strip("_") or "account"
    stamp = timestamp.strftime("%Y%m%d-%H%M%S")
    stem = f"gyb-report-{safe_action}-{safe_email}-{stamp}"

    candidate = base_dir / f"{stem}.html"
    counter = 2
    while candidate.exists():
        candidate = base_dir / f"{stem}-{counter}.html"
        counter += 1
    return candidate


def _format_duration(started_at: dt.datetime, finished_at: dt.datetime) -> str:
    elapsed = max(0.0, (finished_at - started_at).total_seconds())
    if elapsed < 1.0:
        return f"{elapsed * 1000:.0f} ms"
    if elapsed < 60.0:
        return f"{elapsed:.1f} s"
    minutes, rem = divmod(int(elapsed), 60)
    hours, mins = divmod(minutes, 60)
    if hours:
        return f"{hours}h {mins}m {rem}s"
    return f"{mins}m {rem}s"


def _category_label(category: str) -> str:
    mapping = {
        "backup_download": "Backup Download",
        "label_refresh": "Label Refresh",
        "decode_error": "Payload Decode",
        "restore_import": "Restore Import",
        "missing_file": "Missing File",
        "corrupt_file": "Corrupt File (SHA-256)",
        "read_error": "Local Read Error",
        "oversized": "Oversized",
        "group_upload": "Group Upload",
    }
    return mapping.get(category, category.replace("_", " ").title())


def render_html_report(data: RunReportData) -> str:
    """Render ``RunReportData`` into a self-contained, offline-ready HTML5 document."""
    esc = html.escape
    has_failures = bool(data.failures)
    status_class = "status-warn" if has_failures else "status-ok"
    status_text = (
        f"Completed with {len(data.failures)} Permanent Failure(s) / Skipped Message(s)"
        if has_failures
        else "Completed Successfully — No Permanent Failures"
    )
    duration_str = _format_duration(data.started_at, data.finished_at)
    started_str = data.started_at.strftime("%Y-%m-%d %H:%M:%S %Z").strip()
    finished_str = data.finished_at.strftime("%Y-%m-%d %H:%M:%S %Z").strip()

    invoked_cmd = data.command if data.command is not None else format_invoked_command()
    meta_rows = [
        ("Action", f"gyb {data.action}"),
        ("Command", invoked_cmd),
        ("Target Account", data.target_email),
        ("Folder / Source", str(data.folder)),
        ("Started", started_str),
        ("Completed", finished_str),
        ("Duration", duration_str),
        ("Exit Code", str(data.exit_code)),
        *collect_client_environment(),
        *data.metadata,
    ]
    meta_html = "\n".join(
        f"<tr><th>{esc(k)}</th><td><code>{esc(v)}</code></td></tr>" for k, v in meta_rows
    )

    stats_html = "\n".join(
        f"""<div class="stat-card tone-{esc(s.tone)}">
  <div class="stat-value">{esc(s.value)}</div>
  <div class="stat-label">{esc(s.label)}</div>
</div>"""
        for s in data.stats
    )

    notes_html = ""
    if data.notes:
        items = "".join(f"<li>{esc(n)}</li>" for n in data.notes)
        notes_html = f'<section class="card notes"><h2>Run Notes</h2><ul>{items}</ul></section>'

    if has_failures:
        cause_counts: Counter[tuple[str, str]] = Counter(
            (_category_label(f.category), f.likely_cause) for f in data.failures
        )
        cause_rows = "\n".join(
            f"<tr><td><span class='badge'>{esc(cat)}</span></td>"
            f"<td class='num'>{count}</td>"
            f"<td>{esc(cause)}</td></tr>"
            for (cat, cause), count in cause_counts.most_common()
        )
        breakdown_html = f"""<section class="card">
  <h2>Failure Summary by Likely Cause</h2>
  <table class="data-table">
    <thead>
      <tr>
        <th>Category</th>
        <th class="num">Count</th>
        <th>Likely Cause &amp; Suggested Action</th>
      </tr>
    </thead>
    <tbody>{cause_rows}</tbody>
  </table>
</section>"""

        failure_rows_parts: list[str] = []
        for idx, failure in enumerate(data.failures, start=1):
            details_bits: list[str] = []
            if failure.subject:
                details_bits.append(f"<div><strong>Subject:</strong> {esc(failure.subject)}</div>")
            if failure.sender:
                details_bits.append(f"<div><strong>From:</strong> {esc(failure.sender)}</div>")
            if failure.date:
                details_bits.append(f"<div><strong>Date:</strong> {esc(failure.date)}</div>")
            if failure.message_id:
                details_bits.append(
                    "<div><strong>Message-ID:</strong> "
                    f"<code>{esc(failure.message_id)}</code></div>"
                )
            if failure.size_bytes is not None:
                details_bits.append(
                    f"<div><strong>Size:</strong> {esc(format_bytes(failure.size_bytes))} "
                    f"({failure.size_bytes:,} bytes)</div>"
                )
            details_cell = "".join(details_bits) or '<span class="muted">Unavailable</span>'

            status_prefix = (
                f"<strong>HTTP {failure.status_code}</strong> "
                if failure.status_code is not None
                else ""
            )
            failure_rows_parts.append(
                f"""<tr data-cat="{esc(failure.category)}">
  <td class="num">{idx}</td>
  <td><span class="badge">{esc(_category_label(failure.category))}</span></td>
  <td class="mono break">{esc(failure.location)}</td>
  <td class="details">{details_cell}</td>
  <td class="error-cell break">{status_prefix}{esc(failure.error_response)}</td>
  <td>{esc(failure.likely_cause)}</td>
</tr>"""
            )

        failures_section = f"""{breakdown_html}
<section class="card">
  <div class="section-head">
    <h2>Permanent Message Failures ({len(data.failures)})</h2>
    <input
      id="failure-filter"
      type="search"
      placeholder="Filter by path, subject, error, or cause…"
      aria-label="Filter failures"
    />
  </div>
  <div class="table-wrap">
    <table class="data-table" id="failures-table">
      <thead>
        <tr>
          <th class="num">#</th>
          <th>Category</th>
          <th>Exact Message Location</th>
          <th>Message Details</th>
          <th>Error Response</th>
          <th>Likely Cause &amp; Suggested Action</th>
        </tr>
      </thead>
      <tbody>
        {"".join(failure_rows_parts)}
      </tbody>
    </table>
  </div>
</section>"""
    else:
        failures_section = """<section class="card clean-box">
  <h2>Permanent Message Failures (0)</h2>
  <p>No permanent message failures, missing files, or skipped messages occurred during this run.</p>
</section>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{esc(data.title)}</title>
<style>
  :root {{
    --bg: #f6f8fa;
    --card: #ffffff;
    --text: #1f2328;
    --muted: #59636e;
    --border: #d0d7de;
    --accent: #0969da;
    --ok-bg: #dafbe1;
    --ok-fg: #116329;
    --warn-bg: #fff8c5;
    --warn-fg: #7d4e00;
    --err-bg: #ffebe9;
    --err-fg: #a40e26;
    --code-bg: #f0f3f6;
  }}
  @media (prefers-color-scheme: dark) {{
    :root {{
      --bg: #0d1117;
      --card: #161b22;
      --text: #e6edf3;
      --muted: #8b949e;
      --border: #30363d;
      --accent: #58a6ff;
      --ok-bg: #12261e;
      --ok-fg: #56d364;
      --warn-bg: #2b2111;
      --warn-fg: #e3b341;
      --err-bg: #2d1418;
      --err-fg: #ff7b72;
      --code-bg: #21262d;
    }}
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 24px;
    font-family:
      -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }}
  .container {{ max-width: 1280px; margin: 0 auto; }}
  header {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 20px 24px;
    margin-bottom: 18px;
  }}
  header h1 {{ margin: 0 0 8px 0; font-size: 1.45rem; }}
  .status-pill {{
    display: inline-block;
    padding: 5px 12px;
    border-radius: 999px;
    font-weight: 600;
    font-size: 0.9rem;
  }}
  .status-ok {{ background: var(--ok-bg); color: var(--ok-fg); }}
  .status-warn {{ background: var(--err-bg); color: var(--err-fg); }}
  .stats-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(165px, 1fr));
    gap: 12px;
    margin-bottom: 18px;
  }}
  .stat-card {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
  }}
  .stat-card.tone-ok {{ border-left: 4px solid var(--ok-fg); }}
  .stat-card.tone-warn {{ border-left: 4px solid var(--warn-fg); }}
  .stat-card.tone-error {{ border-left: 4px solid var(--err-fg); }}
  .stat-value {{ font-size: 1.5rem; font-weight: 700; }}
  .stat-label {{ font-size: 0.85rem; color: var(--muted); margin-top: 2px; }}
  .card {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 18px 20px;
    margin-bottom: 18px;
  }}
  .card h2 {{ margin: 0 0 12px 0; font-size: 1.1rem; }}
  .clean-box {{ border-left: 4px solid var(--ok-fg); }}
  .notes {{ border-left: 4px solid var(--accent); }}
  .meta-table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
  .meta-table th {{
    text-align: left;
    color: var(--muted);
    width: 190px;
    padding: 5px 10px 5px 0;
    vertical-align: top;
    font-weight: 600;
  }}
  .meta-table td {{ padding: 5px 0; word-break: break-word; }}
  code, .mono {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.84rem;
  }}
  code {{ background: var(--code-bg); padding: 1px 5px; border-radius: 4px; }}
  .section-head {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    margin-bottom: 12px;
  }}
  .section-head h2 {{ margin: 0; }}
  #failure-filter {{
    min-width: 280px;
    padding: 7px 11px;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: var(--bg);
    color: var(--text);
    font-size: 0.9rem;
  }}
  .table-wrap {{ overflow-x: auto; }}
  .data-table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
  .data-table th, .data-table td {{
    text-align: left;
    padding: 9px 10px;
    border-top: 1px solid var(--border);
    vertical-align: top;
  }}
  .data-table thead th {{
    border-top: none;
    color: var(--muted);
    font-weight: 600;
    white-space: nowrap;
  }}
  .num {{ text-align: right; white-space: nowrap; }}
  .break {{ word-break: break-word; overflow-wrap: anywhere; }}
  .details div {{ margin-bottom: 3px; }}
  .error-cell {{ color: var(--err-fg); }}
  .badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 600;
    background: var(--code-bg);
    white-space: nowrap;
  }}
  .muted {{ color: var(--muted); }}
  footer {{
    color: var(--muted);
    font-size: 0.82rem;
    text-align: center;
    margin-top: 12px;
  }}
  @media print {{
    body {{ background: #fff; color: #000; padding: 0; }}
    #failure-filter {{ display: none; }}
    .card, header, .stat-card {{ border-color: #bbb; break-inside: avoid; }}
  }}
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>{esc(data.title)}</h1>
    <div class="status-pill {status_class}">{esc(status_text)}</div>
  </header>

  <section class="stats-grid">
    {stats_html}
  </section>

  <section class="card">
    <h2>Run Details</h2>
    <table class="meta-table">
      <tbody>
        {meta_html}
      </tbody>
    </table>
  </section>

  {notes_html}
  {failures_section}

  <footer>
    Generated by Got Your Back (GYB) {esc(__version__)} at {esc(finished_str)}.
  </footer>
</div>
<script>
(function () {{
  var input = document.getElementById("failure-filter");
  var table = document.getElementById("failures-table");
  if (!input || !table) return;
  input.addEventListener("input", function () {{
    var q = input.value.toLowerCase().trim();
    var rows = table.querySelectorAll("tbody tr");
    for (var i = 0; i < rows.length; i++) {{
      var txt = rows[i].textContent.toLowerCase();
      rows[i].style.display = (!q || txt.indexOf(q) !== -1) ? "" : "none";
    }}
  }});
}})();
</script>
</body>
</html>
"""


def write_html_report(data: RunReportData, report_opts: ReportOptions) -> Path | None:
    """Write an HTML report atomically according to ``report_opts`` and return its full path."""
    if not report_opts.enabled:
        return None

    if report_opts.report_path is not None:
        if report_opts.report_is_dir or report_opts.report_path.is_dir():
            target = build_default_report_path(
                action=data.action,
                target_email=data.target_email,
                timestamp=data.finished_at,
                report_location=report_opts.report_path,
            )
        else:
            target = report_opts.report_path
    else:
        target = build_default_report_path(
            action=data.action,
            target_email=data.target_email,
            timestamp=data.finished_at,
        )

    resolved_target = target.resolve()
    resolved_target.parent.mkdir(parents=True, exist_ok=True)
    rendered = render_html_report(data)

    fd, tmp_name = tempfile.mkstemp(
        prefix=".gyb-report-",
        suffix=".html.tmp",
        dir=resolved_target.parent,
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(rendered)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, resolved_target)
    except OSError:
        tmp_path.unlink(missing_ok=True)
        raise
    return resolved_target


def format_failure_cli_detail(failure: MessageFailure) -> str:
    """Format a concise human-readable single-line stderr message for a ``MessageFailure``."""
    meta_bits: list[str] = []
    if failure.subject:
        meta_bits.append(f'Subject="{failure.subject}"')
    if failure.message_id:
        meta_bits.append(f"Message-ID={failure.message_id}")
    if failure.size_bytes is not None:
        meta_bits.append(format_bytes(failure.size_bytes))
    meta_suffix = f" [{', '.join(meta_bits)}]" if meta_bits else ""
    err_detail = failure.error_response
    if failure.status_code is not None and str(failure.status_code) not in err_detail:
        err_detail = f"HTTP {failure.status_code}: {err_detail}"
    return f"{failure.location}{meta_suffix}: {err_detail}"


__all__ = [
    "MessageFailure",
    "ReportOptions",
    "ReportStat",
    "RunReportData",
    "build_default_report_path",
    "collect_client_environment",
    "detect_install_mode",
    "diagnose_failure",
    "extract_message_summary_headers",
    "format_failure_cli_detail",
    "format_invoked_command",
    "is_env_report_disabled",
    "render_html_report",
    "resolve_report_options",
    "write_html_report",
]
