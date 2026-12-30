"""Pure Python 3 bytes-clean streaming ``.mbox`` / ``.mbx`` / ``.eml`` reader."""

from __future__ import annotations

import codecs
import contextlib
import email.header
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import BinaryIO, Self

from gyb.config.constants import MBOX_EXTENSIONS
from gyb.exceptions import StorageError

# Matches RFC 4155 / Takeout / Vault / Thunderbird / ISO mbox envelope lines:
#   From <sender> <Dow> <Mon> <DD> <HH:MM[:SS]> [<TZ>] <YYYY>
#   From <sender> <YYYY-MM-DD>[T ]<HH:MM[:SS]>...
# Rejects prose body lines like "From the desk of Alice" or "From now on...".
_MBOX_FROM_RE = re.compile(
    rb"^From \S+\s+"
    rb"(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+[A-Za-z]{3}\s+\d{1,2}\s+\d{1,2}:\d{2}(?::\d{2})?"
    rb"|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2})",
    re.IGNORECASE,
)
# Standard mboxrd/mboxo escaped body line: ">From ", ">>From ", etc.
_ESCAPED_FROM_RE = re.compile(rb"^>(>*From )")


def is_mbox_from_line(line: bytes) -> bool:
    """Return True when ``line`` is a valid mbox ``From `` envelope separator."""
    return line.startswith(b"From ") and _MBOX_FROM_RE.match(line) is not None


def decode_rfc2047(value: str) -> str:
    """Safely decode RFC 2047 encoded words in an unfolded header string."""
    if not value or "=?" not in value:
        return value
    try:
        parts = email.header.decode_header(value)
    except Exception:
        return value

    decoded_chunks: list[str] = []
    for chunk, charset in parts:
        if isinstance(chunk, str):
            decoded_chunks.append(chunk)
            continue
        encoding = _normalize_charset(charset)
        try:
            decoded_chunks.append(chunk.decode(encoding, errors="replace"))
        except (LookupError, UnicodeDecodeError):
            decoded_chunks.append(chunk.decode("latin-1", errors="replace"))
    return "".join(decoded_chunks)


def _normalize_charset(charset: str | None) -> str:
    if not charset:
        return "utf-8"
    cleaned = charset.strip().lower()
    if cleaned in {"unknown-8bit", "x-unknown", "default"}:
        return "latin-1"
    try:
        codecs.lookup(cleaned)
        return cleaned
    except LookupError:
        return "latin-1"


def _decode_header_bytes(raw: bytes) -> str:
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError:
        pass
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


@dataclass(slots=True, frozen=True)
class MboxMessage:
    """Single message yielded by ``MboxReader``."""

    envelope_from: str
    raw_bytes: bytes

    def get_header(self, name: str, *, decode: bool = True) -> str:
        """Return the first matching RFC 5322 header value, stopping at the header/body boundary.

        Unfolds RFC 5322 folded continuation lines (leading space/tab) and decodes
        ASCII / UTF-8 / Latin-1 and RFC 2047 encoded words safely without scanning
        past the first blank separator line into the message body.
        """
        if not self.raw_bytes or self.raw_bytes.startswith((b"\n", b"\r\n")):
            return ""

        lf_sep = self.raw_bytes.find(b"\n\n")
        crlf_sep = self.raw_bytes.find(b"\r\n\r\n")
        if lf_sep != -1 and (crlf_sep == -1 or lf_sep < crlf_sep):
            header_block = self.raw_bytes[:lf_sep]
        elif crlf_sep != -1:
            header_block = self.raw_bytes[:crlf_sep]
        else:
            header_block = self.raw_bytes

        target_prefix = name.strip().encode("ascii").lower() + b":"
        prefix_len = len(target_prefix)

        found = False
        header_parts: list[bytes] = []

        for raw_line in header_block.split(b"\n"):
            line = raw_line[:-1] if raw_line.endswith(b"\r") else raw_line
            if not line:
                # Reached blank line separating headers from body.
                break

            if found:
                if line.startswith((b" ", b"\t")):
                    header_parts.append(line.lstrip(b" \t"))
                    continue
                break

            if len(line) >= prefix_len and line[:prefix_len].lower() == target_prefix:
                found = True
                header_parts.append(line[prefix_len:].lstrip(b" \t"))

        if not found:
            return ""

        unfolded_bytes = b" ".join(part for part in header_parts if part)
        text = _decode_header_bytes(unfolded_bytes).strip()
        return decode_rfc2047(text) if decode else text


class MboxReader:
    """Memory-constant streaming reader for ``.mbox``, ``.mbx``, and standalone ``.eml`` files."""

    def __init__(self, path: Path, *, single_message: bool | None = None) -> None:
        self.path = path
        try:
            self._file_size = os.stat(path).st_size
            self._file: BinaryIO = path.open("rb")
        except OSError as exc:
            raise StorageError(f"Unable to open mailbox file {path}: {exc}") from exc

        self._closed = False
        self._position = 0
        self._single_message = (
            single_message if single_message is not None else path.suffix.lower() == ".eml"
        )
        self._single_consumed = False
        self._pending_from_line: bytes | None = None

        if not self._single_message:
            try:
                self._prime_mbox()
            except OSError as exc:
                self.close()
                raise StorageError(f"Error reading mailbox file {path}: {exc}") from exc

    def _prime_mbox(self) -> None:
        """Advance to the initial ``From `` separator (or fall back to single-message mode)."""
        while True:
            pos_before = self._file.tell()
            line = self._file.readline()
            if not line:
                self._pending_from_line = None
                self._position = self._file.tell()
                return
            if is_mbox_from_line(line):
                self._pending_from_line = line.rstrip(b"\r\n")
                self._position = self._file.tell()
                return
            if line.strip(b" \t\r\n"):
                # Non-empty file without an initial mbox 'From ' envelope: treat as single .eml
                self._file.seek(pos_before)
                self._single_message = True
                self._position = pos_before
                return

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        if not self._closed:
            with contextlib.suppress(OSError):
                self._file.close()
            self._closed = True

    @property
    def progress_fraction(self) -> float:
        """Approximate read progress in ``[0.0, 1.0]`` based on byte offset."""
        if self._file_size <= 0:
            return 1.0
        return min(1.0, max(0.0, self._position / self._file_size))

    def __iter__(self) -> Self:
        return self

    def __next__(self) -> MboxMessage:
        if self._closed:
            raise StopIteration

        try:
            if self._single_message:
                if self._single_consumed:
                    raise StopIteration
                self._single_consumed = True
                raw = self._file.read()
                self._position = self._file.tell()
                if not raw:
                    raise StopIteration
                normalized = raw.replace(b"\r\n", b"\n")
                return MboxMessage(envelope_from="", raw_bytes=normalized)

            if self._pending_from_line is None:
                raise StopIteration

            envelope_from = self._pending_from_line[5:].decode("utf-8", errors="replace").strip()
            buf = bytearray()
            in_body = False
            while True:
                line = self._file.readline()
                if not line:
                    self._pending_from_line = None
                    self._position = self._file.tell()
                    break
                if is_mbox_from_line(line):
                    self._pending_from_line = line.rstrip(b"\r\n")
                    self._position = self._file.tell()
                    break
                norm_line = line[:-2] + b"\n" if line.endswith(b"\r\n") else line
                if not in_body:
                    if norm_line == b"\n":
                        in_body = True
                elif _ESCAPED_FROM_RE.match(norm_line) is not None:
                    norm_line = norm_line[1:]
                buf.extend(norm_line)
        except OSError as exc:
            raise StorageError(f"Error reading mailbox file {self.path}: {exc}") from exc

        return MboxMessage(envelope_from=envelope_from, raw_bytes=bytes(buf))

    def skip(self) -> None:
        """Skip one message without allocating or retaining its body bytes."""
        if self._closed:
            raise StopIteration

        try:
            if self._single_message:
                if self._single_consumed:
                    raise StopIteration
                self._single_consumed = True
                self._file.seek(0, os.SEEK_END)
                self._position = self._file.tell()
                return

            if self._pending_from_line is None:
                raise StopIteration

            while True:
                line = self._file.readline()
                if not line:
                    self._pending_from_line = None
                    self._position = self._file.tell()
                    return
                if is_mbox_from_line(line):
                    self._pending_from_line = line.rstrip(b"\r\n")
                    self._position = self._file.tell()
                    return
        except OSError as exc:
            raise StorageError(f"Error reading mailbox file {self.path}: {exc}") from exc


def iter_mbox_or_eml_files(root: Path) -> Iterator[Path]:
    """Deterministically yield ``.mbox``, ``.mbx``, and ``.eml`` files under ``root``."""
    if not root.exists():
        raise StorageError(f"Mailbox path does not exist: {root}")

    if root.is_file():
        if root.suffix.lower() in MBOX_EXTENSIONS:
            yield root
        return

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        base = Path(dirpath)
        for filename in sorted(filenames):
            candidate = base / filename
            if candidate.suffix.lower() in MBOX_EXTENSIONS and candidate.is_file():
                yield candidate


__all__ = [
    "MboxMessage",
    "MboxReader",
    "decode_rfc2047",
    "is_mbox_from_line",
    "iter_mbox_or_eml_files",
]
