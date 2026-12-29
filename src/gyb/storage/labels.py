"""Google Vault XML/CSV metadata parsers and Takeout/restore label normalization."""

from __future__ import annotations

import csv
import os
import re
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from pathlib import Path

from gyb.config.constants import RESERVED_LABELS, SYSTEM_LABELS
from gyb.exceptions import StorageError
from gyb.storage.labellang import LOCALIZED_SYSTEM_LABELS
from gyb.storage.mbox import decode_rfc2047

GMAIL_MAX_LABEL_NAME_LEN = 225
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]+")
_WHITESPACE_RUN_RE = re.compile(r"[ \t]+")
_IGNORED_PSEUDO_LABELS: frozenset[str] = frozenset({"^OPENED", "OPENED"})


@dataclass(slots=True, frozen=True)
class NormalizedLabels:
    """Result of normalizing labels for Gmail restore/import."""

    labels: tuple[str, ...]
    parent_labels: tuple[str, ...]
    is_deleted: bool = False

    def all_required_hierarchy(self) -> tuple[str, ...]:
        """Return parent labels followed by leaf labels, deduplicated in creation order."""
        seen: set[str] = set()
        ordered: list[str] = []
        for lbl in (*self.parent_labels, *self.labels):
            if lbl not in seen:
                seen.add(lbl)
                ordered.append(lbl)
        return tuple(ordered)


def clean_message_id_key(header_value: str) -> str:
    """Normalize an RFC 5322 ``Message-ID`` value by stripping surrounding ``<`` and ``>``."""
    return header_value.strip().removeprefix("<").removesuffix(">").strip()


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def parse_vault_xml_labels(xml_path: Path) -> dict[str, str]:
    """Stream-parse a Google Vault export metadata XML file into ``{FileName: Labels}``.

    Uses ``xml.etree.ElementTree.iterparse`` with ``elem.clear()`` on each finished
    ``Document`` element to keep memory flat on multi-GB exports. Keys match
    ``mbox_msg.envelope_from.split('@')[0]``.
    """
    if not xml_path.is_file():
        raise StorageError(f"Vault XML metadata file not found: {xml_path}")

    label_map: dict[str, str] = {}
    try:
        for _, elem in ET.iterparse(xml_path, events=("end",)):
            if _local_tag(elem.tag) != "Document":
                continue

            labels_val = ""
            file_name: str | None = None
            for child in elem.iter():
                local = _local_tag(child.tag)
                if local == "Tag" and child.attrib.get("TagName") == "Labels":
                    labels_val = child.attrib.get("TagValue", "")
                elif local == "ExternalFile":
                    candidate = child.attrib.get("FileName")
                    if candidate:
                        file_name = candidate

            if file_name and labels_val:
                label_map[file_name] = labels_val

            elem.clear()
    except (OSError, ET.ParseError) as exc:
        raise StorageError(f"Failed to parse Vault XML metadata {xml_path}: {exc}") from exc

    return label_map


def parse_vault_csv_labels(csv_path: Path) -> dict[str, str]:
    """Parse a Google Vault export CSV file into ``{clean_rfc822_msgid: Labels}``.

    Cleanly ignores CSV files lacking an ``Rfc822MessageId`` column (such as
    ``*-results-count.csv``). Strips surrounding ``<`` and ``>`` accurately without
    the legacy ``[1:-2]`` truncation bug.
    """
    if not csv_path.is_file():
        raise StorageError(f"Vault CSV metadata file not found: {csv_path}")

    label_map: dict[str, str] = {}
    try:
        with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            fieldnames = reader.fieldnames
            if not fieldnames or "Rfc822MessageId" not in fieldnames:
                return {}
            for row in reader:
                raw_id = row.get("Rfc822MessageId")
                if not raw_id:
                    continue
                clean_id = clean_message_id_key(raw_id)
                if clean_id:
                    label_map[clean_id] = (row.get("Labels") or "").strip()
    except (OSError, UnicodeDecodeError, csv.Error) as exc:
        raise StorageError(f"Failed to parse Vault CSV metadata {csv_path}: {exc}") from exc

    return label_map


def load_vault_metadata_maps(root: Path) -> tuple[dict[str, str], dict[str, str]]:
    """Walk ``root`` deterministically and load all Vault XML and CSV label maps."""
    if not root.exists():
        raise StorageError(f"Vault metadata root does not exist: {root}")

    xml_map: dict[str, str] = {}
    csv_map: dict[str, str] = {}

    if root.is_file():
        suffix = root.suffix.lower()
        if suffix == ".xml":
            xml_map.update(parse_vault_xml_labels(root))
        elif suffix == ".csv":
            csv_map.update(parse_vault_csv_labels(root))
        return xml_map, csv_map

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        base = Path(dirpath)
        for filename in sorted(filenames):
            candidate = base / filename
            suffix = candidate.suffix.lower()
            if suffix == ".xml":
                xml_map.update(parse_vault_xml_labels(candidate))
            elif suffix == ".csv":
                csv_map.update(parse_vault_csv_labels(candidate))

    return xml_map, csv_map


def split_label_string(labels_str: str) -> list[str]:
    """Decode RFC 2047 words and split comma-separated labels respecting ``"..."`` quotes."""
    if not labels_str or not labels_str.strip():
        return []

    decoded = decode_rfc2047(labels_str).strip()
    if not decoded:
        return []

    # Parse as a single CSV record so quoted labels containing commas remain intact,
    # while unquoted labels containing apostrophes/backslashes (e.g. \'single-quote)
    # are preserved verbatim.
    parsed_rows = list(csv.reader([decoded], delimiter=",", quotechar='"', skipinitialspace=True))
    if not parsed_rows:
        return []

    tokens: list[str] = []
    for raw_token in parsed_rows[0]:
        cleaned = raw_token.strip()
        if cleaned:
            tokens.append(cleaned)
    return tokens


def sanitize_user_label_name(label: str, *, max_length: int = GMAIL_MAX_LABEL_NAME_LEN) -> str:
    """Sanitize a user label name uniformly across Takeout, Vault, and SQLite sources.

    - Strips ASCII control characters (replacing CR/LF/TAB with spaces)
    - Trims whitespace around each ``/``-delimited path segment and drops empty segments
      (eliminating leading/trailing slashes and consecutive ``//``)
    - Enforces Gmail's 225-character label name limit without leaving a trailing ``/``
    """
    if not label:
        return ""
    cleaned = label.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    cleaned = _CONTROL_CHAR_RE.sub("", cleaned)
    cleaned = _WHITESPACE_RUN_RE.sub(" ", cleaned).strip()
    if not cleaned:
        return ""

    segments = [seg.strip() for seg in cleaned.split("/") if seg.strip()]
    if not segments:
        return ""
    normalized = "/".join(segments)

    if len(normalized) > max_length:
        normalized = normalized[:max_length].rstrip("/").strip()
    return normalized


def compute_parent_labels(label: str) -> list[str]:
    """Return top-down parent labels for a nested Gmail label (``a/b/c`` -> ``['a', 'a/b']``)."""
    if "/" not in label:
        return []
    parts = [part for part in label.split("/") if part]
    return ["/".join(parts[:idx]) for idx in range(1, len(parts))]


def expand_label_hierarchy(labels: Iterable[str]) -> tuple[str, ...]:
    """Expand nested labels into top-down parent-before-child creation order."""
    seen: set[str] = set()
    ordered: list[str] = []
    for label in labels:
        for parent in compute_parent_labels(label):
            if parent not in seen:
                seen.add(parent)
                ordered.append(parent)
        if label not in seen:
            seen.add(label)
            ordered.append(label)
    return tuple(ordered)


def normalize_restore_labels(
    raw_labels: Sequence[str] | str,
    *,
    strip_labels: bool = False,
    label_prefix: str | None = None,
    label_restored: Sequence[str] = (),
    existing_user_labels: AbstractSet[str] = frozenset(),
    extra_reserved_labels: AbstractSet[str] = frozenset(),
    extra_system_labels: AbstractSet[str] = frozenset(),
    default_deleted: bool = False,
) -> NormalizedLabels:
    """Normalize Takeout, Vault, or backup-DB labels for Gmail restore/import.

    Handles:
    - RFC 2047 decoding and quoted comma splitting (when ``raw_labels`` is a ``str``)
    - Vault pseudo-labels: ``^OPENED`` dropped, ``^DELETED`` sets ``is_deleted=True``,
      leading ``^`` stripped
    - 73-language localized system label mapping via ``LOCALIZED_SYSTEM_LABELS``
    - Historic label mapping: ``CHAT``/``CHATS`` -> ``Chats_restored``, ``DRAFTS`` -> ``DRAFT``
    - ``--strip-labels``, ``--label-prefix`` (never prefixing ``UNREAD``), and ``--label-restored``
    - Reserved label collision protection (prefixing base label with ``_``)
    - Computing required parent labels for nested ``a/b/c`` user labels
    """
    effective_system = SYSTEM_LABELS | {lbl.upper() for lbl in extra_system_labels}
    effective_reserved = RESERVED_LABELS | {lbl.lower() for lbl in extra_reserved_labels}
    clean_prefix = sanitize_user_label_name(label_prefix) if label_prefix else ""

    is_deleted = default_deleted
    candidates: list[str] = []

    if not strip_labels:
        source_tokens = (
            split_label_string(raw_labels) if isinstance(raw_labels, str) else list(raw_labels)
        )
        for item in source_tokens:
            token = item.strip()
            if not token:
                continue
            token_upper = token.upper()
            if token_upper in _IGNORED_PSEUDO_LABELS:
                continue
            if token_upper == "^DELETED":
                is_deleted = True
                continue
            if token.startswith("^"):
                token = token[1:].strip()
                if not token:
                    continue
                if token.upper() in _IGNORED_PSEUDO_LABELS:
                    continue

            token = LOCALIZED_SYSTEM_LABELS.get(token.upper(), token)
            upper = token.upper()
            if upper in {"CHAT", "CHATS"}:
                token = "Chats_restored"
            elif upper == "DRAFTS":
                token = "DRAFT"
            elif upper in effective_system:
                token = upper
            else:
                token = sanitize_user_label_name(token)
                if not token:
                    continue

            if clean_prefix:
                token = (
                    sanitize_user_label_name(f"{clean_prefix}/{token}")
                    if token.upper() != "UNREAD"
                    else "UNREAD"
                )
                if not token:
                    continue

            candidates.append(token)

    for extra_label in label_restored:
        cleaned_extra = sanitize_user_label_name(extra_label)
        if cleaned_extra:
            candidates.append(cleaned_extra)

    final_labels: list[str] = []
    seen_final: set[str] = set()
    required_parents: list[str] = []
    seen_parents: set[str] = set()

    for candidate in candidates:
        mapped = LOCALIZED_SYSTEM_LABELS.get(candidate.upper(), candidate)
        upper_mapped = mapped.upper()
        if upper_mapped in effective_system:
            if upper_mapped not in seen_final:
                seen_final.add(upper_mapped)
                final_labels.append(upper_mapped)
            continue

        resolved = sanitize_user_label_name(mapped)
        if not resolved:
            continue
        base_label = resolved.split("/", 1)[0]
        if base_label.lower() in effective_reserved and base_label not in existing_user_labels:
            resolved = sanitize_user_label_name(f"_{resolved}")
            if not resolved:
                continue

        if resolved not in seen_final:
            seen_final.add(resolved)
            final_labels.append(resolved)

        for parent in compute_parent_labels(resolved):
            if parent.upper() not in effective_system and parent not in seen_parents:
                seen_parents.add(parent)
                required_parents.append(parent)

    return NormalizedLabels(
        labels=tuple(final_labels),
        parent_labels=tuple(required_parents),
        is_deleted=is_deleted,
    )


__all__ = [
    "GMAIL_MAX_LABEL_NAME_LEN",
    "NormalizedLabels",
    "clean_message_id_key",
    "compute_parent_labels",
    "expand_label_hierarchy",
    "load_vault_metadata_maps",
    "normalize_restore_labels",
    "parse_vault_csv_labels",
    "parse_vault_xml_labels",
    "sanitize_user_label_name",
    "split_label_string",
]
