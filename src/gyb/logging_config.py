"""Structured diagnostic logging with secret redaction for ``--debug`` and ``--log-file``."""

from __future__ import annotations

import logging
import re
import sys
from pathlib import Path

_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]+", re.IGNORECASE), r"\1[REDACTED]"),
    (
        re.compile(
            r"((?:client_secret|refresh_token|access_token|id_token|token)"
            r'\s*["\']?\s*[:=]\s*["\']?)[^"\'\s&,;}\]]+',
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(Authorization\s*:\s*)[^\r\n]+", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
)

_GYB_HANDLER_ATTR = "_gyb_managed_handler"


def redact_secrets(text: str) -> str:
    """Scrub OAuth bearer tokens, client secrets, and Authorization headers from log text."""
    result = text
    for pattern, replacement in _REDACT_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


class _SecretRedactingFilter(logging.Filter):
    """Logging filter redacting credential material before formatting/writing."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        redacted = redact_secrets(rendered)
        if redacted != rendered:
            record.msg = redacted
            record.args = ()
        return True


def configure_logging(
    *,
    debug: bool = False,
    log_file: Path | None = None,
) -> logging.Logger:
    """Configure the ``gyb`` logger for ``--debug`` stderr and/or ``--log-file`` output.

    Replaces any previously attached GYB-managed handlers so repeated CLI
    invocations (e.g. in tests) never duplicate log lines or leak file handles.
    """
    logger = logging.getLogger("gyb")
    for existing in list(logger.handlers):
        if getattr(existing, _GYB_HANDLER_ATTR, False):
            logger.removeHandler(existing)
            existing.close()

    third_party_level = logging.DEBUG if debug else logging.ERROR
    for noisy_logger in (
        "google_auth_httplib2",
        "google.auth._default",
        "google.auth.compute_engine._metadata",
    ):
        logging.getLogger(noisy_logger).setLevel(third_party_level)

    if not debug and log_file is None:
        logger.setLevel(logging.WARNING)
        return logger

    formatter = logging.Formatter(
        fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )
    redactor = _SecretRedactingFilter()

    logger.setLevel(logging.DEBUG)
    logger.propagate = False

    if debug:
        stderr_handler = logging.StreamHandler(sys.stderr)
        stderr_handler.setLevel(logging.DEBUG)
        stderr_handler.setFormatter(formatter)
        stderr_handler.addFilter(redactor)
        setattr(stderr_handler, _GYB_HANDLER_ATTR, True)
        logger.addHandler(stderr_handler)

    if log_file is not None:
        resolved = log_file.expanduser()
        resolved.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(resolved, mode="a", encoding="utf-8")
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(formatter)
        file_handler.addFilter(redactor)
        setattr(file_handler, _GYB_HANDLER_ATTR, True)
        logger.addHandler(file_handler)

    return logger


__all__ = [
    "configure_logging",
    "redact_secrets",
]
