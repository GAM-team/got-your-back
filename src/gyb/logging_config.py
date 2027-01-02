"""Structured diagnostic logging with secret redaction for ``--debug`` and ``--log-file``."""

from __future__ import annotations

import logging
import re
import sys
from pathlib import Path

_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"(\b(?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]+", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"\bya29\.[A-Za-z0-9._~+/=-]+"),
        "[REDACTED]",
    ),
    (
        re.compile(r"\b1//[A-Za-z0-9._~+/=-]{16,}"),
        "[REDACTED]",
    ),
    (
        re.compile(r"\bGOCSPX-[A-Za-z0-9._~+/=-]+"),
        "[REDACTED]",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
        "[REDACTED_JWT]",
    ),
    (
        re.compile(
            r"((?:client_secret|refresh_token|access_token|id_token|code_verifier|"
            r"assertion|subject_token|private_key|token)"
            r'\s*["\']?\s*[:=]\s*["\']?)[^"\'\s&,;}\]]+',
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"((?:Proxy-)?Authorization\s*:\s*|X-Goog-Iam-Authorization-Token\s*:\s*)"
            r"[^\r\n'\"]+",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"((?:Set-)?Cookie\s*:\s*)[^\r\n'\"]+",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"(\(\s*b?['\"](?:(?:proxy-)?authorization|(?:set-)?cookie|"
            r"x-goog-iam-authorization-token)['\"]\s*,\s*b?['\"])[^'\"]*(['\"]\s*\))",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]\2",
    ),
    (
        re.compile(r"((?:https?|socks5h?)://)([^/@\s'\"]+):([^/@\s'\"]+)@", re.IGNORECASE),
        r"\1[REDACTED]@",
    ),
)

_GYB_HANDLER_ATTR = "_gyb_managed_handler"
_BRIDGED_TRACE_LOGGERS: tuple[str, ...] = ("httpcore",)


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


class _FlushingFileHandler(logging.FileHandler):
    """FileHandler that flushes after every record so hang logs are never 0 bytes."""

    def emit(self, record: logging.LogRecord) -> None:
        super().emit(record)
        self.flush()


def _detach_managed_handlers(target_logger: logging.Logger, *, close: bool) -> None:
    for existing in list(target_logger.handlers):
        if getattr(existing, _GYB_HANDLER_ATTR, False):
            target_logger.removeHandler(existing)
            if close:
                existing.close()


def configure_logging(
    *,
    debug: bool = False,
    log_file: Path | None = None,
) -> logging.Logger:
    """Configure the ``gyb`` (and ``httpcore`` trace) loggers for ``--debug`` / ``--log-file``.

    Replaces any previously attached GYB-managed handlers so repeated CLI
    invocations (e.g. in tests) never duplicate log lines or leak file handles,
    and flushes ``--log-file`` after every record so mid-stream hangs always
    leave complete logs on disk.
    """
    logger = logging.getLogger("gyb")
    for bridged_name in _BRIDGED_TRACE_LOGGERS:
        bridged = logging.getLogger(bridged_name)
        _detach_managed_handlers(bridged, close=False)
        bridged.setLevel(logging.WARNING)
    _detach_managed_handlers(logger, close=True)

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
        fmt="%(asctime)s.%(msecs)03d [%(levelname)s] [%(threadName)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )
    redactor = _SecretRedactingFilter()

    logger.setLevel(logging.DEBUG)
    logger.propagate = False

    active_handlers: list[logging.Handler] = []
    if debug:
        stderr_handler = logging.StreamHandler(sys.stderr)
        stderr_handler.setLevel(logging.DEBUG)
        stderr_handler.setFormatter(formatter)
        stderr_handler.addFilter(redactor)
        setattr(stderr_handler, _GYB_HANDLER_ATTR, True)
        logger.addHandler(stderr_handler)
        active_handlers.append(stderr_handler)

    if log_file is not None:
        resolved = log_file.expanduser()
        resolved.parent.mkdir(parents=True, exist_ok=True)
        file_handler = _FlushingFileHandler(resolved, mode="a", encoding="utf-8")
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(formatter)
        file_handler.addFilter(redactor)
        setattr(file_handler, _GYB_HANDLER_ATTR, True)
        logger.addHandler(file_handler)
        active_handlers.append(file_handler)

    for bridged_name in _BRIDGED_TRACE_LOGGERS:
        bridged = logging.getLogger(bridged_name)
        bridged.setLevel(logging.DEBUG)
        bridged.propagate = False
        for handler in active_handlers:
            bridged.addHandler(handler)

    return logger


__all__ = [
    "configure_logging",
    "redact_secrets",
]
