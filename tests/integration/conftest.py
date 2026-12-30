"""Integration-test fixtures eliminating artificial localhost sleep delays.

All real HTTP/2 requests, ``429``/``5xx`` retries, AIMD rate adjustments, and
socket-reset recoveries still execute against ``127.0.0.1``; only idle wall-clock
``time.sleep`` pacing against the in-memory mock server is bypassed.
"""

from __future__ import annotations

from typing import Any

import pytest

from gyb.api.rate_limit import AdaptiveRateLimiter


def _noop_sleep(_sec: float) -> None:
    return None


@pytest.fixture(autouse=True)
def _fast_mock_server_pacing(monkeypatch: pytest.MonkeyPatch) -> None:
    """Bypass real wall-clock sleep pacing in local mock-server E2E runs."""
    monkeypatch.setattr("gyb.api.gmail.GMAIL_DEFAULT_INITIAL_RATE", 5000.0)
    monkeypatch.setattr("gyb.api.gmail.GMAIL_DEFAULT_MAX_RATE", 10000.0)
    monkeypatch.setattr("gyb.api.groups.GROUPS_DEFAULT_INITIAL_RATE", 500.0)
    monkeypatch.setattr("gyb.api.groups.GROUPS_DEFAULT_MAX_RATE", 1000.0)
    monkeypatch.setattr("gyb.actions.project.time.sleep", _noop_sleep)

    orig_init = AdaptiveRateLimiter.__init__

    def _fast_init(self: AdaptiveRateLimiter, *args: Any, **kwargs: Any) -> None:
        if "sleeper" not in kwargs or kwargs["sleeper"] is None:
            kwargs["sleeper"] = _noop_sleep
        orig_init(self, *args, **kwargs)

    monkeypatch.setattr(AdaptiveRateLimiter, "__init__", _fast_init)
