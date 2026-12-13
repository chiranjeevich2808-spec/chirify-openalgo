"""Hermetic isolation fixtures for Chirify OpenAlgo integration tests."""

from __future__ import annotations

import os
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _clean_kill_switch_state_between_tests() -> None:
    """Prevent persisted disk kill-switch state from leaking across tests."""
    log_dir = Path((os.getenv("LOG_DIR") or "log").strip() or "log")
    state_path = log_dir / "chirify_kill_switch.state"
    state_path.unlink(missing_ok=True)
    yield
    after_dir = Path((os.getenv("LOG_DIR") or "log").strip() or "log")
    (after_dir / "chirify_kill_switch.state").unlink(missing_ok=True)
    state_path.unlink(missing_ok=True)
