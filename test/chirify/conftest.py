"""Hermetic isolation fixtures for Chirify OpenAlgo integration tests."""

from __future__ import annotations

import os
from pathlib import Path

import pytest


def _cleanup_state_files(extra_dir: Path | None = None) -> None:
    from services import chirify_live_gate

    dirs = {
        Path((os.getenv("LOG_DIR") or "log").strip() or "log"),
        chirify_live_gate._persistent_state_dir(),
    }
    if extra_dir is not None:
        dirs.add(extra_dir)
    for d in dirs:
        for fname in (
            "chirify_kill_switch.state",
            "chirify_entitlement_token.jwt",
            "chirify_risk_limits.json",
            "chirify_sso_jtis.db",
        ):
            (d / fname).unlink(missing_ok=True)


@pytest.fixture(autouse=True)
def _clean_kill_switch_state_between_tests() -> None:
    """Prevent persisted disk kill-switch, entitlement, risk-limit, and SSO JTI state from leaking."""
    from blueprints import chirify_sso

    initial_dir = Path((os.getenv("LOG_DIR") or "log").strip() or "log")
    _cleanup_state_files(initial_dir)
    chirify_sso.reset_consumed_jtis()
    yield
    _cleanup_state_files(initial_dir)
    chirify_sso.reset_consumed_jtis()
