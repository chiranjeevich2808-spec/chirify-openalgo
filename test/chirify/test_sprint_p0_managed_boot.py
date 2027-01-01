"""Sprint P0 tests verifying managed-pod environment checks never load .sample.env."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from utils.env_check import load_and_check_env_variables


def test_managed_pod_check_env_skips_sample_env_and_sets_prod_ws_defaults(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setenv("CHIRIFY_MANAGED_POD", "true")
    monkeypatch.setenv("APP_KEY", "a" * 64)
    monkeypatch.setenv("API_KEY_PEPPER", "b" * 64)
    monkeypatch.setenv("FERNET_SALT", "c" * 64)
    for var in (
        "FLASK_ENV",
        "WEBSOCKET_HOST",
        "WEBSOCKET_PORT",
        "WEBSOCKET_PROXY_MODE",
        "TRUST_PROXY_HEADERS",
        "LOG_TO_FILE",
        "ZMQ_HOST",
        "ZMQ_PORT",
    ):
        monkeypatch.delenv(var, raising=False)

    load_and_check_env_variables()

    assert os.environ["FLASK_ENV"] == "production"
    assert os.environ["WEBSOCKET_HOST"] == "0.0.0.0"
    assert os.environ["WEBSOCKET_PORT"] == "8765"
    assert os.environ["WEBSOCKET_PROXY_MODE"] == "external"
    assert os.environ["TRUST_PROXY_HEADERS"] == "true"
    assert os.environ["LOG_TO_FILE"] == "False"
    assert os.environ["ZMQ_HOST"] == "127.0.0.1"
    assert os.environ["ZMQ_PORT"] == "5555"


def test_managed_pod_check_env_exits_when_required_secret_missing(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setenv("CHIRIFY_MANAGED_POD", "true")
    monkeypatch.delenv("APP_KEY", raising=False)
    monkeypatch.setenv("API_KEY_PEPPER", "b" * 64)
    monkeypatch.setenv("FERNET_SALT", "c" * 64)

    with pytest.raises(SystemExit) as exc_info:
        load_and_check_env_variables()
    assert exc_info.value.code == 1
