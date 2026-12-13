"""Phase 6 Verification: Live outbound IP egress health probe (`?live_probe=true`)."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from flask import Flask

from blueprints.internal_ops import internal_ops_bp


def _make_app() -> Flask:
    app = Flask(__name__)
    app.config["TESTING"] = True
    app.register_blueprint(internal_ops_bp, url_prefix="/internal/v1")
    return app


def test_egress_live_probe_match_mismatch_and_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CHIRIFY_INTERNAL_OPS_TOKEN", "ops-p6-token")
    monkeypatch.setenv("CHIRIFY_REQUIRE_STATIC_EGRESS", "true")
    monkeypatch.setenv("EXPECTED_EGRESS_IPV4", "203.0.113.77")
    state_file = tmp_path / "egress_state.json"
    monkeypatch.setenv("CHIRIFY_EGRESS_STATE_PATH", str(state_file))

    app = _make_app()
    client = app.test_client()
    hdrs = {
        "Authorization": "Bearer ops-p6-token",
        "X-Chirify-Internal-Token": "ops-p6-token",
    }

    # 1. Live probe matches EXPECTED_EGRESS_IPV4 -> 200 ok + writes state file
    monkeypatch.setattr(
        httpx,
        "get",
        lambda url, timeout=4.0: SimpleNamespace(
            status_code=200,
            text='{"ip":"203.0.113.77"}',
            json=lambda: {"ip": "203.0.113.77"},
        ),
    )
    res_ok = client.get(
        "/internal/v1/health/egress?live_probe=true",
        headers=hdrs,
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
    )
    assert res_ok.status_code == 200
    body_ok = res_ok.get_json()
    assert body_ok["status"] == "ok"
    assert body_ok["observed_ip"] == "203.0.113.77"
    assert body_ok["matched"] is True
    assert body_ok["probe"] == "live_ipify"
    assert json.loads(state_file.read_text(encoding="utf-8"))["observed_ip"] == "203.0.113.77"

    # 2. Live probe returns different IP -> 503 unhealthy when CHIRIFY_REQUIRE_STATIC_EGRESS=true
    monkeypatch.setattr(
        httpx,
        "get",
        lambda url, timeout=4.0: SimpleNamespace(
            status_code=200,
            text='{"ip":"198.51.100.99"}',
            json=lambda: {"ip": "198.51.100.99"},
        ),
    )
    res_mismatch = client.get(
        "/internal/v1/health/egress?live_probe=true",
        headers=hdrs,
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
    )
    assert res_mismatch.status_code == 503
    body_mm = res_mismatch.get_json()
    assert body_mm["status"] == "unhealthy"
    assert body_mm["observed_ip"] == "198.51.100.99"
    assert body_mm["matched"] is False

    # 3. Network probe failure -> 503 unhealthy
    def _boom(url: str, timeout: float = 4.0):
        raise httpx.ConnectError("network down")

    monkeypatch.setattr(httpx, "get", _boom)
    res_err = client.get(
        "/internal/v1/health/egress?live_probe=true",
        headers=hdrs,
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
    )
    assert res_err.status_code == 503
    assert res_err.get_json()["probe"] == "live_ipify"
