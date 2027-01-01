"""Phase 4 Tests: OpenAlgo base64 Parquet cross-host export & Qlib SELL-first rebalance signals bridge."""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path
from typing import Any

import pandas as pd
import pytest
from flask import Flask

from blueprints import internal_ops as internal_ops_mod
from database import historify_db
from subscribers.worm_audit_subscriber import WormAuditRecord


def _make_bars(base_ts: int, count: int, base_price: float) -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "timestamp": base_ts + i * 86400,
                "open": base_price + i,
                "high": base_price + i + 2.5,
                "low": base_price + i - 1.5,
                "close": base_price + i + 1.0,
                "volume": 1000 + i * 10,
                "oi": 500 + i,
            }
            for i in range(count)
        ]
    )


def _setup_internal_ops_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("CHIRIFY_INTERNAL_OPS_TOKEN", "test-ops-token-phase4")
    monkeypatch.setenv("LOG_DIR", str(tmp_path))
    monkeypatch.delenv("CHIRIFY_EMERGENCY_KILL_SWITCH", raising=False)

    worm_events: list[tuple[str, dict[str, Any]]] = []

    def _fake_worm(event_type: str, payload: dict[str, Any]) -> WormAuditRecord:
        worm_events.append((event_type, payload))
        return WormAuditRecord(
            seq_no=len(worm_events),
            timestamp_utc="2026-12-12T00:00:00Z",
            event_type=event_type,
            payload=payload,
            prev_hash="0" * 64,
            record_hash=hashlib.sha256(event_type.encode("utf-8")).hexdigest(),
        )

    monkeypatch.setattr(internal_ops_mod, "_emit_internal_worm_safe", _fake_worm)

    app = Flask(__name__)
    app.register_blueprint(internal_ops_mod.internal_ops_bp)
    client = app.test_client()
    headers = {"X-Chirify-Internal-Token": "test-ops-token-phase4"}
    return client, headers, worm_events


def test_export_parquet_returns_verified_base64_payload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    client, headers, worm_events = _setup_internal_ops_client(tmp_path, monkeypatch)

    db_file = tmp_path / "historify_phase4.duckdb"
    monkeypatch.setattr(historify_db, "HISTORIFY_DB_PATH", str(db_file))
    historify_db.init_database()

    base_epoch = 1_767_571_200
    for idx, sym in enumerate(("RELIANCE", "TCS", "INFY")):
        inserted = historify_db.upsert_market_data(
            _make_bars(base_epoch, 20, 1000.0 + idx * 500.0),
            symbol=sym,
            exchange="NSE",
            interval="D",
        )
        assert inserted == 20

    out_pq = tmp_path / "exported.parquet"
    resp = client.post(
        "/internal/v1/historify/export-parquet",
        headers=headers,
        json={
            "db_path": str(db_file),
            "output_path": str(out_pq),
            "exchange": "NSE",
            "interval": "D",
            "return_base64": True,
        },
    )
    assert resp.status_code == 200, resp.get_data(as_text=True)
    payload = resp.get_json()
    assert payload["status"] == "success"
    assert isinstance(payload.get("parquet_base64"), str) and payload["parquet_base64"]

    raw_bytes = base64.b64decode(payload["parquet_base64"])
    assert payload["size_bytes"] == len(raw_bytes)
    assert hashlib.sha256(raw_bytes).hexdigest() == payload["snapshot"]["sha256"]

    reloaded_path = tmp_path / "reloaded.parquet"
    reloaded_path.write_bytes(raw_bytes)
    reloaded_df = pd.read_parquet(reloaded_path)
    assert len(reloaded_df) == 60
    assert set(reloaded_df["symbol"].unique()) == {"RELIANCE", "TCS", "INFY"}
    assert worm_events[-1][0] == "historify_parquet_exported"


def test_qlib_rebalance_signals_kill_switch_sell_first_gate3_and_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    client, headers, worm_events = _setup_internal_ops_client(tmp_path, monkeypatch)

    from database import settings_db
    from services import basket_order_service

    monkeypatch.setattr(settings_db, "get_analyze_mode", lambda: True)

    sample_signals = [
        {"symbol": "TCS.NS", "target_qty": 1, "price": 3500.0, "exchange": "NSE"},
        {"symbol": "RELIANCE.NS", "target_qty": 14, "price": 1400.0, "exchange": "NSE"},
        {"symbol": "INFY.NS", "target_qty": 6, "price": 1500.0, "exchange": "NSE"},
    ]

    # 1. Kill-switch halts execution with HTTP 403
    monkeypatch.setenv("CHIRIFY_EMERGENCY_KILL_SWITCH", "true")
    ks_resp = client.post(
        "/internal/v1/qlib/rebalance-signals",
        headers=headers,
        json={
            "signals": sample_signals,
            "current_positions": {"RELIANCE": 10, "TCS": 5},
            "dry_run": True,
        },
    )
    assert ks_resp.status_code == 403
    assert ks_resp.get_json()["code"] == "emergency_kill_switch_engaged"
    monkeypatch.delenv("CHIRIFY_EMERGENCY_KILL_SWITCH", raising=False)

    # 2. SELL-first delta ordering (TCS: 5 -> 1 => SELL 4 first; RELIANCE +4 & INFY +6 BUY after)
    dry_resp = client.post(
        "/internal/v1/qlib/rebalance-signals",
        headers=headers,
        json={
            "signals": sample_signals,
            "current_positions": {"RELIANCE": 10, "TCS": 5},
            "dry_run": True,
        },
    )
    assert dry_resp.status_code == 200, dry_resp.get_data(as_text=True)
    dry_data = dry_resp.get_json()
    assert dry_data["sell_first_verified"] is True
    actions = [leg["action"] for leg in dry_data["orders"]]
    assert actions[0] == "SELL"
    assert all(a == "BUY" for a in actions[1:])
    assert dry_data["orders"][0]["symbol"] == "TCS"
    assert dry_data["orders"][0]["quantity"] == "4"

    # 3. Gate 3 notional breach rejects with HTTP 403
    cap_resp = client.post(
        "/internal/v1/qlib/rebalance-signals",
        headers=headers,
        json={
            "signals": sample_signals,
            "current_positions": {"RELIANCE": 10, "TCS": 5},
            "max_order_notional": 500,
            "dry_run": True,
        },
    )
    assert cap_resp.status_code == 403

    # 4. Live/sandbox execution dispatches SELL-first basket via basket_order_service
    captured_basket: dict[str, Any] = {}

    def _fake_basket_exec(basket_data, auth_token, broker, original_data):
        captured_basket["basket_data"] = basket_data
        captured_basket["broker"] = broker
        return (
            True,
            {"status": "success", "results": [{"orderid": "ord-1"}, {"orderid": "ord-2"}]},
            200,
        )

    monkeypatch.setattr(
        basket_order_service,
        "process_basket_order_with_auth",
        _fake_basket_exec,
    )

    exec_resp = client.post(
        "/internal/v1/qlib/rebalance-signals",
        headers=headers,
        json={
            "signals": sample_signals,
            "current_positions": {"RELIANCE": 10, "TCS": 5},
            "dry_run": False,
            "strategy": "QlibAlphaDaily",
        },
    )
    assert exec_resp.status_code == 200, exec_resp.get_data(as_text=True)
    exec_data = exec_resp.get_json()
    assert exec_data["execution_result"]["success"] is True
    assert exec_data["worm_audit"]["seq_no"] >= 1
    assert captured_basket["basket_data"]["preserve_order"] is True
    assert captured_basket["basket_data"]["order_priority"] == "sell_first"
    dispatched_actions = [leg["action"] for leg in captured_basket["basket_data"]["orders"]]
    assert dispatched_actions[0] == "SELL"
    assert all(a == "BUY" for a in dispatched_actions[1:])
    assert worm_events[-1][0] == "qlib_rebalance_signals_received"
    assert worm_events[-1][1]["executed"] is True
