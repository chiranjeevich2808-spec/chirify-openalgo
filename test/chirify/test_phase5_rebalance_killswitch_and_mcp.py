"""Phase 5 OpenAlgo Tests: Persisted DORA kill-switch, fail-closed live Qlib rebalance,
12-leg portfolio Gate 3 pacing, sequential SELL-before-BUY basket execution, and hardened MCP HTTP gates.
"""

from __future__ import annotations

import hashlib
import time
from pathlib import Path
from typing import Any

import pytest
from flask import Flask

from blueprints import internal_ops as internal_ops_mod
from blueprints import mcp_http as mcp_http_mod
from services import basket_order_service, chirify_live_gate
from subscribers.worm_audit_subscriber import WormAuditRecord


def _setup_ops_app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("CHIRIFY_INTERNAL_OPS_TOKEN", "test-ops-token-phase5")
    monkeypatch.setenv("LOG_DIR", str(tmp_path))
    monkeypatch.delenv("CHIRIFY_EMERGENCY_KILL_SWITCH", raising=False)
    chirify_live_gate.persist_emergency_kill_switch(False)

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
    return app.test_client(), {"X-Chirify-Internal-Token": "test-ops-token-phase5"}, worm_events


def test_persisted_kill_switch_survives_env_reset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    client, headers, _ = _setup_ops_app(tmp_path, monkeypatch)

    resp_on = client.post(
        "/internal/v1/compliance/kill-switch",
        headers=headers,
        json={"engaged": True, "reason": "phase5_test"},
    )
    assert resp_on.status_code == 200
    assert chirify_live_gate.is_emergency_kill_switch_engaged() is True

    # Simulate container/worker restart clearing in-memory env var: persisted state MUST still halt trading
    monkeypatch.delenv("CHIRIFY_EMERGENCY_KILL_SWITCH", raising=False)
    assert chirify_live_gate.is_emergency_kill_switch_engaged() is True

    # Disengaging explicitly removes persisted state
    resp_off = client.post(
        "/internal/v1/compliance/kill-switch",
        headers=headers,
        json={"engaged": False, "reason": "cleared"},
    )
    assert resp_off.status_code == 200
    monkeypatch.delenv("CHIRIFY_EMERGENCY_KILL_SWITCH", raising=False)
    assert chirify_live_gate.is_emergency_kill_switch_engaged() is False


def test_qlib_rebalance_live_mode_fails_closed_without_session_funds_or_positions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    client, headers, _ = _setup_ops_app(tmp_path, monkeypatch)

    from database import auth_db, settings_db
    from services import funds_service, holdings_service, positionbook_service

    monkeypatch.setattr(settings_db, "get_analyze_mode", lambda: False)
    monkeypatch.setattr(internal_ops_mod, "_resolve_pod_username", lambda: "alice_quant")
    monkeypatch.setattr(internal_ops_mod, "_resolve_pod_api_key", lambda _u=None: "pk-test-1")
    monkeypatch.setattr(internal_ops_mod, "_resolve_active_broker", lambda _u=None: "zerodha")
    monkeypatch.setattr(auth_db, "get_auth_token", lambda _u: "")

    signals = [{"symbol": "RELIANCE.NS", "target_qty": 10, "price": 1400.0}]

    # 1. Missing broker auth_token -> HTTP 401
    r_no_auth = client.post("/internal/v1/qlib/rebalance-signals", headers=headers, json={"signals": signals})
    assert r_no_auth.status_code == 401
    assert r_no_auth.get_json()["code"] == "missing_broker_session"

    # 2. Failed live funds fetch when capital_allocation omitted -> HTTP 503 (never defaults to 1,000,000)
    monkeypatch.setattr(auth_db, "get_auth_token", lambda _u: "live-tok-123")
    monkeypatch.setattr(funds_service, "get_funds_with_auth", lambda *_a: (False, {"error": "down"}, 503))
    r_no_funds = client.post("/internal/v1/qlib/rebalance-signals", headers=headers, json={"signals": signals})
    assert r_no_funds.status_code == 503
    assert r_no_funds.get_json()["code"] == "live_funds_unavailable"

    # 3. Failed live positionbook/holdings -> HTTP 503 (never defaults to {} and double-buys!)
    monkeypatch.setattr(
        funds_service,
        "get_funds_with_auth",
        lambda *_a: (True, {"data": {"availablecash": "75000.0"}}, 200),
    )
    monkeypatch.setattr(positionbook_service, "get_positionbook_with_auth", lambda *_a: (False, {}, 503))
    monkeypatch.setattr(holdings_service, "get_holdings_with_auth", lambda *_a: (True, {"data": {"holdings": []}}, 200))
    r_no_pos = client.post("/internal/v1/qlib/rebalance-signals", headers=headers, json={"signals": signals})
    assert r_no_pos.status_code == 503
    assert r_no_pos.get_json()["code"] == "live_positions_unavailable"

    # 4. Working live positions + holdings + 12-leg portfolio passes Gate 3 batch check without OPS 403
    monkeypatch.setattr(
        positionbook_service,
        "get_positionbook_with_auth",
        lambda *_a: (True, {"data": [{"symbol": "RELIANCE", "quantity": 10}, {"symbol": "INFY", "quantity": 5}]}, 200),
    )
    monkeypatch.setattr(
        holdings_service,
        "get_holdings_with_auth",
        lambda *_a: (True, {"data": {"holdings": [{"symbol": "TCS", "quantity": 4}]}}, 200),
    )
    twelve_signals = [
        {"symbol": f"SYM{i}.NS", "target_qty": 2, "price": 500.0} for i in range(10)
    ] + [
        {"symbol": "RELIANCE.NS", "target_qty": 15, "price": 1400.0},
        {"symbol": "TCS.NS", "target_qty": 1, "price": 3500.0},
    ]
    r_ok = client.post(
        "/internal/v1/qlib/rebalance-signals",
        headers=headers,
        json={"signals": twelve_signals, "dry_run": True},
    )
    assert r_ok.status_code == 200, r_ok.get_data(as_text=True)
    data = r_ok.get_json()
    assert data["sell_first_verified"] is True
    assert data["orders_count"] == 13  # 2 SELL (INFY exit, TCS trim) + 11 BUY
    actions = [leg["action"] for leg in data["orders"]]
    assert actions[:2] == ["SELL", "SELL"]
    assert all(a == "BUY" for a in actions[2:])


def test_basket_order_live_executes_sell_phase_before_buy_phase_and_fails_nonzero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("LOG_DIR", str(tmp_path))
    monkeypatch.delenv("CHIRIFY_EMERGENCY_KILL_SWITCH", raising=False)
    chirify_live_gate.persist_emergency_kill_switch(False)

    monkeypatch.setattr(basket_order_service, "get_analyze_mode", lambda: False)
    monkeypatch.setattr(basket_order_service, "import_broker_module", lambda _b: object())
    monkeypatch.setattr(basket_order_service.bus, "publish", lambda *_a, **_kw: None)
    monkeypatch.setattr(basket_order_service.time, "sleep", lambda _s: None)

    execution_log: list[str] = []
    should_fail_all = False

    def _fake_place_single(order_data, _broker_mod, _auth, _total, _idx):
        execution_log.append(f"{order_data['action']}:{order_data['symbol']}")
        time.sleep(0.005)
        if should_fail_all:
            return {"symbol": order_data["symbol"], "status": "error", "message": "margin rejected"}
        return {"symbol": order_data["symbol"], "status": "success", "orderid": f"oid-{order_data['symbol']}"}

    monkeypatch.setattr(basket_order_service, "place_single_order", _fake_place_single)

    payload = {
        "apikey": "k1",
        "strategy": "QlibRebalance",
        "preserve_order": True,
        "order_priority": "sell_first",
        "orders": [
            {"symbol": "RELIANCE", "exchange": "NSE", "action": "BUY", "quantity": "5", "pricetype": "MARKET", "product": "CNC"},
            {"symbol": "TCS", "exchange": "NSE", "action": "SELL", "quantity": "3", "pricetype": "MARKET", "product": "CNC"},
            {"symbol": "INFY", "exchange": "NSE", "action": "SELL", "quantity": "2", "pricetype": "MARKET", "product": "CNC"},
        ],
    }

    ok, resp, code = basket_order_service.process_basket_order_with_auth(payload, "tok", "zerodha", payload)
    assert ok is True and code == 200
    assert execution_log[0].startswith("SELL:") and execution_log[1].startswith("SELL:")
    assert execution_log[2] == "BUY:RELIANCE"

    should_fail_all = True
    ok2, resp2, code2 = basket_order_service.process_basket_order_with_auth(payload, "tok", "zerodha", payload)
    assert ok2 is False and code2 == 400
    assert resp2["code"] == "basket_all_legs_failed"


def test_mcp_http_rejects_untrusted_proxy_headers_and_checks_basket_legs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("LOG_DIR", str(tmp_path))
    monkeypatch.setenv("CHIRIFY_MANAGED_POD", "true")
    monkeypatch.delenv("CHIRIFY_EMERGENCY_KILL_SWITCH", raising=False)
    chirify_live_gate.persist_emergency_kill_switch(False)

    app = Flask(__name__)

    # Untrusted public peer IP spoofing X-Forwarded-Proto & X-Chirify-TOTP-Verified must be blocked
    with app.test_request_context(
        "/mcp",
        method="POST",
        base_url="http://pod.test",
        environ_base={"REMOTE_ADDR": "203.0.113.10"},
        headers={"X-Forwarded-Proto": "https", "X-Chirify-TOTP-Verified": "true"},
    ):
        resp = mcp_http_mod._run_tool_call(
            rpc_id="u1",
            fn=lambda **_kw: "ok",
            tool_name="place_order",
            arguments={"symbol": "RELIANCE", "exchange": "NSE", "action": "BUY", "quantity": 1, "ltp": 1400.0},
            needed="write:orders",
            client_id="c1",
            jti="j1",
            granted_scopes=["write:orders"],
        )
        assert resp.get_json()["error"]["message"] == "mcp_https_required"

    # Trusted local proxy + valid HTTPS checks basket legs through Gate 3
    with app.test_request_context(
        "/mcp",
        method="POST",
        base_url="https://pod.test",
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
        headers={"X-Forwarded-Proto": "https", "X-Chirify-TOTP-Verified": "true"},
    ):
        resp_basket = mcp_http_mod._run_tool_call(
            rpc_id="b1",
            fn=lambda **_kw: "ok",
            tool_name="place_basket_order",
            arguments={
                "orders": [
                    {
                        "symbol": "RELIANCE; DROP TABLE",
                        "exchange": "NSE",
                        "action": "BUY",
                        "quantity": 1,
                        "ltp": 1400.0,
                    }
                ]
            },
            needed="write:orders",
            client_id="c1",
            jti="j1",
            granted_scopes=["write:orders"],
        )
        assert resp_basket.get_json()["error"]["message"] == "invalid_symbol"


def test_basket_order_schema_accepts_priority_and_executes_sell_first_in_analyze_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from restx_api.schemas import BasketOrderSchema
    from services import sandbox_service

    monkeypatch.setenv("LOG_DIR", str(tmp_path))
    chirify_live_gate.persist_emergency_kill_switch(False)

    schema = BasketOrderSchema()
    loaded = schema.load(
        {
            "apikey": "k-basket-1",
            "strategy": "QlibRebalance",
            "preserve_order": True,
            "order_priority": "SELL_FIRST",
            "orders": [
                {
                    "symbol": "RELIANCE",
                    "exchange": "NSE",
                    "action": "BUY",
                    "quantity": "2",
                    "pricetype": "MARKET",
                    "product": "CNC",
                    "price": "0",
                    "trigger_price": "0",
                },
                {
                    "symbol": "TCS",
                    "exchange": "NSE",
                    "action": "SELL",
                    "quantity": "1",
                    "pricetype": "MARKET",
                    "product": "CNC",
                    "price": "0",
                    "trigger_price": "0",
                },
            ],
        }
    )
    assert loaded["preserve_order"] is True
    assert loaded["order_priority"] == "sell_first"

    execution_actions: list[tuple[str, str]] = []
    monkeypatch.setattr(basket_order_service, "get_analyze_mode", lambda: True)
    monkeypatch.setattr(basket_order_service, "validate_order", lambda _o: (True, None))
    monkeypatch.setattr(basket_order_service.bus, "publish", lambda *_a, **_kw: None)

    def _fake_sandbox(order_data, _api_key, _meta, prefetched_quote=None):
        execution_actions.append((order_data["action"], order_data["symbol"]))
        return True, {"status": "success", "orderid": f"sb-{order_data['symbol']}"}, 200

    monkeypatch.setattr(sandbox_service, "sandbox_place_order", _fake_sandbox)

    ok, resp, code = basket_order_service.process_basket_order_with_auth(
        loaded, "tok", "zerodha", loaded
    )
    assert ok is True and code == 200
    assert resp["mode"] == "analyze"
    assert execution_actions == [("SELL", "TCS"), ("BUY", "RELIANCE")]


def test_chirify_sandbox_order_api_normalizes_pricetype_for_live_mode(
    monkeypatch: pytest.MonkeyPatch,
):
    from broker.chirify_sandbox.api import order_api

    seen_calls: list[dict[str, object]] = []

    class _FakeOrderManager:
        def __init__(self, user_id: str) -> None:
            self.user_id = user_id

        def place_order(self, data):
            seen_calls.append({"op": "place", "user_id": self.user_id, "data": dict(data)})
            return True, {"status": "success", "orderid": "sb-live-001"}, 200

        def modify_order(self, orderid, data):
            seen_calls.append(
                {"op": "modify", "user_id": self.user_id, "orderid": orderid, "data": dict(data)}
            )
            return True, {"status": "success", "orderid": orderid}, 200

    monkeypatch.setattr(order_api, "_resolve_user_id", lambda: "chirify_admin")
    monkeypatch.setattr(order_api, "OrderManager", _FakeOrderManager)

    res, resp, order_id = order_api.place_order_api(
        {
            "symbol": "RELIANCE",
            "exchange": "NSE",
            "action": "BUY",
            "quantity": 1,
            "pricetype": "MARKET",
            "product": "CNC",
        },
        auth="sandbox_auth",
    )
    assert res.status == 200
    assert order_id == "sb-live-001"
    assert seen_calls[0]["data"]["price_type"] == "MARKET"
    assert seen_calls[0]["data"]["strategy"] == ""

    mod_resp, mod_code = order_api.modify_order(
        {"order_id": "sb-live-001", "pricetype": "LIMIT", "price": "1405"}
    )
    assert mod_code == 200
    assert mod_resp["orderid"] == "sb-live-001"
    assert seen_calls[1]["orderid"] == "sb-live-001"
    assert seen_calls[1]["data"]["price_type"] == "LIMIT"
