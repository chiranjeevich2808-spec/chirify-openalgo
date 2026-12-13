"""Phase 1C Tests: DORA Emergency Kill-Switch across all order services, Agent/MCP safety gates,
OpenRouter sync normalization + credit exhaustion, and honest IB Gateway readiness gauge.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

import pytest
from flask import Flask

import restx_api  # noqa: F401
from blueprints import agent as agent_bp_mod
from blueprints import chirify_status as chirify_status_mod
from blueprints import internal_ops as internal_ops_mod
from blueprints import mcp_http as mcp_http_mod
from services import (
    basket_order_service,
    modify_order_service,
    options_multiorder_service,
    place_gtt_order_service,
    place_options_order_service,
    place_smart_order_service,
    split_order_service,
)
from services.agent import builder as agent_builder
from services.agent import providers as agent_providers
from services.agent.safety.risk import RiskCode, RiskGuard, RiskLimits


def _no_bus_publish(monkeypatch: pytest.MonkeyPatch, mod: object) -> None:
    if hasattr(mod, "bus"):
        monkeypatch.setattr(mod.bus, "publish", lambda *_a, **_kw: None)


def test_all_seven_order_services_block_live_orders_on_emergency_kill_switch(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setenv("CHIRIFY_EMERGENCY_KILL_SWITCH", "true")

    for mod in (
        place_smart_order_service,
        basket_order_service,
        split_order_service,
        place_options_order_service,
        options_multiorder_service,
        modify_order_service,
        place_gtt_order_service,
    ):
        monkeypatch.setattr(mod, "get_analyze_mode", lambda: False)
        _no_bus_publish(monkeypatch, mod)

    # 1. place_smart_order_with_auth
    monkeypatch.setattr(place_smart_order_service, "validate_smart_order", lambda _d: (True, None))
    ok, resp, code = place_smart_order_service.place_smart_order_with_auth(
        {"symbol": "RELIANCE", "exchange": "NSE", "action": "BUY", "quantity": "1", "position_size": "1"},
        "tok",
        "zerodha",
        {"apikey": "k1", "symbol": "RELIANCE", "exchange": "NSE", "action": "BUY", "quantity": "1"},
    )
    assert (ok, code, resp.get("code")) == (False, 403, "emergency_kill_switch_engaged")

    # 2. process_basket_order_with_auth
    ok, resp, code = basket_order_service.process_basket_order_with_auth(
        {"apikey": "k1", "strategy": "s", "orders": []},
        "tok",
        "zerodha",
        {"apikey": "k1", "strategy": "s", "orders": []},
    )
    assert (ok, code, resp.get("code")) == (False, 403, "emergency_kill_switch_engaged")

    # 3. split_order_with_auth
    ok, resp, code = split_order_service.split_order_with_auth(
        {"apikey": "k1", "symbol": "RELIANCE", "exchange": "NSE", "action": "BUY", "quantity": "10", "splitsize": "5"},
        "tok",
        "zerodha",
        {"apikey": "k1", "quantity": "10", "splitsize": "5"},
    )
    assert (ok, code, resp.get("code")) == (False, 403, "emergency_kill_switch_engaged")

    # 4. place_options_order
    ok, resp, code = place_options_order_service.place_options_order(
        {"underlying": "NIFTY", "exchange": "NFO", "offset": "ATM", "option_type": "CE"},
        api_key="k1",
        auth_token="tok",
        broker="zerodha",
    )
    assert (ok, code, resp.get("code")) == (False, 403, "emergency_kill_switch_engaged")

    # 5. process_multiorder_with_auth
    ok, resp, code = options_multiorder_service.process_multiorder_with_auth(
        {"underlying": "NIFTY", "exchange": "NFO", "legs": []},
        "tok",
        "zerodha",
        "k1",
        {"apikey": "k1"},
    )
    assert (ok, code, resp.get("code")) == (False, 403, "emergency_kill_switch_engaged")

    # 6. modify_order_with_auth
    ok, resp, code = modify_order_service.modify_order_with_auth(
        {"symbol": "RELIANCE", "orderid": "ord-1"},
        "tok",
        "zerodha",
        {"apikey": "k1", "symbol": "RELIANCE", "orderid": "ord-1"},
    )
    assert (ok, code, resp.get("code")) == (False, 403, "emergency_kill_switch_engaged")

    # 7. place_gtt_order_with_auth
    ok, resp, code = place_gtt_order_service.place_gtt_order_with_auth(
        {"symbol": "RELIANCE", "exchange": "NSE", "trigger_type": "single"},
        "tok",
        "zerodha",
        {"apikey": "k1", "symbol": "RELIANCE", "exchange": "NSE"},
    )
    assert (ok, code, resp.get("code")) == (False, 403, "emergency_kill_switch_engaged")


def test_agent_risk_guard_and_surface_exclusion_enforce_kill_switch_and_gate1(
    monkeypatch: pytest.MonkeyPatch,
):
    from dataclasses import replace

    from services.agent.settings import default_risk_limits

    monkeypatch.setenv("CHIRIFY_EMERGENCY_KILL_SWITCH", "true")
    guard = RiskGuard(
        limits=replace(default_risk_limits(), trading_enabled=True, require_analyzer_mode=False)
    )
    verdict = guard.check_order(
        symbol="RELIANCE",
        exchange="NSE",
        action="BUY",
        quantity=1,
        product="CNC",
        analyzer_mode=False,
    )
    assert verdict.allowed is False
    assert verdict.code == RiskCode.KILL_SWITCH
    assert verdict.details.get("source") == "chirify_emergency_env"

    assert agent_bp_mod._trading_capability({"trading_enabled": True}, "chat") is False
    monkeypatch.delenv("CHIRIFY_EMERGENCY_KILL_SWITCH", raising=False)
    assert agent_bp_mod._trading_capability({"trading_enabled": True}, "trading_chart") is False
    assert agent_bp_mod._trading_capability({"trading_enabled": True}, "chat") is True


def test_mcp_http_enforces_kill_switch_remote_transport_and_prompt_blind_guard(
    monkeypatch: pytest.MonkeyPatch,
):
    app = Flask(__name__)
    called = False

    def _dummy_place_order(**_kw):
        nonlocal called
        called = True
        return json.dumps({"status": "success"})

    monkeypatch.setattr(mcp_http_mod, "_within_scope_quota", lambda **_kw: True)
    monkeypatch.setattr(mcp_http_mod, "_notify_pre_write", lambda **_kw: None)
    monkeypatch.setattr(mcp_http_mod, "_audit_log", lambda _row: None)

    monkeypatch.setenv("CHIRIFY_EMERGENCY_KILL_SWITCH", "true")
    with app.test_request_context("/mcp", method="POST"):
        resp = mcp_http_mod._run_tool_call(
            rpc_id="1",
            fn=_dummy_place_order,
            tool_name="place_order",
            arguments={"symbol": "RELIANCE", "exchange": "NSE", "action": "BUY", "quantity": 1},
            needed="write:orders",
            client_id="c1",
            jti="j1",
            granted_scopes=["write:orders"],
        )
        assert resp.get_json()["error"]["message"] == "emergency_kill_switch_engaged"
    assert not called

    monkeypatch.delenv("CHIRIFY_EMERGENCY_KILL_SWITCH", raising=False)
    monkeypatch.setenv("CHIRIFY_MANAGED_POD", "true")

    # Reject non-HTTPS when managed pod
    with app.test_request_context("/mcp", method="POST", base_url="http://pod.test"):
        resp = mcp_http_mod._run_tool_call(
            rpc_id="2",
            fn=_dummy_place_order,
            tool_name="place_order",
            arguments={"symbol": "RELIANCE", "exchange": "NSE", "action": "BUY", "quantity": 1},
            needed="write:orders",
            client_id="c1",
            jti="j1",
            granted_scopes=["write:orders"],
        )
        assert resp.get_json()["error"]["message"] == "mcp_https_required"

    # Reject missing TOTP
    with app.test_request_context(
        "/mcp", method="POST", base_url="https://pod.test", headers={"X-Forwarded-Proto": "https"}
    ):
        resp = mcp_http_mod._run_tool_call(
            rpc_id="3",
            fn=_dummy_place_order,
            tool_name="place_order",
            arguments={"symbol": "RELIANCE", "exchange": "NSE", "action": "BUY", "quantity": 1},
            needed="write:orders",
            client_id="c1",
            jti="j1",
            granted_scopes=["write:orders"],
        )
        assert resp.get_json()["error"]["message"] == "mcp_totp_required"

    # Reject Gate 3 prompt-injected symbol
    with app.test_request_context(
        "/mcp",
        method="POST",
        base_url="https://pod.test",
        headers={"X-Forwarded-Proto": "https", "X-Chirify-TOTP-Verified": "true"},
    ):
        resp = mcp_http_mod._run_tool_call(
            rpc_id="4",
            fn=_dummy_place_order,
            tool_name="place_order",
            arguments={
                "symbol": "RELIANCE; DROP TABLE",
                "exchange": "NSE",
                "action": "BUY",
                "quantity": 1,
            },
            needed="write:orders",
            client_id="c1",
            jti="j1",
            granted_scopes=["write:orders"],
        )
        assert resp.get_json()["error"]["message"] == "invalid_symbol"
    assert not called


def test_openrouter_sync_normalizes_inference_endpoint_and_blocks_exhausted_credits(
    monkeypatch: pytest.MonkeyPatch,
):
    captured: dict[str, object] = {}

    def _fake_seed(**kwargs):
        captured.update(kwargs)
        return {"embedded": True, "base_url": kwargs["base_url"], "residency": kwargs["residency"]}

    monkeypatch.setattr("services.chirify_openrouter.seed_embedded_openrouter_provider", _fake_seed)
    monkeypatch.setattr(internal_ops_mod, "_emit_internal_worm_safe", lambda *a, **kw: type("W", (), {"seq_no": 1, "record_hash": "h"})())
    monkeypatch.setenv("CHIRIFY_INTERNAL_OPS_TOKEN", "ops-secret")

    app = Flask(__name__)
    app.register_blueprint(internal_ops_mod.internal_ops_bp)
    client = app.test_client()
    r = client.post(
        "/internal/v1/openrouter/sync",
        headers={"X-Chirify-Internal-Token": "ops-secret"},
        json={"api_key": "sk-or-v1-test", "residency": "EU", "inference_endpoint": "eu.openrouter.ai"},
    )
    assert r.status_code == 200
    assert captured["base_url"] == "https://eu.openrouter.ai/api/v1"

    kw = agent_providers.litellm_kwargs(
        {
            "provider_kind": "openai_compatible",
            "model_name": "anthropic/claude-sonnet-4",
            "base_url": "https://eu.openrouter.ai/api/v1",
        },
        api_key="sk-or-v1-test",
    )
    assert kw["extra_headers"] == {"HTTP-Referer": "https://chirify.io", "X-Title": "Chirify"}

    @dataclass
    class _FakeResolved:
        id: int = 1
        provider_kind: str = "openai_compatible"
        model_name: str = "anthropic/claude-sonnet-4"
        display_name: str = "Claude Sonnet"
        litellm_id: str = "openai/anthropic/claude-sonnet-4"
        base_url: str = "https://openrouter.ai/api/v1"
        has_key: bool = True
        supports_reasoning: bool = False
        default_reasoning_effort: str = "off"

    monkeypatch.setattr(agent_builder, "_register_chatgpt_models", lambda: None)
    monkeypatch.setattr(agent_builder, "_require_agno", lambda: (object, object, object))
    monkeypatch.setattr(agent_builder.agent_db, "get_api_key_for_model", lambda *_a: "sk-or-v1-test")
    monkeypatch.setattr(
        "services.chirify_openrouter.get_embedded_openrouter_status",
        lambda: {"remaining_usd": 0.0, "disabled": False},
    )
    with pytest.raises(agent_builder.InvalidModelConfig, match="exhausted"):
        agent_builder.build_model(_FakeResolved())


def test_ib_gateway_readiness_metric_defaults_to_zero(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("CHIRIFY_IB_GATEWAY_READY", raising=False)
    app = Flask(__name__)
    with app.app_context():
        assert chirify_status_mod._resolve_ib_gateway_readiness_gauge() == 0
