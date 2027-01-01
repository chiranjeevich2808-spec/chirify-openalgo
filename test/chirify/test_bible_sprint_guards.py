"""Bible Sprint Honest-Code & Fail-Closed Guard Regression Tests for chirify-openalgo."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import pytest
from flask import Flask

from blueprints import chirify_status as chirify_status_mod
from blueprints import internal_ops as internal_ops_mod
from broker.ccxt.api import auth_api as ccxt_auth_api
from broker.ccxt.api import funds as ccxt_funds
from broker.ccxt.api import order_api as ccxt_order_api
from broker.ibkr.api import funds as ibkr_funds
from broker.ibkr.api import order_api as ibkr_order_api
from database import historify_db, settings_db
from services import chirify_sandbox_bootstrap as sandbox_boot
from subscribers.worm_audit_subscriber import WormAuditRecord


def test_ibkr_fails_closed_without_account_and_never_uses_du000000(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("IBKR_ACCOUNT_ID", raising=False)
    calls: list[str] = []

    class _EmptyAcctClient:
        def request(self, method: str, path: str, *, params: Any = None, json_body: Any = None):
            calls.append(f"{method}:{path}")
            if path in {"/iserver/accounts", "/portfolio/accounts"}:
                return 200, {"accounts": []}
            return 404, {}

    client = _EmptyAcctClient()
    with pytest.raises(ValueError, match="Unable to resolve IBKR account ID"):
        ibkr_order_api.resolve_ibkr_account_id("ib-tok", web_client=client)

    resp, body, oid = ibkr_order_api.place_order_api(
        {"symbol": "AAPL", "exchange": "US_EQUITY", "action": "BUY", "quantity": 1},
        "ib-tok",
        web_client=client,
    )
    assert resp.status_code == 400 and oid is None and body["status"] == "error"
    assert not any("DU000000" in c for c in calls)

    margin = ibkr_funds.get_margin_data("ib-tok", web_client=client)
    assert margin["availablecash"] == "0.00"
    assert not any("DU000000" in c for c in calls)


def test_ccxt_lazily_instantiates_exchange_from_auth_when_instance_omitted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created_orders: list[dict[str, Any]] = []

    class _LazyFakeExchange:
        markets = {
            "BTC/USDT:USDT": {
                "symbol": "BTC/USDT:USDT",
                "type": "swap",
                "precision": {"amount": 0.001, "price": 0.1},
                "limits": {"amount": {"min": 0.001}},
            }
        }

        def load_markets(self):
            return self.markets

        def create_order(self, symbol, order_type, side, amount, price, params):
            created_orders.append({"symbol": symbol, "side": side, "amount": amount})
            return {"id": "ccxt-lazy-99"}

        def fetch_balance(self):
            return {
                "free": {"USDT": 1250.5},
                "used": {"USDT": 200.0},
                "total": {"USDT": 1450.5},
            }

    seen_tokens: list[str] = []

    def _fake_factory(auth_token: str | None = None, **_kwargs: Any):
        seen_tokens.append(str(auth_token))
        return _LazyFakeExchange()

    monkeypatch.setattr(ccxt_auth_api, "create_ccxt_exchange_instance", _fake_factory)

    resp, body, oid = ccxt_order_api.place_order_api(
        {"symbol": "BTC/USDT:USDT", "exchange": "CRYPTO_SWAP", "action": "BUY", "quantity": 0.25},
        "binance:secret-api-key",
    )
    assert resp.status_code == 200 and oid == "ccxt-lazy-99" and body["status"] == "success"
    assert created_orders[0]["amount"] == 0.25

    margin = ccxt_funds.get_margin_data("binance:secret-api-key")
    assert margin["availablecash"] == "1250.50"
    assert seen_tokens == ["binance:secret-api-key", "binance:secret-api-key"]


def test_managed_pod_never_silently_generates_synthetic_historify_bars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.delenv("CHIRIFY_SANDBOX_SEED_MODE", raising=False)
    monkeypatch.delenv("CHIRIFY_ALLOW_SYNTHETIC_SEED", raising=False)

    assert sandbox_boot._resolve_seed_mode(None, {"CHIRIFY_MANAGED_POD": "true"}) == "online"
    assert sandbox_boot._resolve_seed_mode(None, {"CHIRIFY_ENV": "production"}) == "online"

    db_file = tmp_path / "historify_prod_guard.duckdb"
    monkeypatch.setattr(historify_db, "HISTORIFY_DB_PATH", str(db_file))
    historify_db.close_duckdb_anchor()

    # Simulate upstream Yahoo offline inside a managed production pod
    monkeypatch.setattr(sandbox_boot, "fetch_yahoo_ohlcv", lambda *_a, **_kw: None)
    summary = sandbox_boot.seed_historify_market_data(
        env={"CHIRIFY_MANAGED_POD": "true", "CHIRIFY_ENV": "production"},
        daily_bars=30,
        intraday_bars=15,
    )
    assert summary["seed_mode"] == "online"
    assert summary["synthetic_series"] == 0
    assert summary["daily_seeded"] == 0
    assert summary["intraday_seeded"] == 0
    assert summary["skipped_unavailable"] > 0
    historify_db.close_duckdb_anchor(str(db_file))


def test_rebalance_weight_sizing_fails_closed_without_sandbox_funds_or_price(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CHIRIFY_INTERNAL_OPS_TOKEN", "test-ops-bible")
    monkeypatch.setenv("LOG_DIR", str(tmp_path))
    monkeypatch.delenv("CHIRIFY_EMERGENCY_KILL_SWITCH", raising=False)
    monkeypatch.setattr(settings_db, "get_analyze_mode", lambda: True)
    monkeypatch.setattr(
        internal_ops_mod,
        "_emit_internal_worm_safe",
        lambda et, payload: WormAuditRecord(
            seq_no=1,
            timestamp_utc="2027-01-01T00:00:00Z",
            event_type=et,
            payload=payload,
            prev_hash="0" * 64,
            record_hash=hashlib.sha256(et.encode("utf-8")).hexdigest(),
        ),
    )

    from services import sandbox_service

    # 1. Unavailable sandbox funds when capital_allocation omitted and weight sizing requested -> 503
    monkeypatch.setattr(sandbox_service, "get_user_funds", lambda _u: None)
    app = Flask(__name__)
    app.register_blueprint(internal_ops_mod.internal_ops_bp)
    client = app.test_client()
    headers = {"X-Chirify-Internal-Token": "test-ops-bible"}

    r_unavail = client.post(
        "/internal/v1/qlib/rebalance-signals",
        headers=headers,
        json={"signals": [{"symbol": "RELIANCE.NS", "weight": 0.5, "price": 1400.0}]},
    )
    assert r_unavail.status_code == 503
    assert r_unavail.get_json()["code"] == "sandbox_funds_unavailable"

    # 2. Zero cash in sandbox funds -> 422 (never silently falls back to 1_000_000.0)
    monkeypatch.setattr(sandbox_service, "get_user_funds", lambda _u: {"availablecash": 0.0})
    r_zero = client.post(
        "/internal/v1/qlib/rebalance-signals",
        headers=headers,
        json={"signals": [{"symbol": "RELIANCE.NS", "weight": 0.5, "price": 1400.0}]},
    )
    assert r_zero.status_code == 422
    assert r_zero.get_json()["code"] == "insufficient_sandbox_funds"

    # 3. Missing reference price on weight-based rebalance -> 422 (never divides by fake 1000.0)
    monkeypatch.setattr(sandbox_service, "get_user_funds", lambda _u: {"availablecash": 500000.0})
    monkeypatch.setattr(internal_ops_mod, "_lookup_reference_ltp", lambda *_a, **_kw: 0.0)
    r_nopx = client.post(
        "/internal/v1/qlib/rebalance-signals",
        headers=headers,
        json={"signals": [{"symbol": "UNKNOWN_TICKER", "weight": 0.5}], "current_positions": {}},
    )
    assert r_nopx.status_code == 422
    assert r_nopx.get_json()["code"] == "missing_reference_price"


def test_metrics_rejects_public_non_private_ips_in_managed_pod(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CHIRIFY_MANAGED_POD", "true")
    app = Flask(__name__)
    app.register_blueprint(chirify_status_mod.chirify_probes_bp)
    client = app.test_client()

    pub_resp = client.get("/metrics", environ_base={"REMOTE_ADDR": "203.0.113.55"})
    assert pub_resp.status_code == 403
    assert pub_resp.get_json()["code"] == "forbidden_ip"

    priv_resp = client.get("/metrics", environ_base={"REMOTE_ADDR": "10.24.0.8"})
    assert priv_resp.status_code == 200
