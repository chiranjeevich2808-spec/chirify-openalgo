"""Phase 2 Tests: Complete Alpaca broker plugin, WebSocket adapter factory resolution,
/internal/v1/broker/configure, and SQLite-backed /internal/v1/sandbox/verified-fills.
"""

from __future__ import annotations

import os
from pathlib import Path

import httpx
import pytest
from flask import Flask
from sqlalchemy import create_engine
from sqlalchemy.orm import scoped_session, sessionmaker

from blueprints import internal_ops as internal_ops_mod
from broker.alpaca.api.data import BrokerData
from broker.alpaca.database.master_contract_db import (
    get_symbol_info,
    master_contract_download,
    search_symbols,
)
from broker.alpaca.mapping.order_data import (
    calculate_order_statistics,
    calculate_portfolio_statistics,
    map_order_data,
    map_position_data,
    map_trade_data,
    transform_holdings_data,
)
from broker.alpaca.streaming.alpaca_adapter import AlpacaAdapter, AlpacaWebSocketAdapter
from websocket_proxy import broker_factory


def test_alpaca_broker_data_quotes_depth_and_history():
    seen_urls: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        assert request.headers.get("APCA-API-KEY-ID") == "PKTEST123"
        assert request.headers.get("APCA-API-SECRET-KEY") == "SEC456"

        if request.url.path == "/v2/stocks/AAPL/snapshot":
            return httpx.Response(
                200,
                json={
                    "latestTrade": {"p": 212.5},
                    "latestQuote": {"bp": 212.4, "ap": 212.6},
                    "dailyBar": {"o": 210.0, "h": 213.0, "l": 209.5, "c": 212.5, "v": 1543200},
                    "prevDailyBar": {"c": 209.0},
                },
            )
        if request.url.path == "/v1beta3/crypto/us/snapshots":
            return httpx.Response(
                200,
                json={
                    "snapshots": {
                        "BTC/USD": {
                            "latestTrade": {"p": 94250.0},
                            "latestQuote": {"bp": 94240.0, "ap": 94260.0},
                            "dailyBar": {"o": 93000.0, "h": 95000.0, "l": 92500.0, "c": 94250.0, "v": 420},
                            "prevDailyBar": {"c": 92800.0},
                        }
                    }
                },
            )
        if request.url.path == "/v2/stocks/AAPL/bars":
            return httpx.Response(
                200,
                json={
                    "bars": [
                        {"t": "2026-01-05T00:00:00Z", "o": 210.0, "h": 214.0, "l": 209.0, "c": 213.5, "v": 1000},
                        {"t": "2026-01-06T00:00:00Z", "o": 213.5, "h": 216.0, "l": 212.0, "c": 215.2, "v": 1200},
                    ]
                },
            )
        return httpx.Response(404, json={"error": "not found"})

    client = httpx.Client(transport=httpx.MockTransport(_handler))
    bd = BrokerData("PKTEST123", api_secret="SEC456", client=client)

    eq = bd.get_quotes("AAPL", "US_EQUITY")
    assert eq["ltp"] == 212.5
    assert eq["bid"] == 212.4
    assert eq["ask"] == 212.6

    multi = bd.get_multiquotes(
        [{"symbol": "AAPL", "exchange": "US_EQUITY"}, {"symbol": "BTC/USD", "exchange": "CRYPTO"}]
    )
    assert len(multi) == 2
    assert multi[1]["data"]["ltp"] == 94250.0

    depth = bd.get_depth("AAPL", "US_EQUITY")
    assert depth["ltp"] == 212.5
    assert depth["bids"][0]["price"] == 212.4
    assert depth["asks"][0]["price"] == 212.6

    hist = bd.get_history("AAPL", "US_EQUITY", "D", "2026-01-05", "2026-01-06")
    assert list(hist.columns) == ["timestamp", "open", "high", "low", "close", "volume", "oi"]
    assert len(hist) == 2
    assert float(hist.iloc[-1]["close"]) == 215.2


def test_alpaca_mapping_and_master_contracts_and_ws_factory():
    orders = map_order_data(
        [
            {
                "id": "ord-1",
                "symbol": "AAPL",
                "asset_class": "us_equity",
                "side": "buy",
                "qty": "5",
                "filled_qty": "5",
                "limit_price": "210.5",
                "filled_avg_price": "210.25",
                "type": "limit",
                "status": "filled",
                "submitted_at": "2026-01-05T14:30:00Z",
            },
            {
                "id": "ord-2",
                "symbol": "MSFT",
                "asset_class": "us_equity",
                "side": "sell",
                "qty": "2",
                "filled_qty": "0",
                "type": "market",
                "status": "new",
            },
        ]
    )
    assert orders[0]["order_status"] == "complete"
    assert orders[1]["order_status"] == "open"
    stats = calculate_order_statistics(orders)
    assert stats == {
        "total_buy_orders": 1,
        "total_sell_orders": 1,
        "total_completed_orders": 1,
        "total_open_orders": 1,
        "total_rejected_orders": 0,
    }

    trades = map_trade_data([{"id": "tr-1", "symbol": "AAPL", "side": "buy", "qty": "5", "price": "210.25"}])
    assert trades[0]["trade_value"] == 1051.25

    positions = map_position_data(
        [{"symbol": "TSLA", "asset_class": "us_equity", "qty": "3", "side": "short", "avg_entry_price": "250", "current_price": "240", "unrealized_pl": "30"}]
    )
    assert positions[0]["quantity"] == -3
    holdings = transform_holdings_data(
        [{"symbol": "AAPL", "qty": "4", "avg_entry_price": "200", "current_price": "215", "unrealized_pl": "60"}]
    )
    port_stats = calculate_portfolio_statistics(holdings)
    assert port_stats["totalholdingvalue"] == 860.0
    assert port_stats["totalprofitandloss"] == 60.0

    def _assets_handler(request: httpx.Request) -> httpx.Response:
        ac = request.url.params.get("asset_class")
        if ac == "us_equity":
            return httpx.Response(200, json=[{"symbol": "NVDA", "name": "NVIDIA Corp", "class": "us_equity", "tradable": True}])
        if ac == "crypto":
            return httpx.Response(200, json=[{"symbol": "BTC/USD", "name": "Bitcoin", "class": "crypto", "tradable": True}])
        return httpx.Response(200, json=[])

    dl = master_contract_download(
        api_key="PKTEST1",
        api_secret="SECTEST1",
        client=httpx.Client(transport=httpx.MockTransport(_assets_handler)),
    )
    assert dl["source"] == "alpaca_v2_assets_api"
    assert dl["count"] == 2
    assert len(search_symbols("NVDA", "US_EQUITY")) == 1
    assert get_symbol_info("BTC/USD", "CRYPTO")["token"] == "ALPACA_BTCUSD"

    broker_factory.BROKER_ADAPTERS.pop("alpaca", None)
    cls = broker_factory._get_adapter_class("alpaca")
    assert cls is AlpacaWebSocketAdapter
    assert AlpacaAdapter is AlpacaWebSocketAdapter


def test_internal_broker_configure_and_verified_sandbox_fills(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from database import sandbox_db

    sandbox_db_path = tmp_path / "sandbox_test.db"
    test_engine = create_engine(
        f"sqlite:///{sandbox_db_path}", connect_args={"check_same_thread": False}
    )
    test_session_factory = scoped_session(
        sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    )
    sandbox_db.Base.metadata.create_all(bind=test_engine)
    monkeypatch.setattr(sandbox_db, "engine", test_engine)
    monkeypatch.setattr(sandbox_db, "db_session", test_session_factory)
    monkeypatch.setattr(
        internal_ops_mod,
        "_emit_internal_worm_safe",
        lambda *_a, **_kw: type("W", (), {"seq_no": 1, "record_hash": "hash1"})(),
    )
    monkeypatch.setenv("CHIRIFY_INTERNAL_OPS_TOKEN", "ops-tok-phase2")

    # Save and restore BROKER env vars touched by configure_broker_endpoint
    orig_broker = os.environ.get("BROKER")
    orig_key = os.environ.get("BROKER_API_KEY")
    monkeypatch.setattr("database.auth_db.init_db", lambda: None)
    monkeypatch.setattr("database.auth_db.upsert_auth", lambda *_a, **_kw: None)

    try:
        app = Flask(__name__)
        app.register_blueprint(internal_ops_mod.internal_ops_bp)
        client = app.test_client()

        cfg_resp = client.post(
            "/internal/v1/broker/configure",
            headers={"X-Chirify-Internal-Token": "ops-tok-phase2"},
            json={
                "broker": "alpaca",
                "api_key": "PKPHASE2",
                "api_secret": "SECPHASE2",
                "username": "alice_quant",
            },
        )
        assert cfg_resp.status_code == 200
        cfg_data = cfg_resp.get_json()
        assert cfg_data["configured"] is True
        assert cfg_data["broker"] == "alpaca"
        assert os.environ.get("BROKER") == "alpaca"

        # Empty sandbox table -> 0 verified fills, qualified=False
        empty_resp = client.get(
            "/internal/v1/sandbox/verified-fills",
            headers={"X-Chirify-Internal-Token": "ops-tok-phase2"},
        )
        assert empty_resp.status_code == 200
        assert empty_resp.get_json()["verified_fills"] == 0
        assert empty_resp.get_json()["qualified"] is False

        # Insert 5 completed sandbox orders + 1 open order (open must not count)
        sess = test_session_factory()
        for i in range(5):
            sess.add(
                sandbox_db.SandboxOrders(
                    orderid=f"sb-fill-{i}",
                    user_id="alice_quant",
                    symbol="AAPL",
                    exchange="US_EQUITY",
                    action="BUY",
                    quantity=1,
                    price_type="MARKET",
                    product="CNC",
                    order_status="complete",
                    average_price=210.0 + i,
                    filled_quantity=1,
                    pending_quantity=0,
                )
            )
        sess.add(
            sandbox_db.SandboxOrders(
                orderid="sb-open-1",
                user_id="alice_quant",
                symbol="AAPL",
                exchange="US_EQUITY",
                action="BUY",
                quantity=1,
                price_type="LIMIT",
                product="CNC",
                order_status="open",
                average_price=None,
                filled_quantity=0,
                pending_quantity=1,
            )
        )
        sess.commit()
        test_session_factory.remove()

        full_resp = client.get(
            "/internal/v1/sandbox/verified-fills",
            headers={"X-Chirify-Internal-Token": "ops-tok-phase2"},
        )
        assert full_resp.status_code == 200
        full_data = full_resp.get_json()
        assert full_data["verified_fills"] == 5
        assert full_data["qualified"] is True
        assert len(full_data["fills"]) == 5
    finally:
        if orig_broker is None:
            os.environ.pop("BROKER", None)
        else:
            os.environ["BROKER"] = orig_broker
        if orig_key is None:
            os.environ.pop("BROKER_API_KEY", None)
        else:
            os.environ["BROKER_API_KEY"] = orig_key
