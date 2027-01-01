"""Global Broker Certification Tests for IBKR and CCXT OpenAlgo Runtime Parity."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

import pytest

from broker.ccxt.api import data as ccxt_data
from broker.ccxt.api import order_api as ccxt_order_api
from broker.ccxt.database import master_contract_db as ccxt_mc
from broker.ccxt.mapping import order_data as ccxt_map
from broker.ccxt.streaming.ccxt_adapter import CcxtWebSocketAdapter
from broker.ibkr.api import data as ibkr_data
from broker.ibkr.api import order_api as ibkr_order_api
from broker.ibkr.api.tws_gateway_probe import (
    TWSGatewayReadinessProbe,
    clear_last_ib_gateway_probe_result,
)
from broker.ibkr.database import master_contract_db as ibkr_mc
from broker.ibkr.mapping import order_data as ibkr_map
from broker.ibkr.streaming.ibkr_adapter import IbkrWebSocketAdapter
from websocket_proxy.base_adapter import BaseBrokerWebSocketAdapter


class _FakeIBKRWebClient:
    def __init__(self, *, fail_positions: bool = False) -> None:
        self.fail_positions = fail_positions
        self.placed: list[dict[str, Any]] = []

    def request(self, method: str, path: str, *, params: Any = None, json_body: Any = None):
        if method == "GET" and path == "/iserver/accounts":
            return 200, {"accounts": ["DU7654321"], "selectedAccount": "DU7654321"}
        if method == "GET" and path == "/iserver/secdef/search":
            return 200, [{"conid": 265598, "symbol": "AAPL", "companyName": "Apple Inc."}]
        if method == "GET" and path == "/iserver/marketdata/snapshot":
            return 200, [{"31": "215.50", "84": "215.45", "86": "215.55", "70": "217.00", "71": "213.00", "87": "1500000"}]
        if method == "GET" and path == "/iserver/marketdata/history":
            return 200, {"data": [{"t": 1735689600000, "o": 210.0, "h": 216.0, "l": 209.5, "c": 215.5, "v": 100000}]}
        if method == "GET" and "/positions/" in path:
            assert "DU7654321" in path, f"Expected resolved account DU7654321, got {path}"
            if self.fail_positions:
                return 503, {"error": "gateway unavailable"}
            return 200, [{"contractDesc": "AAPL", "position": 10.0, "avgCost": 200.0, "mktPrice": 215.5, "unrealizedPnl": 155.0}]
        if method == "POST" and path.endswith("/orders"):
            assert "DU7654321" in path, f"Expected resolved account DU7654321, got {path}"
            self.placed.append(json_body)
            return 200, [{"order_id": "ib-ord-101"}]
        if method == "GET" and path == "/iserver/account/trades":
            return 200, [{"symbol": "AAPL", "side": "B", "size": 5, "price": 215.5, "order_ref": "ib-ord-101"}]
        return 404, {}


class _FakeCCXTExchange:
    def __init__(self, *, fail_positions: bool = False) -> None:
        self.fail_positions = fail_positions
        self.markets = {
            "BTC/USDT:USDT": {
                "id": "BTCUSDT",
                "symbol": "BTC/USDT:USDT",
                "type": "swap",
                "active": True,
                "precision": {"amount": 0.001, "price": 0.1},
                "limits": {"amount": {"min": 0.001}},
                "contractSize": 1.0,
            }
        }
        self.orders: list[dict[str, Any]] = []

    def load_markets(self) -> dict[str, Any]:
        return self.markets

    def fetch_ticker(self, symbol: str) -> dict[str, Any]:
        return {"symbol": symbol, "last": 98500.0, "bid": 98495.0, "ask": 98505.0, "baseVolume": 1200.0}

    def fetch_order_book(self, symbol: str, limit: int = 5) -> dict[str, Any]:
        return {"bids": [[98495.0, 2.5]], "asks": [[98505.0, 1.8]]}

    def fetch_ohlcv(self, symbol: str, timeframe: str = "1d", since: Any = None, limit: int = 500):
        return [[1735689600000, 97000.0, 99000.0, 96500.0, 98500.0, 500.0]]

    def fetch_positions(self) -> list[dict[str, Any]]:
        if self.fail_positions:
            raise RuntimeError("exchange timeout")
        return [{"symbol": "BTC/USDT:USDT", "contracts": 0.5, "side": "long", "entryPrice": 96000.0, "markPrice": 98500.0, "unrealizedPnl": 1250.0}]

    def fetch_my_trades(self, symbol: str | None = None) -> list[dict[str, Any]]:
        return [{"id": "tr-1", "order": "ccxt-ord-1", "symbol": "BTC/USDT:USDT", "side": "buy", "amount": 0.25, "price": 98500.0}]

    def create_order(self, symbol: str, order_type: str, side: str, amount: float, price: Any, params: Any):
        self.orders.append({"symbol": symbol, "type": order_type, "side": side, "amount": amount, "price": price, "params": params})
        return {"id": "ccxt-ord-1"}


def test_ibkr_runtime_parity_contracts_data_mappers_smartorder_and_ws_adapter() -> None:
    fake = _FakeIBKRWebClient()

    # 1. Master contracts + ConID resolver
    mc = ibkr_mc.master_contract_download(auth_token="ib-tok", symbols=["AAPL"], web_client=fake)
    assert mc["status"] == "success" and mc["count"] >= 10
    assert ibkr_mc.resolve_conid("AAPL", "US_EQUITY") == 265598
    assert any(r["symbol"] == "ES" for r in ibkr_mc.search_symbols("ES", "FUTURES"))

    # 2. BrokerData quotes, multiquotes, depth & history
    bd = ibkr_data.BrokerData("ib-tok", web_client=fake)
    assert "1m" in bd.timeframe_map and bd.timeframe_map["D"] == "1d"
    q = bd.get_quotes("AAPL", "US_EQUITY")
    assert q["ltp"] == 215.5
    mq = bd.get_multiquotes([{"symbol": "AAPL", "exchange": "US_EQUITY"}])
    assert len(mq) == 1 and mq[0]["data"]["ltp"] == 215.5
    depth = bd.get_depth("AAPL", "US_EQUITY")
    assert depth["bids"][0]["price"] == 215.45
    hist = bd.get_history("AAPL", "US_EQUITY", "D", "2025-01-01", "2025-01-31")
    assert len(hist) == 1 and float(hist.iloc[0]["close"]) == 215.5

    # 3. Mappers + tradebook + smartorder delta & fail-closed on read error
    trades = ibkr_order_api.get_trade_book("ib-tok", web_client=fake)
    mapped_trades = ibkr_map.map_trade_data(trades)
    assert len(mapped_trades) == 1 and mapped_trades[0]["action"] == "BUY"
    mapped_pos = ibkr_map.map_position_data(ibkr_order_api.get_positions("ib-tok", web_client=fake))
    assert mapped_pos[0]["quantity"] == 10
    stats = ibkr_map.calculate_portfolio_statistics(mapped_pos)
    assert stats["totalholdingvalue"] == 2155.0

    resp, body, oid = ibkr_order_api.place_smartorder_api(
        {"symbol": "AAPL", "exchange": "US_EQUITY", "pricetype": "MARKET", "position_size": 15},
        "ib-tok",
        web_client=fake,
    )
    assert resp.status_code == 200 and oid == "ib-ord-101" and body["status"] == "success"
    assert fake.placed[-1]["orders"][0]["side"] == "BUY"
    assert fake.placed[-1]["orders"][0]["quantity"] == 5.0

    fail_client = _FakeIBKRWebClient(fail_positions=True)
    f_resp, f_body, f_oid = ibkr_order_api.place_smartorder_api(
        {"symbol": "AAPL", "exchange": "US_EQUITY", "pricetype": "MARKET", "position_size": 15},
        "ib-tok",
        web_client=fail_client,
    )
    assert f_resp.status_code == 400 and f_oid is None and f_body["status"] == "error"

    # 4. WebSocket adapter BaseBrokerWebSocketAdapter compliance + loopback ZMQ guard
    adapter = IbkrWebSocketAdapter()
    assert isinstance(adapter, BaseBrokerWebSocketAdapter)
    with pytest.raises(ValueError, match="loopback"):
        adapter.initialize("ibkr", "u1", {"zmq_host": "0.0.0.0"})
    assert adapter.initialize("ibkr", "u1", {"zmq_host": "127.0.0.1"})["status"] == "success"
    assert adapter.connect()["status"] == "success"
    assert adapter.subscribe("AAPL", "US_EQUITY")["status"] == "success"
    assert adapter.publish_tick({"symbol": "AAPL", "exchange": "US_EQUITY", "ltp": 215.5}) is True
    assert adapter.disconnect()["status"] == "success"


def test_ccxt_runtime_parity_contracts_data_mappers_smartorder_and_ws_adapter() -> None:
    fake = _FakeCCXTExchange()

    # 1. Master contracts + search
    mc = ccxt_mc.master_contract_download(exchange_instance=fake)
    assert mc["status"] == "success" and mc["count"] == 1
    assert ccxt_mc.search_symbols("BTC", "CRYPTO_SWAP")[0]["symbol"] == "BTC/USDT:USDT"

    # 2. BrokerData quotes, multiquotes, depth & history
    bd = ccxt_data.BrokerData("binance:key", exchange_instance=fake)
    assert bd.timeframe_map["D"] == "1d"
    assert bd.get_quotes("BTC/USDT:USDT", "CRYPTO_SWAP")["ltp"] == 98500.0
    assert bd.get_depth("BTC/USDT:USDT", "CRYPTO_SWAP")["bids"][0]["price"] == 98495.0
    hist = bd.get_history("BTC/USDT:USDT", "CRYPTO_SWAP", "D", "2025-01-01", "2025-01-31")
    assert len(hist) == 1 and float(hist.iloc[0]["close"]) == 98500.0

    # 3. Mappers + smartorder delta & fail-closed on exchange timeout
    mapped_pos = ccxt_map.map_position_data(ccxt_order_api.get_positions("binance:key", exchange_instance=fake))
    assert mapped_pos[0]["quantity"] == 0.5
    mapped_trades = ccxt_map.map_trade_data(ccxt_order_api.get_trade_book("binance:key", exchange_instance=fake))
    assert mapped_trades[0]["symbol"] == "BTC/USDT:USDT"

    resp, body, oid = ccxt_order_api.place_smartorder_api(
        {"symbol": "BTC/USDT:USDT", "exchange": "CRYPTO_SWAP", "pricetype": "MARKET", "position_size": 0.75},
        "binance:key",
        exchange_instance=fake,
        market=fake.markets["BTC/USDT:USDT"],
    )
    assert resp.status_code == 200 and oid == "ccxt-ord-1" and body["status"] == "success"
    assert fake.orders[-1]["side"] == "buy" and fake.orders[-1]["amount"] == 0.25

    fail_ex = _FakeCCXTExchange(fail_positions=True)
    f_resp, _, f_oid = ccxt_order_api.place_smartorder_api(
        {"symbol": "BTC/USDT:USDT", "exchange": "CRYPTO_SWAP", "pricetype": "MARKET", "position_size": 1.0},
        "binance:key",
        exchange_instance=fail_ex,
    )
    assert f_resp.status_code == 400 and f_oid is None

    # 4. WebSocket adapter BaseBrokerWebSocketAdapter compliance
    adapter = CcxtWebSocketAdapter()
    assert isinstance(adapter, BaseBrokerWebSocketAdapter)
    assert adapter.initialize("ccxt", "u1", {"exchange_id": "binance"})["status"] == "success"
    assert adapter.connect()["status"] == "success"
    assert adapter.subscribe("BTC/USDT:USDT", "CRYPTO_SWAP")["status"] == "success"
    assert adapter.publish_ticker({"symbol": "BTC/USDT:USDT", "last": 98500.0}) is True
    assert adapter.disconnect()["status"] == "success"


def test_ibkr_tws_probe_live_close_wait_telemetry_wired_to_metrics(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from flask import Flask

    from blueprints.chirify_status import chirify_probes_bp

    monkeypatch.delenv("CHIRIFY_IB_GATEWAY_READY", raising=False)
    monkeypatch.setenv("CHIRIFY_TENANT_ID", "ten_ibkr_live_probe")
    clear_last_ib_gateway_probe_result()

    now_box = {"t": 100.0}
    recycled_reasons: list[str] = []
    probe = TWSGatewayReadinessProbe(
        req_current_time_fn=lambda: None,
        socket_state_fn=lambda: "CLOSE_WAIT",
        hang_threshold_seconds=30.0,
        on_recycle_gateway=recycled_reasons.append,
        clock=lambda: now_box["t"],
    )
    now_box["t"] = 135.5
    res = probe.check()
    assert res.healthy is False and res.recycled is True and len(recycled_reasons) == 1

    app = Flask(__name__)
    app.register_blueprint(chirify_probes_bp)
    db_ev = threading.Event()
    db_ev.set()
    app.db_ready = db_ev

    body = app.test_client().get("/metrics").get_data(as_text=True)
    assert "chirify_ib_gateway_api_readiness_probe_success 0" in body
    assert 'chirify_ib_gateway_close_wait_duration_seconds{tenant_id="ten_ibkr_live_probe"} 35.5' in body
    clear_last_ib_gateway_probe_result()

    # Verify start.sh enables ibkr & ccxt alongside alpaca
    start_sh = (Path(__file__).resolve().parents[2] / "start.sh").read_text(encoding="utf-8")
    assert "alpaca,ibkr,ccxt," in start_sh
