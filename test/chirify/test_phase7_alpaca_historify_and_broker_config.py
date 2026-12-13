"""Phase 7 Verification: Alpaca runtime, WS loop, /broker/configure, start.sh & Historify backfill."""

from __future__ import annotations

import asyncio
import importlib
import json
import sys
from pathlib import Path
from typing import Any

import httpx
import pandas as pd
import pytest
from flask import Flask

from blueprints.internal_ops import internal_ops_bp
from broker.alpaca.api import data as alpaca_data
from broker.alpaca.api import funds as alpaca_funds
from broker.alpaca.api import order_api as alpaca_order_api
from broker.alpaca.database import master_contract_db as alpaca_mc
from broker.alpaca.mapping import order_data as alpaca_order_data
from broker.alpaca.streaming.alpaca_adapter import AlpacaWebSocketAdapter
from broker.alpaca.streaming.alpaca_ws_bridge import AlpacaWebSocketBridge
from services.qlib_snapshot_service import export_historify_parquet


def _make_ops_app() -> Flask:
    app = Flask(__name__)
    app.config["TESTING"] = True
    app.register_blueprint(internal_ops_bp, url_prefix="/internal/v1")
    return app


def test_alpaca_sql_symtoken_persistence_and_env_autodetect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "alpaca_sym.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.delitem(sys.modules, "database.symbol", raising=False)
    monkeypatch.setenv("BROKER_API_KEY", "PKPHASE7AUTO")
    monkeypatch.setenv("BROKER_API_SECRET", "SECPHASE7AUTO")

    seen_urls: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        if request.url.path == "/v2/assets":
            asset_cls = request.url.params.get("asset_class")
            if asset_cls == "us_equity":
                return httpx.Response(
                    200,
                    json=[
                        {"symbol": "AAPL", "name": "Apple Inc.", "class": "us_equity", "tradable": True},
                        {"symbol": "NVDA", "name": "NVIDIA Corp.", "class": "us_equity", "tradable": True},
                    ],
                )
            return httpx.Response(
                200,
                json=[
                    {"symbol": "BTC/USD", "name": "Bitcoin", "class": "crypto", "tradable": True},
                ],
            )
        return httpx.Response(404)

    try:
        symbol_mod = importlib.import_module("database.symbol")
        importlib.reload(symbol_mod)
        with httpx.Client(transport=httpx.MockTransport(_handler)) as client:
            res = alpaca_mc.master_contract_download(client=client)
        assert res["status"] == "success"
        assert res["sql_persisted_count"] == 3
        assert any("paper-api.alpaca.markets/v2/assets" in u for u in seen_urls)

        found = alpaca_mc.search_symbols("NVDA", exchange="US_EQUITY")
        assert len(found) == 1
        assert found[0]["symbol"] == "NVDA"
        info = alpaca_mc.get_symbol_info("BTC/USD", exchange="CRYPTO")
        assert info is not None
        assert info["exchange"] == "CRYPTO"

        # Verify AK... auto-selects live endpoint
        seen_urls.clear()
        with httpx.Client(transport=httpx.MockTransport(_handler)) as client:
            res_live = alpaca_mc.master_contract_download(
                api_key="AKPHASE7LIVE",
                api_secret="SECLIVE",
                client=client,
            )
        assert res_live["sql_persisted_count"] == 3
        assert any("api.alpaca.markets/v2/assets" in u and "paper-" not in u for u in seen_urls)
    finally:
        monkeypatch.delitem(sys.modules, "database.symbol", raising=False)


def test_alpaca_funds_fractional_data_pagination_options_and_smartorder(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BROKER_API_SECRET", "SEC_DATA_TEST")

    # 1. test_auth_token 200 active vs 401/blocked
    def _auth_ok(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"status": "ACTIVE", "trading_blocked": False})

    def _auth_fail(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"message": "unauthorized"})

    with httpx.Client(transport=httpx.MockTransport(_auth_ok)) as c_ok:
        assert alpaca_funds.test_auth_token("PKTEST1", client=c_ok) is True
    with httpx.Client(transport=httpx.MockTransport(_auth_fail)) as c_bad:
        assert alpaca_funds.test_auth_token("PKTEST1", client=c_bad) is False

    # 2. Fractional quantity preservation
    assert alpaca_order_data._num_qty("0.25") == 0.25
    assert alpaca_order_data._num_qty("3.0") == 3
    mapped_orders = alpaca_order_data.map_order_data(
        [{"id": "o1", "symbol": "AAPL", "qty": "0.125", "side": "buy", "status": "filled"}]
    )
    assert mapped_orders[0]["quantity"] == 0.125

    # 3. BrokerData.timeframe_map + IEX feed + next_page_token + US_OPTIONS bars
    seen_data_calls: list[tuple[str, dict[str, str]]] = []

    def _data_handler(request: httpx.Request) -> httpx.Response:
        seen_data_calls.append((request.url.path, dict(request.url.params)))
        if request.url.path == "/v2/stocks/AAPL/bars":
            pt = request.url.params.get("page_token")
            if not pt:
                return httpx.Response(
                    200,
                    json={
                        "bars": [
                            {"t": "2026-01-02T05:00:00Z", "o": 180, "h": 182, "l": 179, "c": 181, "v": 1000}
                        ],
                        "next_page_token": "page2tok",
                    },
                )
            return httpx.Response(
                200,
                json={
                    "bars": [
                        {"t": "2026-01-03T05:00:00Z", "o": 181, "h": 184, "l": 180, "c": 183, "v": 1200}
                    ],
                    "next_page_token": None,
                },
            )
        if request.url.path == "/v1beta1/options/bars":
            return httpx.Response(
                200,
                json={
                    "bars": {
                        "AAPL260619C00200000": [
                            {"t": "2026-01-02T05:00:00Z", "o": 5.0, "h": 5.5, "l": 4.8, "c": 5.4, "v": 42}
                        ]
                    }
                },
            )
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(_data_handler)) as c_data:
        bd = alpaca_data.BrokerData("PKDATA", api_secret="SECDATA", client=c_data)
        assert bd.timeframe_map["D"] == "1Day"
        df_eq = bd.get_history("AAPL", "US_EQUITY", "D", "2026-01-01", "2026-01-10")
        assert len(df_eq) == 2
        assert seen_data_calls[0][1].get("feed") == "iex"
        assert seen_data_calls[1][1].get("page_token") == "page2tok"

        df_opt = bd.get_history("AAPL260619C00200000", "US_OPTIONS", "1h", "2026-01-01", "2026-01-10")
        assert len(df_opt) == 1
        assert seen_data_calls[-1][0] == "/v1beta1/options/bars"

    # 4. get_open_position + fail-closed place_smartorder_api + No action needed
    def _pos_ok(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v2/positions":
            return httpx.Response(200, json=[{"symbol": "AAPL", "qty": "5", "side": "long"}])
        return httpx.Response(404)

    def _pos_fail(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"error": "upstream unavailable"})

    with httpx.Client(transport=httpx.MockTransport(_pos_ok)) as c_pos:
        assert alpaca_order_api.get_open_position("AAPL", "US_EQUITY", "CNC", "PK1", client=c_pos) == "5"
        resp_noop, body_noop, oid_noop = alpaca_order_api.place_smartorder_api(
            {"symbol": "AAPL", "exchange": "US_EQUITY", "position_size": 5},
            "PK1",
            client=c_pos,
        )
        assert resp_noop is None
        assert "No action needed" in body_noop["message"]
        assert oid_noop is None

    with httpx.Client(transport=httpx.MockTransport(_pos_fail)) as c_pos_err:
        resp_err, body_err, _ = alpaca_order_api.place_smartorder_api(
            {"symbol": "AAPL", "exchange": "US_EQUITY", "position_size": 10},
            "PK1",
            client=c_pos_err,
        )
        assert resp_err is not None and resp_err.status == 502
        assert body_err["status"] == "error"


def test_alpaca_ws_bridge_loop_and_adapter_lifecycle() -> None:
    bridge = AlpacaWebSocketBridge(api_key="PKWSPHASE7", api_secret="SECWSPHASE7", feed="iex")
    published: list[tuple[str, dict[str, Any]]] = []

    class _DummySocket:
        def connect(self, ep: str) -> None:
            return None

        def send_multipart(self, parts: list[bytes], flags: int = 0) -> None:
            published.append((parts[0].decode("utf-8"), json.loads(parts[1].decode("utf-8"))))

        def close(self, linger: int = 0) -> None:
            return None

    bridge.pub_socket = _DummySocket()  # type: ignore[assignment]
    bridge.connect_zmq()
    sub_frame = bridge.subscribe(["AAPL", "MSFT"])
    assert sub_frame["trades"] == ["AAPL", "MSFT"]
    assert bridge.subscribed_symbols == frozenset({"AAPL", "MSFT"})

    sent_frames: list[dict[str, Any]] = []

    class _FakeWS:
        def __init__(self) -> None:
            self._msgs = [
                json.dumps([{"T": "t", "S": "AAPL", "p": 191.25, "s": 10}]),
                json.dumps([{"T": "q", "S": "MSFT", "bp": 410.0, "ap": 410.5}]),
            ]

        async def __aenter__(self) -> _FakeWS:
            return self

        async def __aexit__(self, *_args: Any) -> None:
            return None

        async def send(self, payload: str) -> None:
            sent_frames.append(json.loads(payload))

        async def recv(self) -> str:
            if self._msgs:
                return self._msgs.pop(0)
            bridge._stop_event.set()
            raise TimeoutError()

    try:
        asyncio.run(bridge._ws_loop(connect_fn=lambda _url: _FakeWS()))
        assert sent_frames[0]["action"] == "auth"
        assert sent_frames[1]["action"] == "subscribe"
        assert len(published) == 2
        assert any(p[1]["symbol"] == "AAPL" and p[1]["ltp"] == 191.25 for p in published)

        unsub = bridge.unsubscribe(["MSFT"])
        assert unsub["trades"] == ["MSFT"]
        assert bridge.subscribed_symbols == frozenset({"AAPL"})
    finally:
        bridge.close()

    adapter = AlpacaWebSocketAdapter()
    init_res = adapter.initialize(
        "alpaca",
        "alice",
        {"api_key": "PKADAPT7", "api_secret": "SECADAPT7", "connect_upstream": False},
    )
    assert init_res["status"] == "success"
    try:
        assert adapter.connect(start_upstream=False)["status"] == "success"
        assert adapter.subscribe("NVDA", "US_EQUITY")["status"] == "success"
    finally:
        adapter.disconnect()


def test_start_sh_alpaca_and_thread_ws_mode() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    start_sh = (repo_root / "start.sh").read_text(encoding="utf-8")
    assert "alpaca," in start_sh
    assert 'WEBSOCKET_PROXY_MODE:-thread' in start_sh
    assert "skipping duplicate standalone websocket_proxy process" in start_sh


def test_broker_configure_oauth_vs_direct_and_historify_backfill(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CHIRIFY_INTERNAL_OPS_TOKEN", "ops-p7-secret")
    monkeypatch.setenv("CHIRIFY_WORM_AUDIT_PATH", str(tmp_path / "worm.jsonl"))
    monkeypatch.setenv("HOST_SERVER", "https://pod1.pods.chirify.io")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'keys_auth.db'}")
    monkeypatch.delitem(sys.modules, "database.broker_keys_db", raising=False)
    monkeypatch.delitem(sys.modules, "database.symbol", raising=False)

    saved_auth: list[tuple[str, str, str]] = []
    import database.auth_db as auth_db_mod
    import database.historify_db as hist_db_mod

    monkeypatch.setattr(auth_db_mod, "init_db", lambda: None)
    monkeypatch.setattr(
        auth_db_mod,
        "upsert_auth",
        lambda user, tok, brk: saved_auth.append((user, tok, brk)),
    )
    monkeypatch.setattr(auth_db_mod, "get_auth_token", lambda _u=None: "PKTESTBACKFILL")

    duck_path = tmp_path / "historify.duckdb"
    monkeypatch.setenv("HISTORIFY_DB_PATH", str(duck_path))
    hist_db_mod._CONNS.clear() if hasattr(hist_db_mod, "_CONNS") else None

    app = _make_ops_app()
    client = app.test_client()
    hdrs = {
        "Authorization": "Bearer ops-p7-secret",
        "X-Chirify-Internal-Token": "ops-p7-secret",
    }

    # 1. OAuth broker without auth_token -> oauth_required=True, token_persisted=False (never uses api_key as session!)
    r_zerodha = client.post(
        "/internal/v1/broker/configure",
        headers=hdrs,
        json={
            "broker": "zerodha",
            "api_key": "kite_key_1",
            "api_secret": "kite_secret_1",
            "username": "trader_z",
            "skip_contract_download": True,
        },
    )
    assert r_zerodha.status_code == 200, r_zerodha.text
    z_data = r_zerodha.get_json()
    assert z_data["oauth_required"] is True
    assert z_data["oauth_url"] == "https://pod1.pods.chirify.io/broker?broker=zerodha"
    assert z_data["token_persisted"] is False
    assert z_data["keys_persisted"] is True
    assert saved_auth == []

    # 2. OAuth broker WITH explicit auth_token -> persists auth_db session token
    r_z_tok = client.post(
        "/internal/v1/broker/configure",
        headers=hdrs,
        json={
            "broker": "zerodha",
            "api_key": "kite_key_1",
            "api_secret": "kite_secret_1",
            "auth_token": "enctok_real_session_123",
            "username": "trader_z",
            "skip_contract_download": True,
        },
    )
    assert r_z_tok.status_code == 200
    assert r_z_tok.get_json()["oauth_required"] is False
    assert r_z_tok.get_json()["token_persisted"] is True
    assert saved_auth[-1] == ("trader_z", "enctok_real_session_123", "zerodha")

    # 3. Historify ingest/candles/export strip .NS / .BO consistently + /historify/backfill works
    r_ing = client.post(
        "/internal/v1/historify/ingest",
        headers=hdrs,
        json={
            "symbol": "RELIANCE.NS",
            "exchange": "NSE",
            "interval": "D",
            "candles": [
                {"timestamp": 1767225600, "open": 2900.0, "high": 2950.0, "low": 2880.0, "close": 2940.0, "volume": 100000},
                {"timestamp": 1767312000, "open": 2940.0, "high": 2970.0, "low": 2925.0, "close": 2965.0, "volume": 120000},
            ],
        },
    )
    assert r_ing.status_code == 200, r_ing.text
    assert r_ing.get_json()["upserted"] == 2

    r_can = client.get(
        "/internal/v1/historify/candles?symbol=RELIANCE.NS&exchange=NSE&interval=D",
        headers=hdrs,
    )
    assert r_can.status_code == 200, r_can.text
    assert r_can.get_json()["symbol"] == "RELIANCE"
    assert len(r_can.get_json()["candles"]) == 2

    out_pq = tmp_path / "export_reliance.parquet"
    exp = export_historify_parquet(
        output_path=str(out_pq),
        symbols=["RELIANCE.NS"],
        exchange="NSE",
        interval="D",
    )
    assert exp.row_count == 2
    df_pq = pd.read_parquet(out_pq)
    assert set(df_pq["symbol"].unique()) == {"RELIANCE"}

    # 4. Bulk /internal/v1/historify/backfill with explicit username & mocked Alpaca BrokerData
    class _FakeAlpacaData:
        def __init__(self, _tok: str) -> None:
            pass

        def get_history(self, sym: str, exch: str, iv: str, s: str, e: str) -> pd.DataFrame:
            return pd.DataFrame(
                [
                    {
                        "timestamp": 1767398400,
                        "open": 200.0,
                        "high": 205.0,
                        "low": 199.0,
                        "close": 204.0,
                        "volume": 50000,
                        "oi": 0,
                    }
                ]
            )

    monkeypatch.setenv("BROKER", "alpaca")
    monkeypatch.setenv("BROKER_NAME", "alpaca")
    monkeypatch.setattr(alpaca_data, "BrokerData", _FakeAlpacaData)
    r_bf_cfg = client.post(
        "/internal/v1/broker/configure",
        headers=hdrs,
        json={
            "broker": "alpaca",
            "api_key": "PKTESTBACKFILL",
            "api_secret": "SECTESTBACKFILL",
            "username": "alice_quant",
            "skip_contract_download": True,
        },
    )
    assert r_bf_cfg.status_code == 200
    r_bf = client.post(
        "/internal/v1/historify/backfill",
        headers=hdrs,
        json={
            "symbols": ["AAPL", "MSFT"],
            "exchange": "US_EQUITY",
            "interval": "D",
            "username": "alice_quant",
        },
    )
    assert r_bf.status_code == 200, r_bf.text
    bf_json = r_bf.get_json()
    assert bf_json["status"] == "ok"
    assert bf_json["total_rows"] == 2
    assert bf_json["ingested"] == {"AAPL": 1, "MSFT": 1}

    monkeypatch.delitem(sys.modules, "database.broker_keys_db", raising=False)
    monkeypatch.delitem(sys.modules, "database.symbol", raising=False)
