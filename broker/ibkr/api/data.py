"""IBKR Market Data Snapshot & Historical Bars Adapter."""

from __future__ import annotations

from typing import Any

import pandas as pd

from broker.ibkr.api.oauth_web_api import IBKROAuthWebClient


def get_quotes(
    conid: int | str,
    auth_token: str,
    *,
    web_client: IBKROAuthWebClient | None = None,
) -> dict[str, Any]:
    """Fetch IBKR market data snapshot (fields: 31=Last, 84=Bid, 86=Ask, 70=High, 71=Low, 87=Vol)."""
    client = web_client or IBKROAuthWebClient(auth_token, owner_id="marketdata")
    status_code, data = client.request(
        "GET",
        "/iserver/marketdata/snapshot",
        params={"conids": str(conid), "fields": "31,84,86,70,71,87"},
    )
    snap = data[0] if status_code == 200 and isinstance(data, list) and data else {}

    def _num(key: str) -> float:
        raw = str(snap.get(key) or "0").lstrip("C").lstrip("H")
        try:
            return float(raw)
        except ValueError:
            return 0.0

    return {
        "ltp": _num("31"),
        "bid": _num("84"),
        "ask": _num("86"),
        "high": _num("70"),
        "low": _num("71"),
        "volume": int(_num("87")),
    }


def get_history(
    conid: int | str,
    period: str,
    bar: str,
    auth_token: str,
    *,
    web_client: IBKROAuthWebClient | None = None,
) -> pd.DataFrame:
    """Fetch IBKR historical OHLCV bars via ``GET /iserver/marketdata/history``."""
    client = web_client or IBKROAuthWebClient(auth_token, owner_id="marketdata")
    status_code, resp = client.request(
        "GET",
        "/iserver/marketdata/history",
        params={"conid": str(conid), "period": period, "bar": bar},
    )
    bars = resp.get("data", []) if status_code == 200 and isinstance(resp, dict) else []
    if not bars:
        return pd.DataFrame(columns=["timestamp", "open", "high", "low", "close", "volume", "oi"])

    return pd.DataFrame(
        [
            {
                "timestamp": int(item["t"]) // 1000,
                "open": float(item["o"]),
                "high": float(item["h"]),
                "low": float(item["l"]),
                "close": float(item["c"]),
                "volume": int(float(item.get("v", 0))),
                "oi": 0,
            }
            for item in bars
        ]
    )


class BrokerData:
    """OpenAlgo-standard BrokerData class for Interactive Brokers."""

    timeframe_map: dict[str, str] = {
        "1m": "1min",
        "3m": "3min",
        "5m": "5min",
        "15m": "15min",
        "30m": "30min",
        "1h": "1h",
        "D": "1d",
        "1d": "1d",
        "W": "1w",
        "M": "1m",
    }

    def __init__(
        self,
        auth_token: str,
        *,
        web_client: IBKROAuthWebClient | None = None,
    ) -> None:
        self.auth_token = auth_token
        self._web_client = web_client

    def get_quotes(self, symbol: str, exchange: str = "US_EQUITY") -> dict[str, Any]:
        from broker.ibkr.database.master_contract_db import resolve_conid

        conid = resolve_conid(symbol, exchange)
        return get_quotes(conid, self.auth_token, web_client=self._web_client)

    def get_multiquotes(self, symbols: list[dict[str, str]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for item in symbols:
            sym = str(item.get("symbol") or "").strip()
            exch = str(item.get("exchange") or "US_EQUITY").strip()
            if not sym:
                continue
            try:
                out.append({"symbol": sym, "exchange": exch, "data": self.get_quotes(sym, exch)})
            except Exception as exc:
                out.append({"symbol": sym, "exchange": exch, "error": str(exc)})
        return out

    def get_depth(self, symbol: str, exchange: str = "US_EQUITY") -> dict[str, Any]:
        q = self.get_quotes(symbol, exchange)
        ltp = float(q.get("ltp") or 0.0)
        bid = float(q.get("bid") or ltp)
        ask = float(q.get("ask") or ltp)
        return {
            "bids": [{"price": bid, "quantity": 100}] if bid > 0 else [],
            "asks": [{"price": ask, "quantity": 100}] if ask > 0 else [],
            "ltp": ltp,
            "volume": int(q.get("volume") or 0),
            "oi": 0,
        }

    def get_history(
        self,
        symbol: str,
        exchange: str,
        interval: str,
        start_date: str,
        end_date: str,
    ) -> pd.DataFrame:
        from broker.ibkr.database.master_contract_db import resolve_conid

        conid = resolve_conid(symbol, exchange)
        bar = self.timeframe_map.get(interval, "1d")
        period = "1y" if bar in {"1d", "1w", "1m"} else "1m"
        return get_history(conid, period, bar, self.auth_token, web_client=self._web_client)

