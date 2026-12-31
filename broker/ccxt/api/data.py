"""CCXT Market Data Adapter (Quotes, Orderbook Depth, Historical OHLCV)."""

from __future__ import annotations

from typing import Any

import pandas as pd


def get_quotes(symbol: str, *, exchange_instance: Any) -> dict[str, Any]:
    """Fetch ticker snapshot via CCXT ``fetch_ticker``."""
    ticker = exchange_instance.fetch_ticker(symbol)
    return {
        "ltp": float(ticker.get("last") or 0.0),
        "bid": float(ticker.get("bid") or 0.0),
        "ask": float(ticker.get("ask") or 0.0),
        "open": float(ticker.get("open") or 0.0),
        "high": float(ticker.get("high") or 0.0),
        "low": float(ticker.get("low") or 0.0),
        "prev_close": float(ticker.get("previousClose") or 0.0),
        "volume": float(ticker.get("baseVolume") or 0.0),
        "oi": 0,
    }


def get_history(
    symbol: str,
    timeframe: str = "1m",
    since_ms: int | None = None,
    limit: int = 500,
    *,
    exchange_instance: Any,
) -> pd.DataFrame:
    """Fetch OHLCV candles via CCXT ``fetch_ohlcv``."""
    candles = exchange_instance.fetch_ohlcv(symbol, timeframe=timeframe, since=since_ms, limit=limit)
    if not candles:
        return pd.DataFrame(columns=["timestamp", "open", "high", "low", "close", "volume", "oi"])
    return pd.DataFrame(
        [
            {
                "timestamp": int(row[0]) // 1000,
                "open": float(row[1]),
                "high": float(row[2]),
                "low": float(row[3]),
                "close": float(row[4]),
                "volume": float(row[5]),
                "oi": 0,
            }
            for row in candles
        ]
    )


class BrokerData:
    """OpenAlgo-standard BrokerData class for CCXT Crypto Spot & Perpetual Swaps."""

    timeframe_map: dict[str, str] = {
        "1m": "1m",
        "3m": "3m",
        "5m": "5m",
        "15m": "15m",
        "30m": "30m",
        "1h": "1h",
        "4h": "4h",
        "D": "1d",
        "1d": "1d",
        "W": "1w",
        "M": "1M",
    }

    def __init__(
        self,
        auth_token: str = "",
        *,
        exchange_instance: Any | None = None,
    ) -> None:
        self.auth_token = auth_token
        self._exchange = exchange_instance

    def _resolve_exchange(self) -> Any:
        if self._exchange is not None:
            return self._exchange
        from broker.ccxt.api.auth_api import create_ccxt_exchange_instance

        self._exchange = create_ccxt_exchange_instance(self.auth_token)
        return self._exchange

    def get_quotes(self, symbol: str, exchange: str = "CRYPTO") -> dict[str, Any]:
        return get_quotes(symbol, exchange_instance=self._resolve_exchange())

    def get_multiquotes(self, symbols: list[dict[str, str]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for item in symbols:
            sym = str(item.get("symbol") or "").strip()
            exch = str(item.get("exchange") or "CRYPTO").strip()
            if not sym:
                continue
            try:
                out.append({"symbol": sym, "exchange": exch, "data": self.get_quotes(sym, exch)})
            except Exception as exc:
                out.append({"symbol": sym, "exchange": exch, "error": str(exc)})
        return out

    def get_depth(self, symbol: str, exchange: str = "CRYPTO") -> dict[str, Any]:
        inst = self._resolve_exchange()
        if hasattr(inst, "fetch_order_book"):
            ob = inst.fetch_order_book(symbol, limit=5) or {}
            bids = [{"price": float(b[0]), "quantity": float(b[1])} for b in (ob.get("bids") or [])[:5]]
            asks = [{"price": float(a[0]), "quantity": float(a[1])} for a in (ob.get("asks") or [])[:5]]
            ltp = bids[0]["price"] if bids else (asks[0]["price"] if asks else 0.0)
            return {"bids": bids, "asks": asks, "ltp": ltp, "volume": 0, "oi": 0}
        q = self.get_quotes(symbol, exchange)
        ltp = float(q.get("ltp") or 0.0)
        return {
            "bids": [{"price": float(q.get("bid") or ltp), "quantity": 1.0}] if ltp > 0 else [],
            "asks": [{"price": float(q.get("ask") or ltp), "quantity": 1.0}] if ltp > 0 else [],
            "ltp": ltp,
            "volume": float(q.get("volume") or 0.0),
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
        tf = self.timeframe_map.get(interval, "1d")
        return get_history(symbol, timeframe=tf, exchange_instance=self._resolve_exchange())

