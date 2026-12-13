"""Alpaca Market Data Adapter (`US_EQUITY`, `US_OPTIONS`, `CRYPTO`)."""

from __future__ import annotations

import os
from typing import Any

import httpx
import pandas as pd

from broker.alpaca.api.auth_api import (
    MARKET_DATA_BASE_URL,
    build_alpaca_headers,
    resolve_alpaca_environment,
)
from broker.alpaca.api.order_api import normalize_alpaca_symbol
from utils.httpx_client import get_httpx_client


def get_quotes(
    symbol: str,
    exchange: str,
    auth_token: str,
    *,
    api_secret: str | None = None,
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Fetch latest quote + trade snapshot from ``https://data.alpaca.markets``."""
    secret = (api_secret if api_secret is not None else os.getenv("BROKER_API_SECRET", "")).strip()
    endpoint = resolve_alpaca_environment(auth_token)
    headers = build_alpaca_headers(endpoint.api_key, secret)
    norm_sym = normalize_alpaca_symbol(symbol, exchange)
    exch = (exchange or "US_EQUITY").strip().upper()

    http = client or get_httpx_client()
    if exch == "CRYPTO":
        resp = http.get(
            f"{MARKET_DATA_BASE_URL}/v1beta3/crypto/us/snapshots",
            params={"symbols": norm_sym},
            headers=headers,
            timeout=15.0,
        )
        snap = (resp.json().get("snapshots") or {}).get(norm_sym, {}) if resp.status_code == 200 else {}
    elif exch == "US_OPTIONS":
        resp = http.get(
            f"{MARKET_DATA_BASE_URL}/v1beta1/options/snapshots/{norm_sym}",
            headers=headers,
            timeout=15.0,
        )
        snap = resp.json() if resp.status_code == 200 else {}
    else:
        feed = os.getenv("ALPACA_DATA_FEED", "iex").strip() or "iex"
        resp = http.get(
            f"{MARKET_DATA_BASE_URL}/v2/stocks/{norm_sym}/snapshot",
            params={"feed": feed},
            headers=headers,
            timeout=15.0,
        )
        snap = resp.json() if resp.status_code == 200 else {}

    trade = snap.get("latestTrade") or {}
    quote = snap.get("latestQuote") or {}
    bar = snap.get("dailyBar") or {}
    prev_bar = snap.get("prevDailyBar") or {}

    return {
        "ltp": float(trade.get("p") or 0.0),
        "bid": float(quote.get("bp") or 0.0),
        "ask": float(quote.get("ap") or 0.0),
        "open": float(bar.get("o") or 0.0),
        "high": float(bar.get("h") or 0.0),
        "low": float(bar.get("l") or 0.0),
        "prev_close": float(prev_bar.get("c") or 0.0),
        "volume": int(bar.get("v") or 0),
        "oi": 0,
    }


def get_history(
    symbol: str,
    exchange: str,
    interval: str,
    start_date: str,
    end_date: str,
    auth_token: str,
    *,
    api_secret: str | None = None,
    client: httpx.Client | None = None,
) -> pd.DataFrame:
    """Fetch historical OHLCV bars as a normalized OpenAlgo DataFrame with pagination."""
    secret = (api_secret if api_secret is not None else os.getenv("BROKER_API_SECRET", "")).strip()
    endpoint = resolve_alpaca_environment(auth_token)
    headers = build_alpaca_headers(endpoint.api_key, secret)
    norm_sym = normalize_alpaca_symbol(symbol, exchange)
    exch = (exchange or "US_EQUITY").strip().upper()

    timeframe = BrokerData.timeframe_map.get(interval, "1Day")
    http = client or get_httpx_client()
    feed = os.getenv("ALPACA_DATA_FEED", "iex").strip() or "iex"

    bars: list[dict[str, Any]] = []
    page_token: str | None = None
    for _ in range(20):
        if exch == "CRYPTO":
            params: dict[str, Any] = {
                "symbols": norm_sym,
                "timeframe": timeframe,
                "start": start_date,
                "end": end_date,
            }
            if page_token:
                params["page_token"] = page_token
            resp = http.get(
                f"{MARKET_DATA_BASE_URL}/v1beta3/crypto/us/bars",
                params=params,
                headers=headers,
                timeout=20.0,
            )
            payload = resp.json() if resp.status_code == 200 else {}
            page_bars = (payload.get("bars") or {}).get(norm_sym, []) if isinstance(payload, dict) else []
        elif exch == "US_OPTIONS":
            params = {
                "symbols": norm_sym,
                "timeframe": timeframe,
                "start": start_date,
                "end": end_date,
            }
            if page_token:
                params["page_token"] = page_token
            resp = http.get(
                f"{MARKET_DATA_BASE_URL}/v1beta1/options/bars",
                params=params,
                headers=headers,
                timeout=20.0,
            )
            payload = resp.json() if resp.status_code == 200 else {}
            page_bars = (payload.get("bars") or {}).get(norm_sym, []) if isinstance(payload, dict) else []
        else:
            params = {
                "timeframe": timeframe,
                "start": start_date,
                "end": end_date,
                "feed": feed,
            }
            if page_token:
                params["page_token"] = page_token
            resp = http.get(
                f"{MARKET_DATA_BASE_URL}/v2/stocks/{norm_sym}/bars",
                params=params,
                headers=headers,
                timeout=20.0,
            )
            payload = resp.json() if resp.status_code == 200 else {}
            page_bars = payload.get("bars", []) if isinstance(payload, dict) else []

        if page_bars:
            bars.extend(page_bars)
        page_token = payload.get("next_page_token") if isinstance(payload, dict) else None
        if not page_token:
            break

    if not bars:
        return pd.DataFrame(columns=["timestamp", "open", "high", "low", "close", "volume", "oi"])

    rows = [
        {
            "timestamp": int(pd.Timestamp(b["t"]).timestamp()),
            "open": float(b["o"]),
            "high": float(b["h"]),
            "low": float(b["l"]),
            "close": float(b["c"]),
            "volume": int(b.get("v", 0)),
            "oi": 0,
        }
        for b in bars
    ]
    return pd.DataFrame(rows)


class BrokerData:
    """OpenAlgo-standard BrokerData class for Alpaca Markets."""

    timeframe_map: dict[str, str] = {
        "1m": "1Min",
        "3m": "3Min",
        "5m": "5Min",
        "15m": "15Min",
        "30m": "30Min",
        "1h": "1Hour",
        "D": "1Day",
        "1d": "1Day",
        "W": "1Week",
        "M": "1Month",
    }

    def __init__(
        self,
        auth_token: str,
        *,
        api_secret: str | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self.auth_token = auth_token
        self.api_secret = api_secret
        self._client = client

    def get_quotes(self, symbol: str, exchange: str) -> dict[str, Any]:
        return get_quotes(
            symbol,
            exchange,
            self.auth_token,
            api_secret=self.api_secret,
            client=self._client,
        )

    def get_multiquotes(self, symbols: list[dict[str, str]]) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for item in symbols:
            sym = str(item.get("symbol") or "").strip()
            exch = str(item.get("exchange") or "US_EQUITY").strip()
            if not sym:
                continue
            try:
                q = self.get_quotes(sym, exch)
                results.append({"symbol": sym, "exchange": exch, "data": q})
            except Exception as exc:
                results.append({"symbol": sym, "exchange": exch, "error": str(exc)})
        return results

    def get_depth(self, symbol: str, exchange: str) -> dict[str, Any]:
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
        return get_history(
            symbol,
            exchange,
            interval,
            start_date,
            end_date,
            self.auth_token,
            api_secret=self.api_secret,
            client=self._client,
        )

