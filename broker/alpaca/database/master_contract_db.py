"""Alpaca Markets Master Contract Downloader & Symbol Search (`US_EQUITY`, `CRYPTO`)."""

from __future__ import annotations

import os
from typing import Any

import httpx
from sqlalchemy.orm import scoped_session, sessionmaker

from broker.alpaca.api.auth_api import (
    LIVE_TRADING_BASE_URL,
    PAPER_TRADING_BASE_URL,
    build_alpaca_headers,
)
from database.engine_factory import create_db_engine
from utils.logging import get_logger

logger = get_logger(__name__)

DATABASE_URL = os.getenv("DATABASE_URL")
engine = create_db_engine(DATABASE_URL)
db_session = scoped_session(sessionmaker(autocommit=False, autoflush=False, bind=engine))

# Core liquid Alpaca seed assets for paper/offline master contract initialization
_DEFAULT_ALPACA_ASSETS: list[dict[str, Any]] = [
    {"symbol": "AAPL", "name": "Apple Inc.", "exchange": "US_EQUITY", "brsymbol": "AAPL", "token": "ALPACA_AAPL", "lotsize": 1, "tick_size": 0.01, "asset_class": "us_equity"},
    {"symbol": "MSFT", "name": "Microsoft Corporation", "exchange": "US_EQUITY", "brsymbol": "MSFT", "token": "ALPACA_MSFT", "lotsize": 1, "tick_size": 0.01, "asset_class": "us_equity"},
    {"symbol": "NVDA", "name": "NVIDIA Corporation", "exchange": "US_EQUITY", "brsymbol": "NVDA", "token": "ALPACA_NVDA", "lotsize": 1, "tick_size": 0.01, "asset_class": "us_equity"},
    {"symbol": "GOOGL", "name": "Alphabet Inc.", "exchange": "US_EQUITY", "brsymbol": "GOOGL", "token": "ALPACA_GOOGL", "lotsize": 1, "tick_size": 0.01, "asset_class": "us_equity"},
    {"symbol": "AMZN", "name": "Amazon.com Inc.", "exchange": "US_EQUITY", "brsymbol": "AMZN", "token": "ALPACA_AMZN", "lotsize": 1, "tick_size": 0.01, "asset_class": "us_equity"},
    {"symbol": "META", "name": "Meta Platforms Inc.", "exchange": "US_EQUITY", "brsymbol": "META", "token": "ALPACA_META", "lotsize": 1, "tick_size": 0.01, "asset_class": "us_equity"},
    {"symbol": "TSLA", "name": "Tesla Inc.", "exchange": "US_EQUITY", "brsymbol": "TSLA", "token": "ALPACA_TSLA", "lotsize": 1, "tick_size": 0.01, "asset_class": "us_equity"},
    {"symbol": "SPY", "name": "SPDR S&P 500 ETF Trust", "exchange": "US_EQUITY", "brsymbol": "SPY", "token": "ALPACA_SPY", "lotsize": 1, "tick_size": 0.01, "asset_class": "us_equity"},
    {"symbol": "QQQ", "name": "Invesco QQQ Trust", "exchange": "US_EQUITY", "brsymbol": "QQQ", "token": "ALPACA_QQQ", "lotsize": 1, "tick_size": 0.01, "asset_class": "us_equity"},
    {"symbol": "BTC/USD", "name": "Bitcoin / USD", "exchange": "CRYPTO", "brsymbol": "BTC/USD", "token": "ALPACA_BTCUSD", "lotsize": 1, "tick_size": 0.01, "asset_class": "crypto"},
    {"symbol": "ETH/USD", "name": "Ether / USD", "exchange": "CRYPTO", "brsymbol": "ETH/USD", "token": "ALPACA_ETHUSD", "lotsize": 1, "tick_size": 0.01, "asset_class": "crypto"},
    {"symbol": "SOL/USD", "name": "Solana / USD", "exchange": "CRYPTO", "brsymbol": "SOL/USD", "token": "ALPACA_SOLUSD", "lotsize": 1, "tick_size": 0.01, "asset_class": "crypto"},
]

_ASSET_CACHE: list[dict[str, Any]] = list(_DEFAULT_ALPACA_ASSETS)


def _normalize_alpaca_asset(raw: dict[str, Any]) -> dict[str, Any]:
    sym = str(raw.get("symbol") or "").strip().upper()
    asset_class = str(raw.get("class") or "us_equity").strip().lower()
    exch = "CRYPTO" if asset_class == "crypto" else "US_EQUITY"
    return {
        "symbol": sym,
        "name": str(raw.get("name") or sym),
        "exchange": exch,
        "brsymbol": sym,
        "token": f"ALPACA_{sym.replace('/', '')}",
        "lotsize": 1,
        "tick_size": 0.01,
        "asset_class": asset_class,
        "tradable": bool(raw.get("tradable", True)),
    }


def _persist_symtokens_sql(rows: list[dict[str, Any]]) -> int:
    """Persist normalized Alpaca contracts into OpenAlgo's shared SQL `symtoken` table."""
    import sys

    if not os.getenv("DATABASE_URL") and "database.symbol" not in sys.modules:
        return 0
    try:
        from database import symbol as symbol_db

        symbol_db.Base.metadata.create_all(bind=symbol_db.engine)
        sess = symbol_db.db_session
        try:
            sess.query(symbol_db.SymToken).filter(
                symbol_db.SymToken.exchange.in_(["US_EQUITY", "CRYPTO", "US_OPTIONS"])
            ).delete(synchronize_session=False)
            objs = []
            for row in rows:
                exch = str(row.get("exchange") or "US_EQUITY").upper()
                inst_type = "CRYPTO" if exch == "CRYPTO" else ("OPT" if exch == "US_OPTIONS" else "EQ")
                objs.append(
                    symbol_db.SymToken(
                        symbol=str(row["symbol"]).upper(),
                        brsymbol=str(row.get("brsymbol") or row["symbol"]).upper(),
                        name=str(row.get("name") or row["symbol"]),
                        exchange=exch,
                        brexchange=exch,
                        token=str(row.get("token") or f"ALPACA_{str(row['symbol']).replace('/', '')}"),
                        expiry=str(row.get("expiry") or ""),
                        strike=float(row.get("strike") or 0.0),
                        lotsize=int(row.get("lotsize") or 1),
                        instrumenttype=inst_type,
                        tick_size=float(row.get("tick_size") or 0.01),
                        contract_value=float(row.get("contract_value") or 1.0),
                    )
                )
            sess.bulk_save_objects(objs)
            sess.commit()
            return len(objs)
        except Exception:
            sess.rollback()
            raise
        finally:
            sess.remove()
    except Exception as exc:
        logger.debug(f"[Alpaca] SymToken SQL persistence skipped: {exc}")
        return 0


def master_contract_download(
    *,
    api_key: str | None = None,
    api_secret: str | None = None,
    paper: bool | None = None,
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Download active tradable Alpaca assets (`us_equity` + `crypto`) and sync SQL `SymToken`."""
    key = (api_key if api_key is not None else os.getenv("BROKER_API_KEY", "")).strip()
    secret = (api_secret if api_secret is not None else os.getenv("BROKER_API_SECRET", "")).strip()
    is_paper = key.upper().startswith("PK") if paper is None else bool(paper)
    loaded: list[dict[str, Any]] = []
    source = "alpaca_default_seed"

    if key and secret:
        base_url = PAPER_TRADING_BASE_URL if is_paper else LIVE_TRADING_BASE_URL
        headers = build_alpaca_headers(key, secret)
        owned = client is None
        http = client or httpx.Client(timeout=20.0)
        try:
            for asset_class in ("us_equity", "crypto"):
                resp = http.get(
                    f"{base_url}/v2/assets",
                    params={"status": "active", "asset_class": asset_class},
                    headers=headers,
                )
                if resp.status_code == 200 and isinstance(resp.json(), list):
                    for item in resp.json():
                        if isinstance(item, dict) and item.get("tradable", True):
                            loaded.append(_normalize_alpaca_asset(item))
            if loaded:
                source = "alpaca_v2_assets_api"
        except Exception as exc:
            logger.warning(f"[Alpaca] master_contract_download HTTP fetch fallback: {exc}")
        finally:
            if owned:
                http.close()

    if loaded:
        _ASSET_CACHE.clear()
        _ASSET_CACHE.extend(loaded)
    elif not _ASSET_CACHE:
        _ASSET_CACHE.extend(_DEFAULT_ALPACA_ASSETS)

    sql_persisted_count = _persist_symtokens_sql(_ASSET_CACHE)
    return {
        "status": "success",
        "broker": "alpaca",
        "source": source,
        "count": len(_ASSET_CACHE),
        "sql_persisted_count": sql_persisted_count,
    }


def search_symbols(query: str, exchange: str | None = None) -> list[dict[str, Any]]:
    """Search Alpaca contracts in SQL `SymToken` (when active) and in-memory cache."""
    import sys

    q = (query or "").strip().upper()
    exch = (exchange or "").strip().upper()
    if os.getenv("DATABASE_URL") or "database.symbol" in sys.modules:
        try:
            from database import symbol as symbol_db

            qry = symbol_db.db_session.query(symbol_db.SymToken).filter(
                symbol_db.SymToken.exchange.in_(["US_EQUITY", "CRYPTO", "US_OPTIONS"])
            )
            if exch:
                qry = qry.filter(symbol_db.SymToken.exchange == exch)
            rows = qry.all()
            if rows:
                out = []
                for r in rows:
                    if not q or q in r.symbol.upper() or q in (r.name or "").upper():
                        out.append(
                            {
                                "symbol": r.symbol,
                                "name": r.name or r.symbol,
                                "exchange": r.exchange,
                                "brsymbol": r.brsymbol,
                                "token": r.token,
                                "lotsize": r.lotsize or 1,
                                "tick_size": r.tick_size or 0.01,
                            }
                        )
                symbol_db.db_session.remove()
                return out
            symbol_db.db_session.remove()
        except Exception:
            pass

    results = []
    for row in _ASSET_CACHE:
        if exch and row["exchange"] != exch:
            continue
        if not q or q in row["symbol"] or q in row["name"].upper():
            results.append(dict(row))
    return results


def get_symbol_info(symbol: str, exchange: str | None = None) -> dict[str, Any] | None:
    """Return exact symbol contract metadata from SQL `SymToken` or cache."""
    import sys

    target = (symbol or "").strip().upper()
    exch = (exchange or "").strip().upper()
    if os.getenv("DATABASE_URL") or "database.symbol" in sys.modules:
        try:
            from database import symbol as symbol_db

            qry = symbol_db.db_session.query(symbol_db.SymToken).filter(
                symbol_db.SymToken.symbol == target
            )
            if exch:
                qry = qry.filter(symbol_db.SymToken.exchange == exch)
            r = qry.first()
            symbol_db.db_session.remove()
            if r is not None:
                return {
                    "symbol": r.symbol,
                    "name": r.name or r.symbol,
                    "exchange": r.exchange,
                    "brsymbol": r.brsymbol,
                    "token": r.token,
                    "lotsize": r.lotsize or 1,
                    "tick_size": r.tick_size or 0.01,
                }
        except Exception:
            pass

    for row in _ASSET_CACHE:
        if row["symbol"] == target and (not exch or row["exchange"] == exch):
            return dict(row)
    return None
