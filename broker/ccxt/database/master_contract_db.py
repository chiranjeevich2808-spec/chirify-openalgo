"""CCXT Master Contract Downloader & Symbol Search (`CRYPTO`, `CRYPTO_SWAP`, `CRYPTO_OPTIONS`)."""

from __future__ import annotations

import os
import sys
from typing import Any

from sqlalchemy.orm import scoped_session, sessionmaker

from database.engine_factory import create_db_engine
from utils.logging import get_logger

logger = get_logger(__name__)

DATABASE_URL = os.getenv("DATABASE_URL") or "sqlite:///:memory:"
engine = create_db_engine(DATABASE_URL)
db_session = scoped_session(sessionmaker(autocommit=False, autoflush=False, bind=engine))

_DEFAULT_CCXT_MARKETS: list[dict[str, Any]] = [
    {"symbol": "BTC/USDT", "name": "Bitcoin / Tether Spot", "exchange": "CRYPTO", "brsymbol": "BTC/USDT", "token": "CCXT_BTCUSDT", "lotsize": 1, "tick_size": 0.01, "instrumenttype": "CRYPTO"},
    {"symbol": "ETH/USDT", "name": "Ether / Tether Spot", "exchange": "CRYPTO", "brsymbol": "ETH/USDT", "token": "CCXT_ETHUSDT", "lotsize": 1, "tick_size": 0.01, "instrumenttype": "CRYPTO"},
    {"symbol": "SOL/USDT", "name": "Solana / Tether Spot", "exchange": "CRYPTO", "brsymbol": "SOL/USDT", "token": "CCXT_SOLUSDT", "lotsize": 1, "tick_size": 0.01, "instrumenttype": "CRYPTO"},
    {"symbol": "BTC/USDT:USDT", "name": "Bitcoin Perpetual Swap", "exchange": "CRYPTO_SWAP", "brsymbol": "BTC/USDT:USDT", "token": "CCXT_BTCUSDT_PERP", "lotsize": 1, "tick_size": 0.1, "instrumenttype": "PERP"},
    {"symbol": "ETH/USDT:USDT", "name": "Ether Perpetual Swap", "exchange": "CRYPTO_SWAP", "brsymbol": "ETH/USDT:USDT", "token": "CCXT_ETHUSDT_PERP", "lotsize": 1, "tick_size": 0.01, "instrumenttype": "PERP"},
    {"symbol": "SOL/USDT:USDT", "name": "Solana Perpetual Swap", "exchange": "CRYPTO_SWAP", "brsymbol": "SOL/USDT:USDT", "token": "CCXT_SOLUSDT_PERP", "lotsize": 1, "tick_size": 0.001, "instrumenttype": "PERP"},
    {"symbol": "BNB/USDT:USDT", "name": "BNB Perpetual Swap", "exchange": "CRYPTO_SWAP", "brsymbol": "BNB/USDT:USDT", "token": "CCXT_BNBUSDT_PERP", "lotsize": 1, "tick_size": 0.01, "instrumenttype": "PERP"},
    {"symbol": "AVAX/USDT:USDT", "name": "Avalanche Perpetual Swap", "exchange": "CRYPTO_SWAP", "brsymbol": "AVAX/USDT:USDT", "token": "CCXT_AVAXUSDT_PERP", "lotsize": 1, "tick_size": 0.001, "instrumenttype": "PERP"},
    {"symbol": "LINK/USDT:USDT", "name": "Chainlink Perpetual Swap", "exchange": "CRYPTO_SWAP", "brsymbol": "LINK/USDT:USDT", "token": "CCXT_LINKUSDT_PERP", "lotsize": 1, "tick_size": 0.001, "instrumenttype": "PERP"},
    {"symbol": "ARB/USDT:USDT", "name": "Arbitrum Perpetual Swap", "exchange": "CRYPTO_SWAP", "brsymbol": "ARB/USDT:USDT", "token": "CCXT_ARBUSDT_PERP", "lotsize": 1, "tick_size": 0.0001, "instrumenttype": "PERP"},
]

_MARKET_CACHE: list[dict[str, Any]] = list(_DEFAULT_CCXT_MARKETS)


def _persist_symtokens_sql(rows: list[dict[str, Any]]) -> int:
    """Persist normalized CCXT markets into OpenAlgo's shared SQL ``symtoken`` table."""
    if not os.getenv("DATABASE_URL") and "database.symbol" not in sys.modules:
        return 0
    try:
        from database import symbol as symbol_db

        symbol_db.Base.metadata.create_all(bind=symbol_db.engine)
        sess = symbol_db.db_session
        try:
            sess.query(symbol_db.SymToken).filter(
                symbol_db.SymToken.exchange.in_(["CRYPTO", "CRYPTO_SWAP", "CRYPTO_OPTIONS"])
            ).delete(synchronize_session=False)
            objs = [
                symbol_db.SymToken(
                    symbol=str(row["symbol"]).upper(),
                    brsymbol=str(row.get("brsymbol") or row["symbol"]).upper(),
                    name=str(row.get("name") or row["symbol"]),
                    exchange=str(row.get("exchange") or "CRYPTO").upper(),
                    brexchange=str(row.get("exchange") or "CRYPTO").upper(),
                    token=str(row.get("token") or f"CCXT_{str(row['symbol']).replace('/', '').replace(':', '_')}"),
                    expiry=str(row.get("expiry") or ""),
                    strike=float(row.get("strike") or 0.0),
                    lotsize=int(row.get("lotsize") or 1),
                    instrumenttype=str(row.get("instrumenttype") or "CRYPTO"),
                    tick_size=float(row.get("tick_size") or 0.01),
                    contract_value=float(row.get("contract_value") or 1.0),
                )
                for row in rows
            ]
            sess.bulk_save_objects(objs)
            sess.commit()
            return len(objs)
        except Exception:
            sess.rollback()
            raise
        finally:
            sess.remove()
    except Exception as exc:
        logger.debug(f"[CCXT] SymToken SQL persistence skipped: {exc}")
        return 0


def master_contract_download(
    *,
    exchange_instance: Any | None = None,
) -> dict[str, Any]:
    """Hydrate CCXT spot/swap/options markets from ``load_markets()`` (or seed defaults) and sync SQL ``SymToken``."""
    global _MARKET_CACHE
    loaded: list[dict[str, Any]] = []
    if exchange_instance is not None and hasattr(exchange_instance, "load_markets"):
        try:
            markets = exchange_instance.load_markets() or {}
            for sym, meta in markets.items():
                if not isinstance(meta, dict):
                    continue
                if meta.get("active") is False:
                    continue
                mtype = str(meta.get("type") or ("swap" if ":" in sym else "spot")).lower()
                if mtype in {"swap", "future"}:
                    exch = "CRYPTO_SWAP"
                    itype = "PERP"
                elif mtype == "option":
                    exch = "CRYPTO_OPTIONS"
                    itype = "OPT"
                else:
                    exch = "CRYPTO"
                    itype = "CRYPTO"
                prec_price = (meta.get("precision") or {}).get("price")
                tick_sz = float(prec_price) if isinstance(prec_price, (int, float)) and prec_price > 0 else 0.01
                loaded.append(
                    {
                        "symbol": str(sym).upper(),
                        "name": str(meta.get("id") or sym),
                        "exchange": exch,
                        "brsymbol": str(sym).upper(),
                        "token": f"CCXT_{str(sym).upper().replace('/', '').replace(':', '_')}",
                        "lotsize": 1,
                        "tick_size": tick_sz,
                        "contract_value": float(meta.get("contractSize") or 1.0),
                        "instrumenttype": itype,
                    }
                )
        except Exception as exc:
            logger.warning(f"[CCXT] load_markets failed, falling back to canonical seed set: {exc}")

    if not loaded:
        loaded = [dict(row) for row in _DEFAULT_CCXT_MARKETS]

    _MARKET_CACHE = loaded
    sql_synced = _persist_symtokens_sql(_MARKET_CACHE)
    return {
        "status": "success",
        "broker": "ccxt",
        "count": len(_MARKET_CACHE),
        "sql_synced": sql_synced,
    }


def search_symbols(query: str, exchange: str | None = None) -> list[dict[str, Any]]:
    q = (query or "").strip().upper()
    ex = (exchange or "").strip().upper() or None
    out: list[dict[str, Any]] = []
    for row in _MARKET_CACHE:
        if ex and row["exchange"] != ex:
            continue
        if not q or q in row["symbol"] or q in row["name"].upper():
            out.append(dict(row))
    return out
