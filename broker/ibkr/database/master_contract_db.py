"""IBKR Master Contract Downloader & ConID Resolver (`US_EQUITY`, `US_OPTIONS`, `EU_EQUITY`, `FUTURES`, `FOREX`)."""

from __future__ import annotations

import os
import sys
from typing import Any

from sqlalchemy.orm import scoped_session, sessionmaker

from broker.ibkr.api.oauth_web_api import IBKROAuthWebClient
from database.engine_factory import create_db_engine
from utils.logging import get_logger

logger = get_logger(__name__)

DATABASE_URL = os.getenv("DATABASE_URL") or "sqlite:///:memory:"
engine = create_db_engine(DATABASE_URL)
db_session = scoped_session(sessionmaker(autocommit=False, autoflush=False, bind=engine))

# Liquid baseline IBKR contracts with canonical IBKR conids for offline/sandbox hydration
_DEFAULT_IBKR_CONTRACTS: list[dict[str, Any]] = [
    {"symbol": "AAPL", "name": "Apple Inc.", "exchange": "US_EQUITY", "brsymbol": "AAPL", "token": "265598", "conid": 265598, "lotsize": 1, "tick_size": 0.01, "instrumenttype": "EQ"},
    {"symbol": "MSFT", "name": "Microsoft Corp.", "exchange": "US_EQUITY", "brsymbol": "MSFT", "token": "272093", "conid": 272093, "lotsize": 1, "tick_size": 0.01, "instrumenttype": "EQ"},
    {"symbol": "NVDA", "name": "NVIDIA Corp.", "exchange": "US_EQUITY", "brsymbol": "NVDA", "token": "4815747", "conid": 4815747, "lotsize": 1, "tick_size": 0.01, "instrumenttype": "EQ"},
    {"symbol": "SPY", "name": "SPDR S&P 500 ETF", "exchange": "US_EQUITY", "brsymbol": "SPY", "token": "756733", "conid": 756733, "lotsize": 1, "tick_size": 0.01, "instrumenttype": "EQ"},
    {"symbol": "QQQ", "name": "Invesco QQQ Trust", "exchange": "US_EQUITY", "brsymbol": "QQQ", "token": "320227571", "conid": 320227571, "lotsize": 1, "tick_size": 0.01, "instrumenttype": "EQ"},
    {"symbol": "ASML", "name": "ASML Holding NV", "exchange": "EU_EQUITY", "brsymbol": "ASML", "token": "117589399", "conid": 117589399, "lotsize": 1, "tick_size": 0.05, "instrumenttype": "EQ"},
    {"symbol": "SAP", "name": "SAP SE", "exchange": "EU_EQUITY", "brsymbol": "SAP", "token": "14217", "conid": 14217, "lotsize": 1, "tick_size": 0.02, "instrumenttype": "EQ"},
    {"symbol": "ES", "name": "E-mini S&P 500 Futures", "exchange": "FUTURES", "brsymbol": "ES", "token": "495512552", "conid": 495512552, "lotsize": 50, "tick_size": 0.25, "instrumenttype": "FUT"},
    {"symbol": "NQ", "name": "E-mini Nasdaq-100 Futures", "exchange": "FUTURES", "brsymbol": "NQ", "token": "563947738", "conid": 563947738, "lotsize": 20, "tick_size": 0.25, "instrumenttype": "FUT"},
    {"symbol": "EUR.USD", "name": "Euro / US Dollar FX", "exchange": "FOREX", "brsymbol": "EUR.USD", "token": "12087792", "conid": 12087792, "lotsize": 1, "tick_size": 0.00005, "instrumenttype": "FX"},
]

_CONTRACT_CACHE: list[dict[str, Any]] = list(_DEFAULT_IBKR_CONTRACTS)


def _persist_symtokens_sql(rows: list[dict[str, Any]]) -> int:
    """Persist normalized IBKR contracts into OpenAlgo's shared SQL ``symtoken`` table."""
    if not os.getenv("DATABASE_URL") and "database.symbol" not in sys.modules:
        return 0
    try:
        from database import symbol as symbol_db

        symbol_db.Base.metadata.create_all(bind=symbol_db.engine)
        sess = symbol_db.db_session
        try:
            sess.query(symbol_db.SymToken).filter(
                symbol_db.SymToken.exchange.in_(
                    ["US_EQUITY", "US_OPTIONS", "EU_EQUITY", "FUTURES", "FOREX"]
                )
            ).delete(synchronize_session=False)
            objs = [
                symbol_db.SymToken(
                    symbol=str(row["symbol"]).upper(),
                    brsymbol=str(row.get("brsymbol") or row["symbol"]).upper(),
                    name=str(row.get("name") or row["symbol"]),
                    exchange=str(row.get("exchange") or "US_EQUITY").upper(),
                    brexchange=str(row.get("exchange") or "US_EQUITY").upper(),
                    token=str(row.get("token") or row.get("conid") or ""),
                    expiry=str(row.get("expiry") or ""),
                    strike=float(row.get("strike") or 0.0),
                    lotsize=int(row.get("lotsize") or 1),
                    instrumenttype=str(row.get("instrumenttype") or "EQ"),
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
        logger.debug(f"[IBKR] SymToken SQL persistence skipped: {exc}")
        return 0


def master_contract_download(
    *,
    auth_token: str | None = None,
    symbols: list[str] | None = None,
    web_client: IBKROAuthWebClient | None = None,
) -> dict[str, Any]:
    """Hydrate IBKR contracts (via live ``/iserver/secdef/search`` if available, else seed set) and sync SQL ``SymToken``."""
    global _CONTRACT_CACHE
    loaded: list[dict[str, Any]] = []
    token = (auth_token or os.getenv("IBKR_ACCESS_TOKEN") or "").strip()

    if web_client is not None or token:
        client = web_client or IBKROAuthWebClient(token, owner_id="master_contract")
        for sym in symbols or ["AAPL", "MSFT", "NVDA", "SPY", "QQQ"]:
            try:
                code, resp = client.request("GET", "/iserver/secdef/search", params={"symbol": sym})
                if code == 200 and isinstance(resp, list) and resp:
                    first = resp[0]
                    conid = int(first.get("conid") or 0)
                    if conid > 0:
                        loaded.append(
                            {
                                "symbol": str(first.get("symbol") or sym).upper(),
                                "name": str(first.get("companyName") or first.get("description") or sym),
                                "exchange": "US_EQUITY",
                                "brsymbol": str(first.get("symbol") or sym).upper(),
                                "token": str(conid),
                                "conid": conid,
                                "lotsize": 1,
                                "tick_size": 0.01,
                                "instrumenttype": "EQ",
                            }
                        )
            except Exception as exc:
                logger.warning(f"[IBKR] secdef search failed for {sym}: {exc}")

    # Merge with canonical baseline contracts without duplicates
    seen = {(r["symbol"], r["exchange"]) for r in loaded}
    for base in _DEFAULT_IBKR_CONTRACTS:
        key = (base["symbol"], base["exchange"])
        if key not in seen:
            loaded.append(dict(base))
            seen.add(key)

    _CONTRACT_CACHE = loaded
    sql_synced = _persist_symtokens_sql(_CONTRACT_CACHE)
    return {
        "status": "success",
        "broker": "ibkr",
        "count": len(_CONTRACT_CACHE),
        "sql_synced": sql_synced,
    }


def resolve_conid(symbol: str, exchange: str = "US_EQUITY") -> int | str:
    """Resolve an OpenAlgo symbol + exchange to an IBKR numeric ConID (or pass through numeric conid)."""
    clean_sym = str(symbol or "").strip().upper()
    if clean_sym.isdigit():
        return int(clean_sym)
    clean_exch = str(exchange or "US_EQUITY").strip().upper()
    for row in _CONTRACT_CACHE:
        if row["symbol"] == clean_sym and row["exchange"] == clean_exch:
            return int(row["conid"])
    for row in _CONTRACT_CACHE:
        if row["symbol"] == clean_sym:
            return int(row["conid"])
    return clean_sym


def search_symbols(query: str, exchange: str | None = None) -> list[dict[str, Any]]:
    q = (query or "").strip().upper()
    ex = (exchange or "").strip().upper() or None
    out: list[dict[str, Any]] = []
    for row in _CONTRACT_CACHE:
        if ex and row["exchange"] != ex:
            continue
        if not q or q in row["symbol"] or q in row["name"].upper():
            out.append(dict(row))
    return out
