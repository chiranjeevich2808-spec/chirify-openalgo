"""OpenAlgo-standard order, trade, position, and holdings mappers for CCXT Crypto Spot/Perps."""

from __future__ import annotations

from typing import Any

_STATUS_MAP: dict[str, str] = {
    "closed": "complete",
    "filled": "complete",
    "open": "open",
    "canceled": "cancelled",
    "cancelled": "cancelled",
    "expired": "cancelled",
    "rejected": "rejected",
}


def _num_qty(value: Any) -> int | float:
    try:
        f = float(value or 0)
    except (TypeError, ValueError):
        return 0
    return int(f) if f.is_integer() else round(f, 8)


def _norm_exchange(symbol: str, explicit: str | None = None) -> str:
    if explicit and explicit.strip().upper() in {"CRYPTO", "CRYPTO_SWAP", "CRYPTO_OPTIONS"}:
        return explicit.strip().upper()
    return "CRYPTO_SWAP" if ":" in symbol else "CRYPTO"


def map_order_data(order_data: Any) -> list[dict[str, Any]]:
    raw_rows = list(order_data) if isinstance(order_data, list) else list((order_data or {}).get("data", []))
    mapped: list[dict[str, Any]] = []
    for row in raw_rows:
        if not isinstance(row, dict):
            continue
        sym = str(row.get("symbol") or "").upper()
        raw_status = str(row.get("status") or row.get("order_status") or "open").strip().lower()
        otype = str(row.get("type") or row.get("pricetype") or "market").strip().upper()
        mapped.append(
            {
                "symbol": sym,
                "exchange": _norm_exchange(sym, row.get("exchange")),
                "action": str(row.get("side") or row.get("action") or "BUY").upper(),
                "quantity": _num_qty(row.get("amount") or row.get("quantity") or 0),
                "filled_quantity": _num_qty(row.get("filled") or row.get("filled_quantity") or 0),
                "price": float(row.get("price") or 0.0),
                "average_price": float(row.get("average") or row.get("average_price") or row.get("price") or 0.0),
                "trigger_price": float(row.get("stopPrice") or row.get("trigger_price") or 0.0),
                "pricetype": "MARKET" if otype == "MARKET" else "LIMIT",
                "product": "NRML" if ":" in sym else "CNC",
                "orderid": str(row.get("id") or row.get("orderid") or ""),
                "order_status": _STATUS_MAP.get(raw_status, raw_status),
                "timestamp": str(row.get("datetime") or row.get("timestamp") or ""),
            }
        )
    return mapped


def calculate_order_statistics(order_data: list[dict[str, Any]] | None) -> dict[str, int]:
    rows = order_data or []
    buy = sell = complete = open_c = rejected = 0
    for row in rows:
        act = str(row.get("action") or row.get("side") or "").upper()
        if act == "BUY":
            buy += 1
        elif act == "SELL":
            sell += 1
        st = _STATUS_MAP.get(
            str(row.get("order_status") or row.get("status") or "").lower(),
            str(row.get("order_status") or row.get("status") or "").lower(),
        )
        if st == "complete":
            complete += 1
        elif st in ("open", "trigger pending"):
            open_c += 1
        elif st == "rejected":
            rejected += 1
    return {
        "total_buy_orders": buy,
        "total_sell_orders": sell,
        "total_completed_orders": complete,
        "total_open_orders": open_c,
        "total_rejected_orders": rejected,
    }


def transform_order_data(orders: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    return map_order_data(list(orders or []))


def map_trade_data(trade_data: Any) -> list[dict[str, Any]]:
    raw_rows = list(trade_data) if isinstance(trade_data, list) else list((trade_data or {}).get("data", []))
    mapped: list[dict[str, Any]] = []
    for row in raw_rows:
        if not isinstance(row, dict):
            continue
        sym = str(row.get("symbol") or "").upper()
        qty = float(row.get("amount") or row.get("quantity") or 0)
        avg = float(row.get("price") or row.get("average_price") or 0.0)
        mapped.append(
            {
                "symbol": sym,
                "exchange": _norm_exchange(sym, row.get("exchange")),
                "action": str(row.get("side") or row.get("action") or "BUY").upper(),
                "quantity": _num_qty(qty),
                "average_price": avg,
                "trade_value": round(qty * avg, 2),
                "product": "NRML" if ":" in sym else "CNC",
                "orderid": str(row.get("order") or row.get("orderid") or row.get("id") or ""),
                "timestamp": str(row.get("datetime") or row.get("timestamp") or ""),
            }
        )
    return mapped


def transform_tradebook_data(trades: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    return map_trade_data(list(trades or []))


def map_position_data(position_data: Any) -> list[dict[str, Any]]:
    raw_rows = list(position_data) if isinstance(position_data, list) else list((position_data or {}).get("data", []))
    mapped: list[dict[str, Any]] = []
    for row in raw_rows:
        if not isinstance(row, dict):
            continue
        sym = str(row.get("symbol") or "").upper()
        raw_qty = _num_qty(row.get("contracts") if row.get("contracts") is not None else row.get("quantity", 0))
        side = str(row.get("side") or "").lower()
        signed_qty = -abs(raw_qty) if side == "short" else raw_qty
        mapped.append(
            {
                "symbol": sym,
                "exchange": _norm_exchange(sym, row.get("exchange")),
                "product": "NRML" if ":" in sym else "CNC",
                "quantity": signed_qty,
                "average_price": float(row.get("entryPrice") or row.get("average_price") or 0.0),
                "ltp": float(row.get("markPrice") or row.get("ltp") or 0.0),
                "pnl": float(row.get("unrealizedPnl") or row.get("pnl") or 0.0),
            }
        )
    return mapped


def transform_positions_data(positions: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    return map_position_data(list(positions or []))


def map_portfolio_data(portfolio_data: Any) -> list[dict[str, Any]]:
    return map_position_data(portfolio_data)


def calculate_portfolio_statistics(holdings_data: list[dict[str, Any]] | None) -> dict[str, float]:
    rows = holdings_data or []
    total_holding_value = sum(
        abs(float(r.get("quantity", 0) or 0)) * float(r.get("ltp", r.get("average_price", 0)) or 0)
        for r in rows
    )
    total_inv_value = sum(
        abs(float(r.get("quantity", 0) or 0)) * float(r.get("average_price", 0) or 0)
        for r in rows
    )
    total_pnl = sum(float(r.get("pnl", 0) or 0) for r in rows)
    pnl_pct = (total_pnl / total_inv_value * 100.0) if total_inv_value > 0 else 0.0
    return {
        "totalholdingvalue": round(total_holding_value, 2),
        "totalinvvalue": round(total_inv_value, 2),
        "totalprofitandloss": round(total_pnl, 2),
        "totalpnlpercentage": round(pnl_pct, 2),
    }


def transform_holdings_data(holdings: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    return map_position_data(list(holdings or []))
