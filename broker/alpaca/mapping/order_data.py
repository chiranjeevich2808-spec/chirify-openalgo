"""OpenAlgo-standard order, trade, position, and holdings data mappers for Alpaca Markets."""

from __future__ import annotations

from typing import Any

_STATUS_MAP: dict[str, str] = {
    "filled": "complete",
    "canceled": "cancelled",
    "cancelled": "cancelled",
    "expired": "cancelled",
    "rejected": "rejected",
    "new": "open",
    "accepted": "open",
    "pending_new": "open",
    "partially_filled": "open",
}


def _num_qty(value: Any) -> int | float:
    try:
        f = float(value or 0)
    except (TypeError, ValueError):
        return 0
    if f.is_integer():
        return int(f)
    return round(f, 8)


def _norm_exchange(asset_class: str | None) -> str:
    cls = str(asset_class or "us_equity").strip().lower()
    if cls == "crypto":
        return "CRYPTO"
    if cls == "us_option":
        return "US_OPTIONS"
    return "US_EQUITY"


def map_order_data(order_data: Any) -> list[dict[str, Any]]:
    raw_rows: list[dict[str, Any]] = []
    if isinstance(order_data, dict):
        data = order_data.get("data", order_data.get("orders", []))
        if isinstance(data, dict):
            raw_rows = list(data.get("orders", []))
        elif isinstance(data, list):
            raw_rows = list(data)
    elif isinstance(order_data, list):
        raw_rows = list(order_data)

    mapped: list[dict[str, Any]] = []
    for row in raw_rows:
        if not isinstance(row, dict):
            continue
        raw_status = str(row.get("status") or row.get("order_status") or "open").strip().lower()
        otype = str(row.get("type") or row.get("pricetype") or "market").strip().upper()
        pricetype_map = {"MARKET": "MARKET", "LIMIT": "LIMIT", "STOP": "SL-M", "STOP_LIMIT": "SL"}
        mapped.append(
            {
                "symbol": str(row.get("symbol") or "").upper(),
                "exchange": str(row.get("exchange") or _norm_exchange(row.get("asset_class"))).upper(),
                "action": str(row.get("side") or row.get("action") or "BUY").upper(),
                "quantity": _num_qty(row.get("qty") or row.get("quantity") or 0),
                "filled_quantity": _num_qty(row.get("filled_qty") or row.get("filled_quantity") or 0),
                "price": float(row.get("limit_price") or row.get("price") or 0.0),
                "average_price": float(row.get("filled_avg_price") or row.get("average_price") or 0.0),
                "trigger_price": float(row.get("stop_price") or row.get("trigger_price") or 0.0),
                "pricetype": pricetype_map.get(otype, otype),
                "product": "CNC",
                "orderid": str(row.get("id") or row.get("orderid") or ""),
                "order_status": _STATUS_MAP.get(raw_status, raw_status),
                "timestamp": str(row.get("submitted_at") or row.get("timestamp") or ""),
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
    raw_rows: list[dict[str, Any]] = []
    if isinstance(trade_data, dict):
        data = trade_data.get("data", trade_data.get("activities", []))
        raw_rows = list(data) if isinstance(data, list) else []
    elif isinstance(trade_data, list):
        raw_rows = list(trade_data)

    mapped: list[dict[str, Any]] = []
    for row in raw_rows:
        if not isinstance(row, dict):
            continue
        qty = float(row.get("qty") or row.get("quantity") or 0)
        avg = float(row.get("price") or row.get("filled_avg_price") or row.get("average_price") or 0.0)
        mapped.append(
            {
                "symbol": str(row.get("symbol") or "").upper(),
                "exchange": str(row.get("exchange") or _norm_exchange(row.get("asset_class"))).upper(),
                "action": str(row.get("side") or row.get("action") or "BUY").upper(),
                "quantity": _num_qty(qty),
                "average_price": avg,
                "trade_value": round(qty * avg, 2),
                "product": "CNC",
                "orderid": str(row.get("order_id") or row.get("orderid") or row.get("id") or ""),
                "timestamp": str(row.get("transaction_time") or row.get("timestamp") or ""),
            }
        )
    return mapped


def transform_tradebook_data(trades: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    return map_trade_data(list(trades or []))


def map_position_data(position_data: Any) -> list[dict[str, Any]]:
    raw_rows: list[dict[str, Any]] = []
    if isinstance(position_data, dict):
        data = position_data.get("data", position_data.get("positions", []))
        raw_rows = list(data) if isinstance(data, list) else []
    elif isinstance(position_data, list):
        raw_rows = list(position_data)

    mapped: list[dict[str, Any]] = []
    for row in raw_rows:
        if not isinstance(row, dict):
            continue
        raw_qty = _num_qty(row.get("qty") or row.get("quantity") or 0)
        side = str(row.get("side") or "").lower()
        signed_qty = -abs(raw_qty) if side == "short" else raw_qty
        mapped.append(
            {
                "symbol": str(row.get("symbol") or "").upper(),
                "exchange": str(row.get("exchange") or _norm_exchange(row.get("asset_class"))).upper(),
                "product": "CNC",
                "quantity": signed_qty,
                "average_price": float(row.get("avg_entry_price") or row.get("average_price") or 0.0),
                "ltp": float(row.get("current_price") or row.get("ltp") or 0.0),
                "pnl": float(row.get("unrealized_pl") or row.get("pnl") or 0.0),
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
        float(r.get("quantity", 0) or 0) * float(r.get("ltp", r.get("average_price", 0)) or 0)
        for r in rows
    )
    total_inv_value = sum(
        float(r.get("quantity", 0) or 0) * float(r.get("average_price", 0) or 0)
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
