"""OpenAlgo WebSocket Proxy Adapter for Interactive Brokers (`US_EQUITY`, `US_OPTIONS`, `EU_EQUITY`, `FUTURES`, `FOREX`).

Relays normalized IBKR streaming ticks over OpenAlgo's loopback ZeroMQ bus
(``tcp://127.0.0.1:5555``) while enforcing the 45 msg/sec :class:`TWSPacingGovernor`.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

import zmq

from broker.alpaca.streaming.alpaca_ws_bridge import (
    ALLOWED_LOOPBACK_HOSTS,
    _ConnectOnlyPubSocketProxy,
)
from broker.ibkr.api.tws_gateway_probe import TWSPacingGovernor
from broker.ibkr.database.master_contract_db import resolve_conid
from utils.logging import get_logger
from websocket_proxy.base_adapter import BaseBrokerWebSocketAdapter

logger = get_logger("ibkr_websocket_adapter")


class IbkrWebSocketAdapter(BaseBrokerWebSocketAdapter):
    """WebSocket adapter bridging IBKR market data onto OpenAlgo's loopback ZMQ bus."""

    def __init__(self, use_shared_zmq: bool = False, shared_publisher: Any = None) -> None:
        super().__init__(use_shared_zmq=use_shared_zmq, shared_publisher=shared_publisher)
        self.broker_name = "ibkr"
        self.user_id: str | None = None
        self.connected = False
        self.pacing_governor = TWSPacingGovernor(max_messages_per_second=45)
        self.zmq_endpoint = "tcp://127.0.0.1:5555"
        self._pub_socket: _ConnectOnlyPubSocketProxy | None = None

    def initialize(
        self,
        broker_name: str,
        user_id: str,
        auth_data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self.broker_name = broker_name or "ibkr"
        self.user_id = user_id
        data = auth_data or {}
        zmq_host = str(data.get("zmq_host") or "127.0.0.1").strip()
        if zmq_host not in ALLOWED_LOOPBACK_HOSTS:
            raise ValueError(f"IBKR ZMQ host must be loopback, got {zmq_host!r}.")
        zmq_port = int(data.get("zmq_port") or 5555)
        self.zmq_endpoint = f"tcp://{zmq_host}:{zmq_port}"
        return self._create_success_response("IBKR WebSocket adapter initialized")

    def connect(self) -> dict[str, Any]:
        ctx = getattr(self, "context", None) or zmq.Context.instance()
        raw_sock = ctx.socket(zmq.PUB)
        raw_sock.setsockopt(zmq.LINGER, 0)
        raw_sock.setsockopt(zmq.SNDHWM, 2000)
        self._pub_socket = _ConnectOnlyPubSocketProxy(raw_sock)
        self._pub_socket.connect(self.zmq_endpoint)
        self.connected = True
        return self._create_success_response("Connected to IBKR loopback ZMQ stream bridge")

    def disconnect(self) -> dict[str, Any]:
        self.connected = False
        if self._pub_socket is not None:
            self._pub_socket.close(linger=0)
            self._pub_socket = None
        self.subscriptions.clear()
        return self._create_success_response("Disconnected from IBKR stream bridge")

    def is_connected(self) -> bool:
        return bool(self.connected)

    def subscribe(
        self,
        symbol: str,
        exchange: str,
        mode: int = 2,
        depth_level: int = 5,
    ) -> dict[str, Any]:
        self.pacing_governor.acquire()
        sub_key = (str(symbol).upper(), str(exchange).upper())
        conid = resolve_conid(sub_key[0], sub_key[1])
        self.subscriptions[sub_key] = {
            "symbol": sub_key[0],
            "exchange": sub_key[1],
            "conid": conid,
            "mode": mode,
            "depth_level": depth_level,
        }
        return self._create_success_response(
            f"Subscribed {sub_key[0]}:{sub_key[1]} (conid={conid}) via IBKR stream"
        )

    def unsubscribe(
        self,
        symbol: str,
        exchange: str,
        mode: int = 2,
    ) -> dict[str, Any]:
        self.pacing_governor.acquire()
        sub_key = (str(symbol).upper(), str(exchange).upper())
        self.subscriptions.pop(sub_key, None)
        return self._create_success_response(f"Unsubscribed {sub_key[0]}:{sub_key[1]}")

    def publish_tick(self, tick: Mapping[str, Any]) -> bool:
        """Publish a normalized IBKR tick onto OpenAlgo's loopback ZMQ bus."""
        sym = str(tick.get("symbol") or tick.get("ticker") or "").strip().upper()
        if not sym or self._pub_socket is None:
            return False
        exch = str(tick.get("exchange") or "US_EQUITY").strip().upper()
        topic = f"{exch}_{sym}_QUOTE"
        payload = {
            "broker": "ibkr",
            "symbol": sym,
            "exchange": exch,
            "ltp": float(tick.get("ltp") or tick.get("last") or 0.0),
            "bid": float(tick.get("bid") or 0.0),
            "ask": float(tick.get("ask") or 0.0),
            "volume": int(float(tick.get("volume") or 0)),
        }
        self._pub_socket.send_multipart([topic.encode("utf-8"), json.dumps(payload).encode("utf-8")])
        return True


IBKRWebSocketAdapter = IbkrWebSocketAdapter
IbkrAdapter = IbkrWebSocketAdapter
