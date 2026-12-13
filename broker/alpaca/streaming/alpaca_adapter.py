"""OpenAlgo WebSocket Proxy Adapter for Alpaca Markets (`US_EQUITY`, `CRYPTO`).

Exported class name ``AlpacaWebSocketAdapter`` matches
``websocket_proxy/broker_factory.py``'s ``f"{broker_name.capitalize()}WebSocketAdapter"``
discovery convention (with ``AlpacaAdapter`` provided as an alias).
"""

from __future__ import annotations

from typing import Any

from broker.alpaca.streaming.alpaca_ws_bridge import AlpacaWebSocketBridge
from utils.logging import get_logger
from websocket_proxy.base_adapter import BaseBrokerWebSocketAdapter

logger = get_logger("alpaca_websocket_adapter")


class AlpacaWebSocketAdapter(BaseBrokerWebSocketAdapter):
    """WebSocket adapter bridging Alpaca IEX/SIP/Crypto streams onto OpenAlgo's loopback ZMQ bus."""

    def __init__(self, use_shared_zmq: bool = False, shared_publisher: Any = None) -> None:
        super().__init__(use_shared_zmq=use_shared_zmq, shared_publisher=shared_publisher)
        self.broker_name = "alpaca"
        self.user_id: str | None = None
        self.connected = False
        self.bridge: AlpacaWebSocketBridge | None = None
        self._feed = "iex"
        self._connect_upstream = False

    def initialize(
        self,
        broker_name: str,
        user_id: str,
        auth_data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self.broker_name = broker_name or "alpaca"
        self.user_id = user_id
        data = auth_data or {}
        api_key = str(
            data.get("api_key") or data.get("auth_token") or data.get("BROKER_API_KEY") or "paper_key"
        )
        api_secret = str(
            data.get("api_secret") or data.get("BROKER_API_SECRET") or "paper_secret"
        )
        self._feed = str(data.get("feed") or "iex")
        self._connect_upstream = bool(data.get("connect_upstream", False))
        self.bridge = AlpacaWebSocketBridge(
            api_key=api_key,
            api_secret=api_secret,
            feed=self._feed,
            fakepaca=bool(data.get("fakepaca", False)),
            zmq_context=getattr(self, "context", None),
        )
        return self._create_success_response("Alpaca WebSocket adapter initialized")

    def connect(self, *, start_upstream: bool | None = None) -> dict[str, Any]:
        self.connected = True
        if self.bridge is not None:
            self.bridge.connect_zmq()
            should_start = self._connect_upstream if start_upstream is None else start_upstream
            if should_start:
                self.bridge.start_stream()
        return self._create_success_response("Connected to Alpaca WebSocket stream bridge")

    def disconnect(self) -> dict[str, Any]:
        self.connected = False
        if self.bridge is not None:
            self.bridge.close()
        return self._create_success_response("Disconnected from Alpaca WebSocket stream bridge")

    def is_connected(self) -> bool:
        return bool(self.connected)

    def subscribe(
        self,
        symbol: str,
        exchange: str,
        mode: int = 2,
        depth_level: int = 5,
    ) -> dict[str, Any]:
        sub_key = (str(symbol).upper(), str(exchange).upper())
        if self.bridge is not None:
            self.bridge.subscribe(symbol, exchange=exchange)
        self.subscriptions[sub_key] = {
            "symbol": sub_key[0],
            "exchange": sub_key[1],
            "mode": mode,
            "depth_level": depth_level,
        }
        return self._create_success_response(
            f"Subscribed {sub_key[0]}:{sub_key[1]} via Alpaca {self._feed} feed"
        )

    def unsubscribe(
        self,
        symbol: str,
        exchange: str,
        mode: int = 2,
    ) -> dict[str, Any]:
        sub_key = (str(symbol).upper(), str(exchange).upper())
        if self.bridge is not None:
            self.bridge.unsubscribe(symbol)
        self.subscriptions.pop(sub_key, None)
        return self._create_success_response(f"Unsubscribed {sub_key[0]}:{sub_key[1]}")


AlpacaAdapter = AlpacaWebSocketAdapter
