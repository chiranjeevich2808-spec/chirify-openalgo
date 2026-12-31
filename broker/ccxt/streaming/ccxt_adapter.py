"""OpenAlgo WebSocket Proxy Adapter for CCXT (`CRYPTO`, `CRYPTO_SWAP`, `CRYPTO_OPTIONS`)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from broker.ccxt.streaming.ccxt_ws_bridge import CCXTWebSocketBridge
from utils.logging import get_logger
from websocket_proxy.base_adapter import BaseBrokerWebSocketAdapter

logger = get_logger("ccxt_websocket_adapter")


class CcxtWebSocketAdapter(BaseBrokerWebSocketAdapter):
    """WebSocket adapter bridging CCXT spot/perp streams onto OpenAlgo's loopback ZMQ bus."""

    def __init__(self, use_shared_zmq: bool = False, shared_publisher: Any = None) -> None:
        super().__init__(use_shared_zmq=use_shared_zmq, shared_publisher=shared_publisher)
        self.broker_name = "ccxt"
        self.user_id: str | None = None
        self.connected = False
        self.exchange_id = "binance"
        self.bridge: CCXTWebSocketBridge | None = None

    def initialize(
        self,
        broker_name: str,
        user_id: str,
        auth_data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self.broker_name = broker_name or "ccxt"
        self.user_id = user_id
        data = auth_data or {}
        self.exchange_id = str(data.get("exchange_id") or "binance").strip().lower()
        zmq_host = str(data.get("zmq_host") or "127.0.0.1").strip()
        zmq_port = int(data.get("zmq_port") or 5555)
        self.bridge = CCXTWebSocketBridge(
            exchange_id=self.exchange_id,
            zmq_host=zmq_host,
            zmq_port=zmq_port,
            zmq_context=getattr(self, "context", None),
        )
        return self._create_success_response(
            f"CCXT WebSocket adapter initialized for {self.exchange_id}"
        )

    def connect(self) -> dict[str, Any]:
        if self.bridge is None:
            self.bridge = CCXTWebSocketBridge(
                exchange_id=self.exchange_id,
                zmq_context=getattr(self, "context", None),
            )
        self.connected = True
        return self._create_success_response(
            f"Connected to CCXT ({self.exchange_id}) loopback ZMQ stream bridge"
        )

    def disconnect(self) -> dict[str, Any]:
        self.connected = False
        if self.bridge is not None:
            self.bridge.close()
            self.bridge = None
        self.subscriptions.clear()
        return self._create_success_response("Disconnected from CCXT stream bridge")

    def is_connected(self) -> bool:
        return bool(self.connected)

    def subscribe(
        self,
        symbol: str,
        exchange: str = "CRYPTO_SWAP",
        mode: int = 2,
        depth_level: int = 5,
    ) -> dict[str, Any]:
        sub_key = (str(symbol).upper(), str(exchange).upper())
        if self.bridge is not None:
            self.bridge.subscribe(sub_key[0], exchange=sub_key[1])
        self.subscriptions[sub_key] = {
            "symbol": sub_key[0],
            "exchange": sub_key[1],
            "mode": mode,
            "depth_level": depth_level,
        }
        return self._create_success_response(
            f"Subscribed {sub_key[0]}:{sub_key[1]} via CCXT ({self.exchange_id})"
        )

    def unsubscribe(
        self,
        symbol: str,
        exchange: str = "CRYPTO_SWAP",
        mode: int = 2,
    ) -> dict[str, Any]:
        sub_key = (str(symbol).upper(), str(exchange).upper())
        self.subscriptions.pop(sub_key, None)
        return self._create_success_response(f"Unsubscribed {sub_key[0]}:{sub_key[1]}")

    def publish_ticker(self, ticker: Mapping[str, Any]) -> bool:
        if self.bridge is None:
            return False
        return self.bridge.publish_ticker(ticker)


CCXTWebSocketAdapter = CcxtWebSocketAdapter
CcxtAdapter = CcxtWebSocketAdapter
