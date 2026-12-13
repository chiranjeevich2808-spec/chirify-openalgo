"""Alpaca Single-WebSocket Multiplexer -> OpenAlgo Loopback ZMQ Bus (`127.0.0.1:5555`).

Architectural invariants enforced:
1. **Single Upstream WebSocket per Account/Feed**: Alpaca rejects a second
   simultaneous WebSocket connection for the same account/feed with
   ``406 connection limit exceeded``. :class:`AlpacaWebSocketBridge` registers
   active account/feed streams in-process and multiplexes all OpenAlgo symbol
   subscriptions across that single connection.
2. **Feed Tier Symbol Ceiling**:
   - Basic ``"iex"`` (``wss://stream.data.alpaca.markets/v2/iex``): max ``30``
     concurrent symbols (:class:`AlpacaSubscriptionLimitError` on the 31st).
   - Algo Trader Plus ``"sip"`` (``wss://stream.data.alpaca.markets/v2/sip``):
     unlimited symbols.
   - ``"crypto"`` (``wss://stream.data.alpaca.markets/v1beta3/crypto/us``):
     unlimited symbols.
   - Weekend test stream ``"test"`` / ``fakepaca=True``
     (``wss://stream.data.alpaca.markets/v2/test``): subscribes to synthetic
     ``"FAKEPACA"`` ticker for 24x7 integration verification.
3. **Connect-Only Loopback ZMQ Publisher**: Connects as ``zmq.PUB`` to
   ``tcp://127.0.0.1:5555`` (``websocket_proxy`` is the sole ``SUB`` binder) and
   **never** calls ``bind()`` or connects to a non-loopback host.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import queue
from collections.abc import Iterable, Mapping
from typing import Any

import zmq

from utils import real_threading
from utils.logging import get_logger

logger = get_logger(__name__)

ALPACA_WS_URLS: Mapping[str, str] = {
    "iex": "wss://stream.data.alpaca.markets/v2/iex",
    "sip": "wss://stream.data.alpaca.markets/v2/sip",
    "crypto": "wss://stream.data.alpaca.markets/v1beta3/crypto/us",
    "test": "wss://stream.data.alpaca.markets/v2/test",
}

BASIC_IEX_MAX_SYMBOLS = 30
FAKEPACA_SYMBOL = "FAKEPACA"
ALLOWED_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost"})


class AlpacaSubscriptionLimitError(ValueError):
    """Raised when subscribing beyond the Basic IEX 30-symbol limit."""


class AlpacaSingleConnectionError(RuntimeError):
    """Raised when a duplicate upstream WebSocket is opened for the same account/feed."""


class _ConnectOnlyPubSocketProxy:
    """Wraps a ``zmq.Socket(zmq.PUB)`` so ``bind()`` is structurally forbidden."""

    def __init__(self, raw_socket: zmq.Socket) -> None:
        self._raw = raw_socket
        self.connected_endpoints: list[str] = []
        self.bind_attempts: int = 0

    def connect(self, endpoint: str) -> None:
        self._raw.connect(endpoint)
        self.connected_endpoints.append(endpoint)

    def bind(self, endpoint: str) -> None:
        self.bind_attempts += 1
        raise RuntimeError(
            f"ZMQ PUB adapter must NEVER bind ({endpoint!r}); websocket_proxy SUB is the sole binder."
        )

    def send_multipart(self, parts: list[bytes], flags: int = 0) -> None:
        self._raw.send_multipart(parts, flags=flags)

    def close(self, linger: int = 0) -> None:
        self._raw.close(linger=linger)


class AlpacaWebSocketBridge:
    """Multiplexes Alpaca streaming market data onto OpenAlgo's loopback ZMQ bus."""

    _registry_lock = real_threading.RLock()
    _active_streams: set[tuple[str, str]] = set()

    def __init__(
        self,
        api_key: str,
        api_secret: str,
        *,
        feed: str = "iex",
        fakepaca: bool = False,
        zmq_host: str = "127.0.0.1",
        zmq_port: int = 5555,
        zmq_context: zmq.Context | None = None,
    ) -> None:
        clean_host = (zmq_host or "").strip()
        if clean_host not in ALLOWED_LOOPBACK_HOSTS:
            raise ValueError(
                f"AlpacaWebSocketBridge ZMQ host must be loopback ('127.0.0.1' or 'localhost'), "
                f"got {zmq_host!r}."
            )

        resolved_feed = "test" if fakepaca else (feed or "iex").strip().lower()
        if resolved_feed not in ALPACA_WS_URLS:
            raise ValueError(
                f"Unsupported Alpaca WebSocket feed {resolved_feed!r}; "
                f"expected one of {sorted(ALPACA_WS_URLS)}."
            )

        self.api_key = (api_key or "").strip()
        self.api_secret = (api_secret or "").strip()
        if not self.api_key or not self.api_secret:
            raise ValueError("Alpaca WebSocket requires non-empty api_key and api_secret.")

        self.feed = resolved_feed
        self.ws_url = ALPACA_WS_URLS[resolved_feed]
        self.max_symbols: int | None = BASIC_IEX_MAX_SYMBOLS if resolved_feed == "iex" else None
        self.zmq_endpoint = f"tcp://{clean_host}:{int(zmq_port)}"

        self._key_hash = hashlib.sha256(self.api_key.encode("utf-8")).hexdigest()[:16]
        self._stream_slot = (self._key_hash, self.feed)

        with self._registry_lock:
            if self._stream_slot in self._active_streams:
                raise AlpacaSingleConnectionError(
                    f"An active Alpaca {self.feed!r} WebSocket already exists for this account; "
                    "multiplex symbols onto the existing bridge instead of opening a second connection."
                )
            self._active_streams.add(self._stream_slot)

        self._owns_context = zmq_context is None
        self._ctx = zmq_context or zmq.Context()
        self._lock = real_threading.RLock()
        self._subscribed_symbols: dict[str, str] = {}  # alpaca_symbol -> exchange
        self._closed = False
        self._zmq_connected = False
        self._stop_event = real_threading.Event()
        self._stream_thread: Any = None
        self._ctrl_queue: queue.SimpleQueue[dict[str, Any]] = queue.SimpleQueue()

        try:
            raw_sock = self._ctx.socket(zmq.PUB)
            raw_sock.setsockopt(zmq.LINGER, 0)
            raw_sock.setsockopt(zmq.SNDHWM, 2000)
            self.pub_socket = _ConnectOnlyPubSocketProxy(raw_sock)
            self.pub_socket.connect(self.zmq_endpoint)
            self._zmq_connected = True
        except Exception:
            with self._registry_lock:
                self._active_streams.discard(self._stream_slot)
            if self._owns_context:
                self._ctx.term()
            raise

        if self.feed == "test":
            self._subscribed_symbols[FAKEPACA_SYMBOL] = "US_EQUITY"

    @property
    def subscribed_symbols(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._subscribed_symbols.keys())

    def connect_zmq(self) -> None:
        """Ensure ZMQ PUB socket is connected cleanly without binding."""
        with self._lock:
            if self._closed:
                raise RuntimeError("AlpacaWebSocketBridge is closed.")
            if not self._zmq_connected:
                self.pub_socket.connect(self.zmq_endpoint)
                self._zmq_connected = True

    def build_auth_frame(self) -> dict[str, str]:
        """Build Alpaca WebSocket authentication frame."""
        return {"action": "auth", "key": self.api_key, "secret": self.api_secret}

    def subscribe(self, symbol: str | Iterable[str], exchange: str = "US_EQUITY") -> dict[str, Any]:
        """Multiplex one or more symbols onto the single upstream WebSocket subscription table."""
        raw_syms = [symbol] if isinstance(symbol, str) else list(symbol)
        cleaned: list[str] = []
        for s in raw_syms:
            tok = str(s or "").strip().upper()
            if not tok:
                continue
            if self.feed == "test" and tok == FAKEPACA_SYMBOL:
                tok = FAKEPACA_SYMBOL
            cleaned.append(tok)
        if not cleaned:
            raise ValueError("Symbol cannot be empty.")

        exch = (exchange or "US_EQUITY").strip().upper()
        with self._lock:
            for clean_sym in cleaned:
                if clean_sym not in self._subscribed_symbols:
                    if (
                        self.max_symbols is not None
                        and len(self._subscribed_symbols) >= self.max_symbols
                    ):
                        raise AlpacaSubscriptionLimitError(
                            f"Alpaca Basic IEX feed is capped at {self.max_symbols} concurrent symbols; "
                            "upgrade to Algo Trader Plus ('sip') for unlimited symbols."
                        )
                    self._subscribed_symbols[clean_sym] = exch

        frame = {
            "action": "subscribe",
            "trades": cleaned,
            "quotes": cleaned,
            "bars": cleaned,
        }
        self._ctrl_queue.put(frame)
        return frame

    def unsubscribe(self, symbol: str | Iterable[str]) -> dict[str, Any]:
        """Remove one or more symbols from multiplexed subscriptions."""
        raw_syms = [symbol] if isinstance(symbol, str) else list(symbol)
        cleaned = [str(s or "").strip().upper() for s in raw_syms if str(s or "").strip()]
        with self._lock:
            for clean_sym in cleaned:
                self._subscribed_symbols.pop(clean_sym, None)
        frame = {"action": "unsubscribe", "trades": cleaned, "quotes": cleaned}
        self._ctrl_queue.put(frame)
        return frame

    async def _ws_loop(self, *, connect_fn: Any = None) -> None:
        if connect_fn is None:
            import websockets

            connect_fn = websockets.connect

        backoff_s = 0.5
        while not self._stop_event.is_set() and not self._closed:
            try:
                async with connect_fn(self.ws_url) as ws:
                    backoff_s = 0.5
                    await ws.send(json.dumps(self.build_auth_frame()))
                    with self._lock:
                        snapshot = sorted(self._subscribed_symbols.keys())
                    if snapshot:
                        await ws.send(
                            json.dumps(
                                {
                                    "action": "subscribe",
                                    "trades": snapshot,
                                    "quotes": snapshot,
                                    "bars": snapshot,
                                }
                            )
                        )
                    # Drain any stale control queue entries already captured in snapshot
                    while not self._ctrl_queue.empty():
                        try:
                            self._ctrl_queue.get_nowait()
                        except queue.Empty:
                            break

                    while not self._stop_event.is_set() and not self._closed:
                        while not self._ctrl_queue.empty():
                            try:
                                ctrl_frame = self._ctrl_queue.get_nowait()
                                await ws.send(json.dumps(ctrl_frame))
                            except queue.Empty:
                                break
                        try:
                            raw_msg = await asyncio.wait_for(ws.recv(), timeout=0.25)
                        except TimeoutError:
                            continue
                        if isinstance(raw_msg, bytes):
                            raw_msg = raw_msg.decode("utf-8", errors="ignore")
                        try:
                            parsed = json.loads(raw_msg)
                        except json.JSONDecodeError:
                            continue
                        items = parsed if isinstance(parsed, list) else [parsed]
                        for item in items:
                            if isinstance(item, Mapping):
                                self.handle_upstream_frame(item)
            except Exception as exc:
                if self._stop_event.is_set() or self._closed:
                    break
                logger.warning(f"[AlpacaWS] Upstream connection interrupted: {exc}")
                self._stop_event.wait(backoff_s)
                backoff_s = min(5.0, backoff_s * 2.0)

    def start_stream(self, *, connect_fn: Any = None) -> None:
        """Launch background asyncio thread streaming upstream Alpaca WebSocket ticks onto ZMQ."""
        with self._lock:
            if self._closed or (self._stream_thread is not None and self._stream_thread.is_alive()):
                return
            self._stop_event.clear()

            def _runner() -> None:
                asyncio.run(self._ws_loop(connect_fn=connect_fn))

            self._stream_thread = real_threading.Thread(
                target=_runner,
                name=f"alpaca-ws-{self.feed}",
                daemon=True,
            )
            self._stream_thread.start()

    def stop_stream(self) -> None:
        """Stop background upstream WebSocket loop cleanly."""
        self._stop_event.set()
        thr = self._stream_thread
        if thr is not None and thr.is_alive():
            thr.join(timeout=2.0)
        self._stream_thread = None

    def handle_upstream_frame(self, message: Mapping[str, Any]) -> bool:
        """Normalize an Alpaca ``t`` (trade) or ``q`` (quote) frame and publish to ZMQ."""
        msg_type = message.get("T")
        sym = str(message.get("S") or "").strip().upper()
        if not sym or msg_type not in {"t", "q", "b"}:
            return False

        with self._lock:
            exch = self._subscribed_symbols.get(sym, "US_EQUITY")

        oa_sym = sym.replace("/", "")
        if msg_type == "t":
            topic = f"{exch}_{oa_sym}_LTP"
            payload = {
                "symbol": oa_sym,
                "exchange": exch,
                "ltp": float(message.get("p") or 0.0),
                "volume": int(message.get("s") or 0),
                "timestamp": str(message.get("t") or ""),
            }
        else:
            topic = f"{exch}_{oa_sym}_QUOTE"
            payload = {
                "symbol": oa_sym,
                "exchange": exch,
                "bid": float(message.get("bp") or 0.0),
                "ask": float(message.get("ap") or 0.0),
                "ltp": float(message.get("c") or message.get("ap") or 0.0),
                "timestamp": str(message.get("t") or ""),
            }

        self.pub_socket.send_multipart(
            [topic.encode("utf-8"), json.dumps(payload).encode("utf-8")]
        )
        return True

    def close(self) -> None:
        """Stop upstream WS thread, release ZMQ socket, and free single-WebSocket account slot."""
        self.stop_stream()
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._zmq_connected = False
            self._subscribed_symbols.clear()
            try:
                self.pub_socket.close(linger=0)
            finally:
                with self._registry_lock:
                    self._active_streams.discard(self._stream_slot)
                if self._owns_context:
                    self._ctx.term()
