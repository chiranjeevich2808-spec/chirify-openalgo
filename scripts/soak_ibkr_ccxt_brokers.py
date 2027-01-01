#!/usr/bin/env python3
"""Interactive Staging Broker Soak Runner for IBKR Paper Gateway & CCXT Testnet.

Modes:
  --mode local-soak : Exercises real local WebSocket TCP tick streaming ->
                      IbkrWebSocketAdapter & CcxtWebSocketAdapter -> Loopback ZMQ SUB
                      bus verification -> TWSGatewayReadinessProbe recycle telemetry ->
                      real SQLite strategy_module_db + ack_reconciliation.reconcile().
  --mode live       : Connects to real IBKR Client Portal / TWS Paper Gateway and/or
                      CCXT Testnet (Binance/Bybit sandbox) when credentials are exported.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import zmq
from websockets.asyncio.server import serve as ws_serve
from websockets.sync.client import connect as ws_connect

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _pick_free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def run_local_soak(*, tick_cycles: int = 12) -> dict[str, Any]:
    """Run real WebSocket -> ZMQ -> TWS Probe -> ack_reconciliation soak locally."""
    import secrets

    with tempfile.TemporaryDirectory(prefix="chirify_ibkr_ccxt_soak_") as tmp:
        os.environ.setdefault("DATABASE_URL", f"sqlite:///{Path(tmp) / 'soak_oa.db'}")
        os.environ.setdefault("SANDBOX_DATABASE_URL", f"sqlite:///{Path(tmp) / 'soak_sb.db'}")
        os.environ.setdefault("API_KEY_PEPPER", secrets.token_hex(32))
        os.environ.setdefault("APP_KEY", secrets.token_hex(32))
        os.environ.setdefault("FERNET_SALT", secrets.token_hex(16))

        from broker.ccxt.streaming.ccxt_adapter import CcxtWebSocketAdapter
        from broker.ibkr.api.tws_gateway_probe import (
            TWSGatewayReadinessProbe,
            TWSPacingGovernor,
            clear_last_ib_gateway_probe_result,
        )
        from broker.ibkr.streaming.ibkr_adapter import IbkrWebSocketAdapter
        from database import strategy_module_db as store
        from services.strategy_module import ack_reconciliation

        ws_port = _pick_free_tcp_port()

        # 1. Bind genuine ZeroMQ SUB collector directly on 127.0.0.1:0 (no port race)
        ctx = zmq.Context()
        sub_sock = ctx.socket(zmq.SUB)
        sub_sock.setsockopt(zmq.LINGER, 0)
        sub_sock.setsockopt(zmq.SUBSCRIBE, b"")
        sub_sock.bind("tcp://127.0.0.1:0")
        zmq_port = int(sub_sock.getsockopt_string(zmq.LAST_ENDPOINT).rsplit(":", 1)[1])

        ibkr_ws = IbkrWebSocketAdapter()
        ccxt_ws = CcxtWebSocketAdapter()
        ibkr_ws.initialize("ibkr", "soak_user", {"zmq_host": "127.0.0.1", "zmq_port": zmq_port})
        ccxt_ws.initialize(
            "ccxt",
            "soak_user",
            {"exchange_id": "binance", "zmq_host": "127.0.0.1", "zmq_port": zmq_port},
        )
        ibkr_ws.connect()
        ccxt_ws.connect()
        ibkr_ws.subscribe("AAPL", "US_EQUITY")
        ibkr_ws.subscribe("ES", "FUTURES")
        ccxt_ws.subscribe("BTC/USDT:USDT", "CRYPTO_SWAP")
        ccxt_ws.subscribe("ETH/USDT:USDT", "CRYPTO_SWAP")

        # Complete ZeroMQ PUB/SUB slow-joiner subscription handshake on both adapters
        for _ in range(25):
            ibkr_ws.publish_tick({"symbol": "__HANDSHAKE__", "exchange": "US_EQUITY", "ltp": 1.0})
            if sub_sock.poll(timeout=20):
                sub_sock.recv_multipart()
                break
        for _ in range(25):
            ccxt_ws.publish_ticker({"symbol": "__HANDSHAKE__/USDT", "last": 1.0})
            if sub_sock.poll(timeout=20):
                sub_sock.recv_multipart()
                break
        while sub_sock.poll(timeout=10):
            sub_sock.recv_multipart()

        # 2. Spin up real local asyncio WebSocket tick server & stream live JSON frames
        ws_ready = threading.Event()
        frames_to_send: list[dict[str, Any]] = []
        for i in range(tick_cycles):
            frames_to_send.append(
                {
                    "broker": "ibkr",
                    "symbol": "AAPL",
                    "exchange": "US_EQUITY",
                    "ltp": round(215.0 + i * 0.15, 2),
                    "bid": round(214.95 + i * 0.15, 2),
                    "ask": round(215.05 + i * 0.15, 2),
                    "volume": 1000 + i * 10,
                }
            )
            frames_to_send.append(
                {
                    "broker": "ccxt",
                    "symbol": "BTC/USDT:USDT",
                    "exchange": "CRYPTO_SWAP",
                    "last": round(98000.0 + i * 12.5, 2),
                    "bid": round(97995.0 + i * 12.5, 2),
                    "ask": round(98005.0 + i * 12.5, 2),
                    "baseVolume": 45.0 + i,
                    "timestamp": int(time.time() * 1000),
                }
            )

        async def _ws_handler(websocket: Any) -> None:
            for msg in frames_to_send:
                await websocket.send(json.dumps(msg))
            await websocket.close()

        def _serve_ws() -> None:
            async def _runner() -> None:
                async with ws_serve(_ws_handler, "127.0.0.1", ws_port):
                    ws_ready.set()
                    await asyncio.sleep(3.0)

            asyncio.run(_runner())

        ws_thread = threading.Thread(target=_serve_ws, daemon=True)
        ws_thread.start()
        assert ws_ready.wait(timeout=5.0), "Local WebSocket server failed to start"

        ws_frames_relayed = 0
        with ws_connect(f"ws://127.0.0.1:{ws_port}") as client:
            for raw_msg in client:
                tick = json.loads(raw_msg)
                if tick.get("broker") == "ibkr":
                    assert ibkr_ws.publish_tick(tick) is True
                else:
                    assert ccxt_ws.publish_ticker(tick) is True
                ws_frames_relayed += 1

        # Drain ZMQ SUB socket with deadline
        received_topics: list[str] = []
        deadline = time.monotonic() + 3.0
        while len(received_topics) < ws_frames_relayed and time.monotonic() < deadline:
            if sub_sock.poll(timeout=150):
                topic_b, _payload_b = sub_sock.recv_multipart()
                topic = topic_b.decode("utf-8")
                if "__HANDSHAKE__" not in topic:
                    received_topics.append(topic)
        assert len(received_topics) == ws_frames_relayed

        ibkr_ws.disconnect()
        ccxt_ws.disconnect()
        sub_sock.close(linger=0)
        ctx.term()

        # 3. TWS Pacing Governor + Gateway Probe hang/recycle transition
        gov = TWSPacingGovernor(max_messages_per_second=45)
        for _ in range(10):
            gov.acquire()

        clear_last_ib_gateway_probe_result()
        now_box = {"t": 100.0}
        sock_box = {"state": "ESTABLISHED"}
        recycled: list[str] = []
        probe = TWSGatewayReadinessProbe(
            req_current_time_fn=lambda: int(now_box["t"]),
            socket_state_fn=lambda: sock_box["state"],
            hang_threshold_seconds=30.0,
            on_recycle_gateway=recycled.append,
            clock=lambda: now_box["t"],
        )
        ok_res = probe.check()
        sock_box["state"] = "CLOSE_WAIT"
        now_box["t"] = 135.0
        hang_res = probe.check()
        sock_box["state"] = "ESTABLISHED"
        now_box["t"] = 140.0
        recovered_res = probe.check()
        clear_last_ib_gateway_probe_result()

        # 4. Real Strategy DB + Lost-Ack Recovery via ack_reconciliation.reconcile()
        store.init_db()
        repaired_total = 0
        for broker_name, sym, exch, broker_oid in (
            ("ibkr", "AAPL", "US_EQUITY", "IBKR-SOAK-9001"),
            ("ccxt", "BTC/USDT:USDT", "CRYPTO_SWAP", "CCXT-SOAK-9002"),
        ):
            strat, err = store.create_strategy(
                "soak_user",
                {
                    "name": f"soak_{broker_name}_{int(time.time() * 1000)}",
                    "underlying": sym,
                    "underlying_exchange": exch,
                    "product": "CNC",
                    "legs": [{"id": 1, "segment": "equity", "lots": 1, "position": "B"}],
                },
            )
            assert err is None and strat is not None
            run = store.create_run(strat["id"], mode="live", broker=broker_name)
            assert run is not None
            order = store.record_order(
                run.id,
                1,
                "entry",
                {"symbol": sym, "exchange": exch, "action": "BUY", "qty": 1, "status": "pending"},
            )
            assert order is not None
            store.record_event(
                strat["id"],
                "soak_user",
                "order_ack_unrecorded",
                f"Simulated lost ack for {broker_name}",
                run_id=run.id,
                leg_id=1,
                payload={
                    "version": 1,
                    "order_id": order.id,
                    "run_id": run.id,
                    "leg_id": 1,
                    "accepted": True,
                    "status": "open",
                    "broker_order_id": broker_oid,
                },
            )
            first_rep = ack_reconciliation.reconcile(run.id)
            second_rep = ack_reconciliation.reconcile(run.id)
            assert first_rep.repaired == 1 and first_rep.unresolved_exposure == 0
            assert second_rep.already_bound == 1 and second_rep.repaired == 0
            repaired_total += first_rep.repaired

        return {
            "mode": "local-soak",
            "ws_frames_relayed": ws_frames_relayed,
            "zmq_frames_received": len(received_topics),
            "ibkr_probe_transitions": [ok_res.healthy, hang_res.recycled, recovered_res.healthy],
            "tws_recycles": len(recycled),
            "ack_orders_repaired": repaired_total,
            "status": "passed",
        }


def run_live_soak() -> dict[str, Any]:
    """Probe live configured IBKR Client Portal/TWS Paper and/or CCXT Testnet endpoints."""
    ibkr_url = os.environ.get("IBKR_CP_GATEWAY_URL", "").strip().rstrip("/")
    ccxt_ex_id = os.environ.get("CCXT_TESTNET_EXCHANGE", "binance").strip().lower()
    ccxt_key = os.environ.get("CCXT_TESTNET_API_KEY", "").strip()
    ccxt_secret = os.environ.get("CCXT_TESTNET_API_SECRET", "").strip()

    if not ibkr_url and not (ccxt_key and ccxt_secret):
        raise RuntimeError(
            "Live broker soak requires IBKR_CP_GATEWAY_URL and/or CCXT_TESTNET_API_KEY + CCXT_TESTNET_API_SECRET."
        )

    report: dict[str, Any] = {"mode": "live", "ibkr": None, "ccxt": None}
    if ibkr_url:
        with httpx.Client(verify=False, timeout=10.0) as client:
            tickle = client.post(f"{ibkr_url}/v1/api/tickle")
            accts = client.get(f"{ibkr_url}/v1/api/iserver/accounts")
            report["ibkr"] = {
                "gateway_url": ibkr_url,
                "tickle_status": tickle.status_code,
                "accounts_status": accts.status_code,
            }

    if ccxt_key and ccxt_secret:
        import ccxt  # type: ignore[import-untyped]

        ex_cls = getattr(ccxt, ccxt_ex_id)
        ex = ex_cls({"apiKey": ccxt_key, "secret": ccxt_secret, "enableRateLimit": True})
        ex.set_sandbox_mode(True)
        markets = ex.load_markets()
        ticker = ex.fetch_ticker("BTC/USDT")
        report["ccxt"] = {
            "exchange": ccxt_ex_id,
            "sandbox_mode": True,
            "markets_count": len(markets),
            "btc_usdt_last": ticker.get("last"),
        }
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Chirify IBKR & CCXT Staging Soak Runner")
    parser.add_argument(
        "--mode",
        choices=("local-soak", "live"),
        default="local-soak",
        help="Run real local WebSocket/ZMQ/ack_reconciliation soak or connect to live IBKR/CCXT testnet.",
    )
    parser.add_argument("--cycles", type=int, default=12, help="Number of dual-broker tick cycles.")
    args = parser.parse_args()

    try:
        res = run_live_soak() if args.mode == "live" else run_local_soak(tick_cycles=args.cycles)
        print(json.dumps(res, indent=2))
        return 0
    except Exception as exc:
        print(json.dumps({"status": "failed", "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
