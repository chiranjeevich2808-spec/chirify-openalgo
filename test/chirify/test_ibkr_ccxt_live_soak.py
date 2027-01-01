"""Interactive Broker Soak Certification Tests for IBKR Paper & CCXT Testnet Runtimes."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import threading
import time
from pathlib import Path
from typing import Any

import pytest
import zmq
from websockets.asyncio.server import serve as ws_serve
from websockets.sync.client import connect as ws_connect

from broker.ccxt.streaming.ccxt_adapter import CcxtWebSocketAdapter
from broker.ibkr.api.tws_gateway_probe import (
    TWSGatewayReadinessProbe,
    clear_last_ib_gateway_probe_result,
)
from broker.ibkr.streaming.ibkr_adapter import IbkrWebSocketAdapter
from database import strategy_module_db as store
from services.strategy_module import ack_reconciliation


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_ibkr_and_ccxt_websocket_to_zmq_sub_tick_streaming_soak() -> None:
    """Verify real TCP WebSocket tick ingestion flows end-to-end through both adapters to ZMQ SUB."""
    ws_port = _free_tcp_port()

    ctx = zmq.Context()
    sub_sock = ctx.socket(zmq.SUB)
    sub_sock.setsockopt(zmq.LINGER, 0)
    sub_sock.setsockopt(zmq.SUBSCRIBE, b"")
    sub_sock.bind("tcp://127.0.0.1:0")
    zmq_port = int(sub_sock.getsockopt_string(zmq.LAST_ENDPOINT).rsplit(":", 1)[1])

    ibkr_ws = IbkrWebSocketAdapter()
    ccxt_ws = CcxtWebSocketAdapter()
    ibkr_ws.initialize("ibkr", "soak_u1", {"zmq_host": "127.0.0.1", "zmq_port": zmq_port})
    ccxt_ws.initialize(
        "ccxt",
        "soak_u1",
        {"exchange_id": "bybit", "zmq_host": "127.0.0.1", "zmq_port": zmq_port},
    )
    ibkr_ws.connect()
    ccxt_ws.connect()
    ibkr_ws.subscribe("AAPL", "US_EQUITY")
    ccxt_ws.subscribe("BTC/USDT:USDT", "CRYPTO_SWAP")

    # Wait cleanly for ZeroMQ PUB/SUB subscription propagation on both adapters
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

    frames = []
    for i in range(15):
        frames.append(
            {
                "broker": "ibkr",
                "symbol": "AAPL",
                "exchange": "US_EQUITY",
                "ltp": 215.0 + i * 0.1,
                "bid": 214.95,
                "ask": 215.05,
                "volume": 500 + i,
            }
        )
        frames.append(
            {
                "broker": "ccxt",
                "symbol": "BTC/USDT:USDT",
                "exchange": "CRYPTO_SWAP",
                "last": 98500.0 + i * 5.0,
                "bid": 98495.0,
                "ask": 98505.0,
                "baseVolume": 20.0 + i,
            }
        )

    ws_ready = threading.Event()

    async def _handler(ws: Any) -> None:
        for frame in frames:
            await ws.send(json.dumps(frame))
        await ws.close()

    def _run_server() -> None:
        async def _main() -> None:
            async with ws_serve(_handler, "127.0.0.1", ws_port):
                ws_ready.set()
                await asyncio.sleep(2.5)

        asyncio.run(_main())

    srv = threading.Thread(target=_run_server, daemon=True)
    srv.start()
    assert ws_ready.wait(timeout=5.0)

    relayed = 0
    with ws_connect(f"ws://127.0.0.1:{ws_port}") as client:
        for raw in client:
            msg = json.loads(raw)
            if msg["broker"] == "ibkr":
                assert ibkr_ws.publish_tick(msg) is True
            else:
                assert ccxt_ws.publish_ticker(msg) is True
            relayed += 1

    received: list[tuple[str, dict[str, Any]]] = []
    deadline = time.monotonic() + 3.0
    while len(received) < relayed and time.monotonic() < deadline:
        if sub_sock.poll(timeout=150):
            topic_b, body_b = sub_sock.recv_multipart()
            topic = topic_b.decode("utf-8")
            if "__HANDSHAKE__" not in topic:
                received.append((topic, json.loads(body_b.decode("utf-8"))))

    try:
        assert relayed == 30
        assert len(received) == 30
        ibkr_msgs = [p for topic, p in received if topic == "US_EQUITY_AAPL_QUOTE"]
        ccxt_msgs = [p for topic, p in received if topic == "CRYPTO_SWAP_BTCUSDT_USDT_QUOTE"]
        assert len(ibkr_msgs) == 15 and ibkr_msgs[-1]["ltp"] == pytest.approx(216.4)
        assert len(ccxt_msgs) == 15 and ccxt_msgs[-1]["ltp"] == pytest.approx(98570.0)
    finally:
        ibkr_ws.disconnect()
        ccxt_ws.disconnect()
        sub_sock.close(linger=0)
        ctx.term()


def test_ibkr_and_ccxt_ack_reconciliation_and_tws_probe_recovery_soak(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify lost-ack repair against real strategy_module_db + TWS CLOSE_WAIT recovery cycle."""
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'soak_ack.db'}")
    store.db_session.remove()
    store.init_db()

    # 1. Multi-cycle TWSGatewayReadinessProbe hang & recovery transitions
    clear_last_ib_gateway_probe_result()
    clock_t = {"val": 100.0}
    sock_state = {"val": "ESTABLISHED"}
    recycled_events: list[str] = []
    probe = TWSGatewayReadinessProbe(
        req_current_time_fn=lambda: int(clock_t["val"]),
        socket_state_fn=lambda: sock_state["val"],
        hang_threshold_seconds=30.0,
        on_recycle_gateway=recycled_events.append,
        clock=lambda: clock_t["val"],
    )
    assert probe.check().healthy is True
    sock_state["val"] = "CLOSE_WAIT"
    clock_t["val"] = 132.0
    hung = probe.check()
    assert hung.healthy is False and hung.recycled is True and len(recycled_events) == 1
    sock_state["val"] = "ESTABLISHED"
    clock_t["val"] = 136.0
    assert probe.check().healthy is True
    clear_last_ib_gateway_probe_result()

    # 2. Lost-ack reconciliation soak for both IBKR and CCXT live runs
    import uuid

    created_strategies: list[int] = []
    created_run_ids: list[int] = []
    try:
        for idx, (broker_id, sym, exch, oid) in enumerate(
            (
                ("ibkr", "AAPL", "US_EQUITY", f"IB-SOAK-{uuid.uuid4().hex[:8]}"),
                ("ccxt", "ETH/USDT:USDT", "CRYPTO_SWAP", f"CCXT-SOAK-{uuid.uuid4().hex[:8]}"),
            ),
            start=1,
        ):
            strat, err = store.create_strategy(
                "soak_tester",
                {
                    "name": f"soak_{broker_id}_{idx}_{uuid.uuid4().hex[:6]}",
                    "underlying": sym,
                    "underlying_exchange": exch,
                    "product": "CNC",
                    "legs": [{"id": 1, "segment": "equity", "lots": 1, "position": "B"}],
                },
            )
            assert err is None and strat is not None
            created_strategies.append(strat["id"])
            run = store.create_run(strat["id"], mode="live", broker=broker_id)
            assert run is not None
            created_run_ids.append(run.id)

            ord_row = store.record_order(
                run.id,
                1,
                "entry",
                {"symbol": sym, "exchange": exch, "action": "BUY", "qty": 2, "status": "pending"},
            )
            assert ord_row is not None
            store.record_event(
                strat["id"],
                "soak_tester",
                "order_ack_unrecorded",
                f"Lost ack simulation for {broker_id}",
                run_id=run.id,
                leg_id=1,
                payload={
                    "version": 1,
                    "order_id": ord_row.id,
                    "run_id": run.id,
                    "leg_id": 1,
                    "accepted": True,
                    "status": "open",
                    "broker_order_id": oid,
                },
            )

            rep1 = ack_reconciliation.reconcile(run.id, replay_updates=False)
            assert rep1.repaired == 1
            assert rep1.unresolved_exposure == 0
            assert rep1.working_broker_ids == (oid,)

            # Idempotent second pass preserves binding
            rep2 = ack_reconciliation.reconcile(run.id, replay_updates=False)
            assert rep2.repaired == 0 and rep2.already_bound == 1

            reloaded = store.get_order(ord_row.id)
            assert reloaded is not None
            assert reloaded.status == "open"
            assert reloaded.broker_order_id == oid
    finally:
        for rid in created_run_ids:
            store.finish_run(rid, stop_reason="soak_done")
        for sid in created_strategies:
            store.set_strategy_status(sid, "stopped", None)
            store.delete_strategy(sid, "soak_tester")
        store.db_session.remove()


@pytest.mark.skipif(
    not os.environ.get("IBKR_CP_GATEWAY_URL") and not os.environ.get("CCXT_TESTNET_API_KEY"),
    reason="Live IBKR Paper Gateway / CCXT Testnet soak requires real broker staging credentials.",
)
def test_optional_live_ibkr_ccxt_staging_connectivity() -> None:
    from scripts.soak_ibkr_ccxt_brokers import run_live_soak

    res = run_live_soak()
    assert res["mode"] == "live"
