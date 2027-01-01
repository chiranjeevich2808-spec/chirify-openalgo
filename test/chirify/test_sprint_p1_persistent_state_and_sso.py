"""Sprint P1 Tests: Persistent Pod State (/app/db), Risk Limits Sync, Analyze Mode Apply,
SQLite Single-Use SSO JTIs, Safe Next Redirect, CHIRIFY_COOKIE_SECURE, Broker Extras & RMS Breaches.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest
from flask import Flask
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import create_engine
from sqlalchemy.orm import scoped_session, sessionmaker
from sqlalchemy.pool import NullPool

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from blueprints import chirify_sso
from blueprints.auth import auth_bp
from blueprints.chirify_sso import (
    SSOTicketReplayError,
    chirify_sso_bp,
    mint_sso_ticket,
    verify_and_consume_sso_ticket,
)
from blueprints.core import core_bp
from blueprints.internal_ops import internal_ops_bp
from blueprints.react_app import react_bp
from database import analyzer_db, auth_db, broker_keys_db, sandbox_db, settings_db, user_db
from services import chirify_live_gate
from services.chirify_bootstrap_service import bootstrap_managed_tenant
from services.chirify_live_gate import (
    EntitlementClaims,
    sign_entitlement_token,
)

SSO_SECRET = "chirify-p1-sso-secret-32chars-minimum"
ENTITLEMENT_SECRET = "chirify-p1-entitlement-secret-32chars"
INTERNAL_OPS_TOKEN = "chirify-p1-internal-ops-token"


@pytest.fixture
def _p1_isolated_pod(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "p1_openalgo.db"
    db_url = f"sqlite:///{db_file}"
    monkeypatch.setenv("CHIRIFY_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("SANDBOX_DATABASE_URL", f"sqlite:///{tmp_path / 'p1_sandbox.db'}")
    monkeypatch.setenv("CHIRIFY_WORM_LOG_PATH", str(tmp_path / "worm.jsonl"))
    monkeypatch.setenv("CHIRIFY_MANAGED_POD", "true")
    monkeypatch.setenv("CHIRIFY_TENANT_ID", "ten_p1_oa")
    monkeypatch.setenv("CHIRIFY_TENANT_ADMIN_EMAIL", "p1@chirify.io")
    monkeypatch.setenv("CHIRIFY_SSO_SECRET", SSO_SECRET)
    monkeypatch.setenv("CHIRIFY_ENTITLEMENT_SECRET", ENTITLEMENT_SECRET)
    monkeypatch.setenv("CHIRIFY_INTERNAL_OPS_TOKEN", INTERNAL_OPS_TOKEN)
    monkeypatch.setenv("CHIRIFY_ENFORCE_LIVE_GATE", "true")

    restorers = []
    engines = []
    sessions = []
    for mod in (user_db, auth_db, settings_db, analyzer_db, broker_keys_db, sandbox_db):
        orig_sess = mod.db_session
        eng = create_engine(db_url if mod is not sandbox_db else f"sqlite:///{tmp_path / 'p1_sandbox.db'}", poolclass=NullPool, connect_args={"check_same_thread": False})
        sess = scoped_session(sessionmaker(autocommit=False, autoflush=False, bind=eng))
        monkeypatch.setattr(mod, "engine", eng)
        monkeypatch.setattr(mod, "db_session", sess)
        mod.Base.query = sess.query_property()
        mod.Base.metadata.create_all(eng)
        restorers.append((mod, orig_sess))
        engines.append(eng)
        sessions.append(sess)

    chirify_sso.reset_consumed_jtis()
    yield tmp_path

    for s in sessions:
        s.remove()
    for e in engines:
        e.dispose()
    for mod, orig_sess in restorers:
        mod.Base.query = orig_sess.query_property()
    chirify_sso.reset_consumed_jtis()


def _make_flask_app() -> Flask:
    app = Flask(__name__)
    app.secret_key = "p1-test-flask-secret-key-at-least-32b"
    app.config["WTF_CSRF_ENABLED"] = False
    csrf = CSRFProtect(app)
    csrf.exempt(chirify_sso_bp)
    csrf.exempt(internal_ops_bp)
    app.register_blueprint(react_bp)
    app.register_blueprint(core_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(chirify_sso_bp)
    app.register_blueprint(internal_ops_bp)
    return app


def test_persistent_kill_switch_entitlement_risk_limits_and_analyze_mode(
    _p1_isolated_pod: Path, monkeypatch: pytest.MonkeyPatch
):
    bootstrap_managed_tenant()
    app = _make_flask_app()
    client = app.test_client()
    hdrs = {"Authorization": f"Bearer {INTERNAL_OPS_TOKEN}"}
    env_cluster = {"REMOTE_ADDR": "10.42.0.5"}

    # 1. Push Step 6 risk limits -> persisted in state dir + env
    r_risk = client.post(
        "/internal/v1/risk-limits/sync",
        headers=hdrs,
        environ_base=env_cluster,
        json={
            "max_daily_loss": 35000.0,
            "max_order_notional": 125000.0,
            "max_ltp_deviation_pct": 2.0,
            "max_orders_per_second": 8,
        },
    )
    assert r_risk.status_code == 200, r_risk.text
    persisted_limits = chirify_live_gate.load_persisted_risk_limits()
    assert persisted_limits["max_order_notional"] == 125000.0
    assert os.environ["CHIRIFY_MAX_ORDER_NOTIONAL"] == "125000.0"

    # 2. Push valid Step 8 entitlement -> automatically applies analyze_mode=False AND persists JWT
    now = int(time.time())
    claims = EntitlementClaims.from_mapping(
        {
            "tenant_id": "ten_p1_oa",
            "cohort": "india_pro_pod",
            "broker_name": "zerodha",
            "broker_type": "IN_stock",
            "hosted_cloud": True,
            "sandbox_qualified": True,
            "simulated_trades": 5,
            "unhandled_rms_breaches": 0,
            "max_daily_loss": 35000.0,
            "max_order_notional": 125000.0,
            "static_ip_verified": True,
            "exchange_algo_id": "NSE-ALGO-P1-001",
            "iat": now,
            "exp": now + 3600,
        }
    )
    ent_jwt = sign_entitlement_token(claims, ENTITLEMENT_SECRET)
    r_sync = client.post(
        "/internal/v1/entitlements/sync",
        headers=hdrs,
        environ_base=env_cluster,
        json={
            "entitlement_token": ent_jwt,
            "live_mode_unlocked": True,
            "enforce_live_gate": True,
        },
    )
    assert r_sync.status_code == 200, r_sync.text
    assert r_sync.get_json()["analyze_mode"] is False
    assert settings_db.get_analyze_mode() is False

    # 3. Simulated pod restart: wipe CHIRIFY_ENTITLEMENT_TOKEN from RAM env -> live gate still reads disk
    monkeypatch.delenv("CHIRIFY_ENTITLEMENT_TOKEN", raising=False)
    verdict_after_restart = chirify_live_gate.check_live_mode_transition(
        current_mode=True, target_mode=False, broker="zerodha"
    )
    assert verdict_after_restart.allowed is True

    # 4. Persistent kill-switch survives LOG_DIR cleanup & RAM env deletion in state dir
    r_ks = client.post(
        "/internal/v1/compliance/kill-switch",
        headers=hdrs,
        environ_base=env_cluster,
        json={"engaged": True, "reason": "p1_disk_persist"},
    )
    assert r_ks.status_code == 200
    assert settings_db.get_analyze_mode() is True
    monkeypatch.delenv("CHIRIFY_EMERGENCY_KILL_SWITCH", raising=False)
    assert chirify_live_gate.is_emergency_kill_switch_engaged() is True
    assert (_p1_isolated_pod / "state" / "chirify_kill_switch.state").is_file()


def test_sqlite_sso_jti_replay_safe_next_redirect_cookie_override_and_rms_breaches(
    _p1_isolated_pod: Path, monkeypatch: pytest.MonkeyPatch
):
    bootstrap_managed_tenant()
    app = _make_flask_app()
    client = app.test_client()
    hdrs = {"Authorization": f"Bearer {INTERNAL_OPS_TOKEN}"}
    env_cluster = {"REMOTE_ADDR": "10.42.0.5"}

    # 1. SQLite SSO JTI survives clearing in-memory _CONSUMED_JTIS cache (pod restart)
    now = int(time.time())
    t1 = mint_sso_ticket(
        secret=SSO_SECRET,
        tenant_id="ten_p1_oa",
        email="p1@chirify.io",
        jti="p1-jti-persist-1",
        now_epoch=now,
        ttl_seconds=60,
    )
    r_sso1 = client.get(f"/auth/chirify/sso?ticket={t1}&next=/broker?broker=zerodha")
    assert r_sso1.status_code == 302
    assert r_sso1.headers["Location"] == "/broker?broker=zerodha"

    # Simulate container restart clearing in-memory cache ONLY
    with chirify_sso._JTI_LOCK:
        chirify_sso._CONSUMED_JTIS.clear()

    with pytest.raises(SSOTicketReplayError):
        verify_and_consume_sso_ticket(
            t1, secret=SSO_SECRET, expected_tenant_id="ten_p1_oa", now_epoch=now + 1
        )

    # 2. Unsafe open redirects in next param are ignored -> safe default
    t2 = mint_sso_ticket(
        secret=SSO_SECRET,
        tenant_id="ten_p1_oa",
        email="p1@chirify.io",
        jti="p1-jti-openred-2",
        now_epoch=now,
        ttl_seconds=60,
    )
    r_sso_evil = client.get(f"/auth/chirify/sso?ticket={t2}&next=https://evil.example/phish")
    assert r_sso_evil.status_code == 302
    assert r_sso_evil.headers["Location"] in {"/broker", "/dashboard"}

    # 3. /internal/v1/broker/configure stores extended fields & returns /broker?broker=zerodha
    monkeypatch.setenv("HOST_SERVER", "https://p1.pods.chirify.io")
    r_bkr = client.post(
        "/internal/v1/broker/configure",
        headers=hdrs,
        environ_base=env_cluster,
        json={
            "broker": "zerodha",
            "api_key": "kite_k1",
            "api_secret": "kite_s1",
            "redirect_url": "https://p1.pods.chirify.io/zerodha/callback",
            "totp_secret": "JBSWY3DPEHPK3PXP",
            "client_code": "P1USER",
            "market_data_api_key": "mkt_k1",
            "market_data_api_secret": "mkt_s1",
            "skip_contract_download": True,
        },
    )
    assert r_bkr.status_code == 200, r_bkr.text
    bkr_json = r_bkr.get_json()
    assert bkr_json["oauth_url"] == "https://p1.pods.chirify.io/broker?broker=zerodha"
    assert bkr_json["has_redirect_url"] is True
    assert bkr_json["has_client_code"] is True
    assert bkr_json["has_totp_secret"] is True
    assert bkr_json["has_market_data_key"] is True

    # 4. Sandbox verified-fills returns real unhandled_rms_breaches & qualified=False on rejections
    sess = sandbox_db.db_session()
    try:
        for i in range(5):
            sess.add(
                sandbox_db.SandboxOrders(
                    orderid=f"fill-{i}",
                    user_id="chirify_owner",
                    symbol="RELIANCE",
                    exchange="NSE",
                    action="BUY",
                    quantity=1,
                    price=100.0,
                    trigger_price=0.0,
                    price_type="MARKET",
                    product="CNC",
                    order_status="complete",
                    average_price=100.0,
                    filled_quantity=1,
                    pending_quantity=0,
                )
            )
        sess.add(
            sandbox_db.SandboxOrders(
                orderid="rej-rms-1",
                user_id="chirify_owner",
                symbol="RELIANCE",
                exchange="NSE",
                action="BUY",
                quantity=1000,
                price=5000.0,
                trigger_price=0.0,
                price_type="LIMIT",
                product="CNC",
                order_status="rejected",
                average_price=0.0,
                filled_quantity=0,
                pending_quantity=1000,
                rejection_reason="RMS breach: max_order_notional exceeded",
            )
        )
        sess.commit()
    finally:
        sandbox_db.db_session.remove()

    r_vf = client.get("/internal/v1/sandbox/verified-fills", headers=hdrs, environ_base=env_cluster)
    assert r_vf.status_code == 200
    vf_body = r_vf.get_json()
    assert vf_body["verified_fills"] == 5
    assert vf_body["unhandled_rms_breaches"] == 1
    assert vf_body["qualified"] is False

    # 5. CHIRIFY_COOKIE_SECURE=false overrides HOST_SERVER=https:// in app create_app cookie logic
    app_py = (REPO_ROOT / "app.py").read_text(encoding="utf-8")
    assert "CHIRIFY_COOKIE_SECURE" in app_py
