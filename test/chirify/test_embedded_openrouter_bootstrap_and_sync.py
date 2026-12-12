"""Tests for Auto-Embedded OpenRouter Sub-Key Provisioning on Pod Bootstrap and Live Internal Sync."""

from __future__ import annotations

from pathlib import Path

import pytest
from flask import Flask
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import create_engine
from sqlalchemy.orm import scoped_session, sessionmaker
from sqlalchemy.pool import NullPool

from blueprints.internal_ops import internal_ops_bp
from database import agent_db, analyzer_db, auth_db, settings_db, user_db
from services.chirify_bootstrap_service import bootstrap_managed_tenant
from services.chirify_openrouter import (
    OpenRouterKeyRegionMismatchError,
    get_embedded_openrouter_status,
    seed_embedded_openrouter_provider,
)
from subscribers import worm_audit_subscriber
from subscribers.worm_audit_subscriber import WormAuditWriter, verify_worm_chain

INTERNAL_OPS_TOKEN = "chirify-internal-ops-openrouter-test-token-2026"


@pytest.fixture(autouse=True)
def _isolated_openrouter_pod_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "pod_openrouter.db"
    worm_file = tmp_path / "worm_openrouter.jsonl"
    db_url = f"sqlite:///{db_file}"

    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("CHIRIFY_WORM_LOG_PATH", str(worm_file))
    monkeypatch.setenv("API_KEY_PEPPER", "test-pepper-openrouter-2026-secure-seed-32chars")
    monkeypatch.delenv("CHIRIFY_MANAGED_POD", raising=False)
    monkeypatch.delenv("CHIRIFY_TENANT_ID", raising=False)
    monkeypatch.delenv("CHIRIFY_TENANT_ADMIN_EMAIL", raising=False)
    monkeypatch.delenv("CHIRIFY_TENANT_ADMIN_USERNAME", raising=False)
    monkeypatch.delenv("CHIRIFY_TENANT_BOOTSTRAP_PASSWORD", raising=False)
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.delenv("OPENROUTER_RESIDENCY", raising=False)
    monkeypatch.delenv("OPENROUTER_DEFAULT_MODEL", raising=False)
    monkeypatch.delenv("OPENROUTER_MONTHLY_LIMIT_USD", raising=False)
    monkeypatch.delenv("CHIRIFY_INTERNAL_OPS_TOKEN", raising=False)

    restorers = []
    engines = []
    sessions = []

    for mod in (user_db, auth_db, settings_db, analyzer_db, agent_db):
        orig_session = mod.db_session
        tmp_engine = create_engine(
            db_url,
            poolclass=NullPool,
            connect_args={"check_same_thread": False},
        )
        tmp_session = scoped_session(
            sessionmaker(autocommit=False, autoflush=False, bind=tmp_engine)
        )
        monkeypatch.setattr(mod, "engine", tmp_engine)
        monkeypatch.setattr(mod, "db_session", tmp_session)
        mod.Base.query = tmp_session.query_property()
        engines.append(tmp_engine)
        sessions.append(tmp_session)
        restorers.append((mod, orig_session))

    fresh_worm = WormAuditWriter(worm_file, fsync=False)
    monkeypatch.setattr(worm_audit_subscriber, "_default_writer", fresh_worm)

    user_db.username_cache.clear()
    settings_db.clear_settings_cache()

    yield {"db_file": db_file, "worm_file": worm_file}

    for sess in sessions:
        sess.remove()
    for eng in engines:
        eng.dispose()
    for mod, orig_session in restorers:
        mod.Base.query = orig_session.query_property()

    user_db.username_cache.clear()
    settings_db.clear_settings_cache()


def _build_internal_ops_app() -> Flask:
    app = Flask(__name__)
    app.secret_key = "test-openrouter-sync-secret-" + ("z" * 32)
    app.config["WTF_CSRF_ENABLED"] = True
    csrf = CSRFProtect(app)
    app.register_blueprint(internal_ops_bp)
    csrf.exempt(internal_ops_bp)
    return app


def test_bootstrap_managed_tenant_auto_embeds_openrouter_subkey_and_models(
    monkeypatch: pytest.MonkeyPatch, _isolated_openrouter_pod_state: dict[str, Path]
) -> None:
    subkey = "sk-or-v1-tenant-starter-key-9988776655"
    monkeypatch.setenv("CHIRIFY_MANAGED_POD", "true")
    monkeypatch.setenv("CHIRIFY_TENANT_ID", "ten_or_boot_01")
    monkeypatch.setenv("CHIRIFY_TENANT_ADMIN_EMAIL", "trader@chirify.in")
    monkeypatch.setenv("CHIRIFY_TENANT_ADMIN_USERNAME", "trader_in")
    monkeypatch.setenv("CHIRIFY_TENANT_BOOTSTRAP_PASSWORD", "BootstrapPass!2026")
    monkeypatch.setenv("OPENROUTER_API_KEY", subkey)
    monkeypatch.setenv("OPENROUTER_RESIDENCY", "IN")
    monkeypatch.setenv("OPENROUTER_DEFAULT_MODEL", "anthropic/claude-sonnet-4")
    monkeypatch.setenv("OPENROUTER_MONTHLY_LIMIT_USD", "2.50")

    result = bootstrap_managed_tenant()
    assert result["bootstrapped"] is True
    assert result["openrouter_embedded"] is True

    status = get_embedded_openrouter_status()
    assert status["embedded"] is True
    assert status["has_api_key"] is True
    assert status["residency"] == "IN"
    assert status["base_url"] == "https://openrouter.ai/api/v1"
    assert status["monthly_limit_usd"] == pytest.approx(2.50, abs=0.001)
    assert status["disabled"] is False
    assert status["default_model"] == "anthropic/claude-sonnet-4"
    assert status["models_count"] >= 3
    assert status["agent_configured"] is True

    # Verify stored provider secret decrypts back to the tenant sub-key
    stored = agent_db.get_secret(agent_db.provider_secret_name("openai_compatible"))
    assert stored == subkey

    # Verify WORM audit chain is valid and NEVER leaks the plaintext sub-key
    worm_file = _isolated_openrouter_pod_state["worm_file"]
    assert verify_worm_chain(worm_file).valid is True
    assert subkey not in worm_file.read_text(encoding="utf-8")


def test_seed_embedded_openrouter_enforces_regional_workspace_key_isolation() -> None:
    with pytest.raises(OpenRouterKeyRegionMismatchError):
        seed_embedded_openrouter_provider(
            api_key="sk-or-v1-us-wrong-region-key-1234",
            residency="EU",
        )


def test_internal_ops_openrouter_sync_and_status_endpoints(
    monkeypatch: pytest.MonkeyPatch, _isolated_openrouter_pod_state: dict[str, Path]
) -> None:
    monkeypatch.setenv("CHIRIFY_INTERNAL_OPS_TOKEN", INTERNAL_OPS_TOKEN)
    app = _build_internal_ops_app()
    client = app.test_client()

    # 1. Unauthenticated request rejected
    unauth = client.post(
        "/internal/v1/openrouter/sync",
        json={"api_key": "sk-or-v1-unauth-1234"},
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
    )
    assert unauth.status_code in {401, 403}

    # 2. Public IP rejected even with valid token
    public_ip = client.post(
        "/internal/v1/openrouter/sync",
        headers={"Authorization": f"Bearer {INTERNAL_OPS_TOKEN}"},
        json={"api_key": "sk-or-v1-public-ip-1234"},
        environ_base={"REMOTE_ADDR": "8.8.8.8"},
    )
    assert public_ip.status_code == 403

    # 3. Valid sync from control plane (private IP + Bearer token) embeds sub-key & credit limits
    recharged_key = "sk-or-v1-recharged-subkey-abc123def456"
    sync_ok = client.post(
        "/internal/v1/openrouter/sync",
        headers={"Authorization": f"Bearer {INTERNAL_OPS_TOKEN}"},
        json={
            "api_key": recharged_key,
            "residency": "IN",
            "inference_endpoint": "openrouter.ai",
            "default_model": "anthropic/claude-sonnet-4",
            "monthly_limit_usd": 15.5,
            "usage_usd": 2.1,
            "remaining_usd": 13.4,
            "disabled": False,
        },
        environ_base={"REMOTE_ADDR": "10.0.2.15"},
    )
    assert sync_ok.status_code == 200, sync_ok.get_data(as_text=True)
    body = sync_ok.get_json()
    assert body["status"] == "ok"
    assert body["openrouter"]["embedded"] is True
    assert body["openrouter"]["monthly_limit_usd"] == pytest.approx(15.5, abs=0.001)
    assert body["openrouter"]["remaining_usd"] == pytest.approx(13.4, abs=0.001)
    assert body["openrouter"]["disabled"] is False

    # 4. GET /internal/v1/openrouter/status reflects updated telemetry without leaking key
    status_res = client.get(
        "/internal/v1/openrouter/status",
        headers={"Authorization": f"Bearer {INTERNAL_OPS_TOKEN}"},
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
    )
    assert status_res.status_code == 200
    status_json = status_res.get_json()
    or_status = status_json.get("openrouter", status_json)
    assert or_status["has_api_key"] is True
    assert or_status["monthly_limit_usd"] == pytest.approx(15.5, abs=0.001)
    assert recharged_key not in status_res.get_data(as_text=True)

    # 5. Disable pod AI when credits are exhausted (without overwriting stored key)
    disable_res = client.post(
        "/internal/v1/openrouter/sync",
        headers={"Authorization": f"Bearer {INTERNAL_OPS_TOKEN}"},
        json={
            "residency": "IN",
            "monthly_limit_usd": 15.5,
            "usage_usd": 15.5,
            "remaining_usd": 0.0,
            "disabled": True,
        },
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
    )
    assert disable_res.status_code == 200
    assert disable_res.get_json()["openrouter"]["disabled"] is True

    # 6. WORM audit log contains sync events, valid hash chain, and ZERO plaintext API keys
    worm_file = _isolated_openrouter_pod_state["worm_file"]
    assert verify_worm_chain(worm_file).valid is True
    assert recharged_key not in worm_file.read_text(encoding="utf-8")
