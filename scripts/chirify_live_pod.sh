#!/usr/bin/env bash
# Chirify live Execution Pod launcher (Analyzer Sandbox, managed mode).
#
#   scripts/chirify_live_pod.sh start   -> detached daemon (setsid/nohup), logs in $RUNTIME/logs
#   scripts/chirify_live_pod.sh stop
#   scripts/chirify_live_pod.sh status
#   scripts/chirify_live_pod.sh foreground   (used internally by `start`)
#
# All mutable runtime state (SQLite DBs, Historify DuckDB, WORM audit log, generated
# secrets) lives under CHIRIFY_RUNTIME_DIR (default /tmp/chirify_openalgo_runtime)
# so the git working tree stays clean.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNTIME="${CHIRIFY_RUNTIME_DIR:-/tmp/chirify_openalgo_runtime}"
if [ -n "${CHIRIFY_PYTHON:-}" ]; then
    PY="$CHIRIFY_PYTHON"
elif [ -x "$REPO_DIR/.venv/bin/python" ]; then
    PY="$REPO_DIR/.venv/bin/python"
elif [ -x "/home/antigravity/.venvs/chirify-openalgo/bin/python" ]; then
    PY="/home/antigravity/.venvs/chirify-openalgo/bin/python"
else
    PY="$(command -v python3)"
fi
PIDFILE="$RUNTIME/pod.pid"
LOGDIR="$RUNTIME/logs"
SECRETS="$RUNTIME/secrets.env"

mkdir -p "$RUNTIME" "$LOGDIR" "$RUNTIME/worm"
chmod 700 "$RUNTIME"

gen_secret() { "$PY" -c "import secrets; print(secrets.token_hex(32))"; }

if [ ! -s "$SECRETS" ]; then
    umask 077
    {
        echo "APP_KEY=$(gen_secret)"
        echo "API_KEY_PEPPER=$(gen_secret)"
        echo "FERNET_SALT=$(gen_secret)"
        echo "CHIRIFY_TENANT_BOOTSTRAP_PASSWORD=Cx$(gen_secret | cut -c1-24)!9a"
    } > "$SECRETS"
fi
set -a
# shellcheck disable=SC1090
. "$SECRETS"
set +a

# Loopback traffic must never traverse the VM's egress proxy; the IPv6 NO_PROXY literal
# also breaks httpx URL parsing, so normalise it for the pod process.
export NO_PROXY="127.0.0.1,localhost" no_proxy="127.0.0.1,localhost"

export CHIRIFY_MANAGED_POD=true
export CHIRIFY_TENANT_ID="${CHIRIFY_TENANT_ID:-tenant-live-001}"
export CHIRIFY_TENANT_ADMIN_USERNAME="${CHIRIFY_TENANT_ADMIN_USERNAME:-chirify_admin}"
export CHIRIFY_TENANT_ADMIN_EMAIL="${CHIRIFY_TENANT_ADMIN_EMAIL:-admin@chirify.io}"
export CHIRIFY_INTERNAL_OPS_TOKEN="${CHIRIFY_INTERNAL_OPS_TOKEN:-chirify-internal-ops-sync-token-2026}"
export CHIRIFY_ENTITLEMENT_SECRET="${CHIRIFY_ENTITLEMENT_SECRET:-chirify-prod-entitlement-hmac-secret-2026}"
export CHIRIFY_SSO_SECRET="${CHIRIFY_SSO_SECRET:-chirify-prod-pod-sso-hmac-secret-2026}"
export CHIRIFY_WORM_LOG_PATH="${CHIRIFY_WORM_LOG_PATH:-$RUNTIME/worm/chirify_worm_audit.jsonl}"
export CHIRIFY_SANDBOX_24X7="${CHIRIFY_SANDBOX_24X7:-true}"

export HISTORIFY_DATABASE_PATH="${HISTORIFY_DATABASE_PATH:-$RUNTIME/historify.duckdb}"
export DATABASE_URL="${DATABASE_URL:-sqlite:///$RUNTIME/openalgo.db}"
export SANDBOX_DATABASE_URL="${SANDBOX_DATABASE_URL:-sqlite:///$RUNTIME/sandbox.db}"
export LATENCY_DATABASE_URL="${LATENCY_DATABASE_URL:-sqlite:///$RUNTIME/latency.db}"
export LOGS_DATABASE_URL="${LOGS_DATABASE_URL:-sqlite:///$RUNTIME/logs.db}"
export HEALTH_DATABASE_URL="${HEALTH_DATABASE_URL:-sqlite:///$RUNTIME/health.db}"

export FLASK_HOST_IP="${FLASK_HOST_IP:-127.0.0.1}" FLASK_PORT="${FLASK_PORT:-5000}" FLASK_DEBUG="False" FLASK_ENV="production"
export HOST_SERVER="${HOST_SERVER:-http://${FLASK_HOST_IP}:${FLASK_PORT}}"
export WEBSOCKET_HOST="${WEBSOCKET_HOST:-127.0.0.1}" WEBSOCKET_PORT="${WEBSOCKET_PORT:-8765}"
export WEBSOCKET_URL="${WEBSOCKET_URL:-ws://${WEBSOCKET_HOST}:${WEBSOCKET_PORT}}"
export WEBSOCKET_PROXY_MODE="${WEBSOCKET_PROXY_MODE:-thread}"
export ZMQ_HOST="${ZMQ_HOST:-127.0.0.1}" ZMQ_PORT="${ZMQ_PORT:-5555}"
export WS_PING_INTERVAL=20 WS_PING_TIMEOUT=20
export LOG_DIR="${LOG_DIR:-$RUNTIME/logs}" LOG_TO_FILE=False LOG_COLORS=False
export CORS_ALLOWED_ORIGINS="${CORS_ALLOWED_ORIGINS:-http://${FLASK_HOST_IP}:${FLASK_PORT},http://127.0.0.1:5173,http://localhost:5173}"
export VALID_BROKERS="${VALID_BROKERS:-fivepaisa,fivepaisaxts,aliceblue,angel,arrow,compositedge,dhan,dhan_sandbox,definedge,deltaexchange,firstock,flattrade,fyers,groww,hdfcsecurities,hdfcsky,ibulls,iifl,iiflcapital,indmoney,jainamxts,kotak,motilal,mstock,nubra,nuvama,paytm,pocketful,rmoney,rupeezy,sahi,samco,shoonya,tradejini,tradesmart,upstox,wisdom,zebu,zerodha,alpaca,ibkr,ccxt}"
export MCP_HTTP_ENABLED="${MCP_HTTP_ENABLED:-False}"
export PYTHONUNBUFFERED=1 PYTHONPATH="$REPO_DIR"

cmd="${1:-start}"

case "$cmd" in
    bootstrap)
        cd "$REPO_DIR"
        "$PY" -m utils.startup_invariants
        "$PY" -m services.chirify_bootstrap_service
        "$PY" -m services.chirify_sandbox_bootstrap
        ;;
    foreground)
        cd "$REPO_DIR"
        "$PY" -m utils.startup_invariants
        "$PY" -m services.chirify_bootstrap_service
        "$PY" -m services.chirify_sandbox_bootstrap
        exec "$PY" app.py
        ;;
    start)
        if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
            echo "pod already running (pid $(cat "$PIDFILE"))"
            exit 0
        fi
        cd "$REPO_DIR"
        if command -v setsid >/dev/null 2>&1; then
            setsid nohup "$0" foreground > "$LOGDIR/pod.out.log" 2>&1 < /dev/null &
        else
            nohup "$0" foreground > "$LOGDIR/pod.out.log" 2>&1 < /dev/null &
        fi
        echo $! > "$PIDFILE"
        echo "pod starting (pid $(cat "$PIDFILE")); logs: $LOGDIR/pod.out.log"
        ;;
    stop)
        if [ -f "$PIDFILE" ]; then
            pid="$(cat "$PIDFILE")"
            pkill -TERM -P "$pid" 2>/dev/null || true
            kill -TERM "$pid" 2>/dev/null || true
            rm -f "$PIDFILE"
        fi
        ;;
    status)
        if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
            echo "running pid $(cat "$PIDFILE")"
        else
            echo "stopped"; exit 1
        fi
        ;;
    *) echo "usage: $0 {start|stop|status|foreground}" >&2; exit 2 ;;
esac
