#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

BACKEND_ADDR="${BACKEND_ADDR:-127.0.0.1:9000}"
WAF_ADDR="${WAF_ADDR:-127.0.0.1:8080}"
RULES="${RULES:-examples/owasp-core.waf}"

echo "building release binaries..."
cargo build --release -p waf-cli -p waf-testbed

WAF_BIN="target/release/waf"
TB_BIN="target/release/waf-testbed"

cleanup() {
    [ -n "${BACKEND_PID:-}" ] && kill "$BACKEND_PID" 2>/dev/null || true
    [ -n "${PROXY_PID:-}" ] && kill "$PROXY_PID" 2>/dev/null || true
}
trap cleanup EXIT

echo "starting vulnerable backend on $BACKEND_ADDR"
"$TB_BIN" backend --listen "$BACKEND_ADDR" >/tmp/waf-testbed-backend.log 2>&1 &
BACKEND_PID=$!

echo "starting WAF proxy on $WAF_ADDR -> http://$BACKEND_ADDR"
RUST_LOG=info "$WAF_BIN" serve "$RULES" --listen "$WAF_ADDR" --upstream "http://$BACKEND_ADDR" \
    >/tmp/waf-proxy.log 2>&1 &
PROXY_PID=$!

for _ in $(seq 1 50); do
    if curl -s -o /dev/null "http://$WAF_ADDR/" 2>/dev/null; then break; fi
    sleep 0.1
done

"$TB_BIN" attack --direct "http://$BACKEND_ADDR" --waf "http://$WAF_ADDR" --verbose
