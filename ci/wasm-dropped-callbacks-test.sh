#!/usr/bin/env bash
# A connect that fails, or is dropped, leaves no callback behind for the browser to call. Requires
# Chrome. Run from the repository root (`cargo make test-wasm-dropped-callbacks`).
set -euo pipefail
OUT="$(mktemp)"
python3 ci/wasm_websocket_peers.py >"$OUT" &
PEERS_PID=$!
cleanup() { kill "$PEERS_PID" 2>/dev/null || true; rm -f "$OUT"; }
trap cleanup EXIT

for _ in $(seq 1 50); do
  grep -q ready "$OUT" && break
  kill -0 "$PEERS_PID" 2>/dev/null || { echo "ERROR: the peers failed to start"; exit 1; }
  sleep 0.2
done
grep -q ready "$OUT" || { echo "ERROR: the peers never listened"; exit 1; }

cd citadel_sdk
wasm-pack test --headless --chrome --release -- --locked --no-default-features \
  --test wasm_dropped_callbacks --test wasm_dropped_rtc_callbacks
