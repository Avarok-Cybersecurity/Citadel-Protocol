#!/usr/bin/env bash
# The browser WebTransport test (R6, S4) against a native wasm_test_server. Requires Chrome.
# Run from the repository root (`cargo make test-wasm-webtransport`).
set -euo pipefail
cargo build --locked --example wasm_test_server --features localhost-testing --release 2>&1

OUT="$(mktemp)"
WEBDRIVER="$(pwd)/citadel_sdk/webdriver.json"
./target/release/examples/wasm_test_server >"$OUT" &
SERVER_PID=$!
cleanup() { kill "$SERVER_PID" 2>/dev/null || true; rm -f "$OUT" "$WEBDRIVER"; }
trap cleanup EXIT

for _ in $(seq 1 50); do
  grep -q wt_spki_sha256_hex "$OUT" && break
  kill -0 "$SERVER_PID" 2>/dev/null || { echo "ERROR: Server failed to start"; exit 1; }
  sleep 0.2
done
SPKI_HEX="$(sed -n 's/.*"wt_spki_sha256_hex": "\([0-9a-f]*\)".*/\1/p' "$OUT")"
[ -n "$SPKI_HEX" ] || { echo "ERROR: the server printed no WebTransport key hash"; exit 1; }
SPKI_B64="$(printf '%s' "$SPKI_HEX" | xxd -r -p | base64)"

# Chrome trusts the server's per-run self-signed WebTransport key, and nothing else; without
# --origin-to-force-quic-on it never applies that trust to the QUIC handshake.
cat >"$WEBDRIVER" <<JSON
{"goog:chromeOptions": {"args": ["--ignore-certificate-errors-spki-list=$SPKI_B64", "--origin-to-force-quic-on=127.0.0.1:25524"]}}
JSON

cd citadel_sdk
wasm-pack test --headless --chrome --release -- --locked --no-default-features --test wasm_c2s_webtransport
echo "WASM WebTransport test passed!"
