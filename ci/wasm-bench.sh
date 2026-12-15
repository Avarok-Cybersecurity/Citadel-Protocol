#!/usr/bin/env bash
# B6: the SDK in the browser's build. Runs citadel_sdk/tests/wasm_bench.rs in Node (wasm-pack,
# release: fat LTO, simd128 from .cargo/config.toml) and measures its artefact as shipped:
# raw, after `wasm-opt -Oz --strip-debug` (ci/wasm-tools.env's binaryen), and that brotli'd.
# Every result is printed; with BENCH_RUNNER set each is appended to bench/history.jsonl.
#
# Usage (from the workspace root): BENCH_RUNNER=<machine> ci/wasm-bench.sh
set -euo pipefail

. ci/wasm-tools.env
have=$(wasm-opt --version | awk '{print $3}')
[ "$have" = "$WASM_OPT_VERSION" ] || { echo "wasm-opt $have, expected $WASM_OPT_VERSION (ci/wasm-tools.env)" >&2; exit 1; }

work=$(mktemp -d "${TMPDIR:-${RUNNER_TEMP:-.}}/wasm-bench.XXXXXX")
trap 'rm -rf "$work"' EXIT
(cd citadel_sdk && wasm-pack test --node --release -- --locked --no-default-features --test wasm_bench -- --nocapture) | tee "$work/run.txt"
grep -o 'BENCH_JSON {.*}' "$work/run.txt" | sed 's/^BENCH_JSON //' > "$work/lines.jsonl"
[ -s "$work/lines.jsonl" ] || { echo "the wasm bench printed no results" >&2; exit 1; }

# The same build wasm-pack ran, so this is a no-op compile that names the artefact.
(cd citadel_sdk && cargo test --locked --target wasm32-unknown-unknown --release --no-default-features --test wasm_bench --no-run --message-format=json) > "$work/build.json"
wasm=$(python3 ci/wasm-test-executables.py "$work/build.json" wasm_bench)
# The simd128 flag (.cargo/config.toml) reached the build: without SIMD enabled, binaryen refuses
# a module that uses it, and a build without the flag passes. (An env override of the target's
# rustflags merges with the file's, so only RUSTFLAGS can drop it.)
if wasm-opt --mvp-features --enable-bulk-memory --enable-mutable-globals --enable-nontrapping-float-to-int \
     --enable-sign-ext --enable-multivalue --enable-reference-types "$wasm" -o /dev/null 2>/dev/null; then
  echo "the wasm artefact uses no SIMD: the simd128 target feature did not reach the build" >&2
  exit 1
fi
raw=$(wc -c < "$wasm")
wasm-opt -Oz --strip-debug --enable-simd --enable-bulk-memory --enable-nontrapping-float-to-int \
  --enable-sign-ext --enable-mutable-globals "$wasm" -o "$work/opt.wasm"
opt=$(wc -c < "$work/opt.wasm")
br=$(brotli -c -q 11 "$work/opt.wasm" | wc -c)
for pair in "raw:$raw" "wasm_opt_Oz:$opt" "wasm_opt_Oz_brotli:$br"; do
  printf '{"suite":"b6_size","case":"wasm_bench/%s","p50":%s,"p99":%s,"p999":null,"unit":"bytes"}\n' \
    "${pair%%:*}" "${pair#*:}" "${pair#*:}" >> "$work/lines.jsonl"
done

python3 ci/bench_history.py append --lines "$work/lines.jsonl"
