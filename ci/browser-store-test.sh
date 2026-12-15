#!/usr/bin/env bash
# The browser file stores (OPFS and IndexedDB) in real browsers, in a dedicated Worker as the
# in-page agent runs them: the cases the native filesystem store passes, and the browser's own.
#
# Usage: ci/browser-store-test.sh <package.json whose node_modules hold Playwright> <engine>...
# Run from the repository root. wasm-bindgen-test-runner must be of Cargo.lock's wasm-bindgen
# version.
set -euo pipefail
playwright=$1
shift
[ "$#" -gt 0 ] || { echo "name at least one engine" >&2; exit 2; }
artifacts="$(mktemp)"
trap 'rm -f "$artifacts"' EXIT
tests=(browser_store browser_received_objects browser_full_store browser_account_store browser_account_deletion browser_dead_records)
args=()
for t in "${tests[@]}"; do args+=(--test "$t"); done
cargo test --locked -p citadel_user --target wasm32-unknown-unknown --no-default-features \
    --features browser-storage "${args[@]}" --no-run --message-format=json >"$artifacts"
executables="$(python3 ci/wasm-test-executables.py "$artifacts" "${tests[@]}")"
# Every suite in every engine, whichever fails.
failed=0
while read -r wasm; do
    # This one is about a browser with no room left, so it is given eight megabytes in all: room
    # for the account stores (Chromium holds a megabyte for each open OPFS slot), and little more.
    case $wasm in *browser_full_store*) export QUOTA_BYTES=8000000 ;; *) unset QUOTA_BYTES ;; esac
    PLAYWRIGHT_FROM="$playwright" TEST_PORT=28771 \
        node citadel_user/tests/browser/run.mjs "$wasm" "$@" || failed=1
done <<<"$executables"
exit "$failed"
