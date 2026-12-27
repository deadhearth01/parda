#!/usr/bin/env bash
# AI websites in a real browser, end to end: Chromium opens every site parda
# filters by default and chats there by fetch, form post and WebSocket. A
# mock on this computer plays all the sites, which must never see the
# personal data; the page must show it.
#
#   scripts/e2e-browser.sh        # needs Playwright (NODE_PATH) and certutil
#
# The browser trusts parda's certificate the way `parda protect` sets it up
# (its own home folder is used). Needs no network.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${PARDA_BIN:-$ROOT/target/debug}"
PARDA="$BIN/parda"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/parda-browser.XXXXXX")"
PORT="${E2E_MOCK_PORT:-19921}"
export HOME="$WORK/home" PARDA_HOME="$WORK/parda"
mkdir -p "$HOME" "$PARDA_HOME"
unset XDG_DATA_HOME XDG_CONFIG_HOME

cat > "$PARDA_HOME/config.toml" <<CFG
[proxy]
listen = "127.0.0.1:$((PORT + 2))"
[detect]
model = "none"
[vault]
use_keyring = false
[clipboard]
enabled = false
[intercept]
enabled = true
listen = "127.0.0.1:$((PORT + 3))"
[network]
proxy = "http://127.0.0.1:$((PORT + 1))"
extra_ca = "$WORK/mock-ca.pem"
CFG
"$BIN/parda-bench" mock-upstream --port "$PORT" --log "$WORK/seen.log" \
  --proxy-port "$((PORT + 1))" --ca-out "$WORK/mock-ca.pem" >/dev/null 2>&1 &
MOCK=$!
cleanup() {
  "$PARDA" stop >/dev/null 2>&1
  kill "$MOCK" 2>/dev/null
  [ "${E2E_KEEP:-0}" = 1 ] && echo "kept $WORK" || rm -rf "$WORK"
}
trap cleanup EXIT
for _ in $(seq 50); do [ -s "$WORK/mock-ca.pem" ] && break; sleep 0.1; done

"$PARDA" ca install || exit 1
"$PARDA" start >/dev/null || exit 1
"$PARDA" config get intercept.hosts > "$WORK/hosts.json"
PAC="http://127.0.0.1:$((PORT + 3))/parda.pac" HOSTS="$WORK/hosts.json" SEEN="$WORK/seen.log" \
  node "$ROOT/scripts/e2e-browser.cjs"
