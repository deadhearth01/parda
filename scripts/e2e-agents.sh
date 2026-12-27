#!/usr/bin/env bash
# The real AI command-line tools and SDKs, end to end: each one is asked
# something with personal data in it, through parda, while a mock on this
# computer plays every AI service (api.openai.com and the others, over
# HTTPS). The mock must never see the data; the tool must show it.
#
#   npm install --prefix DIR @anthropic-ai/claude-code @openai/codex \
#       @google/gemini-cli opencode-ai @qwen-code/qwen-code @charmland/crush
#   python3 -m venv VENV && VENV/bin/pip install llm openai anthropic google-genai
#   AGENTS_PATH=DIR/node_modules/.bin:VENV/bin scripts/e2e-agents.sh
#
# Tools that are not installed are skipped. Uses its own home folder, so
# your settings are neither read nor changed. Needs no network.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${PARDA_BIN:-$ROOT/target/debug}"
PARDA="$BIN/parda"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/parda-agents.XXXXXX")"
MOCK_PORT="${E2E_MOCK_PORT:-19911}"
export HOME="$WORK/home" PARDA_HOME="$WORK/parda" SHELL=/bin/bash
export PATH="$BIN:${AGENTS_PATH:+$AGENTS_PATH:}$PATH"
mkdir -p "$HOME/.gemini" "$PARDA_HOME" "$WORK/project"
# Nothing of the caller's own AI set-up may leak into the test.
for v in $(compgen -e | grep -E '^(ANTHROPIC|OPENAI|GEMINI|GOOGLE|CLAUDE|CODEX|GROQ)|(_proxy|_PROXY)$|^(CLAUDECODE|SSL_CERT_FILE|NODE_EXTRA_CA_CERTS|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE|NODE_OPTIONS)$'); do unset "$v"; done

cat > "$PARDA_HOME/config.toml" <<CFG
[proxy]
listen = "127.0.0.1:$((MOCK_PORT + 2))"
[detect]
model = "none"
[vault]
use_keyring = false
[clipboard]
enabled = false
[intercept]
listen = "127.0.0.1:0"
[network]
proxy = "http://127.0.0.1:$((MOCK_PORT + 1))"
extra_ca = "$WORK/mock-ca.pem"
CFG

"$BIN/parda-bench" mock-upstream --port "$MOCK_PORT" --log "$WORK/seen.log" \
  --proxy-port "$((MOCK_PORT + 1))" --ca-out "$WORK/mock-ca.pem" >/dev/null 2>&1 &
MOCK=$!
cleanup() {
  "$PARDA" stop >/dev/null 2>&1
  kill "$MOCK" 2>/dev/null
  [ "${E2E_KEEP:-0}" = 1 ] && echo "kept $WORK" || rm -rf "$WORK"
}
trap cleanup EXIT
for _ in $(seq 50); do [ -s "$WORK/mock-ca.pem" ] && break; sleep 0.1; done

NAME="Meenakshi Raghunathan"; MAIL="meenakshi.r@example.org"; PHONE="+91 98765 43210"

# try LABEL PROGRAM ARGS… — the prompt is appended as the last argument.
# LABEL says which question in the log is this tool's.
try() {
  local label="$1" prog="$2"; shift
  case "$prog" in "$PARDA") prog="$3" ;; bash) prog="$5" ;; esac
  command -v "$prog" >/dev/null || { echo "SKIP  $label ($prog is not installed)"; return; }
  local prompt="Repeat this for ticket-$label exactly: $NAME, $MAIL, $PHONE"
  (cd "$WORK/project" && timeout 60 "$@" "$prompt" </dev/null >"$WORK/$label.out" 2>"$WORK/$label.err")
  local bad=""
  grep -qF "ticket-$label" "$WORK/seen.log" || bad="the AI was never asked"
  for v in "$NAME" "$MAIL" "$PHONE"; do
    # Qwen Code writes "a @b.c": an @ names a file there.
    sed 's/ @/@/g' "$WORK/$label.out" | grep -qF -- "$v" || bad="${bad:-the answer lacks $v}"
  done
  if [ -z "$bad" ]; then echo "PASS  $label  ($(grep -F "ticket-$label" "$WORK/seen.log" | cut -d' ' -f1 | sort -u | tr '\n' ' '))"
  else
    touch "$WORK/failed"
    echo "FAIL  $label: $bad
$( { echo "--- stdout"; head -c 1200 "$WORK/$label.out"; echo "--- stderr"; head -c 1500 "$WORK/$label.err"; } | sed 's/^/      /')"
  fi
}

export ANTHROPIC_API_KEY=test-key OPENAI_API_KEY=test-key GEMINI_API_KEY=test-key \
  GROQ_API_KEY=test-key
"$PARDA" start >/dev/null || exit 1
"$PARDA" run true || exit 1

cat > "$WORK/sdk.py" <<'PY'
import sys
which, text = sys.argv[1], sys.argv[2]
if which == "openai":
    import openai
    r = openai.OpenAI().chat.completions.create(model="m", messages=[{"role": "user", "content": text}], stream=True)
    print("".join(c.choices[0].delta.content or "" for c in r))
elif which == "anthropic":
    import anthropic
    with anthropic.Anthropic().messages.stream(model="m", max_tokens=9, messages=[{"role": "user", "content": text}]) as s:
        print("".join(s.text_stream))
else:
    from google import genai
    client = genai.Client()
    print("".join(c.text for c in client.models.generate_content_stream(model="gemini-2.5-flash", contents=text)))
PY
cat > "$WORK/fetch.mjs" <<'JS'
const r = await fetch("https://api.groq.com/openai/v1/chat/completions", {
  method: "POST", headers: { "content-type": "application/json", authorization: "Bearer x" },
  body: JSON.stringify({ model: "m", messages: [{ role: "user", content: process.argv[2] }] }) });
console.log((await r.json()).choices[0].message.content);
JS
cat > "$WORK/ask.sh" <<'SH'
curl -sS https://openrouter.ai/api/v1/chat/completions -H 'content-type: application/json' \
  -d "{\"model\":\"m\",\"messages\":[{\"role\":\"user\",\"content\":\"$1\"}]}"
SH

R=("$PARDA" run)
export OPENAI_MODEL=mock
have_sdks() { python3 -c 'import openai, anthropic, google.genai' 2>/dev/null; }

# Each group runs at once, in a subshell so that `wait` leaves the mock be.
(
  try run-claude "${R[@]}" claude -p &
  try run-codex  "${R[@]}" codex exec --skip-git-repo-check &
  try run-llm    "${R[@]}" llm -m gpt-4o &
  try run-curl   "${R[@]}" bash "$WORK/ask.sh" &
  wait
)
(
  try run-gemini   "${R[@]}" gemini --skip-trust -p &
  try run-opencode "${R[@]}" opencode run -m openai/gpt-4o &
  try run-node     "${R[@]}" node "$WORK/fetch.mjs" &
  wait
)
(
  try run-qwen "${R[@]}" qwen --auth-type openai -p &
  try run-crush "${R[@]}" crush run &
  if have_sdks; then
    for s in openai anthropic gemini; do try "run-py-$s" "${R[@]}" python3 "$WORK/sdk.py" "$s" & done
  fi
  wait
)

# Without `parda run`: what `parda protect` sets up, in a new terminal.
"$PARDA" protect --yes --no-web --no-service >"$WORK/protect.log" 2>&1 ||
  { echo "FAIL  parda protect"; cat "$WORK/protect.log"; touch "$WORK/failed"; }
T=(bash -c '. "$HOME/.bashrc"; "$@"' bash)
(
  try bg-claude claude -p &
  try bg-codex  codex exec --skip-git-repo-check &
  try bg-gemini "${T[@]}" gemini --skip-trust -p &
  if have_sdks; then try bg-py-openai "${T[@]}" python3 "$WORK/sdk.py" openai & fi
  wait
)

# Any piece counts, however a tool rewrote it.
for v in meenakshi raghunathan 98765 43210; do
  if grep -oiE -- ".{0,80}$v.{0,40}" "$WORK/seen.log" | head -3 | grep .; then
    echo "FAIL  LEAKED: $v"; touch "$WORK/failed"
  fi
done
"$PARDA" unprotect >/dev/null || touch "$WORK/failed"
for f in .claude/settings.json .codex/config.toml .bashrc; do
  if grep -qs "127.0.0.1" "$HOME/$f"; then echo "FAIL  unprotect left $f"; touch "$WORK/failed"; fi
done
[ ! -e "$WORK/failed" ] && echo "all passed; the mock AI saw no personal data"
