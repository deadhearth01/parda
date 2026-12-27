# How parda works

```text
                 ┌──────────────────────────────── parda daemon (one process) ─────────────────────────────────┐
 Claude Code ───►│ agent proxy 127.0.0.1:8787 ──┐                                                               │──► api.anthropic.com
 Codex, SDKs     │  Anthropic / OpenAI Chat /   │                                                               │    api.openai.com
                 │  OpenAI Responses, SSE        │      ┌─────────────── engine ───────────────┐                 │    (or any compatible
 browsers, apps ►│ interception 127.0.0.1:8788 ─┼─────►│ 1 detect  dictionary · rules · model │                 │     upstream)
 (AI hosts only) │  (beta)                      │      │ 2 policy  redact / block / warn / ignore               │
 clipboard ─────►│ paste-safe + restore-on-copy ┘      │ 3 tag     [NAME_1] … via encrypted vault│                │
                 │                                     │ 4 restore answers, streams, tool calls │                │
 parda CLI/TUI ─►│ local socket (IPC)  ◄── events: kinds, counts, latency — never values        │                │
                 └─────────────────────────────────────────────────────────────────────────────────────────────┘
```

## 1. Detection — four tiers

| Tier | What | Cost |
|---|---|---|
| **T0 dictionary** | People and terms you list in `rules.toml`. Each person expands to variants (full name, first, last, `first.last`, `firstlast`, `f.last`, initials) matched with Aho-Corasick (leftmost-longest, case-insensitive, Unicode-aware word boundaries). | µs |
| **T1 rules** | One pass over the text: an automaton for every keyword and key prefix, a scan of numbers and codes by shape, then validators: Verhoeff (Aadhaar), Luhn (cards), mod-97 (IBAN), mod-36 (GSTIN), national checksums, Shannon entropy for unknown secrets. | ~20 ms per MB |
| **T1 names** | A 550 KB table of 149,000 names and everyday words, a small letter-pattern classifier for unseen names, and the words around: "ask …", "Dr. …", "… ko bolo", "First Name: …". | ~30 ms per MB |
| **T2 model** (optional) | A token-classification GLiNER model running in ONNX Runtime (see [the model](model.md)): names, addresses and context-dependent values the others miss. | tens of ms per paragraph |

- The dictionary and rules run over the **whole** text, so nothing can hide across chunk boundaries.
- The model runs over **overlapping windows** (≤ 2000 bytes, 256-byte overlap) cut at paragraph, line or sentence boundaries, batched in one inference call.
- Model results are cached per window by content hash, so agents that resend the whole conversation every turn only pay for new text.

## 2. Policy and merging

Every finding has a kind and a tier. Per-kind actions (`redact`, `block`, `warn`, `ignore`) are applied to **all** findings *before* overlaps are resolved, so a URL marked `ignore` cannot hide an e-mail inside it, and a blocked kind always blocks. Overlaps then resolve by trust: dictionary > checksum-validated rule > model > unvalidated rule, then longer span, then score. A URL never swallows the personal data inside it; those parts are replaced in place.

## 3. Tags and the vault

- **Tags** are `[LABEL_N]`: `[NAME_1]`, `[EMAIL_2]`, `[PHONE_1]`, `[AADHAAR_1]`, `[PAN_1]`, `[CARD_1]`, `[ACCOUNT_1]`, `[ADDRESS_1]`, `[SECRET_1]` …
- A value always gets the same tag within a *scope* (default `global`), so a person mentioned on Monday in Claude Code and on Tuesday in the clipboard is still `[NAME_1]`.
- A candidate tag is never one that already appears in your text.
- **Vault:** SQLite at `<data dir>/vault.db`.
  - Real values are encrypted with XChaCha20-Poly1305. The associated data binds each ciphertext to its own row (scope, kind and lookup hash), so rows cannot be swapped.
  - Lookups use an HMAC of the value, never the value itself.
  - The 256-bit key lives in the macOS Keychain, Windows Credential Manager or Linux Secret Service, or in a `0600` key file. parda never mints a new key while encrypted data exists.
  - Mappings expire after `vault.ttl_days` (30).
- **Self-check:** before anything is sent, parda restores its own output and checks it reproduces your exact input. If it doesn't, the replacement is redone, and if it still fails the request is refused rather than sent.

## 4. Restoration — answers, streams and tool calls

- A per-scope Aho-Corasick automaton over all tags and stand-ins swaps them back, including case variants the AI may produce (`[name_1]`) and word-boundary-safe partial mentions.
- **Streaming:** answers arrive as server-sent events in small pieces, and a tag can be split across pieces (`[NA` … `ME_1]`). A streaming restorer holds back only the shortest suffix that could still become a tag, so output is exact for any chunking and still streams with minimal delay.
- **Tool calls:** arguments the AI streams as partial JSON (e.g. the `to:` of a `send_email` tool) are restored with JSON escaping, so a real value containing quotes or newlines never breaks the tool call.

## 5. The agent proxy

- **Endpoints:** Anthropic Messages (incl. `count_tokens`, batches), OpenAI Chat Completions, Responses (incl. side endpoints), completions, embeddings, images, speech and assistants, and the Gemini API. Compatible services keep their own paths (`/groq/v1/…`, `/openrouter/v1/…`).
- **Fields:** every text-bearing field is walked — system prompts, messages, tool results, tool-call inputs (including server and MCP tools), document titles, tool descriptions and shell/patch outputs.
- **Never modified:** signed `thinking` blocks and identifiers.
- **Request bodies:** gzip/deflate/br/zstd bodies are decoded first. A body parda cannot parse is refused (400), never forwarded. Requests with text to an endpoint parda does not understand are refused by default (opt-in pass-through list available).
- **Streaming:** SSE is rewritten incrementally on a blocking pool; held-back text is flushed in order before each block or choice ends.
- **Guards:**
  - binds loopback only (non-loopback listen addresses are refused unless explicitly allowed);
  - rejects non-loopback peers, browser `Origin` headers and DNS-rebinding `Host` values.
- **Auth:** API keys pass through untouched and are never logged.

## 6. System-wide interception (beta)

- **Routing:** a PAC (proxy auto-config) rule sends **only listed AI hosts** to parda; everything else goes direct and is never decrypted. AI API calls caught this way (an editor's extension, a script) go through the agent proxy, which knows their formats.
- **Decryption:** for AI hosts, parda terminates TLS with a local root certificate that you approve once in your OS. It is generated on your machine and its private key never leaves it.
- **Filtering:** request bodies are tagged and responses restored, including streams.
- **Forwarding:** requests go to the real site with full certificate verification.
- **Turning it on:** `parda ca create`, then `parda ca install` (your OS asks you to approve the certificate), then `parda intercept on` — it checks the certificate is trusted, starts the listener in the daemon and points every enabled network service's automatic proxy setting at parda, printing what it changed. Firefox uses its own settings; `on` prints the two to set.
- **Checking it:** `parda intercept status` shows the certificate, the listener, each network service's current setting and the site list, and changes nothing. `parda doctor` warns when the system still sends AI sites to parda while nothing listens.
- **Turning it off:** `parda intercept off` restores your previous network settings exactly (it also works with the daemon stopped or after a crash). A setting you changed yourself meanwhile is left as it is; one that cannot be put back keeps parda filtering and makes the command fail, so you can run it again. Without saved settings (data folder cleaned, another `PARDA_HOME`) it switches off any parda automatic proxy setting it finds; if the saved file is damaged, `parda intercept off --forget` does that and moves the file aside.
- **When parda isn't running:** listed AI sites do not load (they are never sent unfiltered); every other site is unaffected. Start parda again, or run `parda intercept off`. `parda doctor` and the dashboard warn about this state.
- **What gets values back:** answers to your own messages and your own chat history on chatgpt.com, claude.ai and gemini.google.com; streamed answers on the other listed sites. Real values are never put back inside links, images, HTML or styles, and each site only gets back values that were sent to that same site.
- **Known beta limits:** Gemini history shows tags; sites change their internal formats without notice (a site that breaks can be left out with `intercept.hosts`); file uploads are forwarded unscanned (or refused with `intercept.unscanned = "block"`). WebSocket messages are filtered; on ChatGPT, Claude and Gemini, answers that arrive over a WebSocket keep their tags.

## 7. Clipboard paste-safe

The hotkey handler:

1. reads the clipboard;
2. tags it and puts the tagged text on the clipboard;
3. waits until you release the hotkey's modifier keys;
4. sends ⌘V / Ctrl+V;
5. after 1 s, puts your original back — only if the clipboard still holds parda's text.

Stale requests (older than 2 s) are dropped, so a slow scan can never paste into a window you have since switched to. Restore-on-copy watches for copied answers containing tags and swaps the real values back.

## 8. Daemon, dashboard and CLI

- **One daemon process** hosts the proxy, interception, clipboard and engine.
- **CLI and dashboard:** the `parda` CLI and the ratatui dashboard (`parda` alone, or `parda tui`: command palette, filterable live feed, every setting editable in place, mouse) talk to it over a local socket; the dashboard does its socket work on a background thread and redraws only when something changed — a `0700` Unix socket, or a per-user named pipe with an owner-only ACL on Windows.
- **Logging:** events carry kinds, counts and timings, never values.
- **Start at login:** `parda service install` sets this up with launchd (macOS), a systemd user unit (Linux) or Task Scheduler (Windows).

## Why the setup has OpenAI and Anthropic URLs

Because **parda is not an AI and does not call any AI itself.** It is a *checkpoint* on the road between your AI tool and the AI company.

```text
WITHOUT parda   Claude Code ──────────────────────────────────────────► api.anthropic.com

WITH parda      Claude Code ──► parda (127.0.0.1:8787, on your Mac) ──► api.anthropic.com
                                 └ finds and tags personal data here,
                                   with the small on-device model + rules
```

- **`ANTHROPIC_BASE_URL=http://127.0.0.1:8787` / `OPENAI_BASE_URL=http://127.0.0.1:8787/v1`** tell your AI tool to send its requests *to parda on your own machine* instead of straight to the provider. That address never leaves your computer.
- **`proxy.anthropic_upstream` / `proxy.openai_upstream`** in parda's config are where parda forwards the *already-filtered* request afterwards: the same AI company your tool would have used anyway. You can point them at any compatible service (OpenRouter, a company gateway, a local Ollama).
- **The API keys belong to your tools, not to parda.** Claude Code or Codex adds your key to its request as usual. parda passes it through untouched; it never stores, logs or needs a key. Codex's `env_key = "OPENAI_API_KEY"` setting just tells Codex where *its* key is. If you only use chat websites or apps, you need no key and no URL at all.
- **Filtering happens entirely locally**, before the request continues to the provider. The provider URLs are only the destination, never a detector.
