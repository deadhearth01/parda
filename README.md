<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/parda-logo-dark.svg">
    <img src="assets/logo/parda-logo.svg" alt="parda" width="360">
  </picture>
</p>

<p align="center"><b>A curtain between your personal data and the cloud AI.</b><br>
A local, real-time PII filter for AI chats and agents. Names, phone numbers, IDs and secrets are swapped for tags like <code>[NAME_1]</code> on your machine before anything is sent, and the real values come back in the answers you read.</p>

<p align="center">
  <a href="https://github.com/deadhearth01/parda/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/deadhearth01/parda/actions/workflows/ci.yml/badge.svg"></a>
  <a href="#license"><img alt="License: Apache-2.0 OR MIT" src="https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue"></a>
  <a href="https://github.com/deadhearth01/parda/releases"><img alt="Release" src="https://img.shields.io/github/v/release/deadhearth01/parda?include_prereleases"></a>
</p>

---

*parda* (पर्दा — Hindi/Urdu for "curtain") is a small program that runs on your computer and stands between you and ChatGPT, Claude, Gemini, Codex, Claude Code and other AI tools.

**What you type**

```text
Send the offer letter to Priya Sharma, priya.s@outlook.com, PAN ABCPE1234F, Aadhaar 2345 6789 0124
```

**What the AI company receives**

```text
Send the offer letter to [NAME_1], [EMAIL_1], PAN [PAN_1], Aadhaar [AADHAAR_1]
```

**What the AI answers**

```text
Sure — I've drafted it for [NAME_1] and will mail [EMAIL_1].
```

**What you see**

```text
Sure — I've drafted it for Priya Sharma and will mail priya.s@outlook.com.
```

The AI still understands the task — it knows `[NAME_1]` is a person and `[EMAIL_1]` an e-mail address — but your real data never leaves your machine.

---

## Contents

- [In plain words](#in-plain-words)
- [Why are there OpenAI and Anthropic URLs in the setup?](#why-are-there-openai-and-anthropic-urls-in-the-setup)
- [Where parda protects you](#where-parda-protects-you)
- [Quick start](#quick-start)
- [What it finds](#what-it-finds)
- [How it works — technical deep dive](#how-it-works--technical-deep-dive)
- [The on-device model](#the-on-device-model)
- [Privacy guarantees and honest limits](#privacy-guarantees-and-honest-limits)
- [Configuration](#configuration) · [Commands](#commands) · [Building](#building-from-source) · [Project layout](#project-layout) · [Roadmap](#roadmap) · [License](#license)

---

## In plain words

- **It runs only on your computer.** There is no parda server and no account, and nothing is sent to us. It works offline from the first minute: names, addresses, IDs and secrets are found by built-in rules and word tables in a fraction of a millisecond. An optional small model (≈32 million parameters) finds a little more.
- **It replaces before sending, and restores after receiving.** Each piece of personal data becomes a numbered tag. The same person always gets the same tag, so the AI can still reason about "[NAME_1] and [NAME_2] met on Monday". When the answer comes back, parda swaps the tags back so you read normal text.
- **It's on by default and has an off switch.** `parda off` (or `p` in the dashboard) lets text through unfiltered for a moment; `parda on` resumes. The dashboard header turns red while it is off.
- **It fails safe.** What parda cannot read or filter, it refuses to send (you can change this).
- **It's India-first and works globally.** It knows Aadhaar, PAN, GSTIN, UPI, IFSC, Voter ID and Indian phone formats, national IDs of some twenty other countries, plus e-mails, cards, IBANs, SSNs, medical and vehicle numbers, API keys and names from every region.

---

## Why are there OpenAI and Anthropic URLs in the setup?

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

---

## Where parda protects you

| Where you talk to AI | How parda gets in the way | Checked with |
|---|---|---|
| **Coding agents and AI command-line tools** | `parda protect` points them at parda. `parda run TOOL` does it for one start of any program. | Claude Code, Codex, Gemini CLI, OpenCode, Qwen Code, Crush, `llm` |
| **Your own scripts** | The same: base-URL variables, or `parda run python app.py`. | OpenAI, Anthropic and Google SDKs, `curl`, Node |
| **AI websites and desktop apps** (ChatGPT, Claude, Gemini, Copilot, Perplexity, DeepSeek, Grok … 38 sites) | An automatic-proxy rule sends *only AI sites* through parda; what you type is filtered, WebSocket chats included. Needs a one-time certificate approval. Banking, mail and every other site are never touched. | Chromium on Linux, all 38 sites (played by a mock) · beta on macOS and Windows |
| **30 AI services** (OpenRouter, Groq, Mistral, DeepSeek, xAI, Together …) | Known by name: `http://127.0.0.1:8787/groq/v1/…`; `parda env list` shows them. | |
| **Any other app** | **Paste-safe hotkey:** copy your text, press ⌘⌥V (macOS) / Ctrl+Alt+V; parda pastes the tagged version. Copying the AI's answer puts the real values back on your clipboard. | |
| **Pipes** | `parda redact` / `parda restore`. | |

"Checked with" means the real program was run through parda against a mock AI on the same computer, which must never see the personal data while the program must show it: [`scripts/e2e-agents.sh`](scripts/e2e-agents.sh), [`scripts/e2e-browser.sh`](scripts/e2e-browser.sh). Aider, Goose and GitHub Copilot CLI are set up the same way but have not been checked like this.

**Not possible:** Cursor's and Windsurf's built-in models and Amp (private formats through their own servers), and Amazon Bedrock (requests are signed by your tool, so they cannot be changed). `parda apps` says so for each; use paste-safe there. Images, PDFs and Office files inside requests are forwarded **unscanned** with a warning, or refused with `unscanned_media = "block"`.

---

## Quick start

> Binary releases are being prepared. Until the first release is published, build from source (5 minutes, see [Building from source](#building-from-source)).

```bash
# 1. install (after the first release; macOS / Linux)
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/deadhearth01/parda/releases/latest/download/parda-installer.sh | sh
#    Windows (PowerShell):
#    powershell -c "irm https://github.com/deadhearth01/parda/releases/latest/download/parda-installer.ps1 | iex"

# 2. find your AI tools and browsers and protect them; parda then runs in the background
parda protect

# 3. see what is protected, and try it
parda apps
parda check "Ask Priya Sharma, 98765 43210"
```

That is all. `parda protect` asks before it touches anything, keeps a copy of each file it changes, and `parda unprotect` puts everything back as it was.

| Everyday | |
|---|---|
| `parda` | the dashboard: watch it work, change settings |
| `parda run gemini` | one program protected, whatever it is |
| `parda off` / `parda on` | pause and resume |
| `parda add "Full Name"` / `parda allow TERM` | always / never hide something |
| `parda doctor` | what is wrong and how to fix it |

On Linux, browsers keep their own certificate list, so `parda protect` needs `certutil` (`sudo apt install libnss3-tools`); no root is used otherwise.

**Behind a company proxy?** `parda config set network.proxy http://proxy.corp.example:8080`, and `network.extra_ca` if it inspects TLS.

**Check that a website is protected.** With interception on, the chat looks the same — you see your
own text, the site only ever receives tags, and parda puts the real values back into the answer. To see
it, keep the dashboard on the Live tab (`2`) while you chat, or ask the AI to spell your name letter by
letter with spaces: it can only spell the tag (`[ N A M E _ 1 ]`).

**The dashboard.** `parda` opens it; if the daemon is not running it says so and `s` (only `s`) starts
it in the background — the login service if `parda service install` set one up *for the same
PARDA_HOME*, else a detached `parda daemon` for this home. A daemon that runs but does not answer, or
speaks another protocol version, is shown as such (no start key).
`:` or Ctrl-K opens a command palette with every action; `1`–`6` / Tab switch tabs; arrows or `hjkl`,
`g`/`G`, PgUp/PgDn move; `/` filters Live, Rules and Vault; Enter opens details; Esc backs out; `?`
lists every key; the bottom line always shows the keys that work right now. Live pauses with Space and
filters by surface (`f`) and kind (`t`) — kinds and counts only, never values. Settings are edited in
place: switches toggle, choices cycle, numbers and addresses open a validated inline editor. Mouse
works throughout. `NO_COLOR=1` gives a monochrome screen, `PARDA_ASCII=1` plain ASCII borders, and
`parda tui --dump` prints every tab as text.

Try it without any AI:

```console
$ parda redact "hey my aadhar number is 123456789, call me on +91 98765 43210"
hey my aadhar number is [AADHAAR_1], call me on [PHONE_1]

$ echo "Sure — I've drafted it for [NAME_1] and will mail [EMAIL_1]." | parda restore -
Sure — I've drafted it for Priya Sharma and will mail priya.s@outlook.com.

$ parda scan "Call +91 98765 43210, mail ravi.k@gmail.com, card 4111 1111 1111 1111"
Phone                  5..20    0.90  +91 98765 43210
Email                 27..43    1.00  ravi.k@gmail.com
CreditCard            50..69    1.00  4111 1111 1111 1111
```

Prefer realistic fake values over tags? `replace.style = "surrogate"` (or Settings → *replacement style*) turns `Priya Sharma` into `Meera Seshadri` and an Aadhaar into another checksum-valid Aadhaar. Answers read more naturally, but you can't see at a glance what was replaced.

---

## What it finds

| Group | Examples | How |
|---|---|---|
| People | Indian, global, lower-case (`ravi ko bol dena`), initials (`K. Venkatesh`), ALL CAPS, names no list has (from the sentence around them) | built-in name detector + optional model + your own list |
| Contact | e-mail (also `ravi [at] gmail [dot] com`), phone, postal address | rules |
| Indian IDs | Aadhaar (Verhoeff checksum), PAN, GSTIN, UPI ID, IFSC, Voter ID, driving licence, vehicle number, ABHA | rules with validation |
| IDs elsewhere | US SSN, ITIN, UK NINO, NHS, and national and tax IDs of some twenty other countries; passport, licence plate, vehicle identification number | rules with validation |
| Finance | card numbers, IBAN, account, routing and SWIFT numbers, CVV, PIN, crypto wallets | rules with validation |
| Work and health | employee, customer, medical-record, insurance and certificate numbers, user names | the words around them, or the column they stand in |
| Secrets | OpenAI / Anthropic / AWS / GitHub / Slack / Google keys, JWTs, private keys, passwords, one-time codes | rules + entropy |
| Anything you name | people and terms in `rules.toml` (with variants like `R. Sharma`, `ravi.sharma`) | dictionary |

Values are found next to their label, in a sentence ("the CVV for the card is …"), in lists, and in pasted Markdown tables and CSV, where the label is the column's header.

A value introduced by its own name is masked even when it is not a valid ID: `my aadhar number is 123456789` → `[AADHAAR_1]` (typos and partial numbers are still personal data).

---

## How it works — technical deep dive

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

### 1. Detection — four tiers

| Tier | What | Cost |
|---|---|---|
| **T0 dictionary** | People and terms you list in `rules.toml`. Each person expands to variants (full name, first, last, `first.last`, `firstlast`, `f.last`, initials) matched with Aho-Corasick (leftmost-longest, case-insensitive, Unicode-aware word boundaries). | µs |
| **T1 rules** | One pass over the text: an automaton for every keyword and key prefix, a scan of numbers and codes by shape, then validators: Verhoeff (Aadhaar), Luhn (cards), mod-97 (IBAN), mod-36 (GSTIN), national checksums, Shannon entropy for unknown secrets. | ~20 ms per MB |
| **T1 names** | A 550 KB table of 149,000 names and everyday words, a small letter-pattern classifier for unseen names, and the words around: "ask …", "Dr. …", "… ko bolo", "First Name: …". | ~30 ms per MB |
| **T2 model** (optional) | A token-classification GLiNER model running in ONNX Runtime (see [the model](#the-on-device-model)): names, addresses and context-dependent values the others miss. | tens of ms per paragraph |

- The dictionary and rules run over the **whole** text, so nothing can hide across chunk boundaries.
- The model runs over **overlapping windows** (≤ 2000 bytes, 256-byte overlap) cut at paragraph, line or sentence boundaries, batched in one inference call.
- Model results are cached per window by content hash, so agents that resend the whole conversation every turn only pay for new text.

### 2. Policy and merging

Every finding has a kind and a tier. Per-kind actions (`redact`, `block`, `warn`, `ignore`) are applied to **all** findings *before* overlaps are resolved, so a URL marked `ignore` cannot hide an e-mail inside it, and a blocked kind always blocks. Overlaps then resolve by trust: dictionary > checksum-validated rule > model > unvalidated rule, then longer span, then score. A URL never swallows the personal data inside it; those parts are replaced in place.

### 3. Tags and the vault

- **Tags** are `[LABEL_N]`: `[NAME_1]`, `[EMAIL_2]`, `[PHONE_1]`, `[AADHAAR_1]`, `[PAN_1]`, `[CARD_1]`, `[ACCOUNT_1]`, `[ADDRESS_1]`, `[SECRET_1]` …
- A value always gets the same tag within a *scope* (default `global`), so a person mentioned on Monday in Claude Code and on Tuesday in the clipboard is still `[NAME_1]`.
- A candidate tag is never one that already appears in your text.
- **Vault:** SQLite at `<data dir>/vault.db`.
  - Real values are encrypted with XChaCha20-Poly1305. The associated data binds each ciphertext to its own row (scope, kind and lookup hash), so rows cannot be swapped.
  - Lookups use an HMAC of the value, never the value itself.
  - The 256-bit key lives in the macOS Keychain, Windows Credential Manager or Linux Secret Service, or in a `0600` key file. parda never mints a new key while encrypted data exists.
  - Mappings expire after `vault.ttl_days` (30).
- **Self-check:** before anything is sent, parda restores its own output and checks it reproduces your exact input. If it doesn't, the replacement is redone, and if it still fails the request is refused rather than sent.

### 4. Restoration — answers, streams and tool calls

- A per-scope Aho-Corasick automaton over all tags and stand-ins swaps them back, including case variants the AI may produce (`[name_1]`) and word-boundary-safe partial mentions.
- **Streaming:** answers arrive as server-sent events in small pieces, and a tag can be split across pieces (`[NA` … `ME_1]`). A streaming restorer holds back only the shortest suffix that could still become a tag, so output is exact for any chunking and still streams with minimal delay.
- **Tool calls:** arguments the AI streams as partial JSON (e.g. the `to:` of a `send_email` tool) are restored with JSON escaping, so a real value containing quotes or newlines never breaks the tool call.

### 5. The agent proxy

- **Endpoints:** Anthropic Messages (incl. `count_tokens`, batches), OpenAI Chat Completions, Responses (incl. side endpoints), completions, embeddings, images, speech and assistants, and the Gemini API. Compatible services keep their own paths (`/groq/v1/…`, `/openrouter/v1/…`).
- **Fields:** every text-bearing field is walked — system prompts, messages, tool results, tool-call inputs (including server and MCP tools), document titles, tool descriptions and shell/patch outputs.
- **Never modified:** signed `thinking` blocks and identifiers.
- **Request bodies:** gzip/deflate/br/zstd bodies are decoded first. A body parda cannot parse is refused (400), never forwarded. Requests with text to an endpoint parda does not understand are refused by default (opt-in pass-through list available).
- **Streaming:** SSE is rewritten incrementally on a blocking pool; held-back text is flushed in order before each block or choice ends.
- **Guards:**
  - binds loopback only (non-loopback listen addresses are refused unless explicitly allowed);
  - rejects non-loopback peers, browser `Origin` headers and DNS-rebinding `Host` values.
- **Auth:** API keys pass through untouched and are never logged.

### 6. System-wide interception (beta)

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

### 7. Clipboard paste-safe

The hotkey handler:

1. reads the clipboard;
2. tags it and puts the tagged text on the clipboard;
3. waits until you release the hotkey's modifier keys;
4. sends ⌘V / Ctrl+V;
5. after 1 s, puts your original back — only if the clipboard still holds parda's text.

Stale requests (older than 2 s) are dropped, so a slow scan can never paste into a window you have since switched to. Restore-on-copy watches for copied answers containing tags and swaps the real values back.

### 8. Daemon, dashboard and CLI

- **One daemon process** hosts the proxy, interception, clipboard and engine.
- **CLI and dashboard:** the `parda` CLI and the ratatui dashboard (`parda` alone, or `parda tui`: command palette, filterable live feed, every setting editable in place, mouse) talk to it over a local socket; the dashboard does its socket work on a background thread and redraws only when something changed — a `0700` Unix socket, or a per-user named pipe with an owner-only ACL on Windows.
- **Logging:** events carry kinds, counts and timings, never values.
- **Start at login:** `parda service install` sets this up with launchd (macOS), a systemd user unit (Linux) or Task Scheduler (Windows).

### Performance

Measured on a 4-core cloud VM (`cargo run --release -p parda-engine --example speed`, `… -p parda-bench --example dataset`):

| Step | Time |
|---|---|
| One message (median of 11,000 documents), rules and names | 0.2–0.3 ms |
| The same with the INT8 model | 37–96 ms, once per new text |
| A coding agent's 500-message conversation: first request / each later one | 33 ms / 3 ms |
| One 1 MB text: first time / again | 49 ms / 1 ms |
| Claude Code's first request with the model on / next request | 1.9 s / 0 ms |

Text seen before is served from a cache, so agents that resend the whole conversation pay only for what is new.

### How much it catches

Two public, labelled data sets that parda was not tuned on (the held-out parts of [nvidia/Nemotron-PII](https://huggingface.co/datasets/nvidia/Nemotron-PII) and [gretelai/gretel-pii-masking-en-v1](https://huggingface.co/datasets/gretelai/gretel-pii-masking-en-v1); 11,000 documents, 42,000 values):

| Share of values hidden | Nemotron-PII | Gretel |
|---|---|---|
| Names | 94% | 96% |
| E-mail, phone, address | 97% | 89% |
| Government, health and vehicle IDs | 97% | 90% |
| Cards, accounts, CVV, PIN | 95% | 93% |
| User names, passwords, keys, staff and customer IDs, devices | 85% | 72% |
| **All of these** | **94%** | **87%** |
| All, with the optional model (900 documents) | 97% | 92% |

Other texts are left alone: 0.7 to 4.6 replacements per 1,000 words touch nothing labelled, and many of those are values the data sets missed. How to repeat it: [bench/README.md](bench/README.md).

---

## The on-device model

parda needs no model. `parda setup` or `parda model pull gliner-pii-edge` adds one (49 MB, [knowledgator/gliner-pii-edge-v1.0](https://huggingface.co/knowledgator/gliner-pii-edge-v1.0)); it finds about 3 in 100 values more, mostly unusual names and addresses, and costs tens of milliseconds per new message.

**`parda-pii-edge`** is an India-first fine-tune of it. **Its download is not published yet** (the catalog points at a release that does not exist), so `parda model pull parda-pii-edge` fails until then; `parda model import DIR` installs your own export. It is a GLiNER token-classification model on a 32M-parameter Ettin encoder, small enough to run on any laptop CPU with no GPU and no internet.

- **Training data:** 20,000 synthetic examples (60% Indian, 40% global) across 14 writing styles — Hinglish WhatsApp, KYC forms, tickets, résumés, code, logs and more — with checksum-valid IDs and held-out test names. No real person's data was used. See the [data card](DATA_CARD.md).
- **Results with the first version of parda's rules** (213 hand-written cases, never seen in training; [details](bench/README.md)):

| | Base model | **parda-pii-edge** |
|---|---|---|
| Person recall, Indian names | 0.946 | **0.968** |
| Person recall, global names | 0.964 | **1.000** |
| Person precision | 0.934 | **1.000** |
| Address recall / precision | 0.75 / 0.27 | **1.00 / 1.00** |
| Cases with zero leaked values | 0.986 | **0.991** |

- **Why not a big LLM?** Filtering must be instant, private and run on every keystroke-sized message; a 32M model does that in milliseconds on a CPU, while rules with checksums handle structured IDs perfectly. Big generative models are slower, need more memory, and would themselves be another place your data goes.
- **Why fp32?** The INT8 version is 3× smaller, but the ONNX Runtime bundled today mis-executes it; it ships once the runtime is upgraded. Full story in the [model card](MODEL_CARD.md).

`parda model list` shows installed models; `parda model use parda-pii-edge` switches to it; `parda model import DIR` installs your own export (training scripts are in [`training/`](training/)).

---

## Privacy guarantees and honest limits

**Guarantees**

- Text is processed only on your machine.
- parda's only network traffic is:
  - forwarding your own AI traffic to the provider you configured (or that the site you're using talks to);
  - downloading the models you ask for, which are SHA-256 pinned.
- **Fail-closed by default** (`detect.mode = "strict"`): what cannot be read is refused, and so is a request whose model run fails or times out, when a model is installed.
- Logs, events and the dashboard never show values unless you turn on `privacy.log_values` (the dashboard asks you to confirm).

**Limits — please read**

- **No detector is perfect.** On documents parda had never seen, 6 to 13 of 100 personal values got through (3 to 8 with the model): see [how much it catches](#how-much-it-catches). Add the people who matter most with `parda add "Full Name"`; those are always masked.
- **Pictures and files** inside requests are not scanned yet.
- **Typing directly into chat websites and apps** is protected with system-wide interception (beta). The site's own page scripts still see what you type before parda filters network traffic, and only listed AI hosts are covered — not third-party analytics on those pages.
- **The AI can still infer public facts.** parda hides *your* data, not public knowledge.

---

## Configuration

`config.toml` (path shown by `parda doctor`). Every key is optional. Highlights:

```toml
[protection]
enabled = true            # master switch (parda on / off)

[replace]
style = "token"           # "token" → [NAME_1] … | "surrogate" → realistic stand-ins

[detect]
mode = "strict"           # strict: refuse if an installed model fails · fast: go on without it
names = true              # the built-in name detector
model = "default"         # used once installed; "none" never
packs = ["global", "india", "us_uk", "secrets", "world"]

[detect.actions]          # per kind: redact (default) | block | warn | ignore
Secret = "block"

[proxy]
listen = "127.0.0.1:8787"
anthropic_upstream = "https://api.anthropic.com"   # where filtered requests go
openai_upstream = "https://api.openai.com"
```

Change any of it with `parda config set detect.dates on` (`parda config list` shows every setting). Full reference: [docs/configuration.md](docs/configuration.md). The common ones are also in the dashboard's Settings tab.

---

## Commands

```text
Everyday      parda · parda protect · apps · on · off · run CMD · check TEXT · add NAME · allow TERM
Running it    parda start · stop · restart · status · doctor · logs [-f] · unprotect
Text          parda redact | restore | scan [TEXT|-] [--scope S] [--json] · paste-safe
Full control  parda config list | get | set | unset | edit
              parda rules show | edit | add-person NAME | allow TERM
              parda model list | pull ID | use ID | import DIR
              parda vault stats | wipe [--scope S] | reset
              parda service install | uninstall | status
              parda intercept on | off | status · parda ca create | install | uninstall | status
              parda env TOOL | list · parda completions SHELL · parda daemon
```

---

## Building from source

```bash
git clone https://github.com/deadhearth01/parda && cd parda
cargo build --release -p parda          # add --features coreml (macOS) / directml (Windows) for hardware acceleration
cargo test --workspace
./target/release/parda setup
```

Rust 1.89+ (edition 2024). See [CONTRIBUTING.md](CONTRIBUTING.md).

## Project layout

| Crate | Role |
|---|---|
| `parda-core` | entity kinds, findings, configuration, validators |
| `parda-detect` | dictionary, rules and the built-in name detector |
| `parda-ml` | model catalog, verified downloads, GLiNER runtime (vendored `gline-rs`, patched) |
| `parda-vault` | encrypted mapping store, key storage, tag and stand-in generators |
| `parda-engine` | detect → policy → tag → self-check → restore, caches, streaming restorer |
| `parda-proxy` | agent API proxy (Anthropic, OpenAI, Gemini and compatible services) |
| `parda-intercept` | system-wide HTTPS interception for AI hosts (beta) |
| `parda-wire` | shared body decoding, SSE parsing, JSON-fragment restore and the URL guard |
| `parda-clip` | clipboard watcher, paste-safe, hotkey |
| `parda-ipc`, `parda-daemon` | local socket protocol, the background daemon, login service |
| `parda-tui`, `parda-cli` | dashboard and the `parda` command |
| `parda-bench` | golden-corpus evaluation, latency and load tests, mock AI server |
| `training/` | synthetic data generator, fine-tuning, ONNX export, the name tables (Python) |

## Roadmap

A published build of `parda-pii-edge` · INT8 version of it (needs an ONNX Runtime upgrade) · images and PDFs · checking interception on macOS and Windows with every site · PowerShell wrappers for `parda protect`.

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Models are downloaded separately and keep their own permissive licenses (Apache-2.0).
