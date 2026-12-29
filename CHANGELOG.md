# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **Names without a model**: a built-in detector (550 KB of tables, no download) finds people in chat, lower case, Hinglish, forms and tables. `detect.names`.
- **New rules engine**, one pass over the text: national and tax IDs of some twenty more countries (`world` pack), medical, insurance, employee, customer, certificate, device and vehicle numbers, user names, wallets, disguised and split e-mail addresses, more kinds of postal address. Values are found in sentences, lists, Markdown tables and CSV.
- `parda protect` / `unprotect` / `apps`: find the AI tools and browsers on the computer, protect them, and put every setting back.
- `parda run CMD`, `check`, `add`, `allow`, `start`, `restart`, `logs`, `config`, `completions`; grouped help.
- Gemini API, 30 named services (`/groq/v1/…`), more OpenAI endpoints, `[proxy.upstreams]`.
- Interception: WebSocket chats, 38 sites, API calls handed to the agent proxy, certificate trust in Linux browsers without root.
- `[network]`: reach AI services through a company proxy and with extra certificate authorities.
- `scripts/e2e-agents.sh` and `scripts/e2e-browser.sh`: the real tools and a real browser against a mock AI.
- `parda update` gets the newest version: a finished release when there is one, else built here. It takes over only if it starts. Also in the dashboard's command list. If the build fails, it goes on one piece at a time, for computers that run out of memory.
- `parda uninstall` puts every setting back, then removes parda; `--data` also deletes what it stored.
- `parda doctor` points out a second copy of parda that comes first on the search path, and `parda protect` replaces an older parda still running in the background.

### Changed
- `detect.ml_timeout_ms` is 2000 (was 250, which refused requests on busy machines). Untouched old defaults in your file move along.
- A model that is not installed no longer makes strict mode refuse every request; the built-in detector covers for it. One that is installed and fails still does.
- The default interception list is no longer written to `config.toml`, so it grows with parda.

### Security
- Dependencies with published advisories updated: rustls-webpki, webpki-roots (distrusted certificate authorities), serde_json, url, tokio and the bundled SQLite.

### Fixed
- Windows: two programs writing the same settings at once no longer make one of them fail.
- A realistic stand-in never contains the real name ("Ravi" could become "Ravindra"), nor the other way round.
- "my aadhar number is …" is tagged as an Aadhaar, not as a phone number.
- A tag never contains the number it stands for (the 153rd secret being the CVV 153).
- Status, doctor and dashboard no longer complain about the optional model when none was asked for.
- Every new value cost more the more values the vault held (7 ms at 5,000 entries, now 0.04 ms).
- A phone number with `+` in a website's nested JSON made parda write URL-encoded tags (Gemini).
- Codex lost time asking for a WebSocket that never came.
- Several `parda` processes writing the same private file at once could fail.

### Added earlier
- Protection on/off switch (`[protection] enabled`, `parda on` / `parda off`, `p` or a click in the TUI). While off, text passes through unchanged on every surface with a warning event, and earlier stand-ins still restore.
- TUI mouse support: click tabs, rows and the protection switch; the wheel scrolls lists and the live feed.
- TUI *Settings* tab (was *Setup*) listing every configuration option, changed with Enter/Space/click; restart-only options are marked, and enabling `privacy.log_values` asks first.
- `parda-pii-edge` fine-tuning pipeline: synthetic India-first data generator (`training/datagen`, see DATA_CARD.md), CPU fine-tuning, evaluation and ONNX export scripts.

## [0.1.0] - unreleased

### Added
- Three detection tiers: personal dictionary with name variants, rule packs with checksum validation (global, India, US/UK, secrets), on-device GLiNER-PII model (ONNX).
- Deterministic, format-preserving surrogates (Indian/Western names, Aadhaar, PAN, GSTIN, UPI, IFSC, cards, IBAN, phones, e-mails, IPs, keys …) stored in an encrypted vault (XChaCha20-Poly1305, OS keyring).
- Restore of real values, case-preserving and first-name aware, including streaming restore that is exact for any chunking.
- Agent proxy for Anthropic Messages, OpenAI Chat Completions and OpenAI Responses, with SSE streaming, tool calls, signed thinking blocks untouched, Host/Origin guards and fail-closed strict mode.
- Clipboard paste-safe hotkey, restore-on-copy and scan-on-copy for chat apps.
- Daemon with local IPC, login service install (launchd, systemd user, Windows logon task).
- `parda` CLI (`setup`, `doctor`, `redact`, `restore`, `scan`, `rules`, `vault`, `model`, `service`, `env`, `tui`) and a ratatui dashboard.
- Golden corpus, evaluation and latency harness (`parda-bench`).
