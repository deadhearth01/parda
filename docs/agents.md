# Using parda with AI agents

`parda protect` finds your tools and sets all of this up; `parda unprotect` undoes it; `parda run TOOL` protects one start of any program. What follows is what they do, for doing it by hand.

The proxy listens on `http://127.0.0.1:8787`. Point a tool's API base URL at it; your API key passes through untouched and is never stored.

## Claude Code

```sh
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787
claude
```

To make it permanent, add to `~/.claude/settings.json`:

```json
{ "env": { "ANTHROPIC_BASE_URL": "http://127.0.0.1:8787" } }
```

Everything Claude Code sends — your prompts, files it reads, command output, tool results — is redacted; tool calls coming back (file edits, shell commands, e-mails) carry the real values again. Extended-thinking blocks are signed by the API and pass through unmodified.

## Codex CLI

First line of `~/.codex/config.toml` (Codex reads no environment variable for this):

```toml
openai_base_url = "http://127.0.0.1:8787/v1"
```

This works with an API key and is meant to work signed in with ChatGPT, too (parda sends such requests on to chatgpt.com); only the API key has been tested.

## Gemini CLI

```sh
parda run gemini
```

Do not export `GOOGLE_GEMINI_BASE_URL` for it: without a sign-in method in its settings Gemini CLI then refuses to start, and signed in with Google it ignores it. `parda protect` therefore makes `gemini` in your terminal mean `parda run gemini`; the same goes for OpenCode, Qwen Code, Crush, Aider, Goose, `llm` and GitHub Copilot CLI. Google's SDKs do follow the variable.

## Any other program

`parda run PROGRAM` sets the base-URL variables, an HTTPS proxy and a certificate file (your system's roots plus parda's) for that program only. AI services are filtered, everything else is tunnelled untouched. A program that ignores all of these cannot be filtered this way.

## SDKs

```python
from anthropic import Anthropic
client = Anthropic(base_url="http://127.0.0.1:8787")

from openai import OpenAI
client = OpenAI(base_url="http://127.0.0.1:8787/v1")
```

Both SDKs also read `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL`.

## Other OpenAI-compatible servers

Set `proxy.openai_upstream` to the server's base URL (OpenRouter, Ollama, vLLM, LM Studio, Azure-style gateways that accept `/v1/chat/completions`), restart the daemon, and point clients at parda as above.

Ollama's native API (`/api/chat`, `/api/generate`) is not one parda can redact, so requests with text to it are refused by default. If you accept sending those unfiltered, list them: `passthrough_paths = ["/api/*"]` (see [configuration](configuration.md)); every such request raises a warning.

## Separate scopes per project

Send `x-parda-scope: my-project` on requests (most SDKs accept default headers) to keep a project's stand-ins separate from everything else.

## What happens when …

| Situation | Response |
|---|---|
| An installed model fails or times out (strict mode) | `503`, error type `parda_ml_unavailable`; nothing is sent |
| A kind set to `block` is present | `400`, `parda_blocked` |
| Images / PDFs in the request | forwarded unscanned and reported in the TUI; `unscanned_media = "block"` refuses them (`400 parda_unscanned_media`) |
| The upstream returns an error | passed through, with surrogates in the message restored |
| A WebSocket is asked for | `426`; Codex then uses HTTP at once |
| A web page tries to call the proxy | `403` (Origin guard) |
| Text sent to an endpoint parda does not know | `400`, `parda_unknown_endpoint` (unless the path is in `proxy.passthrough_paths`) |
| A request body that is not a JSON object, or not JSON | `400`, `parda_unparseable_body` |
| More than 256 distinct `x-parda-scope` values | `429`, `parda_too_many_scopes` for new scopes; existing ones keep working |
