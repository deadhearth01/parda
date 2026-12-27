//! Which API a request is for, and whether parda rewrites it.

use http::{HeaderMap, Method};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    /// Anthropic Messages (`/v1/messages`, `/v1/messages/count_tokens`).
    Anthropic,
    /// Anthropic Message Batches (`POST /v1/messages/batches`): every
    /// `requests[].params` is a Messages request.
    AnthropicBatches,
    /// Anthropic legacy Text Completions (`/v1/complete`).
    AnthropicComplete,
    /// OpenAI Chat Completions (`/v1/chat/completions`).
    OpenAiChat,
    /// OpenAI Responses (`/v1/responses`, `/v1/responses/input_tokens`,
    /// `/v1/responses/compact`).
    OpenAiResponses,
    /// OpenAI legacy Completions, incl. fill-in-the-middle (`/v1/completions`).
    OpenAiCompletions,
    /// OpenAI Embeddings (`/v1/embeddings`).
    OpenAiEmbeddings,
    /// OpenAI Conversations items (`POST /v1/conversations`,
    /// `POST /v1/conversations/{id}/items`).
    OpenAiConversations,
    /// Fill-in-the-middle (`/v1/fim/completions`, Mistral and DeepSeek):
    /// asked like a completion, answered like a chat.
    OpenAiFim,
    /// OpenAI endpoints with text under well-known keys: images, speech,
    /// moderations, assistants, threads, realtime sessions.
    OpenAiText,
    /// Google Gemini (`/v1beta/models/{model}:generateContent` …).
    Gemini,
    /// Any other Gemini endpoint: forwarded unchanged if it carries no text.
    PassGemini,
    /// Any other Anthropic endpoint: forwarded unchanged if it carries no text.
    PassAnthropic,
    /// Any other endpoint: forwarded unchanged to the OpenAI upstream if it
    /// carries no text.
    PassOpenAi,
}

impl Provider {
    pub fn name(self) -> &'static str {
        match self {
            Provider::Anthropic => "anthropic",
            Provider::AnthropicBatches => "anthropic-batches",
            Provider::AnthropicComplete => "anthropic-complete",
            Provider::OpenAiChat => "openai-chat",
            Provider::OpenAiResponses => "openai-responses",
            Provider::OpenAiCompletions => "openai-completions",
            Provider::OpenAiEmbeddings => "openai-embeddings",
            Provider::OpenAiConversations => "openai-conversations",
            Provider::OpenAiFim => "openai-fim",
            Provider::OpenAiText => "openai-text",
            Provider::Gemini => "gemini",
            Provider::PassGemini => "gemini-passthrough",
            Provider::PassAnthropic => "anthropic-passthrough",
            Provider::PassOpenAi => "openai-passthrough",
        }
    }

    pub fn is_anthropic(self) -> bool {
        matches!(
            self,
            Provider::Anthropic
                | Provider::AnthropicBatches
                | Provider::AnthropicComplete
                | Provider::PassAnthropic
        )
    }

    /// Request bodies of this route are redacted (and error bodies restored).
    pub fn rewrites(self) -> bool {
        !matches!(
            self,
            Provider::PassAnthropic | Provider::PassOpenAi | Provider::PassGemini
        )
    }

    pub fn is_gemini(self) -> bool {
        matches!(self, Provider::Gemini | Provider::PassGemini)
    }

    /// Successful answers of this route carry model text to restore.
    pub fn restores(self) -> bool {
        matches!(
            self,
            Provider::Anthropic
                | Provider::AnthropicComplete
                | Provider::OpenAiChat
                | Provider::OpenAiResponses
                | Provider::OpenAiCompletions
                | Provider::OpenAiFim
                | Provider::OpenAiText
                | Provider::Gemini
        )
    }
}

/// Endpoints parda knows how to redact, for error messages.
pub(crate) const SUPPORTED: &str = "/v1/messages, /v1/messages/count_tokens, \
    /v1/messages/batches, /v1/complete, /v1/chat/completions, /v1/responses, \
    /v1/responses/input_tokens, /v1/responses/compact, /v1/completions, /v1/embeddings, \
    /v1/conversations, /v1/conversations/{id}/items, /v1/fim/completions, /v1/moderations, \
    /v1/images/generations, /v1/audio/speech, /v1/assistants, /v1/threads/…, \
    /v1beta/models/{model}:generateContent";

fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// The path as an upstream server would see it after its own
/// normalisation: percent-encoded unreserved characters decoded, empty and
/// `.` segments dropped, `..` applied, no trailing slash. Encoded reserved
/// characters (`%2F`, …) stay encoded.
pub fn normalize_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let (Some(h), Some(l)) = (
                bytes.get(i + 1).copied().and_then(hex),
                bytes.get(i + 2).copied().and_then(hex),
            )
            && unreserved(h << 4 | l)
        {
            decoded.push(h << 4 | l);
            i += 3;
            continue;
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    let decoded = String::from_utf8_lossy(&decoded);
    let mut segments: Vec<&str> = Vec::new();
    for seg in decoded.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            s => segments.push(s),
        }
    }
    format!("/{}", segments.join("/"))
}

/// True if parda redacts `POST` requests to this path, so listing it in
/// `proxy.passthrough_paths` (or using another method on it) never makes it
/// skip redaction. Also true for spellings a lenient upstream might map to
/// such an endpoint: other letter case, encoded slashes, `;params`.
fn is_redacted_path(path: &str) -> bool {
    let lenient = {
        let lower = path.to_ascii_lowercase().replace("%2f", "/");
        let no_params: Vec<&str> = lower
            .split('/')
            .map(|seg| seg.split(';').next().unwrap_or(""))
            .collect();
        normalize_path(&no_params.join("/"))
    };
    [path, lenient.as_str()]
        .iter()
        .any(|p| route(&Method::POST, p, &HeaderMap::new()).rewrites())
}

fn entry_matches(entry: &str, path: &str) -> bool {
    match entry.strip_suffix('*') {
        Some(prefix) => {
            let mut p = normalize_path(prefix);
            if prefix.ends_with('/') && !p.ends_with('/') {
                p.push('/');
            }
            path.starts_with(&p)
        }
        None => normalize_path(entry) == path,
    }
}

/// True if `path` (already normalised) is listed in `proxy.passthrough_paths`
/// and is not an endpoint parda knows how to redact.
pub(crate) fn passthrough_listed(entries: &[String], path: &str) -> bool {
    !entries.is_empty() && !is_redacted_path(path) && entries.iter().any(|e| entry_matches(e, path))
}

/// The same APIs under other paths: without `/v1` (Perplexity, Azure's
/// `/openai/deployments/{name}/chat/completions`, Gemini's
/// `/v1beta/openai/chat/completions`), and the endpoints OpenAI-compatible
/// services add.
fn compatible(segs: &[&str]) -> Option<Provider> {
    Some(match segs {
        ["v1beta" | "v1alpha" | "v1", "models" | "tunedModels", call] => {
            let (_, method) = call.split_once(':')?;
            match method {
                "generateContent"
                | "streamGenerateContent"
                | "countTokens"
                | "embedContent"
                | "batchEmbedContents"
                | "generateAnswer" => Provider::Gemini,
                _ => return None,
            }
        }
        ["v1beta" | "v1alpha", "cachedContents"] => Provider::Gemini,
        [.., "chat", "completions"] => Provider::OpenAiChat,
        [.., "fim", "completions"] => Provider::OpenAiFim,
        [.., "openai" | "v1" | "deployments", _, "completions"] | ["completions"] => {
            Provider::OpenAiCompletions
        }
        ["embeddings"] | [.., "openai" | "v1" | "deployments", _, "embeddings"] => {
            Provider::OpenAiEmbeddings
        }
        ["responses"]
        | [.., "codex" | "openai", "responses"]
        | [.., "openai", "v1", "responses"] => Provider::OpenAiResponses,
        ["messages"] | [.., "anthropic", "v1", "messages"] => Provider::Anthropic,
        ["v1", "moderations" | "assistants" | "threads"]
        | ["v1", "images", "generations"]
        | ["v1", "audio", "speech"]
        | ["v1", "assistants", _]
        | ["v1", "threads", "runs"]
        | ["v1", "threads", _]
        | ["v1", "threads", _, "messages" | "runs"]
        | ["v1", "threads", _, "runs", _, "submit_tool_outputs"]
        | ["v1", "threads", _, "messages", _]
        | ["v1", "realtime", "sessions" | "client_secrets"]
        | ["v1", "rerank"]
        | ["rerank"] => Provider::OpenAiText,
        _ => return None,
    })
}

/// The named upstream a path starts with, and the rest of the path:
/// `/groq/v1/chat/completions` → (`https://api.groq.com/openai`,
/// `/v1/chat/completions`). `path` is normalised ([`normalize_path`]).
pub(crate) fn named_upstream(
    extra: &std::collections::BTreeMap<String, String>,
    path: &str,
) -> Option<(String, String)> {
    let rest = path.strip_prefix('/')?;
    let (name, tail) = match rest.split_once('/') {
        Some((n, t)) => (n, format!("/{t}")),
        None => (rest, "/".to_string()),
    };
    if name.is_empty() || matches!(name, "v1" | "v1beta" | "v1alpha" | "api") {
        return None;
    }
    let base = extra
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, url)| url.clone())
        .or_else(|| parda_core::providers::provider(name).map(|p| p.upstream.to_string()))?;
    Some((base, tail))
}

/// `/@api.example.com/v1/messages` → (`https://api.example.com`,
/// `/v1/messages`), for requests of the interception listener only.
pub(crate) fn delegated_upstream(path: &str) -> Option<(String, String)> {
    let rest = path.strip_prefix("/@")?;
    let (host, tail) = rest.split_once('/').unwrap_or((rest, ""));
    let name = host.split_once(':').map_or(host, |(h, _)| h);
    let port_ok = host
        .split_once(':')
        .is_none_or(|(_, p)| p.parse::<u16>().is_ok());
    let ok = port_ok
        && name.contains('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    ok.then(|| (format!("https://{host}"), format!("/{tail}")))
}

/// Route a request by method and normalised path (see [`normalize_path`]).
pub fn route(method: &Method, path: &str, headers: &HeaderMap) -> Provider {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if method == Method::POST {
        let found = match segs.as_slice() {
            ["v1", "messages"] | ["v1", "messages", "count_tokens"] => Some(Provider::Anthropic),
            ["v1", "messages", "batches"] => Some(Provider::AnthropicBatches),
            ["v1", "complete"] => Some(Provider::AnthropicComplete),
            ["v1", "chat", "completions"] => Some(Provider::OpenAiChat),
            ["v1", "responses"]
            | ["v1", "responses", "input_tokens"]
            | ["v1", "responses", "compact"] => Some(Provider::OpenAiResponses),
            ["v1", "completions"] => Some(Provider::OpenAiCompletions),
            ["v1", "embeddings"] => Some(Provider::OpenAiEmbeddings),
            ["v1", "conversations"] | ["v1", "conversations", _, "items"] => {
                Some(Provider::OpenAiConversations)
            }
            _ => None,
        };
        if let Some(p) = found.or_else(|| compatible(&segs)) {
            return p;
        }
    }
    if matches!(segs.first(), Some(&"v1beta" | &"v1alpha"))
        || matches!(segs.as_slice(), ["v1", "models", m] if m.contains(':'))
        || headers.contains_key("x-goog-api-key")
    {
        return Provider::PassGemini;
    }
    if path.starts_with("/v1/messages")
        || path == "/v1/complete"
        || headers.contains_key("anthropic-version")
        || headers.contains_key("x-api-key")
    {
        Provider::PassAnthropic
    } else {
        Provider::PassOpenAi
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes() {
        let h = HeaderMap::new();
        let post = |p: &str| route(&Method::POST, &normalize_path(p), &h);
        assert_eq!(post("/v1/messages"), Provider::Anthropic);
        assert_eq!(post("/v1/messages/count_tokens"), Provider::Anthropic);
        assert_eq!(post("/v1/chat/completions"), Provider::OpenAiChat);
        assert_eq!(post("/v1/responses/"), Provider::OpenAiResponses);
        assert_eq!(
            post("/v1/responses/input_tokens"),
            Provider::OpenAiResponses
        );
        assert_eq!(post("/v1/messages/batches"), Provider::AnthropicBatches);
        assert_eq!(post("/v1/complete"), Provider::AnthropicComplete);
        assert_eq!(post("/v1/completions"), Provider::OpenAiCompletions);
        assert_eq!(post("/v1/embeddings"), Provider::OpenAiEmbeddings);
        assert_eq!(
            post("/v1/conversations/c1/items"),
            Provider::OpenAiConversations
        );
        assert_eq!(
            post("/v1/messages/batches/b1/cancel"),
            Provider::PassAnthropic
        );
        assert_eq!(route(&Method::GET, "/v1/models", &h), Provider::PassOpenAi);
        let mut a = HeaderMap::new();
        a.insert("anthropic-version", "2023-06-01".parse().unwrap());
        assert_eq!(
            route(&Method::GET, "/v1/models", &a),
            Provider::PassAnthropic
        );
    }

    #[test]
    fn passthrough_entries_match_exactly_or_by_prefix() {
        let list = |e: &[&str]| e.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let e = list(&[
            "/api/*",
            "/v1/files",
            "/v1/chat/completions",
            "/v1/messages/*",
        ]);
        for (path, want) in [
            ("/api/generate", true),
            ("/api/a/b", true),
            ("/api", false),
            ("/apiary", false),
            ("/v1/files", true),
            ("/v1/files/f1", false),
            ("/v1/filesx", false),
            ("/v1/threads", false),
            // Redacted endpoints are never passed through, even if listed.
            ("/v1/chat/completions", false),
            ("/v1/messages", false),
            ("/v1/messages/batches", false),
            ("/v1/messages/count_tokens", false),
            ("/v1/messages/batches/b1/cancel", true),
        ] {
            assert_eq!(passthrough_listed(&e, path), want, "{path}");
        }
        assert!(!passthrough_listed(&[], "/api/generate"));
        // Entries are normalised like request paths; a bare `*` is everything
        // that is not redacted.
        assert!(passthrough_listed(&list(&["//v1/./files/"]), "/v1/files"));
        assert!(passthrough_listed(&list(&["*"]), "/anything"));
        assert!(!passthrough_listed(&list(&["*"]), "/v1/embeddings"));
        // Spellings a lenient upstream may treat as a redacted endpoint are
        // never passed through, even under a broad glob.
        for p in [
            "/V1/Chat/Completions",
            "/v1%2Fchat%2Fcompletions",
            "/v1%2fmessages",
            "/v1/messages;v=1",
            "/V1/MESSAGES/COUNT_TOKENS",
        ] {
            assert!(!passthrough_listed(&list(&["*"]), p), "{p}");
        }
    }

    #[test]
    fn other_services_and_paths() {
        let h = HeaderMap::new();
        let post = |p: &str| route(&Method::POST, &normalize_path(p), &h);
        for (path, want) in [
            ("/chat/completions", Provider::OpenAiChat),
            (
                "/openai/deployments/gpt-4o/chat/completions",
                Provider::OpenAiChat,
            ),
            ("/v1beta/openai/chat/completions", Provider::OpenAiChat),
            ("/v1/fim/completions", Provider::OpenAiFim),
            (
                "/openai/deployments/ada/embeddings",
                Provider::OpenAiEmbeddings,
            ),
            ("/openai/v1/responses", Provider::OpenAiResponses),
            ("/v1/images/generations", Provider::OpenAiText),
            ("/v1/threads/t1/messages", Provider::OpenAiText),
            ("/v1/moderations", Provider::OpenAiText),
            (
                "/v1beta/models/gemini-2.5-pro:generateContent",
                Provider::Gemini,
            ),
            (
                "/v1beta/models/gemini-2.5-pro:streamGenerateContent",
                Provider::Gemini,
            ),
            ("/v1/models/gemini-2.5-flash:countTokens", Provider::Gemini),
            ("/v1beta/cachedContents", Provider::Gemini),
            ("/v1beta/models/x:unknownCall", Provider::PassGemini),
            ("/v1beta/files", Provider::PassGemini),
        ] {
            assert_eq!(post(path), want, "{path}");
        }
        assert_eq!(
            route(&Method::GET, "/v1beta/models", &h),
            Provider::PassGemini
        );
        let mut g = HeaderMap::new();
        g.insert("x-goog-api-key", "k".parse().unwrap());
        assert_eq!(route(&Method::GET, "/v1/models", &g), Provider::PassGemini);
    }

    #[test]
    fn delegated_hosts_are_plain_names() {
        assert_eq!(
            delegated_upstream("/@api.x.ai/v1/messages"),
            Some(("https://api.x.ai".into(), "/v1/messages".into()))
        );
        assert_eq!(
            delegated_upstream("/@a.test:8443/x").unwrap().0,
            "https://a.test:8443"
        );
        for bad in [
            "/v1/x",
            "/@localhost/x",
            "/@a.b@c.d/x",
            "/@a.b:x/y",
            "/@/x",
            "/@a.b%2f/x",
        ] {
            assert_eq!(delegated_upstream(bad), None, "{bad}");
        }
    }

    #[test]
    fn named_upstreams_are_split_off_the_path() {
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("work".to_string(), "https://llm.corp.example".to_string());
        extra.insert("groq".to_string(), "http://127.0.0.1:9".to_string());
        let named = |p: &str| named_upstream(&extra, p);
        assert_eq!(
            named("/openrouter/v1/chat/completions"),
            Some((
                "https://openrouter.ai/api".into(),
                "/v1/chat/completions".into()
            ))
        );
        assert_eq!(
            named("/work/v1/messages"),
            Some(("https://llm.corp.example".into(), "/v1/messages".into()))
        );
        assert_eq!(named("/groq/v1/models").unwrap().0, "http://127.0.0.1:9");
        assert_eq!(named("/gemini").unwrap().1, "/");
        for p in [
            "/v1/messages",
            "/",
            "",
            "/unknown/v1/messages",
            "/v1beta/models",
        ] {
            assert_eq!(named(p), None, "{p}");
        }
    }

    #[test]
    fn normalises_paths() {
        for (raw, want) in [
            ("/v1/messages", "/v1/messages"),
            ("/v1//chat/completions", "/v1/chat/completions"),
            ("//v1/messages/", "/v1/messages"),
            ("/v1/%6Dessages", "/v1/messages"),
            ("/v1/%6dessages", "/v1/messages"),
            ("/v1/./x/../messages", "/v1/messages"),
            ("/../v1/messages", "/v1/messages"),
            ("/v1%2Fmessages", "/v1%2Fmessages"),
            ("/v1/%zz", "/v1/%zz"),
            ("/v1/%", "/v1/%"),
            ("", "/"),
            ("/", "/"),
        ] {
            assert_eq!(normalize_path(raw), want, "{raw}");
        }
    }
}
