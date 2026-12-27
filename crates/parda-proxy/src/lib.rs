//! The agent proxy: a loopback HTTP server that sits between AI agents / SDKs
//! and the Anthropic or OpenAI APIs. Request text is redacted before it is
//! forwarded; answers (JSON or SSE streams) get real values back.
//!
//! ```text
//! client ──► guard (Host / Origin) ──► route ──► redact JSON text ──► upstream
//! client ◄── restore JSON / rewrite SSE deltas ◄────────────────────── upstream
//! ```
//!
//! Point clients at it with `ANTHROPIC_BASE_URL=http://127.0.0.1:8787` or
//! `OPENAI_BASE_URL=http://127.0.0.1:8787/v1`, or at any other service by
//! name: `http://127.0.0.1:8787/openrouter/v1`. Credentials pass through
//! untouched and are never stored.

mod anthropic;
mod error;
mod gemini;
mod guard;
mod legacy;
mod openai_chat;
mod openai_responses;
mod route;
mod server;
mod sse;
mod texts;
mod walk;

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use parda_core::ProxyConfig;
use parda_engine::Engine;
use serde::Serialize;
use tokio::sync::broadcast;

pub use route::{Provider, normalize_path};
pub use server::{SCOPE_HEADER, bind, router, serve, serve_with_shutdown};
pub use sse::{SseEvent, SseParser, parse_sse, serialize};

/// One proxied request, for the event feed. Never holds raw values.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProxyEvent {
    pub provider: &'static str,
    pub path: String,
    /// Replacements by kind in the request.
    pub counts: BTreeMap<String, u32>,
    pub ml_ms: u64,
    /// Time parda itself added (redaction + restore of a JSON body).
    pub added_ms: u64,
    /// Images / binary documents / token ids forwarded without scanning.
    pub unscanned_media: u32,
    /// Blocks, parts or items of a type parda does not know, forwarded
    /// without scanning (a warning).
    pub unknown_parts: u32,
    pub status: u16,
    pub streaming: bool,
    /// Protection was switched off: the request went upstream unfiltered.
    pub paused: bool,
    /// The path is listed in `proxy.passthrough_paths`: the request was
    /// forwarded unfiltered (a warning).
    pub passthrough: bool,
    pub error: Option<String>,
}

/// Set by parda's interception listener on requests it hands to this proxy
/// (an IDE extension calling an AI API directly). With the right token such
/// a request may name any host as `/@host/path`, and may carry the browser's
/// `Origin`: the listener has already checked where it was going.
pub const DELEGATE_HEADER: &str = "x-parda-delegated";

/// Does the proxy know how to filter `method path`? (`path` without the
/// query.)
pub fn filters(method: &http::Method, path: &str) -> bool {
    route::route(method, &normalize_path(path), &http::HeaderMap::new()).rewrites()
}

/// Distinct vault scopes (`x-parda-scope`) one proxy accepts, the default
/// scope included: each one keeps an in-memory restore index for the life
/// of the daemon.
pub const MAX_SCOPES: usize = 256;

/// The scope of a request without a (valid) `x-parda-scope` header. It is
/// always admitted, so the cap can never lock out the default.
pub const DEFAULT_SCOPE: &str = "global";

/// The builder for the client that talks to the AI services.
pub fn upstream_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        // Redirects go back to the client untouched: following them here
        // would re-send the request (and its API key headers) to wherever
        // the redirect points.
        .redirect(reqwest::redirect::Policy::none())
        // Never what the environment says: HTTPS_PROXY may even point at
        // parda itself. `network.proxy` is added by the daemon.
        .no_proxy()
        .connect_timeout(Duration::from_secs(30))
        .pool_idle_timeout(Duration::from_secs(90))
        .user_agent(concat!("parda/", env!("CARGO_PKG_VERSION")))
}

pub struct ProxyState {
    pub engine: Engine,
    cfg: RwLock<Arc<ProxyConfig>>,
    scopes: Mutex<HashSet<String>>,
    pub events: broadcast::Sender<ProxyEvent>,
    pub http: reqwest::Client,
    /// Proves that a request comes from parda's own interception listener
    /// ([`DELEGATE_HEADER`]). New for every daemon run.
    delegate: String,
}

impl ProxyState {
    /// State with a default upstream HTTP client.
    pub fn new(
        engine: Engine,
        cfg: ProxyConfig,
        events: broadcast::Sender<ProxyEvent>,
    ) -> anyhow::Result<Arc<Self>> {
        Self::with_client(engine, cfg, events, upstream_client_builder().build()?)
    }

    /// State with the given upstream client, made from
    /// [`upstream_client_builder`].
    pub fn with_client(
        engine: Engine,
        cfg: ProxyConfig,
        events: broadcast::Sender<ProxyEvent>,
        http: reqwest::Client,
    ) -> anyhow::Result<Arc<Self>> {
        Ok(Arc::new(ProxyState {
            engine,
            cfg: RwLock::new(Arc::new(cfg)),
            scopes: Mutex::new(HashSet::from([DEFAULT_SCOPE.to_string()])),
            events,
            http,
            delegate: {
                use rand::RngCore;
                let mut b = [0u8; 24];
                rand::rngs::OsRng.fill_bytes(&mut b);
                b.iter().map(|b| format!("{b:02x}")).collect()
            },
        }))
    }

    /// The value [`DELEGATE_HEADER`] must have.
    pub fn delegate_token(&self) -> &str {
        &self.delegate
    }

    /// The settings in force; each request uses one snapshot.
    pub fn config(&self) -> Arc<ProxyConfig> {
        self.cfg.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Admit a scope unless [`MAX_SCOPES`] others are already in use.
    pub(crate) fn admit_scope(&self, scope: &str) -> bool {
        let mut seen = self.scopes.lock().unwrap_or_else(|e| e.into_inner());
        if seen.contains(scope) {
            return true;
        }
        if seen.len() >= MAX_SCOPES {
            return false;
        }
        seen.insert(scope.to_string());
        true
    }

    /// True if `scope` has been admitted (it can hold surrogates to restore).
    pub(crate) fn scope_known(&self, scope: &str) -> bool {
        self.scopes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(scope)
    }

    /// Apply new settings to the running proxy. `listen` and `enabled` only
    /// take effect on restart; everything else applies to the next request.
    pub fn set_config(&self, cfg: ProxyConfig) {
        *self.cfg.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(cfg);
    }
}
