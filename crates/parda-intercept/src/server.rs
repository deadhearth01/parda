//! The CONNECT proxy: tunnels unlisted hosts byte-for-byte, terminates TLS
//! for listed ones and forwards their requests through the body transform.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::{Stream, StreamExt};
use http::header::{
    ACCEPT_ENCODING, ALLOW, CACHE_CONTROL, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH,
    CONTENT_TYPE, HOST, ORIGIN, REFERER, UPGRADE, X_CONTENT_TYPE_OPTIONS,
};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full, LengthLimitError, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::crypto::CryptoProvider;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch};
use tokio_rustls::TlsAcceptor;

use crate::transform::RequestOutcome;
use crate::{BodyTransform, Ca, HostList, StreamTransform, pac, ws};

/// Request bodies to listed hosts are read whole, up to this size (else 413).
pub const MAX_REQUEST_BODY: usize = 64 * 1024 * 1024;
/// How long a tunnel to an unlisted host may take to connect.
const TUNNEL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type Body = UnsyncBoxBody<Bytes, BoxError>;

static PROVIDER: LazyLock<Arc<CryptoProvider>> =
    LazyLock::new(|| Arc::new(rustls::crypto::ring::default_provider()));

/// One request to a listed host, for the event feed. Never holds values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InterceptEvent {
    pub host: String,
    /// Path only; the query string is never recorded.
    pub path: String,
    pub status: u16,
    /// Replacements by kind in the request.
    pub counts: BTreeMap<String, u32>,
    /// Time parda itself spent on the request body.
    pub added_ms: u64,
    /// Why the transform refused the request, if it did.
    pub refused: Option<String>,
    /// Parts forwarded without scanning (media, WebSocket streams).
    pub unscanned: u32,
}

/// Everything a running intercept listener needs.
pub struct InterceptState {
    pub ca: Arc<Ca>,
    /// The hosts to decrypt, unless the transform keeps a live list
    /// ([`BodyTransform::hosts`]); see [`InterceptState::listed_hosts`].
    pub hosts: HostList,
    pub transform: Arc<dyn BodyTransform>,
    pub events: broadcast::Sender<InterceptEvent>,
    /// Client for the real servers. Must keep certificate verification on.
    pub upstream: reqwest::Client,
    /// HTTP/1.1-only client for upgrade (WebSocket) requests.
    pub upstream_http1: reqwest::Client,
    pub timeouts: Timeouts,
    /// Where AI API calls are handed for format-aware filtering.
    pub agent: Option<AgentRoute>,
    /// The network's own proxy, for tunnels to hosts that are not filtered.
    /// (The upstream clients carry theirs.)
    pub tunnel_via: Option<TunnelProxy>,
}

/// An HTTP proxy that tunnels are opened through.
#[derive(Debug, Clone)]
pub struct TunnelProxy {
    pub host: String,
    pub port: u16,
    /// Value of `Proxy-Authorization`, if it wants one.
    pub auth: Option<String>,
}

/// A connection to `host:port`, through `via` if given.
async fn open_tunnel(
    host: &str,
    port: u16,
    via: Option<&TunnelProxy>,
) -> std::io::Result<TcpStream> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Some(p) = via else {
        return TcpStream::connect((host, port)).await;
    };
    let mut s = TcpStream::connect((p.host.as_str(), p.port)).await?;
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let auth = p
        .auth
        .as_ref()
        .map(|a| format!("Proxy-Authorization: {a}\r\n"))
        .unwrap_or_default();
    s.write_all(
        format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n{auth}\r\n").as_bytes(),
    )
    .await?;
    // Byte by byte: what follows the header belongs to the tunnel.
    let mut head = Vec::with_capacity(256);
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 16 * 1024 {
            return Err(std::io::Error::other("the proxy's answer is too long"));
        }
        head.push(s.read_u8().await?);
    }
    let ok = head
        .split(|&b| b == b' ')
        .nth(1)
        .is_some_and(|code| code.starts_with(b"2"));
    if ok {
        Ok(s)
    } else {
        Err(std::io::Error::other("the proxy refused the connection"))
    }
}

/// parda's agent proxy. It knows the AI APIs field by field, so a call an
/// IDE extension or a tool behind `HTTPS_PROXY` makes to one is filtered
/// (and its tool calls restored) exactly like that of a tool that was
/// pointed at the proxy.
pub struct AgentRoute {
    /// The proxy URL for `method https://host:port/path?query`, or `None`
    /// to filter the request here.
    #[allow(clippy::type_complexity)]
    pub url: Box<dyn Fn(&Method, &str, u16, &str) -> Option<String> + Send + Sync>,
    /// Header that proves the request comes from here.
    pub proof: (http::HeaderName, HeaderValue),
    pub client: reqwest::Client,
}

impl InterceptState {
    /// State with parda's own upstream clients ([`upstream_client_builder`])
    /// and default timeouts.
    pub fn new(
        ca: Arc<Ca>,
        hosts: HostList,
        transform: Arc<dyn BodyTransform>,
        events: broadcast::Sender<InterceptEvent>,
    ) -> anyhow::Result<InterceptState> {
        Ok(InterceptState {
            ca,
            hosts,
            transform,
            events,
            upstream: upstream_client_builder().build()?,
            upstream_http1: upstream_client_builder().http1_only().build()?,
            timeouts: Timeouts::default(),
            agent: None,
            tunnel_via: None,
        })
    }

    /// The hosts decrypted right now: the transform's live list when it
    /// keeps one, else [`InterceptState::hosts`].
    pub fn listed_hosts(&self) -> HostList {
        self.transform.hosts().unwrap_or_else(|| self.hosts.clone())
    }
}

/// Connection timeouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// Client TLS handshake on a decrypted tunnel.
    pub tls_handshake: Duration,
    /// Waiting for a request head on the proxy-facing side (CONNECT, PAC).
    pub header_read: Duration,
    /// A decrypted connection waiting for its next request is closed after this.
    pub idle: Duration,
    /// Reading a whole request body to a listed host (else 408).
    pub body_read: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts {
            tls_handshake: Duration::from_secs(10),
            header_read: Duration::from_secs(30),
            idle: Duration::from_secs(90),
            body_read: Duration::from_secs(60),
        }
    }
}

/// How long connecting to a real server may take.
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest silence between two reads from a real server. Per read, not per
/// response: a streamed answer may run for minutes.
const UPSTREAM_READ_TIMEOUT: Duration = Duration::from_secs(300);

/// The builder for parda's upstream clients. Callers may add roots or DNS
/// overrides (tests do) but should not loosen it:
///
/// - redirects are never followed: a 3xx from an AI host is relayed to the
///   browser, which judges it under the right origin (following it here
///   would fetch another site under the AI site's origin, with its headers);
/// - no proxy from the environment (an `HTTPS_PROXY` pointing at parda would
///   loop; the daemon adds `network.proxy`) and https only;
/// - rustls with the webpki (Mozilla) roots built into reqwest only, never
///   the OS store, so parda's own CA, once trusted by the OS, is never
///   trusted for upstream connections. The OS-root switch is turned off
///   explicitly, and `tests/upstream_trust.rs` fails if a crate that loads
///   the OS store (rustls-native-certs, native-tls, …) enters Cargo.lock;
/// - connect and per-read timeouts, but no total timeout (it would cut
///   long event streams).
pub fn upstream_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .https_only(true)
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .tls_built_in_webpki_certs(true)
        .connect_timeout(UPSTREAM_CONNECT_TIMEOUT)
        .read_timeout(UPSTREAM_READ_TIMEOUT)
}

/// Serve the proxy on `listener`, which must be bound to a loopback address
/// (anything else is refused); connections from non-loopback peers are
/// dropped.
///
/// - `CONNECT host:port` to a listed host: TLS is terminated with a leaf from
///   the parda CA (SNI must equal the CONNECT host; ALPN `http/1.1` only) and
///   each request is forwarded through the transform.
/// - `CONNECT` to any other host: a blind byte tunnel.
/// - Plain `GET /parda.pac`: the PAC file. Any other plain request: 405.
pub async fn serve(listener: TcpListener, state: Arc<InterceptState>) -> anyhow::Result<()> {
    serve_with_shutdown(listener, state, std::future::pending()).await
}

/// [`serve`] until `shutdown` completes. Then the listener is closed at
/// once, idle connections and blind tunnels are closed, requests in
/// progress (a streamed answer included) finish first, and this returns
/// when every connection has ended. Callers bound the wait if they need to
/// (the daemon allows 5 s). Upgraded (WebSocket) streams to listed hosts are
/// not waited for.
pub async fn serve_with_shutdown(
    listener: TcpListener,
    state: Arc<InterceptState>,
    shutdown: impl Future<Output = ()> + Send,
) -> anyhow::Result<()> {
    let local = listener.local_addr()?;
    anyhow::ensure!(
        is_loopback(local.ip()),
        "parda intercept must listen on a loopback address, not {local}"
    );
    // Every connection task holds a receiver: the sender sees when the last
    // one is gone.
    let (stop_tx, stop) = watch::channel(false);
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        let accepted = tokio::select! {
            r = listener.accept() => r,
            () = &mut shutdown => break,
        };
        let tcp = match accepted {
            Ok((tcp, peer)) if is_loopback(peer.ip()) => tcp,
            Ok((_, peer)) => {
                tracing::warn!(%peer, "intercept: dropped a non-loopback client");
                continue;
            }
            Err(e) => {
                // E.g. out of file descriptors: back off instead of spinning.
                tracing::warn!(error = %e, "intercept: accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let state = state.clone();
        let mut conn_stop = stop.clone();
        tokio::spawn(async move {
            let _ = tcp.set_nodelay(true);
            let header_read = state.timeouts.header_read;
            let handler_stop = conn_stop.clone();
            let svc = service_fn(move |req| front(req, state.clone(), local, handler_stop.clone()));
            let conn = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(header_read)
                .serve_connection(TokioIo::new(tcp), svc)
                .with_upgrades();
            let mut conn = std::pin::pin!(conn);
            let res = tokio::select! {
                r = conn.as_mut() => r,
                () = stopped(&mut conn_stop) => {
                    conn.as_mut().graceful_shutdown();
                    conn.await
                }
            };
            if let Err(e) = res {
                tracing::debug!(error = %e, "intercept: client connection ended");
            }
        });
    }
    drop(listener);
    drop(stop);
    stop_tx.send_replace(true);
    stop_tx.closed().await;
    Ok(())
}

/// Completes once the listener shuts down (or the server is gone).
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|s| *s).await;
}

/// A request on the plain (proxy-facing) side of the listener.
async fn front(
    req: Request<Incoming>,
    state: Arc<InterceptState>,
    local: SocketAddr,
    stop: watch::Receiver<bool>,
) -> Result<Response<Body>, Infallible> {
    if req.method() == Method::CONNECT {
        return Ok(connect(req, state, stop).await);
    }
    let hosts = state.listed_hosts();
    if let Some(res) = redirect_listed_http(&req, &hosts) {
        return Ok(res);
    }
    if req.method() == Method::GET && req.uri().path() == "/parda.pac" && is_local(req.uri()) {
        // The OS fetches the PAC with Host 127.0.0.1/localhost and no Origin.
        // Refuse web pages: cross-origin fetches carry an Origin, and a
        // DNS-rebound page carries its own host name.
        let host_ok = req
            .headers()
            .get(HOST)
            .and_then(|h| h.to_str().ok())
            .and_then(|h| h.parse::<http::uri::Authority>().ok())
            .is_some_and(|a| is_local_host(a.host()));
        if !host_ok || req.headers().contains_key(ORIGIN) {
            return Ok(text(
                StatusCode::FORBIDDEN,
                "parda intercept: the PAC file is for this machine's proxy settings only\n",
            ));
        }
        let mut res = Response::new(full(pac(&hosts, local)));
        let h = res.headers_mut();
        h.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-ns-proxy-autoconfig"),
        );
        h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        h.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        h.insert(
            "cross-origin-resource-policy",
            HeaderValue::from_static("same-origin"),
        );
        return Ok(res);
    }
    let mut res = text(
        StatusCode::METHOD_NOT_ALLOWED,
        "parda intercept only serves CONNECT and GET /parda.pac\n",
    );
    res.headers_mut()
        .insert(ALLOW, HeaderValue::from_static("CONNECT, GET"));
    Ok(res)
}

/// A plain-HTTP proxy request (absolute-form `http://host/...`) for a listed
/// host: answered with 308 to the same URL over https, nothing forwarded and
/// the body never read. `None` for anything else.
fn redirect_listed_http(req: &Request<Incoming>, hosts: &HostList) -> Option<Response<Body>> {
    let uri = req.uri();
    if uri.scheme_str() != Some("http") {
        return None;
    }
    let host = normalize_host(uri.host()?);
    if !hosts.matches(&host) {
        return None;
    }
    let authority = match uri.port_u16() {
        Some(p) if p != 80 => format!("{host}:{p}"),
        _ => host,
    };
    let location = format!(
        "https://{authority}{}",
        uri.path_and_query().map_or("/", |p| p.as_str())
    );
    let Ok(location) = HeaderValue::from_str(&location) else {
        return Some(text(StatusCode::BAD_REQUEST, "parda intercept: bad URL\n"));
    };
    let mut res = empty(StatusCode::PERMANENT_REDIRECT);
    res.headers_mut().insert(http::header::LOCATION, location);
    // The request body is not read; do not reuse the connection.
    res.headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("close"));
    Some(res)
}

/// Origin-form, or absolute-form naming this machine.
fn is_local(uri: &http::Uri) -> bool {
    uri.host().is_none_or(is_local_host)
}

/// `localhost` or a loopback IP literal.
fn is_local_host(h: &str) -> bool {
    let h = h.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost") || h.parse::<std::net::IpAddr>().is_ok_and(is_loopback)
}

async fn connect(
    req: Request<Incoming>,
    state: Arc<InterceptState>,
    mut stop: watch::Receiver<bool>,
) -> Response<Body> {
    let Some(authority) = req.uri().authority().cloned() else {
        return text(StatusCode::BAD_REQUEST, "CONNECT needs host:port\n");
    };
    let host = normalize_host(authority.host());
    let port = authority.port_u16().unwrap_or(443);

    if state.listed_hosts().matches(&host) {
        if port == 80 {
            // ws:// (or plain http tunnelled): parda only filters TLS
            // traffic, and must not let it pass unfiltered.
            return text(
                StatusCode::FORBIDDEN,
                "parda intercept: unencrypted connections to AI hosts are refused; use https/wss\n",
            );
        }
        tokio::spawn(async move {
            match hyper::upgrade::on(req).await {
                Ok(io) => intercept_tls(TokioIo::new(io), host, port, state, stop).await,
                Err(e) => tracing::debug!(error = %e, "intercept: CONNECT upgrade failed"),
            }
        });
        return empty(StatusCode::OK);
    }

    // Not an AI host: a blind tunnel. parda never sees its plaintext.
    // Connect first so that an unreachable host is a 502, not a dead tunnel.
    let upstream = match tokio::time::timeout(
        TUNNEL_CONNECT_TIMEOUT,
        open_tunnel(&host, port, state.tunnel_via.as_ref()),
    )
    .await
    {
        Ok(Ok(s)) => s,
        _ => {
            return text(
                StatusCode::BAD_GATEWAY,
                &format!("parda intercept: cannot reach {host}:{port}\n"),
            );
        }
    };
    tokio::spawn(async move {
        let _ = upstream.set_nodelay(true);
        match hyper::upgrade::on(req).await {
            Ok(io) => {
                let mut client = TokioIo::new(io);
                let mut server = upstream;
                // Ends with either side, or when the listener shuts down.
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {}
                    () = stopped(&mut stop) => {}
                }
            }
            Err(e) => tracing::debug!(error = %e, "intercept: CONNECT upgrade failed"),
        }
    });
    empty(StatusCode::OK)
}

/// Lowercase, without IPv6 brackets or a trailing dot.
fn normalize_host(h: &str) -> String {
    h.trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Hands out the parda leaf for the CONNECT host, and nothing else: a
/// missing SNI or one naming another host fails the handshake.
#[derive(Debug)]
struct ConnectHostCert {
    ca: Arc<Ca>,
    host: String,
}

impl ResolvesServerCert for ConnectHostCert {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let Some(sni) = hello.server_name() else {
            tracing::debug!(host = %self.host, "intercept: TLS without SNI refused");
            return None;
        };
        if normalize_host(sni) != self.host {
            tracing::debug!(host = %self.host, "intercept: SNI differs from CONNECT host");
            return None;
        }
        match self.ca.leaf_for(&self.host) {
            Ok(leaf) => Some(leaf),
            Err(e) => {
                tracing::warn!(host = %self.host, error = %e, "intercept: no leaf certificate");
                None
            }
        }
    }
}

fn server_config(ca: Arc<Ca>, host: String) -> anyhow::Result<rustls::ServerConfig> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(PROVIDER.clone())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(ConnectHostCert { ca, host }));
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

async fn intercept_tls(
    io: TokioIo<hyper::upgrade::Upgraded>,
    host: String,
    port: u16,
    state: Arc<InterceptState>,
    mut stop: watch::Receiver<bool>,
) {
    let cfg = match server_config(state.ca.clone(), host.clone()) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "intercept: TLS config");
            return;
        }
    };
    let handshake = tokio::time::timeout(
        state.timeouts.tls_handshake,
        TlsAcceptor::from(Arc::new(cfg)).accept(io),
    );
    let tls = match handshake.await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => {
            tracing::debug!(%host, error = %e, "intercept: client TLS handshake failed");
            return;
        }
        Err(_) => {
            tracing::debug!(%host, "intercept: client TLS handshake timed out");
            return;
        }
    };
    let target = Arc::new(Target { host, port });
    // hyper runs the header-read timer whenever the connection waits for a
    // request head, so it is also the idle timeout between requests (not
    // during a streamed response).
    let idle = state.timeouts.idle;
    let svc = service_fn(move |req| forward(req, state.clone(), target.clone()));
    let conn = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(idle)
        .serve_connection(TokioIo::new(tls), svc)
        .with_upgrades();
    let mut conn = std::pin::pin!(conn);
    // On shutdown, the request in progress finishes and the connection
    // closes; an idle one closes at once.
    let res = tokio::select! {
        r = conn.as_mut() => r,
        () = stopped(&mut stop) => {
            conn.as_mut().graceful_shutdown();
            conn.await
        }
    };
    if let Err(e) = res {
        tracing::debug!(error = %e, "intercept: decrypted connection ended");
    }
}

/// The CONNECT target of a decrypted connection.
#[derive(Clone)]
struct Target {
    host: String,
    port: u16,
}

impl Target {
    fn authority(&self) -> String {
        if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Does a `Host` header / request authority name this target?
    fn is(&self, authority: &str) -> bool {
        let Ok(a) = authority.parse::<http::uri::Authority>() else {
            return false;
        };
        normalize_host(a.host()) == self.host && a.port_u16().is_none_or(|p| p == self.port)
    }
}

/// One decrypted request to a listed host.
async fn forward(
    req: Request<Incoming>,
    state: Arc<InterceptState>,
    target: Arc<Target>,
) -> Result<Response<Body>, Infallible> {
    // Origin-form ("/path") or absolute-form only: not "*" (OPTIONS *) and
    // not authority-form.
    let uri = req.uri();
    let origin_form =
        uri.scheme().is_none() && uri.authority().is_none() && uri.path().starts_with('/');
    let absolute_form = uri.scheme().is_some() && uri.authority().is_some();
    if !(origin_form || absolute_form) {
        return Ok(text(
            StatusCode::BAD_REQUEST,
            "parda intercept: unsupported request target\n",
        ));
    }
    let path = req.uri().path().to_string();
    // Requests on this connection may only go to the CONNECT host.
    let host_ok = req
        .headers()
        .get(HOST)
        .is_none_or(|h| h.to_str().is_ok_and(|h| target.is(h)))
        && req.uri().authority().is_none_or(|a| target.is(a.as_str()));
    if !host_ok {
        return Ok(text(
            StatusCode::MISDIRECTED_REQUEST,
            "parda intercept: Host does not match the CONNECT target\n",
        ));
    }
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_string();
    if is_upgrade(req.headers()) {
        // Only the target can carry text here; the tunnel is not inspected.
        let started = Instant::now();
        let outcome = rewrite_request(
            &state,
            &target.host,
            &path_and_query,
            req.headers().clone(),
            Bytes::new(),
        )
        .await;
        let outcome = match outcome {
            Ok(o) => o,
            Err(refusal) => {
                let added_ms = started.elapsed().as_millis() as u64;
                return Ok(refuse(&state, &target, &path, added_ms, refusal));
            }
        };
        let url = format!(
            "https://{}{}",
            target.authority(),
            outcome.target.as_deref().unwrap_or(&path_and_query)
        );
        return Ok(upgrade(req, &state, &target, path, url).await);
    }

    let (parts, body) = req.into_parts();
    if let Some(agent) = &state.agent
        && crate::sites::is_api(&target.host, &path)
        && let Some(url) = (agent.url)(&parts.method, &target.host, target.port, &path_and_query)
    {
        return Ok(hand_to_agent(agent, url, parts, body).await);
    }
    let body = match read_body(
        &parts.headers,
        body,
        MAX_REQUEST_BODY,
        state.timeouts.body_read,
    )
    .await
    {
        Ok(b) => b,
        Err(status) => {
            let msg = match status {
                StatusCode::PAYLOAD_TOO_LARGE => {
                    "parda intercept: request body too large to filter\n"
                }
                StatusCode::REQUEST_TIMEOUT => "parda intercept: request body took too long\n",
                _ => "parda intercept: could not read the request body\n",
            };
            emit(
                &state,
                &target,
                &path,
                status.as_u16(),
                Default::default(),
                0,
                None,
                0,
            );
            return Ok(text(status, msg));
        }
    };

    let started = Instant::now();
    let outcome = if body.is_empty() && !path_and_query.contains('?') {
        Ok(RequestOutcome::default())
    } else {
        rewrite_request(
            &state,
            &target.host,
            &path_and_query,
            parts.headers.clone(),
            body,
        )
        .await
    };
    let added_ms = started.elapsed().as_millis() as u64;
    let outcome = match outcome {
        Ok(o) => o,
        Err(refusal) => return Ok(refuse(&state, &target, &path, added_ms, refusal)),
    };
    let url = format!(
        "https://{}{}",
        target.authority(),
        outcome.target.as_deref().unwrap_or(&path_and_query)
    );

    let mut headers = end_to_end(&parts.headers);
    strip_referer(&mut headers);
    headers.remove(HOST);
    headers.remove(CONTENT_LENGTH);
    headers.remove(CONTENT_ENCODING);
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    let mut rb = state
        .upstream
        .request(parts.method.clone(), &url)
        .headers(headers);
    if !outcome.body.is_empty() || !matches!(parts.method, Method::GET | Method::HEAD) {
        rb = rb.body(outcome.body);
    }
    let res = match rb.send().await {
        Ok(r) => r,
        Err(e) => {
            let e = e.without_url();
            tracing::info!(host = %target.host, %path, error = %e, "intercept: upstream failed");
            emit(
                &state,
                &target,
                &path,
                502,
                outcome.counts,
                added_ms,
                None,
                outcome.unscanned,
            );
            return Ok(text(
                StatusCode::BAD_GATEWAY,
                &format!("parda intercept: upstream request failed: {e}\n"),
            ));
        }
    };

    let status = res.status();
    // Several Content-Type headers that disagree: passed through unrestored.
    let content_type = crate::restore::response_content_type(res.headers());
    // reqwest decodes what it can; anything still encoded is passed through
    // untouched (the transform could not read it).
    let still_encoded = res
        .headers()
        .get(CONTENT_ENCODING)
        .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"));
    let mut out_headers = end_to_end(res.headers());
    out_headers.remove(CONTENT_LENGTH);
    if !still_encoded {
        out_headers.remove(CONTENT_ENCODING);
    }
    emit(
        &state,
        &target,
        &path,
        status.as_u16(),
        outcome.counts,
        added_ms,
        None,
        outcome.unscanned,
    );
    let stream = res
        .bytes_stream()
        .map(|r| r.map_err(|e| BoxError::from(e.without_url())));
    let body = match content_type {
        Some(content_type) if !still_encoded => transformed(
            stream,
            state
                .transform
                .response_stream(&parts.method, &target.host, &path, &content_type),
        ),
        _ => passthrough(stream),
    };
    let mut out = Response::new(body);
    *out.status_mut() = status;
    *out.headers_mut() = out_headers;
    Ok(out)
}

/// Let parda's agent proxy answer; it filters, forwards, restores and
/// reports the request itself.
async fn hand_to_agent(
    agent: &AgentRoute,
    url: String,
    parts: http::request::Parts,
    body: Incoming,
) -> Response<Body> {
    let mut headers = end_to_end(&parts.headers);
    strip_referer(&mut headers);
    headers.remove(HOST);
    headers.remove(CONTENT_LENGTH);
    headers.insert(agent.proof.0.clone(), agent.proof.1.clone());
    let stream = body
        .into_data_stream()
        .map(|r| r.map_err(|e| BoxError::from(e.to_string())));
    let sent = agent
        .client
        .request(parts.method, url)
        .headers(headers)
        .body(reqwest::Body::wrap_stream(stream))
        .send()
        .await;
    let res = match sent {
        Ok(r) => r,
        Err(e) => {
            let e = e.without_url();
            return text(
                StatusCode::BAD_GATEWAY,
                &format!("parda intercept: parda's agent proxy did not answer: {e}\n"),
            );
        }
    };
    let status = res.status();
    let mut out_headers = end_to_end(res.headers());
    out_headers.remove(CONTENT_LENGTH);
    let mut out = Response::new(passthrough(
        res.bytes_stream()
            .map(|r| r.map_err(|e| BoxError::from(e.without_url()))),
    ));
    *out.status_mut() = status;
    *out.headers_mut() = out_headers;
    out
}

/// Run [`BodyTransform::rewrite_request`] on the blocking pool: redaction
/// may run the ML model, read the vault or wait on the engine's locks.
async fn rewrite_request(
    state: &InterceptState,
    host: &str,
    path_and_query: &str,
    headers: HeaderMap,
    body: Bytes,
) -> Result<RequestOutcome, crate::Refusal> {
    let transform = state.transform.clone();
    let (host, path_and_query) = (host.to_string(), path_and_query.to_string());
    tokio::task::spawn_blocking(move || {
        transform.rewrite_request(&host, &path_and_query, &headers, body)
    })
    .await
    .unwrap_or_else(|_| {
        Err(crate::Refusal {
            status: 500,
            message: "parda_internal: parda failed to filter the request; it was not sent".into(),
        })
    })
}

/// Answer a refused request; nothing goes upstream.
fn refuse(
    state: &InterceptState,
    target: &Target,
    path: &str,
    added_ms: u64,
    refusal: crate::Refusal,
) -> Response<Body> {
    let status = StatusCode::from_u16(refusal.status).unwrap_or(StatusCode::FORBIDDEN);
    emit(
        state,
        target,
        path,
        status.as_u16(),
        Default::default(),
        added_ms,
        Some(refusal.message.clone()),
        0,
    );
    text(status, &format!("{}\n", refusal.message))
}

/// Stream `upstream` through `rewriter`, chunk by chunk, then flush it. The
/// rewriter runs on the blocking pool (restoring may read the vault or wait
/// on the engine's locks); the stream stays incremental. When the upstream
/// fails, what the rewriter holds goes out first, then the error.
fn transformed(
    upstream: impl Stream<Item = Result<Bytes, BoxError>> + Send + 'static,
    rewriter: Box<dyn StreamTransform>,
) -> Body {
    if rewriter.is_passthrough() {
        return passthrough(upstream);
    }
    enum State<S> {
        Running(S, Box<dyn StreamTransform>),
        /// The upstream failed after the held text went out.
        Failed(BoxError),
        Done,
    }
    let failed = || BoxError::from("parda intercept: failed to rewrite the response");
    let frames = futures::stream::unfold(
        State::Running(Box::pin(upstream), rewriter),
        move |state| async move {
            let (mut upstream, mut rw) = match state {
                State::Running(upstream, rw) => (upstream, rw),
                State::Failed(e) => return Some((Err(e), State::Done)),
                State::Done => return None,
            };
            loop {
                match upstream.next().await {
                    Some(Ok(chunk)) => {
                        let Ok((back, out)) = tokio::task::spawn_blocking(move || {
                            let out = rw.push(&chunk);
                            (rw, out)
                        })
                        .await
                        else {
                            return Some((Err(failed()), State::Done));
                        };
                        rw = back;
                        if !out.is_empty() {
                            return Some((Ok(Frame::data(out)), State::Running(upstream, rw)));
                        }
                    }
                    Some(Err(e)) => {
                        let Ok(out) = tokio::task::spawn_blocking(move || rw.finish()).await else {
                            return Some((Err(e), State::Done));
                        };
                        if out.is_empty() {
                            return Some((Err(e), State::Done));
                        }
                        return Some((Ok(Frame::data(out)), State::Failed(e)));
                    }
                    None => {
                        let Ok(out) = tokio::task::spawn_blocking(move || rw.finish()).await else {
                            return Some((Err(failed()), State::Done));
                        };
                        return (!out.is_empty()).then(|| (Ok(Frame::data(out)), State::Done));
                    }
                }
            }
        },
    );
    BodyExt::boxed_unsync(StreamBody::new(frames))
}

/// Stream `upstream` unchanged.
fn passthrough(upstream: impl Stream<Item = Result<Bytes, BoxError>> + Send + 'static) -> Body {
    BodyExt::boxed_unsync(StreamBody::new(upstream.map(|r| r.map(Frame::data))))
}

/// A WebSocket (or other) upgrade on a listed host: relay the handshake,
/// then filter the messages of a WebSocket both ways. Any other protocol is
/// tunnelled raw and counted as unscanned.
async fn upgrade(
    mut req: Request<Incoming>,
    state: &Arc<InterceptState>,
    target: &Target,
    path: String,
    url: String,
) -> Response<Body> {
    let websocket = is_websocket(req.headers());
    let client_side = hyper::upgrade::on(&mut req);
    let mut headers = end_to_end(req.headers());
    strip_referer(&mut headers);
    // Compressed messages could not be read.
    headers.remove(http::header::SEC_WEBSOCKET_EXTENSIONS);
    headers.remove(HOST);
    headers.remove(CONTENT_LENGTH);
    headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    if let Some(u) = req.headers().get(UPGRADE) {
        headers.insert(UPGRADE, u.clone());
    }
    // A separate HTTP/1.1-only client: on an HTTP/2 connection (which the
    // main client negotiates with most sites) there is no 101 to relay.
    let res = state
        .upstream_http1
        .request(req.method().clone(), &url)
        .version(http::Version::HTTP_11)
        .headers(headers)
        .send()
        .await;
    let res = match res {
        Ok(r) => r,
        Err(e) => {
            let e = e.without_url();
            emit(state, target, &path, 502, Default::default(), 0, None, 0);
            return text(
                StatusCode::BAD_GATEWAY,
                &format!("parda intercept: upstream upgrade failed: {e}\n"),
            );
        }
    };
    let status = res.status();
    if status != StatusCode::SWITCHING_PROTOCOLS {
        // The server declined the upgrade: relay its answer as is.
        emit(
            state,
            target,
            &path,
            status.as_u16(),
            Default::default(),
            0,
            None,
            0,
        );
        let mut out_headers = end_to_end(res.headers());
        out_headers.remove(CONTENT_LENGTH);
        let mut out = Response::new(passthrough(
            res.bytes_stream()
                .map(|r| r.map_err(|e| BoxError::from(e.without_url()))),
        ));
        *out.status_mut() = status;
        *out.headers_mut() = out_headers;
        return out;
    }
    let extended = res
        .headers()
        .contains_key(http::header::SEC_WEBSOCKET_EXTENSIONS);
    if websocket && extended {
        // The server insists on an extension nobody asked for: its frames
        // cannot be read, so the connection is not made.
        emit(state, target, &path, 502, Default::default(), 0, None, 0);
        return text(
            StatusCode::BAD_GATEWAY,
            "parda intercept: the site uses a WebSocket extension parda cannot read\n",
        );
    }
    let unread = u32::from(!websocket);
    emit(
        state,
        target,
        &path,
        101,
        Default::default(),
        0,
        None,
        unread,
    );
    let mut out_headers = res.headers().clone();
    out_headers.remove(CONTENT_LENGTH);
    out_headers.remove(http::header::TRANSFER_ENCODING);
    let relay = Relay {
        state: state.clone(),
        target: target.clone(),
        path,
    };
    tokio::spawn(async move {
        let (server_io, client_io) = match (res.upgrade().await, client_side.await) {
            (Ok(s), Ok(c)) => (s, c),
            _ => {
                tracing::debug!("intercept: upgrade did not complete");
                return;
            }
        };
        let mut client_io = TokioIo::new(client_io);
        let mut server_io = server_io;
        if websocket {
            relay_messages(client_io, server_io, relay).await;
        } else {
            let _ = tokio::io::copy_bidirectional(&mut client_io, &mut server_io).await;
        }
    });
    let mut out = empty(StatusCode::SWITCHING_PROTOCOLS);
    *out.headers_mut() = out_headers;
    out
}

/// Where a filtered WebSocket belongs, for its transforms and events.
struct Relay {
    state: Arc<InterceptState>,
    target: Target,
    path: String,
}

impl Relay {
    fn emit(
        &self,
        status: u16,
        counts: BTreeMap<String, u32>,
        ms: u64,
        refused: Option<String>,
        n: u32,
    ) {
        emit(
            &self.state,
            &self.target,
            &self.path,
            status,
            counts,
            ms,
            refused,
            n,
        );
    }

    /// Filter one message of the client: the frame to send on, or the close
    /// frames for the client and the server.
    async fn outgoing(&self, m: ws::Message) -> Result<Bytes, (Bytes, Bytes)> {
        let refuse =
            |code: u16, why: &str| (ws::close(code, why, false), ws::close(1000, "", true));
        let started = Instant::now();
        let transform = self.state.transform.clone();
        let (host, path) = (self.target.host.clone(), self.path.clone());
        let ws::Message { op, data } = m;
        let res =
            tokio::task::spawn_blocking(move || transform.ws_message(&host, &path, data)).await;
        let ms = started.elapsed().as_millis() as u64;
        match res {
            Ok(Ok(o)) => {
                if o.unscanned > 0 && self.state.transform.block_unscanned() {
                    let why = "parda_unscanned_blocked: a message parda cannot read was not sent";
                    self.emit(415, BTreeMap::new(), ms, Some(why.into()), 0);
                    return Err(refuse(1008, why));
                }
                if !o.counts.is_empty() || o.unscanned > 0 {
                    self.emit(101, o.counts, ms, None, o.unscanned);
                }
                Ok(ws::frame(op, &o.body, true))
            }
            Ok(Err(r)) => {
                self.emit(r.status, BTreeMap::new(), ms, Some(r.message.clone()), 0);
                Err(refuse(1008, &r.message))
            }
            Err(_) => Err(refuse(
                1011,
                "parda failed to filter the message; it was not sent",
            )),
        }
    }
}

/// Relay a WebSocket, message by message, until either side ends. The two
/// directions run on their own, so a side that reads slowly holds up only
/// what is sent to it.
async fn relay_messages<C, S>(client: C, server: S, relay: Relay)
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (client_in, client_out) = tokio::io::split(client);
    let (server_in, mut server_out) = tokio::io::split(server);
    // Both directions may write to the client: a refusal, and the answers.
    let client_out = tokio::sync::Mutex::new(client_out);
    tokio::select! {
        () = relay_out(client_in, &mut server_out, &client_out, &relay) => {}
        () = relay_answers(server_in, &client_out, &relay) => {}
    }
    let _ = client_out.lock().await.shutdown().await;
    let _ = server_out.shutdown().await;
}

/// Client to server: every message is filtered before it is sent on.
async fn relay_out(
    mut client: impl AsyncRead + Unpin,
    server: &mut (impl AsyncWrite + Unpin),
    back: &tokio::sync::Mutex<impl AsyncWrite + Unpin>,
    relay: &Relay,
) {
    let mut reader = ws::Reader::default();
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let Ok(n @ 1..) = client.read(&mut buf).await else {
            return;
        };
        let messages = match reader.feed(&buf[..n]) {
            Ok(m) => m,
            Err(e) => {
                let why = "parda could not read the message; it was not sent";
                let _ = back
                    .lock()
                    .await
                    .write_all(&ws::close(e.code(), why, false))
                    .await;
                return;
            }
        };
        for m in messages {
            let data = matches!(m.op, ws::Op::Text | ws::Op::Binary) && !m.data.is_empty();
            let out = if data {
                match relay.outgoing(m).await {
                    Ok(frame) => frame,
                    Err((to_client, to_server)) => {
                        let _ = back.lock().await.write_all(&to_client).await;
                        let _ = server.write_all(&to_server).await;
                        return;
                    }
                }
            } else {
                ws::frame(m.op, &m.data, true)
            };
            if server.write_all(&out).await.is_err() {
                return;
            }
        }
        if server.flush().await.is_err() {
            return;
        }
    }
}

/// Server to client: text messages get the user's values back.
async fn relay_answers(
    mut server: impl AsyncRead + Unpin,
    client: &tokio::sync::Mutex<impl AsyncWrite + Unpin>,
    relay: &Relay,
) {
    let mut answers = relay
        .state
        .transform
        .ws_answers(&relay.target.host, &relay.path);
    let mut reader = ws::Reader::default();
    let mut buf = vec![0u8; 16 * 1024];
    let texts = |texts: Vec<String>| -> Vec<Bytes> {
        texts
            .iter()
            .map(|t| ws::frame(ws::Op::Text, t.as_bytes(), false))
            .collect()
    };
    loop {
        let read = server.read(&mut buf).await;
        let messages = match read {
            Ok(n @ 1..) => reader.feed(&buf[..n]).ok(),
            _ => None,
        };
        let mut frames = Vec::new();
        let ended = messages.is_none();
        for m in messages.unwrap_or_default() {
            let text = match m.op {
                ws::Op::Text => std::str::from_utf8(&m.data).ok(),
                _ => None,
            };
            match (answers.take(), text) {
                (Some(mut a), Some(t)) => {
                    let t = t.to_string();
                    // Restoring may read the vault or wait on its locks.
                    let done = tokio::task::spawn_blocking(move || {
                        let out = a.message(&t);
                        (a, out)
                    })
                    .await;
                    let Ok((a, out)) = done else { return };
                    answers = Some(a);
                    frames.extend(texts(out));
                }
                (a, _) => {
                    answers = a;
                    // What is held goes out before the connection closes.
                    if m.op == ws::Op::Close
                        && let Some(a) = answers.as_mut()
                    {
                        frames.extend(texts(a.finish()));
                    }
                    frames.push(ws::frame(m.op, &m.data, false));
                }
            }
        }
        if ended && let Some(a) = answers.as_mut() {
            frames.extend(texts(a.finish()));
        }
        let mut out = client.lock().await;
        for f in frames {
            if out.write_all(&f).await.is_err() {
                return;
            }
        }
        if out.flush().await.is_err() || ended {
            return;
        }
    }
}

/// Is this upgrade request a WebSocket handshake?
pub(crate) fn is_websocket(headers: &HeaderMap) -> bool {
    headers
        .get(UPGRADE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"))
}

/// Does the request ask to switch protocols?
pub(crate) fn is_upgrade(headers: &HeaderMap) -> bool {
    headers.contains_key(UPGRADE) && connection_tokens(headers).iter().any(|t| t == "upgrade")
}

/// Lowercased tokens of every `Connection` header.
fn connection_tokens(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect()
}

/// Cut the query and fragment off every `Referer`. A page opened with the
/// prompt in its URL (`chatgpt.com/?q=…`, `claude.ai/new?q=…`) would
/// otherwise send that text, unredacted, with every later request it makes.
fn strip_referer(headers: &mut HeaderMap) {
    let values: Vec<HeaderValue> = headers.get_all(REFERER).iter().cloned().collect();
    if values.is_empty() {
        return;
    }
    headers.remove(REFERER);
    for v in values {
        let b = v.as_bytes();
        let cut = b
            .iter()
            .position(|&c| c == b'?' || c == b'#')
            .unwrap_or(b.len());
        if let Ok(v) = HeaderValue::from_bytes(&b[..cut]) {
            headers.append(REFERER, v);
        }
    }
}

/// `headers` without hop-by-hop headers (fixed list plus any named in
/// `Connection`).
fn end_to_end(headers: &HeaderMap) -> HeaderMap {
    const HOP_BY_HOP: [&str; 9] = [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ];
    let named = connection_tokens(headers);
    let mut out = HeaderMap::with_capacity(headers.len());
    for (k, v) in headers {
        let k_str = k.as_str();
        if HOP_BY_HOP.contains(&k_str) || named.iter().any(|n| n == k_str) {
            continue;
        }
        out.append(k.clone(), v.clone());
    }
    out
}

/// Read a whole request body of at most `limit` bytes within `timeout`.
/// Errors are the status to answer with: 413 when too large, 408 when it
/// takes too long (a trickling client), 400 when the body broke off.
async fn read_body<B>(
    headers: &HeaderMap,
    body: B,
    limit: usize,
    timeout: Duration,
) -> Result<Bytes, StatusCode>
where
    B: hyper::body::Body<Data = Bytes>,
    B::Error: Into<BoxError>,
{
    let declared = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > limit as u64) || body.size_hint().lower() > limit as u64 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let collected = tokio::time::timeout(timeout, Limited::new(body, limit).collect()).await;
    let Ok(collected) = collected else {
        return Err(StatusCode::REQUEST_TIMEOUT);
    };
    match collected {
        Ok(c) => Ok(c.to_bytes()),
        Err(e) if e.downcast_ref::<LengthLimitError>().is_some() => {
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        }
        Err(_) => Err(StatusCode::BAD_REQUEST),
    }
}

#[allow(clippy::too_many_arguments)]
fn emit(
    state: &InterceptState,
    target: &Target,
    path: &str,
    status: u16,
    counts: BTreeMap<String, u32>,
    added_ms: u64,
    refused: Option<String>,
    unscanned: u32,
) {
    // Diagnostics (opt-in with PARDA_LOG=…,parda_intercept=debug): the path
    // and outcome only, never the query string or any value.
    tracing::debug!(
        host = %target.host,
        %path,
        status,
        ?counts,
        added_ms,
        refused = refused.as_deref().unwrap_or(""),
        unscanned,
        "intercept: request"
    );
    // No subscribers is fine.
    let _ = state.events.send(InterceptEvent {
        host: target.host.clone(),
        path: path.to_string(),
        status,
        counts,
        added_ms,
        refused,
        unscanned,
    });
}

fn full(b: impl Into<Bytes>) -> Body {
    Full::new(b.into()).map_err(|n| match n {}).boxed_unsync()
}

fn empty(status: StatusCode) -> Response<Body> {
    let mut res = Response::new(Empty::new().map_err(|n| match n {}).boxed_unsync());
    *res.status_mut() = status;
    res
}

fn text(status: StatusCode, msg: &str) -> Response<Body> {
    let mut res = Response::new(full(msg.to_string()));
    *res.status_mut() = status;
    res.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    res
}

/// Loopback, including IPv4-mapped IPv6 loopback.
fn is_loopback(ip: std::net::IpAddr) -> bool {
    ip.to_canonical().is_loopback()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_state_uses_the_safe_upstream_clients() {
        let (tx, _rx) = broadcast::channel(1);
        let state = InterceptState::new(
            Arc::new(Ca::generate().unwrap()),
            HostList::new(&["chat.test".to_string()]),
            Arc::new(crate::transform::tests_support::Identity),
            tx,
        )
        .unwrap();
        assert_eq!(state.timeouts, Timeouts::default());
    }

    #[test]
    fn loopback_addresses_only() {
        for ok in ["127.0.0.1", "127.8.9.10", "::1", "::ffff:127.0.0.1"] {
            assert!(is_loopback(ok.parse().unwrap()), "{ok}");
        }
        for bad in [
            "0.0.0.0",
            "::",
            "192.168.1.2",
            "10.0.0.1",
            "::ffff:10.0.0.1",
            "fe80::1",
        ] {
            assert!(!is_loopback(bad.parse().unwrap()), "{bad}");
        }
    }

    #[tokio::test]
    async fn body_limit_gives_413() {
        let none = HeaderMap::new();
        let t = Duration::from_secs(5);
        let ok = read_body(&none, Full::new(Bytes::from(vec![b'a'; 10])), 10, t).await;
        assert_eq!(ok.unwrap().len(), 10);
        let big = read_body(&none, Full::new(Bytes::from(vec![b'a'; 11])), 10, t).await;
        assert_eq!(big.unwrap_err(), StatusCode::PAYLOAD_TOO_LARGE);
        let mut declared = HeaderMap::new();
        declared.insert(CONTENT_LENGTH, HeaderValue::from_static("1000"));
        let big = read_body(&declared, Empty::<Bytes>::new(), 10, t).await;
        assert_eq!(big.unwrap_err(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn a_trickled_body_times_out_with_408() {
        let never = StreamBody::new(futures::stream::pending::<Result<Frame<Bytes>, Infallible>>());
        let r = tokio::time::timeout(
            Duration::from_secs(2),
            read_body(&HeaderMap::new(), never, 10, Duration::from_millis(50)),
        )
        .await
        .expect("read_body must give up on its own");
        assert_eq!(r.unwrap_err(), StatusCode::REQUEST_TIMEOUT);
    }

    /// Holds everything until the end (like a restorer holding events
    /// behind a possible tag).
    struct HoldAll(Vec<u8>);

    impl StreamTransform for HoldAll {
        fn push(&mut self, chunk: &[u8]) -> Bytes {
            self.0.extend_from_slice(chunk);
            Bytes::new()
        }
        fn finish(&mut self) -> Bytes {
            Bytes::from(std::mem::take(&mut self.0))
        }
    }

    /// Review finding (fix round 1b): an upstream error mid-stream first
    /// sends what the rewriter holds, then the error.
    #[tokio::test]
    async fn an_upstream_error_sends_what_was_held_first() {
        let upstream = futures::stream::iter(vec![
            Ok(Bytes::from_static(b"data: a\n\n")),
            Ok(Bytes::from_static(b"data: b\n\n")),
            Err(BoxError::from("connection reset")),
            Ok(Bytes::from_static(b"never")),
        ]);
        let mut body = transformed(upstream, Box::new(HoldAll(Vec::new())));
        let mut data = Vec::new();
        let mut error = None;
        while let Some(frame) = body.frame().await {
            match frame {
                Ok(f) => data.extend_from_slice(f.data_ref().unwrap()),
                Err(e) => {
                    error = Some(e.to_string());
                    break;
                }
            }
        }
        assert_eq!(data, b"data: a\n\ndata: b\n\n");
        assert_eq!(error.as_deref(), Some("connection reset"));
        assert!(body.frame().await.is_none());
    }

    #[test]
    fn referers_lose_query_and_fragment() {
        let mut h = HeaderMap::new();
        h.append(
            REFERER,
            HeaderValue::from_static("https://chatgpt.com/?q=Ravi#x"),
        );
        h.append(
            REFERER,
            HeaderValue::from_static("https://a.example/p#Ravi?y"),
        );
        h.append(REFERER, HeaderValue::from_static("https://a.example/p"));
        h.insert(ORIGIN, HeaderValue::from_static("https://chatgpt.com"));
        strip_referer(&mut h);
        let got: Vec<_> = h
            .get_all(REFERER)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(
            got,
            [
                "https://chatgpt.com/",
                "https://a.example/p",
                "https://a.example/p"
            ]
        );
        assert_eq!(h.get(ORIGIN).unwrap(), "https://chatgpt.com");
        let mut none = HeaderMap::new();
        strip_referer(&mut none);
        assert!(none.is_empty());
    }

    #[test]
    fn hop_by_hop_headers_are_dropped() {
        let mut h = HeaderMap::new();
        h.insert(
            CONNECTION,
            HeaderValue::from_static("keep-alive, x-private"),
        );
        h.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        h.insert("x-private", HeaderValue::from_static("1"));
        h.insert("proxy-authorization", HeaderValue::from_static("x"));
        h.insert("authorization", HeaderValue::from_static("Bearer t"));
        h.append("cookie", HeaderValue::from_static("a=1"));
        h.append("cookie", HeaderValue::from_static("b=2"));
        let out = end_to_end(&h);
        assert_eq!(out.len(), 3);
        assert_eq!(out.get_all("cookie").iter().count(), 2);
        assert!(out.contains_key("authorization"));
    }

    #[test]
    fn target_matches_host_headers() {
        let t = Target {
            host: "chat.test".into(),
            port: 443,
        };
        assert!(t.is("chat.test"));
        assert!(t.is("CHAT.test:443"));
        assert!(t.is("chat.test."));
        assert!(!t.is("chat.test:8443"));
        assert!(!t.is("other.test"));
        assert!(!t.is("x.chat.test"));
        assert_eq!(t.authority(), "chat.test");
        let t = Target {
            host: "chat.test".into(),
            port: 8443,
        };
        assert_eq!(t.authority(), "chat.test:8443");
    }

    #[test]
    fn pac_only_for_local_targets() {
        assert!(is_local(&"/parda.pac".parse().unwrap()));
        assert!(is_local(
            &"http://127.0.0.1:8788/parda.pac".parse().unwrap()
        ));
        assert!(is_local(
            &"http://localhost:8788/parda.pac".parse().unwrap()
        ));
        assert!(is_local(&"http://[::1]:8788/parda.pac".parse().unwrap()));
        assert!(!is_local(&"http://example.com/parda.pac".parse().unwrap()));
    }
}
