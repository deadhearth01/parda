//! Harness for end-to-end tests of the engine-backed intercept, with no
//! external network: a fake HTTPS "AI site" (own test CA) on 127.0.0.1 that
//! answers for chatgpt.com, claude.ai, gemini.google.com and example.com,
//! parda intercept with a real engine in front of it, and a reqwest client
//! that uses parda as its proxy.

#![allow(dead_code)]

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, StreamBody, combinators::BoxBody};
use hyper::body::{Frame, Incoming};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use parda_core::{Config, Detection, MlDetector};
use parda_detect::{PersonBlock, RulesFile};
use parda_engine::{Engine, EngineOptions};
use parda_intercept::{
    Ca, EngineTransform, HostList, InterceptEvent, InterceptState, Timeouts, serve,
    upstream_client_builder,
};
use rcgen::{CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

pub const T: Duration = Duration::from_secs(10);

/// The names the fake site answers for.
pub const SITES: [&str; 8] = [
    "copilot.microsoft.com",
    "api.openai.com",
    "chatgpt.com",
    "claude.ai",
    "gemini.google.com",
    "chat.deepseek.com",
    "meta.ai",
    "example.com",
];

/// What the fake site received.
#[derive(Debug, Clone)]
pub struct Seen {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub content_type: Option<String>,
    pub content_encoding: Option<String>,
    pub referer: Option<String>,
    pub body: Vec<u8>,
}

impl Seen {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// A fake answer: sent as separate frames, a moment apart.
pub struct Reply {
    pub status: u16,
    pub content_type: &'static str,
    /// Further `Content-Type` headers, sent after the first.
    pub more_content_types: Vec<&'static str>,
    pub chunks: Vec<Bytes>,
}

impl Reply {
    pub fn new(content_type: &'static str, chunks: Vec<impl Into<Bytes>>) -> Self {
        Reply {
            status: 200,
            content_type,
            more_content_types: Vec::new(),
            chunks: chunks.into_iter().map(Into::into).collect(),
        }
    }
}

pub type Responder = Arc<dyn Fn(&Seen) -> Reply + Send + Sync>;

pub struct Upstream {
    pub port: u16,
    pub ca_pem: String,
    pub seen: Arc<Mutex<Vec<Seen>>>,
}

impl Upstream {
    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

type Body = BoxBody<Bytes, Infallible>;

/// What the fake site answers to one WebSocket message.
pub type WsResponder = Arc<dyn Fn(&str) -> Vec<String> + Send + Sync>;

/// One unfragmented frame, masked when a client sends it.
pub fn ws_frame(op: u8, data: &[u8], mask: bool) -> Vec<u8> {
    let mut f = vec![0x80 | op];
    let m = if mask { 0x80 } else { 0 };
    match data.len() {
        n if n < 126 => f.push(m | n as u8),
        n if n < 65536 => {
            f.push(m | 126);
            f.extend((n as u16).to_be_bytes());
        }
        n => {
            f.push(m | 127);
            f.extend((n as u64).to_be_bytes());
        }
    }
    if mask {
        let key = [7u8, 1, 200, 33];
        f.extend(key);
        f.extend(data.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
    } else {
        f.extend(data);
    }
    f
}

/// Read one frame: opcode and unmasked payload. `None` at the end.
pub async fn ws_read(io: &mut (impl tokio::io::AsyncRead + Unpin)) -> Option<(u8, Vec<u8>)> {
    use tokio::io::AsyncReadExt;
    let mut h = [0u8; 2];
    io.read_exact(&mut h).await.ok()?;
    let len = match h[1] & 0x7f {
        126 => {
            let mut b = [0u8; 2];
            io.read_exact(&mut b).await.ok()?;
            usize::from(u16::from_be_bytes(b))
        }
        127 => {
            let mut b = [0u8; 8];
            io.read_exact(&mut b).await.ok()?;
            u64::from_be_bytes(b) as usize
        }
        n => usize::from(n),
    };
    let mut key = [0u8; 4];
    if h[1] & 0x80 != 0 {
        io.read_exact(&mut key).await.ok()?;
    }
    let mut data = vec![0u8; len];
    io.read_exact(&mut data).await.ok()?;
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= key[i % 4];
    }
    Some((h[0] & 0x0f, data))
}

/// The WebSocket side of the fake site: records messages, answers them.
async fn ws_site(
    mut req: Request<Incoming>,
    seen: Arc<Mutex<Vec<Seen>>>,
    answer: WsResponder,
) -> Response<Body> {
    use tokio::io::AsyncWriteExt;
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(str::to_string);
    assert!(
        !req.headers().contains_key("sec-websocket-extensions"),
        "an extension would make messages unreadable"
    );
    let on_upgrade = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        let mut io = TokioIo::new(on_upgrade.await.unwrap());
        while let Some((op, data)) = ws_read(&mut io).await {
            seen.lock().unwrap().push(Seen {
                method: format!("WS{op}"),
                path: path.clone(),
                query: query.clone(),
                content_type: None,
                content_encoding: None,
                referer: None,
                body: data.clone(),
            });
            match op {
                1 => {
                    for a in answer(std::str::from_utf8(&data).unwrap()) {
                        io.write_all(&ws_frame(1, a.as_bytes(), false))
                            .await
                            .unwrap();
                    }
                }
                9 => io.write_all(&ws_frame(10, &data, false)).await.unwrap(),
                8 => {
                    let _ = io.write_all(&ws_frame(8, &data, false)).await;
                    let _ = io.flush().await;
                    return;
                }
                _ => {}
            }
            // TLS keeps what the socket does not take at once.
            io.flush().await.unwrap();
        }
    });
    Response::builder()
        .status(101)
        .header("connection", "upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-accept", "test-accept")
        .body(BodyExt::boxed(http_body_util::Empty::new()))
        .unwrap()
}

async fn handle(
    req: Request<Incoming>,
    seen: Arc<Mutex<Vec<Seen>>>,
    responder: Responder,
    ws: Option<WsResponder>,
) -> Result<Response<Body>, Infallible> {
    if let Some(ws) = ws
        && req.headers().contains_key("sec-websocket-key")
    {
        return Ok(ws_site(req, seen, ws).await);
    }
    let header = |n: &str| {
        req.headers()
            .get(n)
            .map(|v| v.to_str().unwrap_or("").to_string())
    };
    let mut s = Seen {
        method: req.method().to_string(),
        path: req.uri().path().to_string(),
        query: req.uri().query().map(str::to_string),
        content_type: header("content-type"),
        content_encoding: header("content-encoding"),
        referer: header("referer"),
        body: Vec::new(),
    };
    s.body = req.into_body().collect().await.unwrap().to_bytes().to_vec();
    seen.lock().unwrap().push(s.clone());
    let reply = responder(&s);
    let frames = futures::stream::unfold(reply.chunks.into_iter(), |mut it| async move {
        let next = it.next()?;
        tokio::time::sleep(Duration::from_millis(2)).await;
        Some((Ok::<_, Infallible>(Frame::data(next)), it))
    });
    let mut res = Response::builder()
        .status(reply.status)
        .header("content-type", reply.content_type);
    for ct in reply.more_content_types {
        res = res.header("content-type", ct);
    }
    Ok(res.body(BodyExt::boxed(StreamBody::new(frames))).unwrap())
}

pub async fn start_upstream(responder: Responder) -> Upstream {
    start_site(responder, None).await
}

/// The fake site, which also answers WebSocket messages when `ws` is given.
pub async fn start_site(responder: Responder, ws: Option<WsResponder>) -> Upstream {
    let ca_key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::default();
    p.distinguished_name
        .push(DnType::CommonName, "fake AI site test CA");
    p.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = p.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(p, ca_key);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(SITES.map(String::from).to_vec())
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let mut server = rustls::ServerConfig::builder_with_provider(parda_intercept::tls_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
        .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, s, r) = (acceptor.clone(), s.clone(), responder.clone());
            let ws = ws.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
                let svc = hyper::service::service_fn(move |req| {
                    handle(req, s.clone(), r.clone(), ws.clone())
                });
                if h2 {
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
                } else {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .with_upgrades()
                        .await;
                }
            });
        }
    });
    Upstream {
        port,
        ca_pem: ca_cert.pem(),
        seen,
    }
}

/// Fails every batch (strict mode refuses the send).
pub struct FailingMl;

impl MlDetector for FailingMl {
    fn name(&self) -> &str {
        "failing"
    }
    fn detect_batch(&self, _: &[&str]) -> anyhow::Result<Vec<Vec<Detection>>> {
        anyhow::bail!("model crashed")
    }
}

pub struct Parda {
    pub proxy: SocketAddr,
    pub state: Arc<InterceptState>,
    pub engine: Engine,
    pub events: broadcast::Receiver<InterceptEvent>,
    _dir: tempfile::TempDir,
}

impl Parda {
    /// A client that uses parda as its proxy and trusts only parda's CA.
    pub fn client(&self) -> reqwest::Client {
        let mut b = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(format!("http://{}", self.proxy)).unwrap())
            .redirect(reqwest::redirect::Policy::none())
            .tls_built_in_root_certs(false)
            .add_root_certificate(
                reqwest::Certificate::from_pem(self.state.ca.cert_pem().as_bytes()).unwrap(),
            )
            .timeout(T);
        for name in SITES {
            b = b.resolve(name, "127.0.0.1:0".parse().unwrap());
        }
        b.build().unwrap()
    }

    pub async fn next_event(&mut self) -> InterceptEvent {
        tokio::time::timeout(T, self.events.recv())
            .await
            .unwrap()
            .unwrap()
    }
}

/// parda intercept listing the fake site's names, with an engine that knows
/// "Ravi Kumar" (rules only, unless `ml`).
pub async fn start_parda(
    up: &Upstream,
    tweak: impl FnOnce(&mut Config),
    ml: Option<Arc<dyn MlDetector>>,
) -> Parda {
    start_parda_with(up, tweak, ml, None).await
}

pub async fn start_parda_with(
    up: &Upstream,
    tweak: impl FnOnce(&mut Config),
    ml: Option<Arc<dyn MlDetector>>,
    agent: Option<parda_intercept::AgentRoute>,
) -> Parda {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::default();
    config.detect.model = "none".into();
    config.intercept.hosts = SITES.map(String::from).to_vec();
    tweak(&mut config);
    let engine = Engine::open(
        EngineOptions {
            config: config.clone(),
            rules: RulesFile {
                person: vec![PersonBlock {
                    name: "Ravi Kumar".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            data_dir: dir.path().join("data"),
            use_keyring: false,
        },
        ml,
    )
    .unwrap();
    let transform = EngineTransform::new(engine.clone(), &config.intercept);
    let trusting = |b: reqwest::ClientBuilder| {
        let mut b =
            b.add_root_certificate(reqwest::Certificate::from_pem(up.ca_pem.as_bytes()).unwrap());
        for name in SITES {
            b = b.resolve(name, "127.0.0.1:0".parse().unwrap());
        }
        b.build().unwrap()
    };
    let (tx, rx) = broadcast::channel(64);
    let state = Arc::new(InterceptState {
        ca: Arc::new(Ca::generate().unwrap()),
        hosts: HostList::new(&config.intercept.hosts),
        transform: Arc::new(transform),
        events: tx,
        upstream: trusting(upstream_client_builder()),
        upstream_http1: trusting(upstream_client_builder().http1_only()),
        timeouts: Timeouts::default(),
        agent,
        tunnel_via: None,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, state.clone()));
    Parda {
        proxy,
        state,
        engine,
        events: rx,
        _dir: dir,
    }
}
