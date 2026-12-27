//! AI API calls caught by interception go to parda's agent proxy.

mod common;

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use common::*;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, body::Incoming};
use parda_intercept::AgentRoute;
use serde_json::{Value, json};

type Calls = Arc<Mutex<Vec<(String, String, String)>>>;

/// A stand-in for the agent proxy: records path, proof header and body.
async fn agent() -> (std::net::SocketAddr, Calls) {
    let calls: Calls = Arc::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let c = calls.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let c = c.clone();
            let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                let c = c.clone();
                async move {
                    let path = req.uri().to_string();
                    let proof = req.headers()["x-proof"].to_str().unwrap().to_string();
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    c.lock().unwrap().push((
                        path,
                        proof,
                        String::from_utf8(body.to_vec()).unwrap(),
                    ));
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(201)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(r#"{"from":"agent"}"#)))
                            .unwrap(),
                    )
                }
            });
            tokio::spawn(
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tcp), svc),
            );
        }
    });
    (addr, calls)
}

fn route(addr: std::net::SocketAddr) -> AgentRoute {
    AgentRoute {
        url: Box::new(move |m, host, _, pq| {
            (*m == http::Method::POST && pq.contains("chat/completions"))
                .then(|| format!("http://{addr}/@{host}{pq}"))
        }),
        proof: (
            http::HeaderName::from_static("x-proof"),
            http::HeaderValue::from_static("token"),
        ),
        client: reqwest::Client::builder().no_proxy().build().unwrap(),
    }
}

#[tokio::test]
async fn api_calls_go_to_the_agent_and_everything_else_is_filtered_here() {
    let (addr, calls) = agent().await;
    let up = start_upstream(Arc::new(|s| Reply::new("application/json", vec![s.text()]))).await;
    let parda = start_parda_with(&up, |_| {}, None, Some(route(addr))).await;
    let c = parda.client();
    let body = json!({"messages": [{"role": "user", "content": "I am Ravi Kumar"}]});
    let url = |host: &str, path: &str| format!("https://{host}:{}{path}", up.port);

    // Handed over as it is: the agent proxy does the filtering.
    let r = c
        .post(url("api.openai.com", "/v1/chat/completions?x=1"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    assert_eq!(r.json::<Value>().await.unwrap()["from"], "agent");
    let (path, proof, sent) = calls.lock().unwrap()[0].clone();
    assert_eq!(path, "/@api.openai.com/v1/chat/completions?x=1");
    assert_eq!(proof, "token");
    assert_eq!(serde_json::from_str::<Value>(&sent).unwrap(), body);
    assert!(
        up.seen().is_empty(),
        "the call must not reach the site twice"
    );

    // An endpoint the agent proxy does not know: filtered and restored here.
    let r = c
        .post(url("api.openai.com", "/v1/new-thing"))
        .json(&json!({"note": "from Ravi Kumar"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let sent = up.seen().last().unwrap().text();
    assert!(!sent.contains("Ravi"), "{sent}");
    assert_eq!(r.json::<Value>().await.unwrap()["note"], "from Ravi Kumar");

    // The same path on a chat site is not an API call.
    let r = c
        .post(url("claude.ai", "/v1/chat/completions"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(calls.lock().unwrap().len(), 1);
    assert!(!up.seen().last().unwrap().text().contains("Ravi"));
}
