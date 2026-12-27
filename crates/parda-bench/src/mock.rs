//! A mock LLM API that echoes the last user text back — as JSON or as an
//! SSE stream split into small deltas — so an end-to-end run can check that
//! the upstream never sees real values and the client gets them back.

use std::convert::Infallible;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Request};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn last_user_text(v: &Value) -> String {
    if let Some(s) = v["input"].as_str() {
        return s.to_string();
    }
    // Gemini
    if let Some(turns) = v["contents"].as_array() {
        let last = turns.iter().rev().find(|t| t["role"] != "model");
        return last
            .and_then(|t| t["parts"].as_array())
            .into_iter()
            .flatten()
            .filter_map(|p| p["text"].as_str())
            .collect::<Vec<_>>()
            .join("\n");
    }
    let msgs = v["messages"].as_array().or_else(|| v["input"].as_array());
    let Some(msgs) = msgs else {
        return String::new();
    };
    let Some(m) = msgs.iter().rev().find(|m| m["role"] == "user") else {
        return String::new();
    };
    match &m["content"] {
        Value::String(s) => s.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(|p| p["text"].as_str())
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

fn chunks(s: &str, n: usize) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    chars.chunks(n.max(1)).map(|c| c.iter().collect()).collect()
}

fn sse(event: Option<&str>, data: &Value) -> String {
    match event {
        Some(e) => format!("event: {e}\ndata: {data}\n\n"),
        None => format!("data: {data}\n\n"),
    }
}

fn stream(events: Vec<String>) -> Response {
    let s = futures::stream::unfold(events.into_iter(), |mut it| async move {
        let e = it.next()?;
        tokio::time::sleep(Duration::from_millis(15)).await;
        Some((Ok::<_, Infallible>(Bytes::from(e)), it))
    });
    Response::builder()
        .header("content-type", "text/event-stream")
        .body(Body::from_stream(s))
        .unwrap_or_default()
}

/// The finished answer of the Responses API, as real clients expect it.
fn response_object(echo: &str, status: &str) -> Value {
    json!({
        "id": "resp_mock", "object": "response", "created_at": 1, "status": status, "model": "mock",
        "output": if status == "completed" { json!([message_item(echo)]) } else { json!([]) },
        "usage": {"input_tokens": 1, "input_tokens_details": {"cached_tokens": 0},
                  "output_tokens": 1, "output_tokens_details": {"reasoning_tokens": 0},
                  "total_tokens": 2}
    })
}

fn message_item(echo: &str) -> Value {
    json!({"type": "message", "id": "m", "role": "assistant", "status": "completed",
           "content": [{"type": "output_text", "text": echo, "annotations": []}]})
}

fn gemini_answer(text: &str, last: bool) -> Value {
    let mut c = json!({"index": 0, "content": {"role": "model", "parts": [{"text": text}]}});
    if last {
        c["finishReason"] = "STOP".into();
    }
    json!({"candidates": [c],
           "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1, "totalTokenCount": 2}})
}

/// The longest text in a request of any shape: JSON, JSON inside JSON
/// strings, or form fields.
fn longest_text(body: &str) -> String {
    fn walk(v: &Value, best: &mut String) {
        match v {
            Value::String(s) => match serde_json::from_str::<Value>(s) {
                Ok(inner) if inner.is_array() || inner.is_object() => walk(&inner, best),
                _ if s.len() > best.len() => *best = s.clone(),
                _ => {}
            },
            Value::Array(a) => a.iter().for_each(|x| walk(x, best)),
            Value::Object(o) => o.values().for_each(|x| walk(x, best)),
            _ => {}
        }
    }
    let mut best = String::new();
    if let Ok(v) = serde_json::from_str::<Value>(body) {
        walk(&v, &mut best);
    } else {
        for pair in body.split('&') {
            let value = pair.split_once('=').map_or(pair, |(_, v)| v);
            walk(&Value::String(form_decode(value)), &mut best);
        }
    }
    best
}

fn form_decode(s: &str) -> String {
    let b = s.as_bytes();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < b.len() {
        let hex = (b[i] == b'%')
            .then(|| {
                s.get(i + 1..i + 3)
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
            })
            .flatten();
        out.push(match hex {
            Some(h) => h,
            None if b[i] == b'+' => b' ',
            None => b[i],
        });
        i += if hex.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Any chat website: a page to open, and a stream that says back what it
/// was sent, a few letters at a time.
fn website(get: bool, body: &str) -> Response {
    if get {
        return axum::response::Html("<!doctype html><title>mock chat</title><p id=a></p>")
            .into_response();
    }
    let mut ev: Vec<String> = chunks(&format!("You said: {}", longest_text(body)), 3)
        .into_iter()
        .map(|c| sse(None, &json!({"type": "delta", "text": c})))
        .collect();
    ev.push(sse(None, &json!({"type": "done"})));
    stream(ev)
}

/// The same over a WebSocket.
async fn chat_socket(mut ws: WebSocket, log: impl Fn(&str)) {
    while let Some(Ok(m)) = ws.recv().await {
        let Message::Text(t) = m else { continue };
        log(&t);
        for c in chunks(&format!("You said: {}", longest_text(&t)), 3) {
            let piece = json!({"type": "delta", "text": c}).to_string();
            if ws.send(Message::Text(piece.into())).await.is_err() {
                return;
            }
        }
        let _ = ws.send(Message::Text(r#"{"type":"done"}"#.into())).await;
    }
}

fn respond(path: &str, v: &Value) -> Response {
    // OpenRouter, Groq and others keep the same API below another path.
    let path = path.find("/v1/").map_or(path, |i| &path[i..]);
    let echo = format!("You said: {}", last_user_text(v));
    let streaming = v["stream"] == true;
    if path.ends_with(":generateContent") {
        return axum::Json(gemini_answer(&echo, true)).into_response();
    }
    if path.ends_with(":streamGenerateContent") {
        let parts = chunks(&echo, 4);
        let n = parts.len();
        return stream(
            parts
                .iter()
                .enumerate()
                .map(|(i, c)| sse(None, &gemini_answer(c, i + 1 == n)))
                .collect(),
        );
    }
    if path.ends_with(":countTokens") {
        return axum::Json(json!({"totalTokens": 1})).into_response();
    }
    match (path, streaming) {
        ("/v1/messages", false) => axum::Json(json!({
            "id": "msg_mock", "type": "message", "role": "assistant", "model": "mock",
            "content": [{"type": "text", "text": echo}], "stop_reason": "end_turn",
            "usage": {"input_tokens": 1, "output_tokens": 1}
        }))
        .into_response(),
        ("/v1/messages", true) => {
            let mut ev = vec![
                sse(Some("message_start"), &json!({"type": "message_start", "message": {
                    "id": "msg_mock", "type": "message", "role": "assistant", "model": "mock", "content": [],
                    "stop_reason": null, "stop_sequence": null, "usage": {"input_tokens": 1, "output_tokens": 1}}})),
                sse(Some("content_block_start"), &json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}})),
            ];
            for c in chunks(&echo, 4) {
                ev.push(sse(Some("content_block_delta"), &json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": c}})));
            }
            ev.push(sse(Some("content_block_stop"), &json!({"type": "content_block_stop", "index": 0})));
            ev.push(sse(Some("message_delta"), &json!({"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": null}, "usage": {"output_tokens": 1}})));
            ev.push(sse(Some("message_stop"), &json!({"type": "message_stop"})));
            stream(ev)
        }
        ("/v1/chat/completions", false) => axum::Json(json!({
            "id": "chatcmpl-mock", "object": "chat.completion", "model": "mock",
            "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": echo}}]
        }))
        .into_response(),
        ("/v1/chat/completions", true) => {
            let mut ev: Vec<String> = chunks(&echo, 4)
                .into_iter()
                .map(|c| sse(None, &json!({"id": "c", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": c}, "finish_reason": null}]})))
                .collect();
            ev.push(sse(None, &json!({"id": "c", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})));
            ev.push("data: [DONE]\n\n".into());
            stream(ev)
        }
        ("/v1/messages/count_tokens", _) => axum::Json(json!({"input_tokens": 1})).into_response(),
        ("/v1/models", _) => axum::Json(json!({"object": "list", "data": [], "has_more": false})).into_response(),
        ("/v1/responses", false) => axum::Json(response_object(&echo, "completed")).into_response(),
        ("/v1/responses", true) => {
            let mut ev = vec![
                sse(Some("response.created"), &json!({"type": "response.created", "response": response_object("", "in_progress")})),
                sse(Some("response.output_item.added"), &json!({"type": "response.output_item.added", "output_index": 0, "item": {"type": "message", "id": "m", "role": "assistant", "status": "in_progress", "content": []}})),
            ];
            ev.extend(chunks(&echo, 4).into_iter().map(|c| sse(Some("response.output_text.delta"), &json!({"type": "response.output_text.delta", "item_id": "m", "output_index": 0, "content_index": 0, "delta": c}))));
            ev.push(sse(Some("response.output_text.done"), &json!({"type": "response.output_text.done", "item_id": "m", "output_index": 0, "content_index": 0, "text": echo})));
            ev.push(sse(Some("response.output_item.done"), &json!({"type": "response.output_item.done", "output_index": 0, "item": message_item(&echo)})));
            ev.push(sse(Some("response.completed"), &json!({"type": "response.completed", "response": response_object(&echo, "completed")})));
            stream(ev)
        }
        _ => (axum::http::StatusCode::NOT_FOUND, "mock: unknown path").into_response(),
    }
}

/// Accept `CONNECT host:port`, be that host over TLS and serve `app`.
async fn https_sites(
    listener: tokio::net::TcpListener,
    ca: Arc<parda_intercept::Ca>,
    app: Router,
) -> anyhow::Result<()> {
    loop {
        let (mut s, _) = listener.accept().await?;
        let (ca, app) = (ca.clone(), app.clone());
        tokio::spawn(async move {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
                head.push(s.read_u8().await?);
            }
            let head = String::from_utf8_lossy(&head).into_owned();
            let host = head
                .strip_prefix("CONNECT ")
                .and_then(|r| r.split([':', ' ']).next())
                .ok_or_else(|| anyhow::anyhow!("not a CONNECT"))?;
            s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
            let resolver = {
                let mut r = rustls::server::ResolvesServerCertUsingSni::new();
                r.add(host, (*ca.leaf_for(host)?).clone())?;
                Arc::new(r)
            };
            let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(resolver);
            let tls = tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
                .accept(s)
                .await?;
            // The log names the site: the path alone says little.
            let site = host.to_string();
            let app = app.layer(axum::middleware::map_request(move |mut r: Request| {
                r.extensions_mut().insert(Site(site.clone()));
                std::future::ready(r)
            }));
            hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    hyper_util::rt::TokioIo::new(tls),
                    hyper_util::service::TowerToHyperService::new(app),
                )
                .with_upgrades()
                .await?;
            anyhow::Ok(())
        });
    }
}

#[derive(Clone)]
struct Site(String);

pub async fn serve(
    port: u16,
    log: Option<PathBuf>,
    https: Option<(u16, PathBuf)>,
) -> anyhow::Result<()> {
    let log = Arc::new(Mutex::new(log));
    let app = Router::new().fallback(move |req: Request| {
        let log = log.clone();
        async move {
            let (mut parts, body) = req.into_parts();
            let site = parts
                .extensions
                .get::<Site>()
                .map_or(String::new(), |s| s.0.clone());
            let path = parts.uri.path().to_string();
            let write = {
                let to = format!("{site}{path}");
                move |body: &str| {
                    if let Some(p) = log.lock().ok().and_then(|l| l.clone())
                        && let Ok(mut f) = std::fs::OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(p)
                    {
                        // One write per line: requests arrive at once.
                        let _ = f.write_all(format!("{to} {body}\n").as_bytes());
                    }
                }
            };
            if let Ok(up) = WebSocketUpgrade::from_request_parts(&mut parts, &()).await {
                return up.on_upgrade(move |ws| chat_socket(ws, write));
            }
            let bytes = to_bytes(body, 64 * 1024 * 1024).await.unwrap_or_default();
            let body = String::from_utf8_lossy(&bytes);
            let query = parts.uri.query().map(form_decode).unwrap_or_default();
            write(&format!("{query} {body}"));
            let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            let answer = respond(&path, &v);
            if !site.is_empty() && answer.status() == axum::http::StatusCode::NOT_FOUND {
                return website(parts.method == axum::http::Method::GET, &body);
            }
            answer
        }
    });
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    if let Some((port, ca_out)) = https {
        let ca = parda_intercept::Ca::generate()?;
        std::fs::write(ca_out, ca.cert_pem())?;
        let l = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
        tokio::spawn(https_sites(l, Arc::new(ca), app.clone()));
    }
    eprintln!("mock upstream on http://{}", listener.local_addr()?);
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_user_text() {
        assert_eq!(
            last_user_text(&json!({"messages": [{"role": "user", "content": "hi"}]})),
            "hi"
        );
        assert_eq!(last_user_text(&json!({"input": "x"})), "x");
        assert_eq!(
            last_user_text(
                &json!({"messages": [{"role": "user", "content": [{"type": "text", "text": "a"}]}]})
            ),
            "a"
        );
        assert_eq!(
            longest_text(r#"{"a":"x","b":["{\"p\":\"hello\"}"]}"#),
            "hello"
        );
        assert_eq!(longest_text("at=1&f.req=%5B%22a+b%25%22%5D"), "a b%");
        assert_eq!(chunks("abcdef", 4), vec!["abcd", "ef"]);
    }
}
