//! Every service and endpoint the proxy knows: nothing personal reaches the
//! upstream, and the client gets its values back, streamed or not.

mod common;

use common::*;
use http::StatusCode;
use parda_core::{Style, providers::PROVIDERS};
use serde_json::{Value, json};

const NAME: &str = "Ravi Kumar";
const MAIL: &str = "ravi.k@gmail.com";
const PHONE: &str = "+91 98765 43210";

/// A setup whose upstreams are all the mock, with tags as stand-ins.
async fn tagged(r: Responder) -> Setup {
    setup_with(
        r,
        |c| {
            c.replace.style = Style::Token;
            c.proxy.gemini_upstream = c.proxy.openai_upstream.clone();
            for p in PROVIDERS {
                c.proxy.upstreams.insert(
                    p.name.into(),
                    format!("{}/up/{}", c.proxy.openai_upstream, p.name),
                );
            }
        },
        None,
    )
    .await
}

fn assert_clean(seen: &Seen) {
    let t = seen.text();
    for v in [NAME, MAIL, PHONE, "Ravi", "98765"] {
        assert!(!t.contains(v), "{v:?} reached the upstream: {t}");
    }
    assert!(t.contains("[NAME_"), "nothing was tagged: {t}");
}

fn prompt() -> String {
    format!("Write to {NAME} at {MAIL} or {PHONE}")
}

#[tokio::test]
async fn every_named_service_is_filtered_and_restored() {
    let s = tagged(responder(|seen| {
        let v = seen.json();
        let text = v["messages"][0]["content"].clone();
        Reply::Json(
            StatusCode::OK,
            json!({"choices": [{"index": 0, "message": {"role": "assistant", "content": text}}]}),
        )
    }))
    .await;
    for p in PROVIDERS {
        let path = format!("/{}{}/chat/completions", p.name, p.base_path);
        let body = json!({"model": "m", "messages": [{"role": "user", "content": prompt()}]});
        let r = s
            .client
            .post(s.url(&path))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "{path}");
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["choices"][0]["message"]["content"], prompt(), "{path}");
        let seen = s.mock.last();
        assert_eq!(
            seen.path,
            format!("/up/{}{}/chat/completions", p.name, p.base_path)
        );
        assert_clean(&seen);
    }
}

#[tokio::test]
async fn gemini_requests_and_answers() {
    let s = tagged(responder(|seen| {
        let v = seen.json();
        let text = v["contents"][0]["parts"][0]["text"].clone();
        let mail = v["contents"][1]["parts"][0]["functionCall"]["args"]["to"].clone();
        Reply::Json(
            StatusCode::OK,
            json!({"candidates": [{"index": 0, "finishReason": "STOP", "content": {"role": "model",
                "parts": [{"text": text}, {"functionCall": {"name": "mail", "args": {"to": mail}}}]}}]}),
        )
    }))
    .await;
    let body = json!({
        "systemInstruction": {"parts": [{"text": format!("You help {NAME}")}]},
        "contents": [
            {"role": "user", "parts": [{"text": prompt()}]},
            {"role": "model", "parts": [{"functionCall": {"name": "mail", "args": {"to": MAIL}}}]},
            {"role": "user", "parts": [{"functionResponse": {"name": "mail", "response": {"sent_to": MAIL}}}]}
        ]
    });
    for path in [
        "/v1beta/models/gemini-2.5-pro:generateContent",
        "/gemini/v1beta/models/gemini-2.5-pro:generateContent",
        "/v1/models/gemini-2.5-flash:generateContent",
    ] {
        let r = s
            .client
            .post(s.url(path))
            .header("x-goog-api-key", "k")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "{path}");
        let v: Value = r.json().await.unwrap();
        let parts = &v["candidates"][0]["content"]["parts"];
        assert_eq!(parts[0]["text"], prompt());
        assert_eq!(parts[1]["functionCall"]["args"]["to"], MAIL);
        assert_clean(&s.mock.last());
        assert_eq!(s.mock.last().headers["x-goog-api-key"], "k");
    }
    // An endpoint parda does not know, with text in it, is not forwarded.
    let before = s.mock.count();
    let r = s
        .client
        .post(s.url("/v1beta/models/x:newThing"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["error"]["status"], "parda_unknown_endpoint");
    assert_eq!(s.mock.count(), before);
}

/// `answer` cut in two at every position, and in single characters.
fn cuts(answer: &str) -> Vec<Vec<String>> {
    let chars: Vec<char> = answer.chars().collect();
    let mut v: Vec<Vec<String>> = (1..chars.len())
        .map(|i| {
            vec![
                chars[..i].iter().collect::<String>(),
                chars[i..].iter().collect::<String>(),
            ]
        })
        .collect();
    v.push(chars.iter().map(|c| c.to_string()).collect());
    v
}

#[tokio::test]
async fn gemini_streams_restore_across_any_split() {
    let s = tagged(responder(|seen| {
        let v = seen.json();
        let sent = v["contents"][0]["parts"][0]["text"].as_str().unwrap();
        // The test asks for split number `n`: "7|…".
        let (n, text) = sent.split_once('|').unwrap();
        let pieces = cuts(text).remove(n.parse::<usize>().unwrap());
        let last = pieces.len() - 1;
        Reply::Sse(
            pieces
                .into_iter()
                .enumerate()
                .map(|(i, p)| {
                    let mut c =
                        json!({"index": 0, "content": {"role": "model", "parts": [{"text": p}]}});
                    if i == last && n.parse::<usize>().unwrap() % 2 == 0 {
                        c["finishReason"] = json!("STOP");
                    }
                    (
                        0,
                        sse(None, &json!({"modelVersion": "g", "candidates": [c]})),
                    )
                })
                .collect(),
        )
    }))
    .await;
    let text = format!("Hi {NAME}, mail {MAIL}");
    // The tagged answer is "Hi [NAME_1], mail [EMAIL_1]".
    let splits = cuts("Hi [NAME_1], mail [EMAIL_1]").len();
    for n in 0..splits {
        let body =
            json!({"contents": [{"role": "user", "parts": [{"text": format!("{n}|{text}")}]}]});
        let r = s
            .client
            .post(s.url("/v1beta/models/g:streamGenerateContent?alt=sse"))
            .json(&body)
            .send()
            .await
            .unwrap();
        let got: String = parse_events(&r.text().await.unwrap())
            .iter()
            .filter_map(|e| serde_json::from_str::<Value>(&e.data).ok())
            .flat_map(|v| {
                v["candidates"][0]["content"]["parts"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
            })
            .filter_map(|p| p["text"].as_str().map(String::from))
            .collect();
        assert_eq!(got, text, "split {n}");
    }
}

#[tokio::test]
async fn openai_text_endpoints_are_filtered() {
    let s = tagged(responder(|seen| {
        Reply::Json(StatusCode::OK, json!({"echo": seen.json()}))
    }))
    .await;
    let p = prompt();
    for (path, body) in [
        ("/v1/images/generations", json!({"model": "m", "prompt": p})),
        (
            "/v1/audio/speech",
            json!({"model": "m", "voice": "a", "input": p}),
        ),
        ("/v1/moderations", json!({"input": [p]})),
        (
            "/v1/assistants",
            json!({"model": "m", "name": "x", "instructions": p}),
        ),
        (
            "/v1/threads",
            json!({"messages": [{"role": "user", "content": p}]}),
        ),
        (
            "/v1/threads/thread_1/messages",
            json!({"role": "user", "content": [{"type": "text", "text": p}]}),
        ),
        (
            "/v1/threads/thread_1/runs",
            json!({"assistant_id": "asst_1", "additional_instructions": p}),
        ),
        (
            "/v1/realtime/sessions",
            json!({"model": "m", "instructions": p}),
        ),
        (
            "/v1/fim/completions",
            json!({"model": "m", "prompt": p, "suffix": p}),
        ),
        (
            "/v1/rerank",
            json!({"query": p, "documents": [p, {"text": p}]}),
        ),
        (
            "/chat/completions",
            json!({"messages": [{"role": "user", "content": p}]}),
        ),
        (
            "/openai/deployments/gpt/chat/completions?api-version=1",
            json!({"messages": [{"role": "user", "content": p}]}),
        ),
    ] {
        let r = s.client.post(s.url(path)).json(&body).send().await.unwrap();
        assert_eq!(r.status(), 200, "{path}");
        assert_clean(&s.mock.last());
    }
}

#[tokio::test]
async fn assistant_streams_are_restored() {
    let s = tagged(responder(|seen| {
        let v = seen.json();
        let tag = v["additional_instructions"].as_str().unwrap().to_string();
        let delta = |t: &str| {
            sse(
                Some("thread.message.delta"),
                &json!({"id": "msg_1", "object": "thread.message.delta",
                    "delta": {"content": [{"index": 0, "type": "text", "text": {"value": t}}]}}),
            )
        };
        let (a, b) = tag.split_at(tag.len() / 2);
        Reply::Sse(vec![
            (0, delta("Hi ")),
            (0, delta(a)),
            (0, delta(b)),
            (0, sse(Some("thread.message.completed"), &json!({"id": "msg_1", "content": [{"type": "text", "text": {"value": format!("Hi {tag}")}}]}))),
            (0, "event: done\ndata: [DONE]\n\n".into()),
        ])
    }))
    .await;
    let r = s
        .client
        .post(s.url("/v1/threads/t/runs"))
        .json(&json!({"stream": true, "additional_instructions": NAME}))
        .send()
        .await
        .unwrap();
    let events = parse_events(&r.text().await.unwrap());
    let mut text = String::new();
    let mut done = String::new();
    for e in &events {
        if let Ok(v) = serde_json::from_str::<Value>(&e.data) {
            if let Some(t) = v["delta"]["content"][0]["text"]["value"].as_str() {
                text.push_str(t);
            }
            if let Some(t) = v["content"][0]["text"]["value"].as_str() {
                done = t.into();
            }
        }
    }
    assert_eq!(text, format!("Hi {NAME}"));
    assert_eq!(done, format!("Hi {NAME}"));
    assert_clean(&s.mock.last());
}

/// Only parda's own interception listener may name a host (`/@host/…`) or
/// come with a page's `Origin`.
#[tokio::test]
async fn delegated_requests_need_the_token() {
    let s = tagged(responder(|_| Reply::Json(StatusCode::OK, json!({})))).await;
    let body = json!({"messages": [{"role": "user", "content": NAME}]});
    let url = s.url("/@no-such-host.invalid/v1/chat/completions");
    let post = |token: Option<&str>| {
        let mut r = s
            .client
            .post(&url)
            .header("origin", "https://platform.openai.com")
            .json(&body);
        if let Some(t) = token {
            r = r.header(parda_proxy::DELEGATE_HEADER, t);
        }
        r.send()
    };
    assert_eq!(post(None).await.unwrap().status(), 403);
    assert_eq!(post(Some("wrong")).await.unwrap().status(), 403);
    let r = post(Some(s.state.delegate_token())).await.unwrap();
    assert_eq!(r.status(), 502, "accepted, but there is no such host");
    // Without an Origin a wrong token still names no host.
    let r = s.client.post(&url).json(&body).send().await.unwrap();
    assert_ne!(r.status(), 502);
    assert!(
        s.mock
            .seen
            .lock()
            .unwrap()
            .iter()
            .all(|x| !x.text().contains("Ravi"))
    );
}
