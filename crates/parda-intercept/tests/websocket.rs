//! WebSocket chats end to end: a browser-like client, parda, and a fake AI
//! site that answers over a WebSocket.

mod common;

use std::sync::Arc;

use common::*;
use parda_core::UnscannedMedia;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;

const HOST: &str = "copilot.microsoft.com";

fn nothing() -> Responder {
    Arc::new(|_| Reply::new("text/plain", vec!["ok"]))
}

async fn connect(parda: &Parda, up: &Upstream, host: &str, path: &str) -> reqwest::Upgraded {
    let res = parda
        .client()
        .get(format!("https://{host}:{}{path}", up.port))
        .version(http::Version::HTTP_11)
        .header("connection", "upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-extensions", "permessage-deflate")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 101);
    assert_eq!(res.headers()["sec-websocket-accept"], "test-accept");
    res.upgrade().await.unwrap()
}

async fn send(io: &mut reqwest::Upgraded, text: &str) {
    io.write_all(&ws_frame(1, text.as_bytes(), true))
        .await
        .unwrap();
    io.flush().await.unwrap();
}

async fn read(io: &mut reqwest::Upgraded) -> (u8, String) {
    let (op, data) = tokio::time::timeout(T, ws_read(io)).await.unwrap().unwrap();
    (op, String::from_utf8_lossy(&data).into_owned())
}

/// The tag the site received for `Ravi Kumar`.
fn tag_in(text: &str) -> String {
    let i = text.find("[NAME_").expect("a name tag");
    text[i..=i + text[i..].find(']').unwrap()].to_string()
}

/// A Copilot-like site: streams "Hi <the name it was given>, bye" in pieces
/// cut everywhere, then says it is done.
fn copilot() -> WsResponder {
    Arc::new(|msg| {
        let v: Value = serde_json::from_str(msg).unwrap();
        let text = v["content"][0]["text"].as_str().unwrap();
        let size = v["pieces"].as_u64().unwrap() as usize;
        let answer: Vec<char> = format!("Hi {}, bye", tag_in(text)).chars().collect();
        let mut out = vec![json!({"event": "startMessage", "messageId": "m1"}).to_string()];
        for (i, c) in answer.chunks(size).enumerate() {
            out.push(
                json!({"event": "appendText", "messageId": "m1", "partId": "0", "seqId": i,
                    "text": c.iter().collect::<String>()})
                .to_string(),
            );
        }
        out.push(json!({"event": "done", "messageId": "m1"}).to_string());
        out
    })
}

#[tokio::test]
async fn messages_are_filtered_and_answers_restored() {
    let up = start_site(nothing(), Some(copilot())).await;
    let mut parda = start_parda(&up, |_| {}, None).await;
    for pieces in 1..14 {
        let mut io = connect(&parda, &up, HOST, "/c/api/chat?api-version=2").await;
        let msg = json!({"event": "send", "conversationId": "c1", "pieces": pieces,
            "content": [{"type": "text", "text": "Write to Ravi Kumar, ravi.k@gmail.com or +91 98765 43210"}]});
        send(&mut io, &msg.to_string()).await;
        let mut text = String::new();
        loop {
            let (op, m) = read(&mut io).await;
            assert_eq!(op, 1);
            let v: Value = serde_json::from_str(&m).unwrap();
            match v["event"].as_str().unwrap() {
                "appendText" => text.push_str(v["text"].as_str().unwrap()),
                "done" => break,
                _ => {}
            }
        }
        assert_eq!(text, "Hi Ravi Kumar, bye", "pieces of {pieces}");
        let sent = up.seen().last().unwrap().text();
        for v in ["Ravi", "Kumar", "ravi.k", "98765"] {
            assert!(!sent.contains(v), "{v} reached the site: {sent}");
        }
        // The rest of the message is as the page sent it.
        let sent: Value = serde_json::from_str(&sent).unwrap();
        assert_eq!(sent["conversationId"], "c1");
        assert_eq!(sent["event"], "send");
    }
    // The handshake, then one event with what was replaced.
    let ev = parda.next_event().await;
    assert_eq!((ev.status, ev.unscanned), (101, 0));
    let ev = parda.next_event().await;
    assert_eq!(ev.counts["Person"], 1);
    assert_eq!(ev.counts["Phone"], 1);
}

#[tokio::test]
async fn plain_text_control_frames_and_fragments() {
    let echo: WsResponder = Arc::new(|m| vec![format!("got {m}")]);
    let up = start_site(nothing(), Some(echo)).await;
    let parda = start_parda(&up, |_| {}, None).await;
    let mut io = connect(&parda, &up, HOST, "/ws").await;
    // A message in two fragments with a ping between them.
    let whole = "call Ravi Kumar now";
    let (a, b) = whole.split_at(8);
    let mut first = ws_frame(1, a.as_bytes(), true);
    first[0] = 0x01; // not final
    let mut last = ws_frame(0, b.as_bytes(), true);
    last[0] = 0x80;
    io.write_all(&first).await.unwrap();
    io.write_all(&ws_frame(9, b"hello", true)).await.unwrap();
    io.write_all(&last).await.unwrap();
    io.flush().await.unwrap();
    assert_eq!(read(&mut io).await, (10, "hello".into()));
    assert_eq!(read(&mut io).await, (1, format!("got {whole}")));
    let texts: Vec<String> = up
        .seen()
        .iter()
        .filter(|s| s.method == "WS1")
        .map(Seen::text)
        .collect();
    assert_eq!(texts.len(), 1);
    assert!(!texts[0].contains("Ravi"), "{texts:?}");
    // A large message, beyond one read and one 16-bit length.
    let big = format!(
        "{} Ravi Kumar {}",
        "lorem ".repeat(20_000),
        "ipsum ".repeat(5_000)
    );
    send(&mut io, &big).await;
    assert_eq!(read(&mut io).await, (1, format!("got {big}")));
    // Closing is relayed both ways.
    io.write_all(&ws_frame(8, &1000u16.to_be_bytes(), true))
        .await
        .unwrap();
    io.flush().await.unwrap();
    assert_eq!(read(&mut io).await.0, 8);
}

/// Binary messages that hold text are filtered too; ones that do not are
/// forwarded and reported, or stop the connection under "block".
#[tokio::test]
async fn binary_messages_follow_the_unscanned_policy() {
    let silent: WsResponder = Arc::new(|_| Vec::new());
    let up = start_site(nothing(), Some(silent.clone())).await;
    let mut parda = start_parda(&up, |_| {}, None).await;
    let mut io = connect(&parda, &up, HOST, "/ws").await;
    let json = json!({"text": "Ravi Kumar"}).to_string();
    io.write_all(&ws_frame(2, json.as_bytes(), true))
        .await
        .unwrap();
    io.write_all(&ws_frame(2, &[0xff, 0x00, 0x80], true))
        .await
        .unwrap();
    io.write_all(&ws_frame(9, b"end", true)).await.unwrap();
    io.flush().await.unwrap();
    assert_eq!(read(&mut io).await, (10, "end".into()));
    let seen = up.seen();
    assert!(!seen[0].text().contains("Ravi"), "{}", seen[0].text());
    assert_eq!(seen[1].body, [0xff, 0x00, 0x80]);
    assert_eq!(parda.next_event().await.status, 101);
    assert_eq!(parda.next_event().await.counts["Person"], 1);
    assert_eq!(parda.next_event().await.unscanned, 1);

    let up = start_site(nothing(), Some(silent)).await;
    let parda = start_parda(&up, |c| c.intercept.unscanned = UnscannedMedia::Block, None).await;
    let mut io = connect(&parda, &up, HOST, "/ws").await;
    io.write_all(&ws_frame(2, &[0xff, 0x00, 0x80], true))
        .await
        .unwrap();
    io.flush().await.unwrap();
    let (op, why) = read(&mut io).await;
    assert_eq!(op, 8);
    assert!(why.contains("parda_unscanned_blocked"), "{why}");
    assert!(up.seen().iter().all(|s| s.method != "WS2"));
}

/// A message that cannot be filtered is never sent.
#[tokio::test]
async fn a_failing_detector_closes_the_connection() {
    let silent: WsResponder = Arc::new(|_| Vec::new());
    let up = start_site(nothing(), Some(silent)).await;
    let mut parda = start_parda(
        &up,
        |c| c.detect.model = "failing".into(),
        Some(Arc::new(FailingMl)),
    )
    .await;
    let mut io = connect(&parda, &up, HOST, "/ws").await;
    send(&mut io, &json!({"text": "Ravi Kumar is here"}).to_string()).await;
    let (op, why) = read(&mut io).await;
    assert_eq!(op, 8);
    assert!(why.contains("parda_ml_unavailable"), "{why}");
    assert!(up.seen().iter().all(|s| s.method != "WS1"));
    assert_eq!(parda.next_event().await.status, 101);
    assert!(parda.next_event().await.refused.is_some());
}

/// chatgpt.com restores only the answers it names; a WebSocket is not one,
/// so its messages are filtered on the way out and keep tags on the way in.
#[tokio::test]
async fn sites_with_listed_answers_keep_tags_in_messages() {
    let echo: WsResponder = Arc::new(|m| vec![m.to_string()]);
    let up = start_site(nothing(), Some(echo)).await;
    let parda = start_parda(&up, |_| {}, None).await;
    let mut io = connect(&parda, &up, "chatgpt.com", "/ws").await;
    send(&mut io, "hello Ravi Kumar").await;
    let (_, back) = read(&mut io).await;
    assert!(back.contains("[NAME_"), "{back}");
}
