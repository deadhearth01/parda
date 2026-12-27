//! Restoring the messages of a WebSocket answer.
//!
//! A chat server sends its answer as many small JSON messages, each with the
//! next piece of the text, so a tag can be cut between two of them. The
//! strings of "piece" messages go through a stream restorer that holds back
//! a possible tag; what is held goes out in front of the next message that
//! is not another piece of the same text.

use std::collections::HashMap;

use parda_engine::Engine;
use serde_json::Value;

use crate::restore::LiveText;
use crate::transform::MessageTransform;

pub(crate) struct LiveMessages {
    engine: Engine,
    scope: String,
    /// Open texts by where they stand and which message they belong to.
    open: HashMap<String, Open>,
    order: Vec<String>,
}

struct Open {
    text: LiveText,
    /// The last piece, as the envelope for what is still held, and the path
    /// of the string in it.
    envelope: Value,
    path: Vec<Step>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Step {
    Key(String),
    Index(usize),
}

/// Keys that carry the next piece of a text in a piece message.
fn piece_key(k: &str) -> bool {
    matches!(
        k,
        "text"
            | "content"
            | "delta"
            | "value"
            | "token"
            | "answer"
            | "completion"
            | "response"
            | "message"
            | "chunk"
            | "output"
            | "partial"
    )
}

/// Does the message say it is a piece ("appendText", "text_delta" …)?
fn is_piece(v: &Value) -> bool {
    let Value::Object(m) = v else { return false };
    m.iter().any(|(k, x)| {
        let Value::String(s) = x else { return false };
        matches!(
            k.as_str(),
            "event" | "type" | "kind" | "op" | "object" | "action" | "method"
        ) && {
            let s = s.to_ascii_lowercase();
            ["append", "delta", "chunk", "token", "partial", "stream"]
                .iter()
                .any(|w| s.contains(w))
        }
    }) || m.contains_key("delta")
}

/// Which text a piece belongs to: every id and index of the message.
fn identity(v: &Value, out: &mut String) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                let id = k.to_ascii_lowercase();
                if id == "id" || id.ends_with("id") || id == "index" || id.ends_with("index") {
                    // A counter of the message itself changes every time.
                    if !matches!(
                        id.as_str(),
                        "id" | "eventid" | "event_id" | "sequenceid" | "seqid"
                    ) {
                        out.push_str(&format!("{k}={x};"));
                    }
                } else if x.is_object() || x.is_array() {
                    identity(x, out);
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|x| identity(x, out)),
        _ => {}
    }
}

/// The string leaves of `v` with their paths.
fn strings(v: &Value, path: &mut Vec<Step>, out: &mut Vec<Vec<Step>>) {
    match v {
        Value::String(_) => out.push(path.clone()),
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                path.push(Step::Index(i));
                strings(x, path, out);
                path.pop();
            }
        }
        Value::Object(m) => {
            for (k, x) in m {
                path.push(Step::Key(k.clone()));
                strings(x, path, out);
                path.pop();
            }
        }
        _ => {}
    }
}

fn at<'a>(v: &'a mut Value, path: &[Step]) -> Option<&'a mut String> {
    let mut v = v;
    for s in path {
        v = match s {
            Step::Key(k) => v.get_mut(k)?,
            Step::Index(i) => v.get_mut(i)?,
        };
    }
    match v {
        Value::String(s) => Some(s),
        _ => None,
    }
}

impl LiveMessages {
    pub(crate) fn new(engine: &Engine, scope: &str) -> Self {
        LiveMessages {
            engine: engine.clone(),
            scope: scope.to_string(),
            open: HashMap::new(),
            order: Vec::new(),
        }
    }

    /// What every open text except `keep` still holds, as messages.
    fn flush(&mut self, keep: &[String], out: &mut Vec<String>) {
        let done: Vec<String> = self
            .order
            .iter()
            .filter(|k| !keep.contains(k))
            .cloned()
            .collect();
        self.order.retain(|k| keep.contains(k));
        for k in done {
            let Some(mut o) = self.open.remove(&k) else {
                continue;
            };
            let rest = o.text.finish();
            if rest.is_empty() {
                continue;
            }
            if let Some(s) = at(&mut o.envelope, &o.path) {
                *s = rest;
                out.push(o.envelope.to_string());
            }
        }
    }
}

impl MessageTransform for LiveMessages {
    fn message(&mut self, text: &str) -> Vec<String> {
        let mut out = Vec::new();
        let parsed = serde_json::from_str::<Value>(text)
            .ok()
            .filter(|v| v.is_object() || v.is_array());
        let Some(mut v) = parsed else {
            self.flush(&[], &mut out);
            out.push(self.engine.restore_url_safe(text, &self.scope));
            return out;
        };
        let piece = is_piece(&v);
        let mut paths = Vec::new();
        strings(&v, &mut Vec::new(), &mut paths);
        let mut id = String::new();
        if piece {
            identity(&v, &mut id);
        }
        // Texts this message continues, by key; everything else that is
        // open ends here.
        let mut live = Vec::new();
        for p in &paths {
            let last = p.iter().rev().find_map(|s| match s {
                Step::Key(k) => Some(k.as_str()),
                Step::Index(_) => None,
            });
            if piece && last.is_some_and(piece_key) {
                live.push((format!("{id}{p:?}"), p.clone()));
            }
        }
        let keys: Vec<String> = live.iter().map(|(k, _)| k.clone()).collect();
        self.flush(&keys, &mut out);
        let mut changed = false;
        for p in &paths {
            if live.iter().any(|(_, q)| q == p) {
                continue;
            }
            if let Some(s) = at(&mut v, p) {
                let r = self.engine.restore_url_safe(s, &self.scope);
                if r != *s {
                    *s = r;
                    changed = true;
                }
            }
        }
        for (k, p) in live {
            let Some(s) = at(&mut v, &p) else { continue };
            let o = self.open.entry(k.clone()).or_insert_with(|| {
                self.order.push(k);
                Open {
                    text: LiveText::new(&self.engine, &self.scope),
                    envelope: Value::Null,
                    path: p.clone(),
                }
            });
            let r = o.text.push(s);
            if r != *s {
                *s = r;
                changed = true;
            }
        }
        for k in &keys {
            if let Some(o) = self.open.get_mut(k) {
                o.envelope = v.clone();
            }
        }
        out.push(if changed {
            v.to_string()
        } else {
            text.to_string()
        });
        out
    }

    fn finish(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        self.flush(&[], &mut out);
        out
    }
}
