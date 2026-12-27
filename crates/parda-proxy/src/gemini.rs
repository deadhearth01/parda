//! Google Gemini (`generateContent` and friends): request/response walkers
//! and the SSE rewriter.

use serde_json::{Map, Value, json};

use crate::sse::{Restorers, SseEvent, StreamRewriter};
use crate::walk::{Unscanned, Visit, leaves};

/// A key in camelCase or snake_case (the API takes both).
fn get<'a>(v: &'a mut Value, camel: &str, snake: &str) -> Option<&'a mut Value> {
    let key = if v.get(camel).is_some() { camel } else { snake };
    v.get_mut(key)
}

/// Any Gemini request that carries text: `generateContent`,
/// `streamGenerateContent`, `countTokens`, `embedContent`,
/// `batchEmbedContents`, `cachedContents`.
pub(crate) fn walk_request(v: &mut Value, f: Visit<'_>) -> Unscanned {
    let mut unscanned = Unscanned::NONE;
    if let Some(s) = get(v, "systemInstruction", "system_instruction") {
        unscanned += content(s, f);
    }
    match v.get_mut("contents") {
        Some(Value::Array(items)) => {
            for c in items {
                unscanned += content(c, f);
            }
        }
        Some(c) => unscanned += content(c, f),
        None => {}
    }
    if let Some(c) = v.get_mut("content") {
        unscanned += content(c, f);
    }
    if let Some(Value::String(t)) = v.get_mut("title") {
        f(t);
    }
    if let Some(Value::Array(tools)) = v.get_mut("tools") {
        for t in tools {
            if let Some(Value::Array(decls)) =
                get(t, "functionDeclarations", "function_declarations")
            {
                for d in decls {
                    if let Some(Value::String(s)) = d.get_mut("description") {
                        f(s);
                    }
                }
            }
        }
    }
    // `countTokens` wraps a whole request, the batch calls hold several.
    if let Some(r) = get(v, "generateContentRequest", "generate_content_request") {
        unscanned += walk_request(r, f);
    }
    if let Some(Value::Array(reqs)) = v.get_mut("requests") {
        for r in reqs {
            unscanned += walk_request(r, f);
        }
    }
    unscanned
}

/// A `Content` (`{role, parts}`), or a bare string where SDKs allow it.
fn content(c: &mut Value, f: Visit<'_>) -> Unscanned {
    if let Value::String(s) = c {
        f(s);
        return Unscanned::NONE;
    }
    match c.get_mut("parts") {
        Some(Value::Array(ps)) => ps.iter_mut().map(|p| part(p, f)).sum(),
        Some(p) => part(p, f),
        None => Unscanned::NONE,
    }
}

fn part(p: &mut Value, f: Visit<'_>) -> Unscanned {
    let Value::Object(m) = p else {
        return if let Value::String(s) = p {
            f(s);
            Unscanned::NONE
        } else {
            Unscanned::UNKNOWN
        };
    };
    let mut unscanned = Unscanned::NONE;
    let mut known = false;
    for (k, v) in m.iter_mut() {
        match k.as_str() {
            "text" => {
                known = true;
                if let Value::String(s) = v {
                    f(s);
                }
            }
            "functionCall" | "function_call" => {
                known = true;
                if let Some(a) = v.get_mut("args") {
                    leaves(a, f);
                }
            }
            "functionResponse" | "function_response" => {
                known = true;
                if let Some(a) = v.get_mut("response") {
                    leaves(a, f);
                }
            }
            "executableCode" | "executable_code" => {
                known = true;
                if let Some(Value::String(s)) = v.get_mut("code") {
                    f(s);
                }
            }
            "codeExecutionResult" | "code_execution_result" => {
                known = true;
                if let Some(Value::String(s)) = v.get_mut("output") {
                    f(s);
                }
            }
            "inlineData" | "inline_data" | "fileData" | "file_data" => {
                known = true;
                unscanned += Unscanned::MEDIA;
            }
            // Signed by the model: must come back byte for byte.
            "thought" | "thoughtSignature" | "thought_signature" | "videoMetadata"
            | "video_metadata" => {}
            _ => unscanned += Unscanned::UNKNOWN,
        }
    }
    if !known && unscanned == Unscanned::NONE && !m.is_empty() {
        return Unscanned::UNKNOWN;
    }
    unscanned
}

/// The text of the answer: `candidates[].content.parts[]`. A non-SSE stream
/// arrives as an array of answers.
pub(crate) fn walk_response(v: &mut Value, f: Visit<'_>) {
    if let Value::Array(chunks) = v {
        chunks.iter_mut().for_each(|c| walk_response(c, f));
        return;
    }
    if let Some(Value::Array(cs)) = v.get_mut("candidates") {
        for c in cs {
            if let Some(x) = c.get_mut("content") {
                let _ = content(x, f);
            }
        }
    }
}

/// `streamGenerateContent?alt=sse`: every event is a whole answer object
/// whose text parts are the next piece of the text.
pub(crate) struct GeminiStream {
    restorers: Restorers,
    /// The last event without its candidates, for synthetic events.
    template: Map<String, Value>,
}

impl GeminiStream {
    pub(crate) fn new(restorers: Restorers) -> Self {
        GeminiStream {
            restorers,
            template: Map::new(),
        }
    }

    /// Thoughts and answers are separate texts of a candidate.
    fn key(candidate: u64, thought: bool) -> String {
        format!("{candidate}:{}", u8::from(thought))
    }

    fn held(&mut self, candidate: u64) -> Vec<(bool, String)> {
        [true, false]
            .into_iter()
            .map(|t| (t, self.restorers.finish(&Self::key(candidate, t))))
            .filter(|(_, s)| !s.is_empty())
            .collect()
    }

    fn text_part(thought: bool, text: String) -> Value {
        if thought {
            json!({"text": text, "thought": true})
        } else {
            json!({ "text": text })
        }
    }
}

impl StreamRewriter for GeminiStream {
    fn on_event(&mut self, mut ev: SseEvent, out: &mut Vec<SseEvent>) {
        let Ok(mut v) = serde_json::from_str::<Value>(&ev.data) else {
            out.push(ev);
            return;
        };
        if let Value::Object(m) = &v {
            self.template = m
                .iter()
                .filter(|(k, _)| !matches!(k.as_str(), "candidates" | "usageMetadata"))
                .map(|(k, x)| (k.clone(), x.clone()))
                .collect();
        }
        if let Some(Value::Array(cs)) = v.get_mut("candidates") {
            for (i, c) in cs.iter_mut().enumerate() {
                let index = c.get("index").and_then(Value::as_u64).unwrap_or(i as u64);
                let done = c.get("finishReason").is_some_and(|r| !r.is_null());
                let mut parts = match c.get_mut("content").and_then(|x| x.get_mut("parts")) {
                    Some(Value::Array(ps)) => std::mem::take(ps),
                    _ => Vec::new(),
                };
                let mut new = Vec::with_capacity(parts.len() + 1);
                for mut p in parts.drain(..) {
                    let thought = p.get("thought").and_then(Value::as_bool).unwrap_or(false);
                    if let Some(Value::String(s)) = p.get_mut("text") {
                        *s = self.restorers.push(&Self::key(index, thought), s);
                    } else {
                        // Not text (a tool call): what is held comes first.
                        for (t, rest) in self.held(index) {
                            new.push(Self::text_part(t, rest));
                        }
                        let r = &self.restorers;
                        let _ = part(&mut p, &mut |s: &mut String| *s = r.restore(s));
                    }
                    new.push(p);
                }
                if done {
                    for (t, rest) in self.held(index) {
                        new.push(Self::text_part(t, rest));
                    }
                }
                if new.is_empty() {
                    continue;
                }
                if !c.get("content").is_some_and(Value::is_object) {
                    c["content"] = json!({"role": "model"});
                }
                c["content"]["parts"] = Value::Array(new);
            }
        }
        ev.set_data(v.to_string());
        out.push(ev);
    }

    fn on_end(&mut self, out: &mut Vec<SseEvent>) {
        let mut open: Vec<u64> = self
            .restorers
            .open_keys()
            .iter()
            .filter_map(|k| k.split(':').next()?.parse().ok())
            .collect();
        open.sort_unstable();
        open.dedup();
        for index in open {
            let parts: Vec<Value> = self
                .held(index)
                .into_iter()
                .map(|(t, s)| Self::text_part(t, s))
                .collect();
            if parts.is_empty() {
                continue;
            }
            let mut m = self.template.clone();
            m.insert(
                "candidates".into(),
                json!([{"index": index, "content": {"role": "model", "parts": parts}}]),
            );
            out.push(SseEvent::new(None, Value::Object(m).to_string()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::walk::collect;

    #[test]
    fn request_walk_reads_every_text_field() {
        let mut v = json!({
            "systemInstruction": {"parts": [{"text": "S"}]},
            "contents": [
                {"role": "user", "parts": [{"text": "U"}, {"inlineData": {"mimeType": "image/png", "data": "x"}}]},
                {"role": "model", "parts": [{"functionCall": {"name": "f", "args": {"to": "A", "n": 1}}, "thoughtSignature": "sig"}]},
                {"role": "user", "parts": [{"functionResponse": {"name": "f", "response": {"r": ["R"]}}}]}
            ],
            "tools": [{"functionDeclarations": [{"name": "f", "description": "D"}]}]
        });
        let n = walk_request(&mut v.clone(), &mut |_| {});
        assert_eq!((n.media, n.unknown), (1, 0));
        let texts = collect(&mut v, |v, f| {
            walk_request(v, f);
        });
        assert_eq!(texts, ["S", "U", "A", "R", "D"]);
    }

    #[test]
    fn snake_case_batches_and_counts() {
        let mut v = json!({
            "system_instruction": {"parts": {"text": "S"}},
            "contents": {"parts": [{"text": "C"}]},
            "generateContentRequest": {"contents": [{"parts": [{"text": "G"}]}]},
            "requests": [{"model": "m", "title": "T", "content": {"parts": [{"text": "E"}]}}]
        });
        let texts = collect(&mut v, |v, f| {
            walk_request(v, f);
        });
        assert_eq!(texts, ["S", "C", "G", "E", "T"]);
    }
}
