//! Endpoints whose text sits under well-known keys: images, speech,
//! moderation, assistants, threads, realtime sessions, fill-in-the-middle.

use serde_json::Value;

use crate::sse::{Restorers, SseEvent, StreamRewriter};
use crate::walk::{Unscanned, Visit, leaves};

/// Keys whose strings (at any depth below them) are text.
fn text_key(k: &str) -> bool {
    matches!(
        k,
        "prompt"
            | "input"
            | "instructions"
            | "additional_instructions"
            | "content"
            | "text"
            | "value"
            | "description"
            | "suffix"
            | "message"
            | "query"
            | "documents"
            | "output"
            | "metadata"
            | "title"
    )
}

/// Keys that hold an identifier or an enum wherever they are.
fn plain_key(k: &str) -> bool {
    matches!(
        k,
        "type"
            | "id"
            | "role"
            | "model"
            | "object"
            | "url"
            | "file_id"
            | "format"
            | "voice"
            | "size"
            | "tool_call_id"
            | "tool_choice"
            | "detail"
            | "b64_json"
            | "data"
    ) || k.ends_with("_id")
}

pub(crate) fn walk_request(v: &mut Value, f: Visit<'_>) -> Unscanned {
    walk(v, false, f)
}

fn walk(v: &mut Value, text: bool, f: Visit<'_>) -> Unscanned {
    match v {
        Value::String(s) if text => {
            f(s);
            Unscanned::NONE
        }
        Value::Array(a) => {
            // Token ids in place of text cannot be read.
            if text && a.first().is_some_and(Value::is_number) {
                return Unscanned::MEDIA;
            }
            a.iter_mut().map(|x| walk(x, text, f)).sum()
        }
        Value::Object(m) => {
            let mut n = Unscanned::NONE;
            if matches!(
                m.get("type").and_then(Value::as_str),
                Some("image_url" | "image_file" | "input_image" | "input_audio" | "file")
            ) {
                n += Unscanned::MEDIA;
            }
            for (k, x) in m.iter_mut() {
                if !plain_key(k) {
                    n += walk(x, text || text_key(k), f);
                }
            }
            n
        }
        _ => Unscanned::NONE,
    }
}

/// Every string of the answer that can hold a stand-in.
pub(crate) fn walk_response(v: &mut Value, f: Visit<'_>) {
    leaves(v, f);
}

/// Assistants streams: `thread.message.delta` events carry the next piece of
/// a text; every other event is complete in itself.
pub(crate) struct TextStream {
    restorers: Restorers,
    /// The last delta event, the envelope of what is still held.
    last: Option<(SseEvent, Value)>,
}

impl TextStream {
    pub(crate) fn new(restorers: Restorers) -> Self {
        TextStream {
            restorers,
            last: None,
        }
    }

    /// `delta.content[i].text.value`, by index.
    fn values(v: &mut Value) -> Vec<(u64, &mut String)> {
        let Some(Value::Array(parts)) = v.get_mut("delta").and_then(|d| d.get_mut("content"))
        else {
            return Vec::new();
        };
        parts
            .iter_mut()
            .enumerate()
            .filter_map(|(i, p)| {
                let index = p.get("index").and_then(Value::as_u64).unwrap_or(i as u64);
                match p.get_mut("text").and_then(|t| t.get_mut("value")) {
                    Some(Value::String(s)) => Some((index, s)),
                    _ => None,
                }
            })
            .collect()
    }

    fn flush(&mut self, out: &mut Vec<SseEvent>) {
        let Some((ev, v)) = self.last.take() else {
            return;
        };
        for key in self.restorers.open_keys() {
            let rest = self.restorers.finish(&key);
            if rest.is_empty() {
                continue;
            }
            let mut v = v.clone();
            v["delta"]["content"] = serde_json::json!([
                {"index": key.parse::<u64>().unwrap_or(0), "type": "text", "text": {"value": rest}}
            ]);
            let mut e = ev.clone();
            e.set_data(v.to_string());
            out.push(e);
        }
    }
}

impl StreamRewriter for TextStream {
    fn on_event(&mut self, mut ev: SseEvent, out: &mut Vec<SseEvent>) {
        let Ok(mut v) = serde_json::from_str::<Value>(&ev.data) else {
            self.flush(out);
            out.push(ev);
            return;
        };
        let pieces = Self::values(&mut v);
        if pieces.is_empty() {
            self.flush(out);
            let r = &self.restorers;
            leaves(&mut v, &mut |s: &mut String| *s = r.restore(s));
        } else {
            for (i, s) in pieces {
                *s = self.restorers.push(&i.to_string(), s);
            }
            self.last = Some((ev.clone(), v.clone()));
        }
        ev.set_data(v.to_string());
        out.push(ev);
    }

    fn on_end(&mut self, out: &mut Vec<SseEvent>) {
        self.flush(out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::walk::collect;
    use serde_json::json;

    #[test]
    fn text_is_found_under_its_keys_only() {
        let mut v = json!({
            "model": "gpt-image-1", "prompt": "P", "size": "1024x1024",
            "thread": {"messages": [{"role": "user", "content": [
                {"type": "text", "text": {"value": "V"}},
                {"type": "image_file", "image_file": {"file_id": "file-1"}}]}]},
            "assistant_id": "asst_1", "instructions": "I",
            "metadata": {"customer": "M"}
        });
        let n = walk_request(&mut v.clone(), &mut |_| {});
        assert_eq!(n.media, 1);
        let mut texts = collect(&mut v, |v, f| {
            walk_request(v, f);
        });
        texts.sort();
        assert_eq!(texts, ["I", "M", "P", "V"]);
        let mut v = json!({"input": [1, 2, 3]});
        assert_eq!(walk_request(&mut v, &mut |_| {}).media, 1);
    }
}
