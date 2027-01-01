//! Reading a request and an answer for what they cost, without keeping what they say.

use super::{Format, Price};
use serde_json::Value;

/// What a request reserves from the budget before it is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reserve {
    /// Text characters / 4, plus a flat amount for each image or file.
    pub input: i64,
    /// The output limit the client asked for, or the route's.
    pub output: i64,
}

impl Reserve {
    pub fn total(&self) -> i64 {
        self.input + self.output
    }
}

/// Parts of a message that are an image, a file or sound. Each counts a flat amount, whatever its size.
const MEDIA: &[&str] = &[
    "image_url",
    "image",
    "input_image",
    "input_audio",
    "audio",
    "file",
    "input_file",
    "document",
    "video_url",
    "video",
    "container_upload",
];

fn measure(v: &Value, chars: &mut u64, media: &mut u64) {
    match v {
        Value::String(s) => *chars += s.chars().count() as u64,
        Value::Array(a) => a.iter().for_each(|x| measure(x, chars, media)),
        Value::Object(o) => {
            if o.get("type").and_then(Value::as_str).is_some_and(|t| MEDIA.contains(&t)) {
                *media += 1;
            } else {
                o.values().for_each(|x| measure(x, chars, media));
            }
        }
        _ => {}
    }
}

fn positive(v: Option<&Value>) -> Option<u64> {
    v.and_then(Value::as_u64).filter(|n| *n > 0)
}

/// `R` of a request: what it is admitted with, and what stays reserved until its real usage is known.
pub fn reserve(format: Format, body: &Value, per_media: u64, default_output: u64) -> Reserve {
    let (mut chars, mut media) = (0, 0);
    measure(body, &mut chars, &mut media);
    let limit = match format {
        // `n` answers are each allowed the limit.
        Format::Openai => positive(body.get("max_completion_tokens"))
            .or_else(|| positive(body.get("max_tokens")))
            .map(|m| m.saturating_mul(positive(body.get("n")).unwrap_or(1))),
        Format::Anthropic => positive(body.get("max_tokens")),
    };
    let cap = |n: u64| n.min(i64::MAX as u64 / 4) as i64;
    Reserve { input: cap(chars.div_ceil(4).saturating_add(media.saturating_mul(per_media))), output: cap(limit.unwrap_or(default_output)) }
}

/// What a provider said a request used. Input counts every input token, also those read from its cache.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tokens {
    pub input: i64,
    pub output: i64,
    pub cached: i64,
}

impl Tokens {
    /// In millionths of a dollar, rounded up. A price for a million tokens in dollars is the price
    /// of one token in millionths.
    pub fn cost(&self, p: &Price) -> i64 {
        let fresh = (self.input - self.cached).max(0) as f64;
        let c = fresh * p.input + self.cached as f64 * p.cached_input.unwrap_or(p.input) + self.output as f64 * p.output;
        c.ceil().clamp(0.0, 9e18) as i64
    }
}

fn count(v: &Value) -> i64 {
    v.as_i64().unwrap_or(0).max(0)
}

/// Reads a provider's `usage` object. `None` if it is none.
pub fn tokens(format: Format, usage: &Value) -> Option<Tokens> {
    if !usage.is_object() {
        return None;
    }
    Some(match format {
        Format::Openai => Tokens {
            input: count(&usage["prompt_tokens"]),
            output: count(&usage["completion_tokens"]),
            cached: count(&usage["prompt_tokens_details"]["cached_tokens"]),
        },
        // Anthropic counts what it read from and wrote to its cache apart from `input_tokens`.
        Format::Anthropic => {
            let read = count(&usage["cache_read_input_tokens"]);
            Tokens {
                input: count(&usage["input_tokens"]) + count(&usage["cache_creation_input_tokens"]) + read,
                output: count(&usage["output_tokens"]),
                cached: read,
            }
        }
    })
}

/// Follows a streamed answer for its usage, and counts what was written in case none is reported.
#[derive(Debug, Default)]
pub struct Meter {
    /// What the provider reported, as far as it has.
    pub reported: Option<Tokens>,
    /// Characters of answer text so far.
    pub written: u64,
    /// Whether the provider said how much output there was, and not only how much input.
    pub output_known: bool,
}

fn len(v: &Value) -> u64 {
    v.as_str().map_or(0, |s| s.chars().count() as u64)
}

impl Meter {
    /// Takes one event's `data`. Says whether the event is nothing but the usage report that an
    /// `openai` provider sends at the end because it was asked to.
    pub fn event(&mut self, format: Format, data: &str) -> bool {
        let Ok(v) = serde_json::from_str::<Value>(data) else { return false };
        match format {
            Format::Openai => {
                let choices = v["choices"].as_array();
                for c in choices.into_iter().flatten() {
                    let d = &c["delta"];
                    self.written += len(&d["content"]) + len(&d["refusal"]) + len(&d["reasoning_content"]);
                    for t in d["tool_calls"].as_array().into_iter().flatten() {
                        self.written += len(&t["function"]["name"]) + len(&t["function"]["arguments"]);
                    }
                }
                if let Some(t) = tokens(format, &v["usage"]) {
                    (self.reported, self.output_known) = (Some(t), true);
                    return choices.is_some_and(Vec::is_empty);
                }
            }
            Format::Anthropic => {
                let d = &v["delta"];
                self.written += len(&d["text"]) + len(&d["partial_json"]) + len(&d["thinking"]);
                // `message_start` has the input, and every `message_delta` the whole count so far.
                let (usage, last) = match v["type"].as_str() {
                    Some("message_start") => (&v["message"]["usage"], false),
                    Some("message_delta") => (&v["usage"], true),
                    _ => (&Value::Null, false),
                };
                if let Some(t) = tokens(format, usage) {
                    let before = self.reported.unwrap_or_default();
                    // A later event that leaves the input out does not take it back.
                    let keep = |now: i64, was: i64| if now > 0 { now } else { was };
                    self.reported = Some(Tokens {
                        input: keep(t.input, before.input),
                        output: keep(t.output, before.output),
                        cached: keep(t.cached, before.cached),
                    });
                    self.output_known |= last;
                }
            }
        }
        false
    }

    /// The usage of a whole answer that was not streamed.
    pub fn body(&mut self, format: Format, body: &[u8]) {
        let Ok(v) = serde_json::from_slice::<Value>(body) else { return };
        if let Some(t) = tokens(format, &v["usage"]) {
            (self.reported, self.output_known) = (Some(t), true);
        } else {
            // No usage: what the answer says is counted, its text and the calls it asks for.
            self.written += said(match format {
                Format::Openai => &v["choices"],
                Format::Anthropic => &v["content"],
            });
        }
    }

    /// What to count for the request, and whether any of it is an estimate.
    ///
    /// Where the provider reported nothing, the input is what was reserved for it and the output
    /// is what was written, at four characters for a token. Where it reported the input only,
    /// because the answer ended early, only the output is estimated.
    pub fn settle(&self, reserved_input: i64) -> (Tokens, bool) {
        let written = self.written.div_ceil(4).min(i64::MAX as u64 / 4) as i64;
        match self.reported {
            Some(t) if self.output_known => (t, false),
            Some(t) => (Tokens { output: t.output.max(written), ..t }, true),
            None => (Tokens { input: reserved_input, output: written, cached: 0 }, true),
        }
    }
}

/// Cuts a stream of server-sent events into whole events, each with the blank line that ends it.
#[derive(Default)]
pub struct Events {
    buf: Vec<u8>,
    /// Where the search for an end goes on, so that no byte is looked at twice.
    from: usize,
}

impl Events {
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// The next whole event, as the bytes that came.
    pub fn take(&mut self) -> Option<Vec<u8>> {
        let b = &self.buf;
        let mut i = self.from;
        while i < b.len() {
            if b[i] == b'\n' {
                // A line end straight after a line end: `\n\n`, or `\n\r\n` after a `\r\n`.
                let end = match (b.get(i + 1), b.get(i + 2)) {
                    (Some(b'\n'), _) => Some(i + 2),
                    (Some(b'\r'), Some(b'\n')) => Some(i + 3),
                    _ => None,
                };
                if let Some(end) = end {
                    let event = self.buf.drain(..end).collect();
                    self.from = 0;
                    return Some(event);
                }
            }
            i += 1;
        }
        // The last two bytes may be the start of an end.
        self.from = b.len().saturating_sub(2);
        None
    }

    /// What is left when the stream ends without ending its last event.
    pub fn rest(&mut self) -> Vec<u8> {
        self.from = 0;
        std::mem::take(&mut self.buf)
    }
}

/// The `data` of one event: its data lines, joined as the event stream format says.
pub fn data_of(event: &[u8]) -> String {
    let text = String::from_utf8_lossy(event);
    let lines = text.lines().filter_map(|l| l.strip_prefix("data:")).map(|l| l.strip_prefix(' ').unwrap_or(l));
    lines.collect::<Vec<_>>().join("\n")
}

/// Replaces every occurrence of the provider's credential. A provider has no reason to send it
/// back, and a client must never see it if one does.
pub fn scrub(bytes: Vec<u8>, secret: Option<&str>) -> Vec<u8> {
    let Some(s) = secret.map(str::as_bytes).filter(|s| s.len() >= 4) else { return bytes };
    if bytes.len() < s.len() || !bytes.windows(s.len()).any(|w| w == s) {
        return bytes;
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(s) {
            out.extend_from_slice(b"[removed]");
            i += s.len();
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

/// The characters of every text in a part of an answer.
fn said(v: &Value) -> u64 {
    match v {
        Value::String(s) => s.chars().count() as u64,
        Value::Array(a) => a.iter().map(said).sum(),
        Value::Object(o) => o.values().map(said).sum(),
        _ => 0,
    }
}

/// Why a request body is not passed on.
#[derive(Debug, PartialEq, Eq)]
pub enum BadBody {
    NotJson,
    /// A name at the top level that comes twice, also when the two differ only in case, or one that is not plain ASCII.
    Ambiguous(String),
}

/// Reads a request body, and refuses one that two readers could understand differently.
///
/// The gateway decides by the `model`, `stream` and `max_tokens` it reads, and sends the client's
/// bytes on. A body that names a field twice is read by the last name here and may be read by the
/// first elsewhere. Some servers also take `Model` for `model`. So every name at the top level must
/// be there once, whatever its case, and be plain ASCII, which rules out letters that only look alike.
pub fn request(raw: &[u8]) -> Result<Value, BadBody> {
    struct Top;
    impl<'de> serde::de::Visitor<'de> for Top {
        type Value = Result<Value, BadBody>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a JSON object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut seen = std::collections::HashSet::new();
            let mut out = serde_json::Map::new();
            let mut bad = None;
            while let Some(name) = map.next_key::<String>()? {
                let value: Value = map.next_value()?;
                if !name.is_ascii() || !seen.insert(name.to_ascii_lowercase()) {
                    bad.get_or_insert_with(|| name.chars().take(60).collect::<String>());
                }
                out.insert(name, value);
            }
            Ok(bad.map_or(Ok(Value::Object(out)), |n| Err(BadBody::Ambiguous(n))))
        }
    }
    let mut de = serde_json::Deserializer::from_slice(raw);
    let read = serde::Deserializer::deserialize_map(&mut de, Top).map_err(|_| BadBody::NotJson)?;
    de.end().map_err(|_| BadBody::NotJson)?;
    read
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_request_reserves_its_text_its_pictures_and_its_output_limit() {
        let body = json!({ "model": "m", "max_tokens": 100, "messages": [{ "role": "user", "content": "12345678" }] });
        // "m", "user" and the text are 13 characters, so 4 tokens.
        assert_eq!(reserve(Format::Anthropic, &body, 1600, 4096), Reserve { input: 4, output: 100 });
        let none = json!({ "model": "m", "messages": [] });
        assert_eq!(reserve(Format::Openai, &none, 1600, 4096), Reserve { input: 1, output: 4096 });
        let several = json!({ "model": "m", "messages": [], "max_completion_tokens": 50, "max_tokens": 7, "n": 3 });
        assert_eq!(reserve(Format::Openai, &several, 1600, 4096).output, 150);
        // A picture counts a flat amount, however long its data is.
        let picture = json!({ "model": "m", "messages": [{ "role": "user", "content": [
            { "type": "image_url", "image_url": { "url": format!("data:image/png;base64,{}", "A".repeat(100_000)) } },
            { "type": "image", "source": { "type": "base64", "data": "B".repeat(100_000) } },
            { "type": "text", "text": "abcd" }] }] });
        // "m", "user", "text" and "abcd" are 13 characters.
        assert_eq!(reserve(Format::Openai, &picture, 1600, 10).input, 4 + 2 * 1600);
        // A limit that is absurd does not overflow anything.
        let huge = json!({ "model": "m", "max_completion_tokens": u64::MAX, "n": u64::MAX });
        assert!(reserve(Format::Openai, &huge, u64::MAX, 1).total() > 0);
    }

    #[test]
    fn usage_is_read_as_each_provider_reports_it() {
        let o =
            json!({ "prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120, "prompt_tokens_details": { "cached_tokens": 60 } });
        assert_eq!(tokens(Format::Openai, &o), Some(Tokens { input: 100, output: 20, cached: 60 }));
        let a = json!({ "input_tokens": 10, "cache_creation_input_tokens": 5, "cache_read_input_tokens": 85, "output_tokens": 20 });
        assert_eq!(tokens(Format::Anthropic, &a), Some(Tokens { input: 100, output: 20, cached: 85 }));
        assert_eq!(tokens(Format::Openai, &Value::Null), None);
        let price = Price { input: 2.0, output: 10.0, cached_input: Some(0.5) };
        assert_eq!(Tokens { input: 100, output: 20, cached: 60 }.cost(&price), 80 + 30 + 200);
        assert_eq!(Tokens { input: 100, output: 20, cached: 60 }.cost(&Price { cached_input: None, ..price }), 200 + 200);
    }

    #[test]
    fn a_stream_is_followed_for_usage_and_for_what_was_written() {
        let mut m = Meter::default();
        assert!(!m.event(Format::Openai, r#"{"choices":[{"delta":{"content":"12345678"}}],"usage":null}"#));
        assert!(!m.event(Format::Openai, "[DONE]"));
        assert_eq!(m.settle(7), (Tokens { input: 7, output: 2, cached: 0 }, true));
        assert!(m.event(Format::Openai, r#"{"choices":[],"usage":{"prompt_tokens":9,"completion_tokens":3}}"#));
        assert_eq!(m.settle(7), (Tokens { input: 9, output: 3, cached: 0 }, false));
        // A chunk with usage and with choices is an answer, not the report alone.
        assert!(!Meter::default().event(Format::Openai, r#"{"choices":[{"delta":{}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#));

        let mut m = Meter::default();
        m.event(
            Format::Anthropic,
            r#"{"type":"message_start","message":{"usage":{"input_tokens":25,"cache_read_input_tokens":5,"output_tokens":1}}}"#,
        );
        m.event(Format::Anthropic, r#"{"type":"content_block_delta","delta":{"type":"text_delta","text":"abcdefghijkl"}}"#);
        // The client left here: the input is known, the output is what was written.
        assert_eq!(m.settle(99), (Tokens { input: 30, output: 3, cached: 5 }, true));
        m.event(Format::Anthropic, r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":15}}"#);
        assert_eq!(m.settle(99), (Tokens { input: 30, output: 15, cached: 5 }, false));
    }

    #[test]
    fn events_are_cut_where_they_end_whatever_the_line_ends() {
        let mut e = Events::default();
        e.push(b"data: a\n\ndata: b\r\n\r\nda");
        assert_eq!(e.take().unwrap(), b"data: a\n\n");
        assert_eq!(e.take().unwrap(), b"data: b\r\n\r\n");
        assert_eq!(e.take(), None);
        e.push(b"ta: c\n");
        assert_eq!(e.take(), None);
        e.push(b"\n");
        assert_eq!(e.take().unwrap(), b"data: c\n\n");
        e.push(b"event: x\ndata: {\"a\":1}\n");
        assert_eq!((e.take(), e.rest()), (None, b"event: x\ndata: {\"a\":1}\n".to_vec()));
        assert_eq!(data_of(b"event: x\ndata: {\"a\":1}\n\n"), "{\"a\":1}");
        assert_eq!(data_of(b"data:one\ndata: two\n\n"), "one\ntwo");
    }

    #[test]
    fn a_credential_that_comes_back_is_removed() {
        assert_eq!(scrub(b"key sk-secret-1 and sk-secret-1.".to_vec(), Some("sk-secret-1")), b"key [removed] and [removed].");
        assert_eq!(scrub(b"nothing here".to_vec(), Some("sk-secret-1")), b"nothing here");
        assert_eq!(scrub(b"abc".to_vec(), None), b"abc");
    }

    #[test]
    fn a_body_that_two_readers_could_understand_differently_is_refused() {
        assert!(
            request(br#"{"model": "a", "messages": [{"role": "user", "role": "x"}]}"#).is_ok(),
            "only the top level decides anything here"
        );
        for (body, name) in [
            (r#"{"model": "m-large", "model": "m-small"}"#, "model"),
            (r#"{"model": "m-small", "Model": "m-large"}"#, "Model"),
            (r#"{"model": "m-small", "mod\u0065l": "m-large"}"#, "model"),
            (r#"{"max_tokens": 1, "MAX_TOKENS": 100000, "model": "a"}"#, "MAX_TOKENS"),
            (r#"{"model": "a", "max_to\u212Aens": 100000}"#, "max_to\u{212A}ens"),
            (r#"{"model": "a", "\u017Ftream": true}"#, "\u{17F}tream"),
        ] {
            assert_eq!(request(body.as_bytes()), Err(BadBody::Ambiguous(name.into())), "{body}");
        }
        for body in ["{", "[1]", "7", r#"{"model": "a"} x"#, ""] {
            assert_eq!(request(body.as_bytes()), Err(BadBody::NotJson), "{body}");
        }
    }

    #[test]
    fn an_answer_without_usage_is_counted_by_what_it_says() {
        let mut m = Meter::default();
        m.body(Format::Openai, br#"{"choices": [{"message": {"content": "12345678", "tool_calls": [{"function": {"name": "find", "arguments": "{\"a\":1}"}}]}}]}"#);
        let (t, estimated) = m.settle(11);
        assert!(estimated && t.input == 11 && t.output >= 5, "{t:?}");
        let mut m = Meter::default();
        m.body(
            Format::Anthropic,
            br#"{"content": [{"type": "text", "text": "12345678"}, {"type": "tool_use", "name": "find", "input": {"q": "abcdefgh"}}]}"#,
        );
        let (t, estimated) = m.settle(3);
        assert!(estimated && t.output >= 5, "{t:?}");
    }
}
