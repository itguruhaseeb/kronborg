//! The compiler's check of an API definition, callable from a web page.
//!
//! The page hands over the text of a definition and gets a report back as JSON.
//! Everything runs in the browser. The text is not sent anywhere.

use kronborg_compiler::effect::Class;
use kronborg_compiler::model::{Binding, Risk, Severity, Tool};
use regex::Regex;
use serde_json::{Value, json};
use std::sync::LazyLock;

/// The largest definition the page accepts, in bytes.
pub const MAX_BYTES: usize = 40 * 1024 * 1024;

/// Words about undoing, restoring or permanence. This is the vocabulary of the study in
/// `research/can-it-be-undone/analyse.py`, unchanged. It was written for delete operations and is generous:
/// in the study, 195 of 265 matches really said something about recovery.
static VOCABULARY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)irreversib|revers(?:e|ed|ible|ing)\b",
        r"|(?:can ?not|can't|can not) be (?:undone|reverted|recovered|restored|reversed)",
        r"|\bundo\b|\bundone\b|undelet|permanent(?:ly)?\b|recover(?:ed|able|y)?\b",
        r"|\brestor(?:e|ed|ing|able)\b|soft[- ]delet|\btrash\b|recycle bin|hard[- ]delet",
        r"|\bunrecoverable|no longer be (?:recovered|restored)|\barchiv",
    ))
    .expect("a valid pattern")
});

/// For other methods the same words are often what the operation is called ("Restore a backup",
/// "Archive a project"), so only a statement about undoing counts.
static STATEMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)irreversib|\bundone\b|\bpermanently\b|\bunrecoverable",
        r"|(?:can|can ?not|can['’]t|can not|may|could|will) (?:not |no longer )?be (?:undone|reverted|recovered|restored|reversed|rolled back)",
    ))
    .expect("a valid pattern")
});

static TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<[^>]+>").expect("a valid pattern"));

/// The sentence in which an operation's text speaks of undoing, if it does.
/// The text is what an agent would read: the summary and the description, as the compiler keeps them.
pub fn mention(method: &str, text: &str) -> Option<String> {
    let text = TAG.replace_all(text, " ");
    // Taking a tag out can leave a space in front of the punctuation that followed it.
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ").replace(" ,", ",").replace(" .", ".");
    let found = match method {
        "DELETE" => VOCABULARY.find(&text).or_else(|| STATEMENT.find(&text)),
        _ => STATEMENT.find(&text),
    }?;
    let ends = ['.', '!', '?'];
    let start = text[..found.start()].rfind(ends).map_or(0, |i| i + 1);
    let end = text[found.end()..].find(ends).map_or(text.len(), |i| found.end() + i + 1);
    let sentence = text[start..end].trim();
    Some(match sentence.char_indices().nth(240) {
        Some((cut, _)) => format!("{}…", sentence[..cut].trim_end()),
        None => sentence.to_string(),
    })
}

/// Whether the effect of an operation can be taken back, as far as the definition says,
/// and the sentence that says it in words where nothing says it for a program.
fn recovery(t: &Tool, method: &str) -> (&'static str, Option<String>) {
    match &t.effect {
        Some(e) => match e.class() {
            Class::Read => ("nothing", None),
            Class::Reversible => ("yes", None),
            Class::Compensable => ("partly", None),
            Class::Irreversible => ("no", None),
        },
        None if t.risk == Risk::Read => ("nothing", None),
        None => match mention(method, &t.description) {
            Some(sentence) => ("words", Some(sentence)),
            None => ("unknown", None),
        },
    }
}

/// What the page shows for one definition.
pub fn report(source: &str) -> Value {
    if source.len() > MAX_BYTES {
        return json!({ "ok": false, "error": "The definition is larger than 40 MB." });
    }
    let catalog = match kronborg_compiler::compile(source) {
        Ok(c) => c,
        Err(e) => return json!({ "ok": false, "error": e.to_string() }),
    };
    let mut counts = serde_json::Map::new();
    let mut add = |key: &str| {
        let n = counts.get(key).and_then(Value::as_u64).unwrap_or(0);
        counts.insert(key.into(), (n + 1).into());
    };
    let tools: Vec<Value> = catalog
        .tools
        .iter()
        .map(|t| {
            let (method, path) = match &t.binding {
                Binding::Http { method, path, .. } => (method.to_uppercase(), path.clone()),
                Binding::Mcp { tool } => ("MCP".into(), tool.clone()),
            };
            let (recovery, mention) = recovery(t, &method);
            add(t.risk.as_str());
            add(&format!("recovery_{recovery}"));
            if t.effect.is_some() {
                add("declared");
            }
            let findings: Vec<Value> = t
                .findings
                .iter()
                .filter(|f| f.severity > Severity::Info)
                .map(|f| json!({ "severity": f.severity, "code": f.code, "message": f.message }))
                .collect();
            json!({
                "name": t.name,
                "title": t.title,
                "method": method,
                "path": path,
                "risk": t.risk,
                "effect": t.effect.as_ref().map(|e| json!({
                    "class": e.class().as_str(),
                    "summary": e.summary(),
                    // A declaration that asks for less caution than the method implies waits for a reviewer.
                    "inForce": t.effect_in_force().is_some(),
                })),
                "recovery": recovery,
                "mention": mention,
                "quality": t.quality,
                "tokens": t.est_tokens,
                "findings": findings,
            })
        })
        .collect();
    let findings: Vec<Value> =
        catalog.findings.iter().map(|f| json!({ "severity": f.severity, "code": f.code, "message": f.message })).collect();
    json!({
        "ok": true,
        "title": catalog.title,
        "version": catalog.version,
        "operations": tools.len(),
        "counts": counts,
        "tools": tools,
        "findings": findings,
    })
}

/// The interface the page calls. Memory is handed over as an address and a length.
#[cfg(target_arch = "wasm32")]
mod abi {
    use std::alloc::{Layout, alloc, dealloc};

    /// Gives the page `len` bytes to write the definition into.
    #[unsafe(no_mangle)]
    pub extern "C" fn kb_alloc(len: usize) -> *mut u8 {
        if len == 0 {
            return std::ptr::NonNull::dangling().as_ptr();
        }
        // SAFETY: the layout has a size above zero.
        unsafe { alloc(Layout::array::<u8>(len).expect("a length that fits")) }
    }

    /// Takes back memory from `kb_alloc`, or a report from `kb_lint`.
    ///
    /// # Safety
    /// `ptr` and `len` must be exactly what one of those two returned, and must not be used again.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn kb_free(ptr: *mut u8, len: usize) {
        if len != 0 {
            // SAFETY: the caller passes an allocation of `len` bytes made with this layout.
            unsafe { dealloc(ptr, Layout::array::<u8>(len).expect("a length that fits")) }
        }
    }

    /// Reads a definition of `len` bytes at `ptr` and returns the report as JSON text:
    /// its address in the upper 32 bits and its length in the lower 32.
    ///
    /// # Safety
    /// `ptr` must point to `len` readable bytes.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn kb_lint(ptr: *const u8, len: usize) -> u64 {
        // SAFETY: the caller passes `len` readable bytes.
        let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
        let report = match std::str::from_utf8(bytes) {
            Ok(text) => super::report(text),
            Err(_) => serde_json::json!({ "ok": false, "error": "The text is not valid UTF-8." }),
        };
        let out = report.to_string().into_bytes().into_boxed_slice();
        let len = out.len();
        let ptr = Box::into_raw(out) as *mut u8;
        ((ptr as u64) << 32) | len as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Value {
        report(include_str!("../../../examples/orders/openapi.json"))
    }

    #[test]
    fn the_sample_api_is_reported_operation_by_operation() {
        let r = sample();
        assert_eq!(r["ok"], true);
        assert_eq!(r["operations"], 10);
        let by_name = |n: &str| r["tools"].as_array().unwrap().iter().find(|t| t["name"] == n).unwrap().clone();
        assert_eq!(by_name("getOrder")["recovery"], "nothing");
        assert_eq!(by_name("cancelOrder")["recovery"], "yes");
        assert_eq!(by_name("createOrder")["recovery"], "partly");
        assert_eq!(by_name("deleteOrder")["recovery"], "no");
        // A search sent with POST: the declaration says it reads, the method says it writes, so it waits for a reviewer.
        assert_eq!(by_name("searchOrders")["effect"]["inForce"], false);
        let total: u64 = ["recovery_nothing", "recovery_yes", "recovery_partly", "recovery_no", "recovery_words", "recovery_unknown"]
            .iter()
            .map(|k| r["counts"][k].as_u64().unwrap_or(0))
            .sum();
        assert_eq!(total, 10, "every operation is counted once");
    }

    #[test]
    fn an_operation_that_declares_nothing_is_reported_as_unknown() {
        let r = report(
            r#"{"openapi":"3.0.3","info":{"title":"T","version":"1"},"servers":[{"url":"https://api.example.com"}],
                "paths":{"/things/{id}":{
                "parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],
                "get":{"operationId":"getThing","summary":"Get a thing","responses":{"200":{"description":"ok"}}},
                "delete":{"operationId":"deleteThing","summary":"Delete a thing","responses":{"204":{"description":"gone"}}}}}}"#,
        );
        assert_eq!(r["ok"], true, "{r}");
        let tools = r["tools"].as_array().unwrap();
        let delete = tools.iter().find(|t| t["method"] == "DELETE").unwrap();
        assert_eq!((delete["recovery"].as_str(), delete["effect"].is_null()), (Some("unknown"), true));
        assert_eq!(r["counts"]["recovery_unknown"], 1);
        assert_eq!(r["counts"]["recovery_nothing"], 1);
    }

    #[test]
    fn a_sentence_about_undoing_is_found_and_quoted() {
        let said = |method: &str, text: &str| mention(method, text);
        assert_eq!(
            said("DELETE", "Delete a Linode. This is a destructive action and cannot be undone. Billing stops."),
            Some("This is a destructive action and cannot be undone.".into())
        );
        assert_eq!(
            said("DELETE", "Delete a ticket. <p>The ticket moves to the <b>trash</b>, where it can be restored.</p>"),
            Some("The ticket moves to the trash, where it can be restored.".into())
        );
        assert_eq!(said("DELETE", "Delete a webhook"), None);
        assert_eq!(said("DELETE", ""), None);
        // For other methods, the name of what the operation does is not a statement about undoing it.
        assert_eq!(said("POST", "Restore a database from a backup"), None);
        assert_eq!(said("POST", "Archive a project"), None);
        assert_eq!(said("POST", "Create a permanent link"), None);
        assert_eq!(said("POST", "Send the invoice. This can’t be undone."), Some("This can’t be undone.".into()));
        assert_eq!(
            said("PUT", "Rotate the key. The old key will no longer be recovered"),
            Some("The old key will no longer be recovered".into())
        );
        assert_eq!(said("POST", "Archive a project. It can be restored for 30 days."), Some("It can be restored for 30 days.".into()));
        // A long sentence is cut on a character boundary, also where characters take several bytes.
        let long = format!("{} permanently gone.", "é".repeat(400));
        let cut = said("DELETE", &long).unwrap();
        assert_eq!((cut.chars().count(), cut.ends_with('…')), (241, true));
    }

    #[test]
    fn an_operation_that_says_it_in_words_only_is_reported_apart() {
        let r = report(
            r#"{"openapi":"3.0.3","info":{"title":"T","version":"1"},"paths":{"/things/{id}":{
                "parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],
                "delete":{"operationId":"deleteThing","summary":"Delete a thing","description":"This cannot be undone.",
                    "responses":{"204":{"description":"gone"}}},
                "put":{"operationId":"replaceThing","summary":"Replace a thing","responses":{"200":{"description":"ok"}}}}}}"#,
        );
        assert_eq!(r["ok"], true, "{r}");
        let by_name = |n: &str| r["tools"].as_array().unwrap().iter().find(|t| t["name"] == n).unwrap().clone();
        assert_eq!(by_name("deleteThing")["recovery"], "words");
        assert_eq!(by_name("deleteThing")["mention"], "This cannot be undone.");
        assert_eq!(by_name("replaceThing")["recovery"], "unknown");
        assert!(by_name("replaceThing")["mention"].is_null());
        assert_eq!((r["counts"]["recovery_words"].as_u64(), r["counts"]["recovery_unknown"].as_u64()), (Some(1), Some(1)));
    }

    #[test]
    fn text_that_is_not_a_definition_is_an_error_not_a_panic() {
        for bad in ["", "hello", "{", "{\"openapi\":\"9.9\"}", "- a\n- b"] {
            let r = report(bad);
            assert_eq!(r["ok"], false, "{bad:?}");
            assert!(r["error"].as_str().is_some_and(|e| !e.is_empty()), "{bad:?}");
        }
    }
}
