//! The compiler's check of an API definition, callable from a web page.
//!
//! The page hands over the text of a definition and gets a report back as JSON.
//! Everything runs in the browser. The text is not sent anywhere.

use kronborg_compiler::effect::{Class, UndoKind};
use kronborg_compiler::model::{Binding, Risk, Severity, Tool};
use serde_json::{Value, json};

/// The largest definition the page accepts, in bytes.
pub const MAX_BYTES: usize = 40 * 1024 * 1024;

/// Whether the effect of an operation can be taken back, as far as the definition says.
fn recovery(t: &Tool) -> (&'static str, String) {
    match &t.effect {
        Some(e) => match (e.class(), &e.undo) {
            (Class::Read, _) => ("nothing", "Declared: changes nothing.".into()),
            (Class::Reversible, Some(u)) => ("yes", format!("Declared: can be restored with {}.", u.operation_id)),
            (Class::Compensable, Some(u)) => {
                let how = if u.by == UndoKind::Restore { "restored" } else { "made good" };
                ("partly", format!("Declared: can be {how} with {}, but a trace remains.", u.operation_id))
            }
            _ => ("no", "Declared: cannot be undone.".into()),
        },
        None if t.risk == Risk::Read => ("nothing", "Reads only, going by the HTTP method.".into()),
        None => ("unknown", "The definition does not say.".into()),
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
            let (recovery, reason) = recovery(t);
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
                "reason": reason,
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
        let total: u64 = ["recovery_nothing", "recovery_yes", "recovery_partly", "recovery_no", "recovery_unknown"]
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
    fn text_that_is_not_a_definition_is_an_error_not_a_panic() {
        for bad in ["", "hello", "{", "{\"openapi\":\"9.9\"}", "- a\n- b"] {
            let r = report(bad);
            assert_eq!(r["ok"], false, "{bad:?}");
            assert!(r["error"].as_str().is_some_and(|e| !e.is_empty()), "{bad:?}");
        }
    }
}
