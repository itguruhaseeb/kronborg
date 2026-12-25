//! Runs the published test vectors of both standards against this implementation.
//!
//! The same files run against a second implementation in `standards/reference/`, and the
//! digest and number vectors come from V8, so three codebases have to agree.

use serde_json::{Value, json};
use toolgantry_compiler::{digest, effect, jcs};

fn vectors(name: &str) -> Value {
    let path = format!("{}/../../standards/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))).unwrap()
}

#[test]
fn operation_effects_vectors() {
    let doc = vectors("effects.json");
    let all = doc["vectors"].as_array().unwrap();
    assert!(all.len() >= 50);
    for v in all {
        let method = v["method"].as_str().unwrap();
        let got = match effect::parse(&v["declaration"], method) {
            Err(_) => json!({ "invalid": true }),
            Ok(e) => {
                let h = e.hints();
                json!({
                    "normal": e,
                    "class": e.class(),
                    "annotations": { "readOnlyHint": h.read_only, "destructiveHint": h.destructive,
                                     "idempotentHint": h.idempotent, "openWorldHint": h.open_world },
                    "consequential": e.consequential(),
                    "findings": e.check(&method.to_uppercase()).into_iter().map(|f| f.code).collect::<Vec<_>>(),
                })
            }
        };
        assert_eq!(got, v["expect"], "vector {}", v["id"]);
    }
}

#[test]
fn tool_definition_digest_vectors() {
    let doc = vectors("digests.json");
    assert_eq!(doc["metaKey"], digest::META_KEY);
    let all = doc["vectors"].as_array().unwrap();
    assert!(all.len() >= 19);
    for v in all {
        if let Some(want) = v.get("canonical") {
            assert_eq!(jcs::canonical(&v["definition"]), want.as_str().unwrap(), "canonical form of {}", v["id"]);
        }
        assert_eq!(digest::of(&v["definition"]), v["digest"].as_str().unwrap(), "digest of {}", v["id"]);
        // The same through text, which is how a client receives it.
        assert_eq!(digest::of_text(&v["definition"].to_string()).ok().as_deref(), v["digest"].as_str(), "{}", v["id"]);
    }
    let invalid = doc["invalid"].as_array().unwrap();
    assert!(invalid.len() >= 4);
    for v in invalid {
        assert!(digest::of_text(v["text"].as_str().unwrap()).is_err(), "{} has no digest and must be refused", v["id"]);
    }
}

#[test]
fn numbers_are_written_as_v8_writes_them() {
    let doc = vectors("numbers.json");
    let all = doc["samples"].as_array().unwrap();
    assert!(all.len() >= 2000);
    for s in all {
        let bits = u64::from_str_radix(s[0].as_str().unwrap(), 16).unwrap();
        assert_eq!(jcs::number(f64::from_bits(bits)), s[1].as_str().unwrap(), "{}", s[0]);
    }
}

/// A document end to end: declarations are claims, and the compiler never lets one lower a risk by itself.
#[test]
fn a_declaration_can_raise_a_risk_but_not_lower_it() {
    let id = json!([{ "name": "id", "in": "path", "required": true, "schema": { "type": "integer" } }]);
    let mut spec = json!({
        "openapi": "3.1.0", "info": { "title": "Shop", "version": "1" },
        "paths": {
            "/orders/search": { "post": { "operationId": "searchOrders", "summary": "Search orders", "x-effect": "none" } },
            "/orders/{id}/cancel": { "post": { "operationId": "cancelOrder", "summary": "Cancel an order",
                "x-effect": { "state": "change", "undo": { "by": "restore", "operationId": "reopenOrder" } } } },
            "/orders/{id}/reopen": { "post": { "operationId": "reopenOrder", "summary": "Reopen an order",
                "x-effect": { "state": "change", "undo": { "by": "restore", "operationId": "cancelOrder" } } } },
            "/customers/{id}/notify": { "post": { "operationId": "notifyCustomer", "summary": "Message a customer",
                "x-effect": { "state": "none", "external": ["message"] } } },
            "/orders/{id}/archive": { "post": { "operationId": "archiveOrder", "summary": "Archive an order",
                "x-effect": { "state": "change", "undo": { "by": "restore", "operationId": "noSuchOperation" } } } },
            "/orders/{id}/label": { "post": { "operationId": "labelOrder", "summary": "Label an order", "x-effect": "sometimes" } },
            "/orders/{id}/pay": { "post": { "operationId": "payOrder", "summary": "Pay for an order",
                "x-effect": { "state": "change", "external": ["payment"], "preview": { "parameter": "dry_run" } } } },
        }
    });
    for (path, item) in spec["paths"].as_object_mut().unwrap() {
        if path.contains("{id}") {
            item["parameters"] = id.clone();
        }
    }
    let c = toolgantry_compiler::compile(&spec.to_string()).unwrap();
    let tool = |n: &str| {
        c.tools
            .iter()
            .find(|t| t.name == n)
            .unwrap_or_else(|| panic!("{n} not in {:?}", c.tools.iter().map(|t| &t.name).collect::<Vec<_>>()))
    };
    let codes = |n: &str| tool(n).findings.iter().map(|f| f.code.as_str()).collect::<Vec<_>>();
    use toolgantry_compiler::Risk::*;

    // Declared read, but a POST: the claim waits for a reviewer.
    assert_eq!(tool("searchOrders").risk, Write);
    assert!(codes("searchOrders").contains(&"effect_claims_lower"));
    assert!(tool("searchOrders").effect_in_force().is_none());
    assert_eq!(tool("searchOrders").annotations()["readOnlyHint"], false);

    // "cancel" reads as destructive. Declared reversible: also a claim.
    assert_eq!(tool("cancelOrder").risk, Destructive);
    assert!(codes("cancelOrder").contains(&"effect_claims_lower"));
    assert_eq!(tool("cancelOrder").effect.as_ref().unwrap().undo.as_ref().unwrap().tool.as_deref(), Some("reopenOrder"));

    // Same risk as the method implies: in force at once, and the hints say more than before.
    assert_eq!(tool("reopenOrder").risk, Write);
    let a = tool("reopenOrder").annotations();
    assert_eq!((a["destructiveHint"].clone(), a["openWorldHint"].clone()), (json!(false), json!(false)));

    // Nothing in the name says "destructive", the declaration does.
    assert_eq!(tool("notifyCustomer").risk, Destructive);
    assert!(codes("notifyCustomer").contains(&"effect_raises_risk"));
    assert_eq!(tool("notifyCustomer").annotations()["openWorldHint"], true);

    // An undo that cannot be called is no undo.
    assert!(codes("archiveOrder").contains(&"effect_undo_missing"));
    assert!(tool("archiveOrder").effect.as_ref().unwrap().undo.is_none());
    assert_eq!(tool("archiveOrder").risk, Destructive);

    // A declaration that does not parse counts as absent.
    assert!(codes("labelOrder").contains(&"effect_invalid"));
    assert!(tool("labelOrder").effect.is_none());
    assert_eq!(tool("labelOrder").risk, Write);

    // A preview has to name a parameter the operation takes.
    assert!(codes("payOrder").contains(&"effect_preview_missing"));
    assert!(tool("payOrder").effect.as_ref().unwrap().preview.is_none());

    // The declaration is part of what gets pinned.
    let mut weaker = spec.clone();
    weaker["paths"]["/customers/{id}/notify"]["post"]["x-effect"] = json!("none");
    let c2 = toolgantry_compiler::compile(&weaker.to_string()).unwrap();
    let d = toolgantry_compiler::diff(&c, &c2);
    let changed = d.changed.iter().find(|t| t.name == "notifyCustomer").unwrap();
    assert!(changed.fields.contains(&"effect".to_string()));
    assert!(changed.security.iter().any(|s| s.contains("less caution")), "{:?}", changed.security);
}
