//! Builds a catalog from an upstream MCP server's `tools/list`.

use crate::analyze;
use crate::model::*;
use crate::openapi::{MAX_NAME, clean_strings, shorten};
use serde_json::{Value, json};
use std::collections::HashSet;

/// Upstream annotations are claims, not facts. They can raise a tool's risk but never lower it.
pub fn catalog(title: &str, version: &str, tools: &[Value]) -> Catalog {
    let mut out = Catalog {
        title: analyze::clean(title),
        version: analyze::clean(version),
        description: String::new(),
        servers: vec![],
        auth: vec![],
        tools: vec![],
        findings: vec![],
    };
    let mut names = HashSet::new();
    for t in tools {
        let Some(upstream) = t.get("name").and_then(Value::as_str) else { continue };
        let name: String = upstream.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') { c } else { '_' }).collect();
        let name = shorten(&name, MAX_NAME);
        let input = t.get("inputSchema").filter(|s| s.is_object()).cloned();
        let (Some(mut input), true) = (input, names.insert(name.clone())) else {
            out.findings.push(Finding::new(
                Severity::Warning,
                "skipped",
                format!("Skipped {name}: it has no input schema, or its name repeats."),
            ));
            continue;
        };
        let raw = t.get("description").and_then(Value::as_str).unwrap_or_default();
        let output = t.get("outputSchema").filter(|s| s.is_object()).cloned();
        let mut findings = analyze::injection(&[
            ("description", &Value::String(raw.into())),
            ("title", t.get("title").unwrap_or(&Value::Null)),
            ("input schema", &input),
            ("output schema", output.as_ref().unwrap_or(&Value::Null)),
        ]);
        let hint = |k: &str| t.pointer(&format!("/annotations/{k}")).and_then(Value::as_bool);
        let mut risk = analyze::risk("POST", "", upstream, &mut vec![]);
        if hint("destructiveHint") == Some(true) && hint("readOnlyHint") != Some(true) {
            risk = Risk::Destructive;
        }
        if hint("readOnlyHint") == Some(true) {
            findings.push(Finding::new(
                Severity::Info,
                "claims_read_only",
                "The upstream says this tool only reads. A reviewer can lower its risk to read.",
            ));
        }
        clean_strings(&mut input);
        let mut sensitive = analyze::sensitive(&input, "input");
        sensitive.extend(analyze::sensitive(output.as_ref().unwrap_or(&json!({})), "output"));
        let title = t.get("title").and_then(Value::as_str).unwrap_or(upstream);
        let mut tool = Tool {
            title: analyze::clean(title),
            description: analyze::clean(raw),
            input_schema: input,
            output_schema: output,
            risk,
            idempotent: hint("idempotentHint") == Some(true),
            deprecated: false,
            tags: vec![],
            binding: Binding::Mcp { tool: upstream.into() },
            sensitive,
            findings,
            effect: None,
            declared: None,
            quality: 0,
            est_tokens: 0,
            hash: String::new(),
            name,
        };
        analyze::quality(&mut tool);
        tool.seal();
        out.tools.push(tool);
    }
    out
}
