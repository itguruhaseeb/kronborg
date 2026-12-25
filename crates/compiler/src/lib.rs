//! Compiles API descriptions into governed MCP tool definitions.
//!
//! The compiler is a pure function: bytes in, [`Catalog`] out. It never opens a
//! socket, never follows an external `$ref`, and never executes anything from the
//! document. That makes its output safe to hash, diff and review before an agent
//! can see it.
//!
//! ```
//! let spec = r#"{"openapi":"3.1.0","info":{"title":"Pets","version":"1"},
//!   "paths":{"/pets/{id}":{"get":{"operationId":"getPet","summary":"Fetch one pet",
//!   "parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer"}}]}}}}"#;
//! let catalog = toolgantry_compiler::compile(spec).unwrap();
//! assert_eq!(catalog.tools[0].name, "getPet");
//! ```

pub mod analyze;
pub mod diff;
pub mod har;
pub mod mcp;
pub mod model;
pub mod openapi;
pub mod schema;
mod swagger2;

pub use diff::{CatalogDiff, ToolChange, diff};
pub use model::*;

use serde_json::Value;

#[derive(Debug, thiserror::Error)]
pub enum CompileError {
    #[error("the document is neither valid JSON nor valid YAML: {0}")]
    Parse(String),
    #[error("unsupported document: {0}")]
    Unsupported(String),
    #[error("the document describes no operations that can become tools")]
    Empty,
    #[error("the document has {found} operations; the limit is {limit}")]
    TooLarge { found: usize, limit: usize },
}

/// Upper bound on operations in a single document.
pub const MAX_OPERATIONS: usize = 5_000;

/// Compiles an OpenAPI 3.x document, a Swagger 2.0 document, or a HAR recording.
/// The format is detected from the content.
pub fn compile(source: &str) -> Result<Catalog, CompileError> {
    let doc = parse(source)?;
    if doc.pointer("/log/entries").is_some() {
        return openapi::compile(&har::to_openapi(&doc)?);
    }
    if let Some(v) = doc.get("swagger")
        && (v.as_str().is_some_and(|s| s.starts_with('2')) || v.as_f64() == Some(2.0))
    {
        return openapi::compile(&swagger2::upgrade(&doc));
    }
    match doc.get("openapi").and_then(Value::as_str) {
        Some(v) if v.starts_with("3.") => openapi::compile(&doc),
        Some(v) => Err(CompileError::Unsupported(format!("OpenAPI version {v}"))),
        None => Err(CompileError::Unsupported("expected an OpenAPI 3.x document, a Swagger 2.0 document, or a HAR recording".into())),
    }
}

/// Parses JSON or YAML into a JSON value. YAML integer keys (`200:`) become strings.
pub fn parse(source: &str) -> Result<Value, CompileError> {
    let trimmed = source.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with('{')
        && let Ok(v) = serde_json::from_str(trimmed)
    {
        return Ok(v);
    }
    let y: serde_yaml_ng::Value = serde_yaml_ng::from_str(trimmed).map_err(|e| CompileError::Parse(e.to_string()))?;
    yaml_to_json(y).ok_or_else(|| CompileError::Parse("a mapping has a non-scalar key".into()))
}

fn yaml_to_json(v: serde_yaml_ng::Value) -> Option<Value> {
    use serde_yaml_ng::Value as Y;
    Some(match v {
        Y::Null => Value::Null,
        Y::Bool(b) => Value::Bool(b),
        Y::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.into()
            } else if let Some(u) = n.as_u64() {
                u.into()
            } else {
                serde_json::Number::from_f64(n.as_f64()?).map_or(Value::Null, Value::Number)
            }
        }
        Y::String(s) => Value::String(s),
        Y::Sequence(s) => Value::Array(s.into_iter().map(yaml_to_json).collect::<Option<_>>()?),
        Y::Mapping(m) => {
            let mut out = serde_json::Map::new();
            for (k, v) in m {
                let key = match k {
                    Y::String(s) => s,
                    Y::Number(n) => n.to_string(),
                    Y::Bool(b) => b.to_string(),
                    Y::Null => "null".into(),
                    _ => return None,
                };
                out.insert(key, yaml_to_json(v)?);
            }
            Value::Object(out)
        }
        Y::Tagged(t) => yaml_to_json(t.value)?,
    })
}
