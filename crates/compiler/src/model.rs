use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// What a tool can do to the system behind it. Ordered: `Read < Write < Destructive`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    Read,
    Write,
    Destructive,
}

impl Risk {
    pub fn as_str(self) -> &'static str {
        match self {
            Risk::Read => "read",
            Risk::Write => "write",
            Risk::Destructive => "destructive",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    High,
}

/// Something a reviewer should know before approving.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub severity: Severity,
    pub code: String,
    pub message: String,
}

impl Finding {
    pub fn new(severity: Severity, code: &str, message: impl Into<String>) -> Self {
        Self { severity, code: code.into(), message: message.into() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DataClass {
    Credential,
    Financial,
    Personal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensitiveField {
    pub path: String,
    pub class: DataClass,
    /// `input` or `output`.
    pub direction: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Location {
    Path,
    Query,
    Header,
}

/// How one tool argument is placed in the HTTP request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParamBinding {
    /// Name the model uses.
    pub arg: String,
    /// Name on the wire.
    pub wire: String,
    pub location: Location,
    pub style: String,
    pub explode: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Binding {
    Http {
        method: String,
        path: String,
        params: Vec<ParamBinding>,
        /// Content type of the `body` argument, if the operation takes one.
        body: Option<String>,
    },
    Mcp {
        /// Tool name on the upstream MCP server.
        tool: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tool {
    pub name: String,
    pub title: String,
    pub description: String,
    pub input_schema: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<Value>,
    pub risk: Risk,
    pub idempotent: bool,
    pub deprecated: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    pub binding: Binding,
    #[serde(default)]
    pub sensitive: Vec<SensitiveField>,
    #[serde(default)]
    pub findings: Vec<Finding>,
    /// 0 to 100. How usable the definition is for a model.
    pub quality: u8,
    /// Rough context cost: bytes of the model-visible definition divided by four.
    pub est_tokens: u32,
    /// SHA-256 over the canonical definition, including the binding.
    pub hash: String,
}

impl Tool {
    /// Recomputes `est_tokens` and `hash`. Call after any edit.
    pub fn seal(&mut self) {
        let visible = json!({
            "name": self.name, "description": self.description, "inputSchema": self.input_schema,
        });
        self.est_tokens = (visible.to_string().len() / 4) as u32;
        let pinned = json!({
            "name": self.name, "title": self.title, "description": self.description,
            "input": self.input_schema, "output": self.output_schema,
            "risk": self.risk, "idempotent": self.idempotent, "binding": self.binding,
        });
        self.hash = hex(&Sha256::digest(canonical(&pinned).as_bytes()));
    }

    pub fn annotations(&self) -> Value {
        json!({
            "title": self.title,
            "readOnlyHint": self.risk == Risk::Read,
            "destructiveHint": self.risk == Risk::Destructive,
            "idempotentHint": self.idempotent,
            "openWorldHint": true,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthHint {
    pub name: String,
    /// `bearer`, `basic`, `api_key_header`, `api_key_query` or `oauth2`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub param: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Catalog {
    pub title: String,
    pub version: String,
    pub description: String,
    #[serde(default)]
    pub servers: Vec<String>,
    #[serde(default)]
    pub auth: Vec<AuthHint>,
    pub tools: Vec<Tool>,
    /// Findings about the document as a whole, including skipped operations.
    #[serde(default)]
    pub findings: Vec<Finding>,
}

impl Catalog {
    /// Hash over the sorted tool hashes. Equal hashes mean equal behavior.
    pub fn hash(&self) -> String {
        let mut hashes: Vec<&str> = self.tools.iter().map(|t| t.hash.as_str()).collect();
        hashes.sort_unstable();
        hex(&Sha256::digest(hashes.join("\n").as_bytes()))
    }
}

/// JSON with object keys sorted, so equal values serialize to equal bytes.
pub fn canonical(v: &Value) -> String {
    fn write(v: &Value, out: &mut String) {
        match v {
            Value::Object(m) => {
                let mut keys: Vec<&String> = m.keys().collect();
                keys.sort_unstable();
                out.push('{');
                for (i, k) in keys.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&Value::String(k.clone()).to_string());
                    out.push(':');
                    write(&m[k], out);
                }
                out.push('}');
            }
            Value::Array(a) => {
                out.push('[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write(x, out);
                }
                out.push(']');
            }
            other => out.push_str(&other.to_string()),
        }
    }
    let mut out = String::new();
    write(v, &mut out);
    out
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
