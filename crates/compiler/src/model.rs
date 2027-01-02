use crate::effect::{Class, Effect, Hints};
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

/// A reviewer's word on whether a tool's effect can be undone. It is the reviewer's, not the
/// vendor's, and says so wherever it is shown.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Declared {
    pub class: Class,
    /// The reviewer, as the gateway names them.
    pub by: String,
    /// What the reviewer's sign-in called them, where it said. For display beside `by`, and nothing else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The definition of the tool named as the undo, as the reviewer saw it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undo_hash: Option<String>,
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
    /// What the definition declares the operation does (`x-effect`). A claim: see [`Tool::effect_in_force`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<Effect>,
    /// What a reviewer at the gateway declared about a tool whose definition says nothing: a tool of
    /// an upstream MCP server, for which the protocol has no field. Never read from a definition.
    /// The gateway sets it on the tool as agents see it, from the approved revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared: Option<Declared>,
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
            "risk": self.risk, "idempotent": self.idempotent, "binding": self.binding, "effect": self.effect,
        });
        // Only where there is one, so that every other tool keeps the hash it had.
        let mut pinned = pinned;
        if let Some(d) = &self.declared {
            pinned["declared"] = json!(d);
        }
        self.hash = hex(&Sha256::digest(canonical(&pinned).as_bytes()));
    }

    /// The declared effect, once the tool's risk agrees with it.
    ///
    /// A declaration that asks for more caution than the method implies takes hold at once.
    /// One that asks for less stays a claim until a reviewer sets the risk it implies.
    pub fn effect_in_force(&self) -> Option<&Effect> {
        // A reviewer's declaration is in force by being approved. The risk can stand above it:
        // a tool rated destructive keeps that rating whatever is declared.
        self.effect.as_ref().filter(|e| self.declared.is_some() || e.risk() == self.risk)
    }

    pub fn hints(&self) -> Hints {
        let by_risk = Hints {
            read_only: self.risk == Risk::Read,
            destructive: self.risk == Risk::Destructive,
            idempotent: self.idempotent,
            open_world: true,
        };
        match (self.effect_in_force(), &self.declared) {
            (Some(e), None) => e.hints(),
            // A reviewer's declaration says less than a definition does, and the risk can stand
            // above it. The hints say nothing more lenient than the risk.
            (Some(e), Some(_)) => {
                let h = e.hints();
                Hints { read_only: h.read_only && by_risk.read_only, destructive: h.destructive || by_risk.destructive, ..by_risk }
            }
            (None, _) => by_risk,
        }
    }

    pub fn annotations(&self) -> Value {
        let h = self.hints();
        json!({
            "title": self.title,
            "readOnlyHint": h.read_only,
            "destructiveHint": h.destructive,
            "idempotentHint": h.idempotent,
            "openWorldHint": h.open_world,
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

pub use crate::jcs::canonical;

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
