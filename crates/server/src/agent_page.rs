//! What one agent may use, for its page in the console: the tools on each MCP server and the
//! models on each route, worked out by the same rules that serve its requests.
//!
//! Read-only, and open to every operator, as the lists of agents, servers and routes are. The
//! agent's recent runs are added for the operators who may read runs.
use crate::auth::Operator;
use crate::db::Table;
use crate::domain::{Consumer, Role, Server};
use crate::models::Format;
use crate::runs::Fail;
use crate::state::{App, Caller};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};

/// The runs shown on an agent's page. The page links to the rest.
const RUNS: usize = 5;

pub fn router() -> Router<App> {
    Router::new().route("/agents/{id}/uses", get(uses))
}

/// The caller that a request with one of this agent's keys is.
fn caller_of(c: &Consumer) -> Caller {
    Caller {
        label: format!("consumer:{}", c.slug),
        subjects: vec![format!("agent:{}", c.id), format!("consumer:{}", c.id), "authenticated".into(), "public".into()],
        daily_quota: c.daily_quota,
        key: None,
        person: None,
        agent: Some(c.id.clone()),
    }
}

async fn uses(State(app): State<App>, op: Operator, Path(id): Path<String>) -> Result<Json<Value>, Fail> {
    let snap = app.snap();
    let Some(agent) = snap.consumers.values().find(|c| c.id == id || c.slug == id) else {
        return Err(Fail::new(StatusCode::NOT_FOUND, "No such agent."));
    };
    let caller = caller_of(agent);

    let mut servers: Vec<Value> = vec![];
    for s in snap.servers.values().filter(|s| s.admits(&caller)) {
        let tools: Vec<Value> = s
            .visible(&caller)
            .map(|t| {
                let grant = s.grant(&caller, &t.name, t.tool.risk);
                // Whether the gateway asks for confirmation before this tool runs for this agent.
                let asks = s.server.confirm_at.is_some_and(|c| t.tool.risk >= c) && !grant.is_some_and(|g| g.skip_confirmation);
                json!({ "name": t.name, "title": t.tool.title, "risk": t.tool.risk.as_str(), "effect": t.tool.effect_in_force().map(|e| e.class().as_str()).or(t.tool.declared.as_ref().map(|d| d.class.as_str())),
                        "effect_declared_by": t.tool.declared.as_ref().map(|d| crate::approvals::reviewer(&d.by, d.name.as_deref())),
                        "service": t.service.service.slug, "asks_first": asks })
            })
            .collect();
        // The rules that let it in, so that a reader sees whether it is named itself or comes in with everybody.
        let through: Vec<&str> =
            s.server.access.iter().map(|r| r.subject.as_str()).filter(|r| caller.subjects.iter().any(|c| c == r)).collect();
        let through: Vec<&str> =
            through.into_iter().map(|r| if r.starts_with("agent:") || r.starts_with("consumer:") { "by name" } else { r }).collect();
        servers.push(json!({ "slug": s.server.slug, "name": s.server.name, "enabled": s.server.enabled, "of": s.tools.len(), "through": through, "asks": s.server.confirm_by, "tools": tools }));
    }
    servers.sort_by(|a, b| a["slug"].as_str().cmp(&b["slug"].as_str()));

    let models = app.models.snap();
    let mut routes: Vec<Value> = vec![];
    for r in models.routes.values().filter(|r| r.admits(&caller)) {
        let mut list: Vec<Value> = vec![];
        for format in [Format::Openai, Format::Anthropic] {
            for (model, p) in r.visible(&caller, format) {
                let usable = p.secret.is_some() && !p.unusable;
                list.push(json!({ "model": model, "provider": p.provider.slug, "format": format.as_str(), "priced": p.provider.prices.contains_key(model), "usable": usable }));
            }
        }
        routes.push(json!({ "slug": r.route.slug, "name": r.route.name, "enabled": r.route.enabled, "models": list }));
    }
    routes.sort_by(|a, b| a["slug"].as_str().cmp(&b["slug"].as_str()));

    // A server or route that is turned off serves nobody, so the lists above leave it out. Those with
    // a rule for this agent are named here, so that a reader sees why the agent has lost them.
    let admitted = |subject: &str| caller.subjects.iter().any(|c| c == subject);
    let off_servers: Vec<Server> = app.db.list(Table::Servers).await.map_err(Fail::from)?;
    let mut off: Vec<Value> = off_servers
        .iter()
        .filter(|s| !s.enabled && s.access.iter().any(|r| admitted(&r.subject)))
        .map(|s| json!({ "kind": "server", "slug": s.slug, "name": s.name }))
        .collect();
    let off_routes = crate::models::store::routes(&app.db).await.map_err(Fail::from)?;
    off.extend(
        off_routes
            .iter()
            .filter(|r| !r.enabled && r.access.iter().any(|a| admitted(&a.subject)))
            .map(|r| json!({ "kind": "route", "slug": r.slug, "name": r.name })),
    );
    off.sort_by(|a, b| (a["kind"].as_str(), a["slug"].as_str()).cmp(&(b["kind"].as_str(), b["slug"].as_str())));

    // Runs are for auditors and approvers. Everybody else gets the page without them.
    let runs =
        if op.has(Role::Auditor) || op.has(Role::Approver) { Some(crate::runs::recent_of(&app, &caller.label, RUNS).await?) } else { None };
    Ok(Json(json!({ "caller": caller.label, "servers": servers, "routes": routes, "turned_off": off, "runs": runs })))
}
