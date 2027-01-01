//! The management API of the model gateway, under `/api`: providers, routes, budgets and usage.

use super::store::{self, Docs};
use super::{Budget, Format, ModelRule, Price, Provider, Route, secret_context};
use crate::audit::{AuditUnavailable, Event};
use crate::auth::{self, Operator};
use crate::db::{Table, is_unique_violation};
use crate::domain::{Consumer, Role, new_id, now, valid_slug};
use crate::egress::origin;
use crate::state::App;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub struct Fail(StatusCode, String);

type Api<T = Json<Value>> = Result<T, Fail>;

impl IntoResponse for Fail {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<anyhow::Error> for Fail {
    fn from(e: anyhow::Error) -> Self {
        if is_unique_violation(&e) {
            return Self(StatusCode::CONFLICT, "That identifier is already in use.".into());
        }
        tracing::error!(error = %format!("{e:#}"), "management request failed");
        Self(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong. The gateway log has the details.".into())
    }
}

impl From<AuditUnavailable> for Fail {
    fn from(e: AuditUnavailable) -> Self {
        Self(StatusCode::SERVICE_UNAVAILABLE, e.to_string())
    }
}

fn bad(m: impl Into<String>) -> Fail {
    Fail(StatusCode::BAD_REQUEST, m.into())
}
fn missing(what: &str) -> Fail {
    Fail(StatusCode::NOT_FOUND, format!("No such {what}."))
}

/// Providers hold credentials that cost money, and routes and budgets decide who spends it, so
/// changing any of them is an administrator's.
fn admin(op: &Operator) -> Result<(), Fail> {
    if op.has(Role::Admin) { Ok(()) } else { Err(Fail(StatusCode::FORBIDDEN, "This needs the admin role.".into())) }
}

async fn log(app: &App, op: &Operator, action: &str, target: &str, detail: Value) -> Result<(), Fail> {
    let e = Event { kind: "admin", actor: op.label.clone(), action: action.into(), target: target.into(), outcome: "ok".into(), detail };
    Ok(app.audit.record(e).await?)
}

pub fn router() -> Router<App> {
    Router::new()
        .route("/model-providers", get(list_providers).post(create_provider))
        .route("/model-providers/{id}", get(get_provider).put(put_provider).delete(delete_provider))
        .route("/model-providers/{id}/credential", put(set_credential))
        .route("/model-routes", get(list_routes).post(create_route))
        .route("/model-routes/{id}", get(get_route).put(put_route).delete(delete_route))
        .route("/model-budgets", get(list_budgets))
        .route("/agents/{id}/budget", get(get_budget).put(put_budget))
        .route("/consumers/{id}/budget", get(get_budget).put(put_budget))
}

// ---------- Providers ----------

/// A provider as the API shows it: everything but the credential, of which it says only that one
/// is stored, for which host, by whom and when.
fn provider_view(app: &App, p: &Provider, routes: &[Route]) -> Value {
    let mut v = json!(p);
    for k in ["sealed", "credential_origin", "credential_by", "credential_at"] {
        v.as_object_mut().expect("a provider is an object").shift_remove(k);
    }
    let bound = origin(&p.base_url);
    v["credential"] = json!({
        "stored": p.sealed.is_some(), "host": p.credential_origin, "by": p.credential_by, "at": p.credential_at,
        // Stored for another host than the one the provider has now: nothing is sent until it is stored again.
        "usable": p.sealed.is_none() || p.credential_origin == bound,
    });
    v["routes"] = routes.iter().filter(|r| r.providers.contains(&p.id)).map(|r| r.slug.clone()).collect();
    let live = app.models.snap();
    let breaker = live.routes.values().flat_map(|r| r.providers.iter()).find(|l| l.provider.id == p.id).map(|l| l.breaker.state());
    v["breaker"] = breaker.unwrap_or("closed").into();
    v
}

async fn find_provider(app: &App, id: &str) -> Result<Provider, Fail> {
    store::providers(&app.db).await?.into_iter().find(|p| p.id == id || p.slug == id).ok_or_else(|| missing("model provider"))
}

async fn list_providers(State(app): State<App>, _op: Operator) -> Api {
    let routes = store::routes(&app.db).await?;
    let out: Vec<Value> = store::providers(&app.db).await?.iter().map(|p| provider_view(&app, p, &routes)).collect();
    Ok(Json(json!(out)))
}

async fn get_provider(State(app): State<App>, _op: Operator, Path(id): Path<String>) -> Api {
    let p = find_provider(&app, &id).await?;
    Ok(Json(provider_view(&app, &p, &store::routes(&app.db).await?)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderInput {
    slug: String,
    name: String,
    format: Format,
    base_url: String,
    #[serde(default)]
    models: Vec<String>,
    #[serde(default)]
    prices: BTreeMap<String, Price>,
    #[serde(default = "yes")]
    usage_in_stream: bool,
    /// Only when creating. Afterwards the credential has a request of its own.
    #[serde(default)]
    secret: Option<String>,
}

fn yes() -> bool {
    true
}

fn model_name(m: &str) -> bool {
    (1..=200).contains(&m.chars().count()) && m.trim() == m && !m.chars().any(char::is_control)
}

impl ProviderInput {
    /// Checks everything and gives the provider as it will be stored, without identifier and credential.
    fn checked(self, app: &App) -> Result<(Provider, Option<String>), Fail> {
        if !valid_slug(&self.slug) || self.name.trim().is_empty() {
            return Err(bad("A provider needs a name, and an identifier of lowercase letters, digits and hyphens, up to 40 characters."));
        }
        let url = app.egress.check(self.base_url.trim()).map_err(|e| bad(format!("Base URL: {e}.")))?;
        if url.query().is_some() || url.fragment().is_some() {
            return Err(bad("The base URL must not contain a query or a fragment."));
        }
        let mut models: Vec<String> = vec![];
        for m in self.models {
            if !model_name(&m) {
                return Err(bad("A model name has 1 to 200 characters, and no space at its start or end."));
            }
            if !models.contains(&m) {
                models.push(m);
            }
        }
        if models.len() > 500 {
            return Err(bad("A provider can have at most 500 models."));
        }
        for (m, p) in &self.prices {
            if !models.contains(m) {
                return Err(bad(format!("There is a price for {m}, which is not among this provider's models.")));
            }
            let sane = |x: f64| x.is_finite() && (0.0..=1_000_000.0).contains(&x);
            if !sane(p.input) || !sane(p.output) || !p.cached_input.is_none_or(sane) {
                return Err(bad(format!("The price of {m} must be amounts in dollars for a million tokens, from 0 up.")));
            }
        }
        let p = Provider {
            id: String::new(),
            slug: self.slug,
            name: self.name.trim().to_string(),
            format: self.format,
            base_url: url.as_str().trim_end_matches('/').to_string(),
            models,
            prices: self.prices,
            usage_in_stream: self.usage_in_stream,
            sealed: None,
            credential_origin: None,
            credential_by: None,
            credential_at: None,
            created_at: String::new(),
        };
        Ok((p, self.secret.filter(|s| !s.is_empty())))
    }
}

/// Seals a credential for the host the provider has now. It is of no use for any other.
fn seal(app: &App, op: &Operator, p: &mut Provider, secret: &str) -> Result<(), Fail> {
    if secret.len() > 8192 || HeaderValue::from_str(secret).is_err() {
        return Err(bad("The credential must be one line of at most 8192 characters."));
    }
    let bound = origin(&p.base_url).ok_or_else(|| bad("The base URL has no host to bind the credential to."))?;
    p.sealed = Some(app.keys.seal(&secret_context(&p.id, &bound), secret.as_bytes()));
    (p.credential_origin, p.credential_by, p.credential_at) = (Some(bound), Some(op.label.clone()), Some(now()));
    Ok(())
}

/// What the audit log keeps of a provider: everything but the credential.
fn provider_record(p: &Provider) -> Value {
    json!({ "id": p.id, "format": p.format, "base_url": p.base_url, "models": p.models, "prices": p.prices,
            "credential_stored": p.sealed.is_some(), "credential_host": p.credential_origin })
}

async fn create_provider(State(app): State<App>, op: Operator, Json(b): Json<ProviderInput>) -> Api<Response> {
    admin(&op)?;
    let (mut p, secret) = b.checked(&app)?;
    (p.id, p.created_at) = (new_id("mpr"), now());
    if let Some(s) = secret {
        seal(&app, &op, &mut p, &s)?;
    }
    store::insert(&app.db, Docs::Providers, &p.id, &p.slug, &p.created_at, &p).await?;
    app.commit().await?;
    log(&app, &op, "model_provider.create", &p.slug, provider_record(&p)).await?;
    Ok((StatusCode::CREATED, Json(provider_view(&app, &p, &[]))).into_response())
}

async fn put_provider(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<ProviderInput>) -> Api {
    admin(&op)?;
    let old = find_provider(&app, &id).await?;
    let (new, secret) = b.checked(&app)?;
    if secret.is_some() {
        return Err(bad("Store a credential with PUT /api/model-providers/<id>/credential."));
    }
    let changed = store::modify(&app.db, Docs::Providers, &old.id, |p: &mut Provider| {
        // The credential stays as it is. If the host changed, it is for the old one, and is not used.
        *p = Provider {
            id: p.id.clone(),
            created_at: p.created_at.clone(),
            sealed: p.sealed.take(),
            credential_origin: p.credential_origin.take(),
            credential_by: p.credential_by.take(),
            credential_at: p.credential_at.take(),
            ..new.clone()
        };
        Ok::<_, Fail>(())
    })
    .await?;
    let p = changed.ok_or_else(|| missing("model provider"))??;
    app.commit().await?;
    log(&app, &op, "model_provider.update", &p.slug, provider_record(&p)).await?;
    Ok(Json(provider_view(&app, &p, &store::routes(&app.db).await?)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetCredential {
    /// Empty removes the credential.
    secret: String,
}

async fn set_credential(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<SetCredential>) -> Api {
    admin(&op)?;
    let old = find_provider(&app, &id).await?;
    let changed = store::modify(&app.db, Docs::Providers, &old.id, |p: &mut Provider| {
        if b.secret.is_empty() {
            p.sealed = None;
            (p.credential_origin, p.credential_by, p.credential_at) = (None, Some(op.label.clone()), Some(now()));
            Ok(())
        } else {
            seal(&app, &op, p, &b.secret)
        }
    })
    .await?;
    let p = changed.ok_or_else(|| missing("model provider"))??;
    app.commit().await?;
    log(&app, &op, "model_provider.credential", &p.slug, json!({ "stored": p.sealed.is_some(), "host": p.credential_origin })).await?;
    Ok(Json(provider_view(&app, &p, &store::routes(&app.db).await?)))
}

async fn delete_provider(State(app): State<App>, op: Operator, Path(id): Path<String>) -> Api<StatusCode> {
    admin(&op)?;
    let p = find_provider(&app, &id).await?;
    if let Some(r) = store::routes(&app.db).await?.iter().find(|r| r.providers.contains(&p.id)) {
        return Err(Fail(StatusCode::CONFLICT, format!("The route \"{}\" uses this provider. Take it out of the route first.", r.slug)));
    }
    store::delete(&app.db, Docs::Providers, &p.id).await?;
    app.commit().await?;
    log(&app, &op, "model_provider.delete", &p.slug, json!({ "id": p.id })).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- Routes ----------

fn route_view(app: &App, r: &Route, providers: &[Provider]) -> Value {
    let mut v = json!(r);
    let base = app.config.public_url();
    let of: Vec<&Provider> = r.providers.iter().filter_map(|id| providers.iter().find(|p| p.id == *id)).collect();
    v["provider_list"] =
        of.iter().map(|p| json!({ "id": p.id, "slug": p.slug, "name": p.name, "format": p.format, "models": p.models })).collect();
    // What a client gives its SDK as the base URL, for each kind of provider the route has.
    let has = |f: Format| of.iter().any(|p| p.format == f);
    v["endpoints"] = json!({
        "openai": has(Format::Openai).then(|| format!("{base}/models/{}/v1", r.slug)),
        "anthropic": has(Format::Anthropic).then(|| format!("{base}/models/{}", r.slug)),
    });
    // Rules that match nobody or nothing, each with the reason, so that a mistake does not look like a closed door.
    let names: Vec<&String> = of.iter().flat_map(|p| p.models.iter()).collect();
    let mut attention: Vec<Value> = vec![];
    for rule in &r.access {
        if let Some(why) = auth::unmatched(&app.config, &rule.subject) {
            attention.push(json!({ "subject": rule.subject, "why": why }));
        }
        for pattern in rule.models.iter().filter(|p| !names.iter().any(|m| super::pattern_matches(p, m))) {
            let why = format!("The pattern \"{pattern}\" matches none of this route's models.");
            attention.push(json!({ "subject": rule.subject, "why": why }));
        }
    }
    v["attention"] = attention.into();
    v
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteInput {
    slug: String,
    name: String,
    #[serde(default = "yes")]
    enabled: bool,
    /// Provider ids or identifiers.
    #[serde(default)]
    providers: Vec<String>,
    #[serde(default)]
    access: Vec<ModelRule>,
    #[serde(default)]
    default_max_output: Option<u64>,
}

impl RouteInput {
    fn checked(self, providers: &[Provider]) -> Result<Route, Fail> {
        if !valid_slug(&self.slug) || self.name.trim().is_empty() {
            return Err(bad("A route needs a name, and an identifier of lowercase letters, digits and hyphens, up to 40 characters."));
        }
        let mut ids: Vec<String> = vec![];
        for given in &self.providers {
            let p = providers
                .iter()
                .find(|p| p.id == *given || p.slug == *given)
                .ok_or_else(|| bad(format!("There is no provider \"{given}\".")))?;
            if !ids.contains(&p.id) {
                ids.push(p.id.clone());
            }
        }
        for rule in &self.access {
            let s = rule.subject.as_str();
            if s == "public" {
                return Err(bad("A model route cannot be public: every request to a model is somebody's, and is paid for."));
            }
            let named =
                ["agent:", "consumer:", "user:", "group:"].iter().any(|k| s.strip_prefix(k).is_some_and(|rest| !rest.trim().is_empty()));
            if !named && s != "authenticated" {
                return Err(bad("A rule is for agent:<id>, user:<subject>, group:<name> or authenticated."));
            }
            if rule.models.iter().any(|m| m.is_empty() || m.chars().count() > 200) {
                return Err(bad("A model pattern has 1 to 200 characters. Leave the list empty for all models."));
            }
        }
        if self.access.len() > 200 {
            return Err(bad("A route can have at most 200 rules."));
        }
        let default_max_output = self.default_max_output.unwrap_or(4096);
        if !(1..=10_000_000).contains(&default_max_output) {
            return Err(bad("The output reserved for a request without a limit must be between 1 and 10,000,000 tokens."));
        }
        Ok(Route {
            id: String::new(),
            slug: self.slug,
            name: self.name.trim().to_string(),
            enabled: self.enabled,
            providers: ids,
            access: self.access,
            default_max_output,
            created_at: String::new(),
        })
    }
}

async fn find_route(app: &App, id: &str) -> Result<Route, Fail> {
    store::routes(&app.db).await?.into_iter().find(|r| r.id == id || r.slug == id).ok_or_else(|| missing("model route"))
}

async fn list_routes(State(app): State<App>, _op: Operator) -> Api {
    let providers = store::providers(&app.db).await?;
    let out: Vec<Value> = store::routes(&app.db).await?.iter().map(|r| route_view(&app, r, &providers)).collect();
    Ok(Json(json!(out)))
}

async fn get_route(State(app): State<App>, _op: Operator, Path(id): Path<String>) -> Api {
    let r = find_route(&app, &id).await?;
    Ok(Json(route_view(&app, &r, &store::providers(&app.db).await?)))
}

async fn create_route(State(app): State<App>, op: Operator, Json(b): Json<RouteInput>) -> Api<Response> {
    admin(&op)?;
    let providers = store::providers(&app.db).await?;
    let mut r = b.checked(&providers)?;
    (r.id, r.created_at) = (new_id("mrt"), now());
    store::insert(&app.db, Docs::Routes, &r.id, &r.slug, &r.created_at, &r).await?;
    app.commit().await?;
    log(&app, &op, "model_route.create", &r.slug, json!(r)).await?;
    Ok((StatusCode::CREATED, Json(route_view(&app, &r, &providers))).into_response())
}

async fn put_route(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<RouteInput>) -> Api {
    admin(&op)?;
    let old = find_route(&app, &id).await?;
    let providers = store::providers(&app.db).await?;
    let new = b.checked(&providers)?;
    let changed = store::modify(&app.db, Docs::Routes, &old.id, |r: &mut Route| {
        *r = Route { id: r.id.clone(), created_at: r.created_at.clone(), ..new.clone() };
        Ok::<_, Fail>(())
    })
    .await?;
    let r = changed.ok_or_else(|| missing("model route"))??;
    app.commit().await?;
    log(&app, &op, "model_route.update", &r.slug, json!(r)).await?;
    Ok(Json(route_view(&app, &r, &providers)))
}

async fn delete_route(State(app): State<App>, op: Operator, Path(id): Path<String>) -> Api<StatusCode> {
    admin(&op)?;
    let r = find_route(&app, &id).await?;
    store::delete(&app.db, Docs::Routes, &r.id).await?;
    app.commit().await?;
    log(&app, &op, "model_route.delete", &r.slug, json!({ "id": r.id })).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- Budgets and usage ----------

fn dollars(micro: impl Into<i128>) -> f64 {
    micro.into() as f64 / 1_000_000.0
}

fn budget_view(b: &Budget) -> Value {
    json!({ "daily_tokens": b.daily_tokens, "daily_cost": (b.daily_cost_micro > 0).then(|| dollars(b.daily_cost_micro)) })
}

fn used_view(u: &super::Used) -> Value {
    let mut v = json!(u);
    v["cost"] = dollars(u.cost_micro).into();
    v
}

async fn find_agent(app: &App, id: &str) -> Result<Consumer, Fail> {
    let all: Vec<Consumer> = app.db.list(Table::Consumers).await?;
    all.into_iter().find(|c| c.id == id || c.slug == id).ok_or_else(|| missing("agent"))
}

/// Every agent with its budget and what it used today, and everyone else who used a model today.
async fn list_budgets(State(app): State<App>, _op: Operator) -> Api {
    let now = chrono::Utc::now().timestamp();
    let mut used = store::used_by_all(&app.db, now / 86_400, now).await?;
    let budgets = store::budgets(&app.db).await?;
    let agents: Vec<Consumer> = app.db.list(Table::Consumers).await?;
    let agents: Vec<Value> = agents
        .iter()
        .map(|c| {
            let subject = format!("agent:{}", c.id);
            json!({ "id": c.id, "slug": c.slug, "name": c.name, "owner": c.owner,
                    "budget": budget_view(&budgets.get(&subject).copied().unwrap_or_default()),
                    "used": used_view(&used.remove(&subject).unwrap_or_default()) })
        })
        .collect();
    let mut others: Vec<(String, super::Used)> = used.into_iter().filter(|(_, u)| u.requests > 0 || u.reserved_tokens > 0).collect();
    others.sort_by(|a, b| a.0.cmp(&b.0));
    let others: Vec<Value> = others.iter().map(|(s, u)| json!({ "subject": s, "used": used_view(u) })).collect();
    Ok(Json(json!({ "resets_in_seconds": super::resets_in(now), "agents": agents, "others": others })))
}

async fn get_budget(State(app): State<App>, _op: Operator, Path(id): Path<String>) -> Api {
    let c = find_agent(&app, &id).await?;
    let subject = format!("agent:{}", c.id);
    let now = chrono::Utc::now().timestamp();
    let budget = store::budgets(&app.db).await?.get(&subject).copied().unwrap_or_default();
    let used = store::used(&app.db, &subject, now / 86_400, now).await?;
    Ok(Json(json!({ "budget": budget_view(&budget), "used": used_view(&used), "resets_in_seconds": super::resets_in(now) })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BudgetInput {
    /// Input and output tokens for each UTC day. 0 is no limit.
    #[serde(default)]
    daily_tokens: u64,
    /// Dollars for each UTC day, by the prices entered for the models. Absent or 0 is no limit.
    #[serde(default)]
    daily_cost: Option<f64>,
}

async fn put_budget(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<BudgetInput>) -> Api {
    admin(&op)?;
    let c = find_agent(&app, &id).await?;
    let cost = b.daily_cost.unwrap_or(0.0);
    if !cost.is_finite() || !(0.0..=1e9).contains(&cost) || b.daily_tokens > 1_000_000_000_000 {
        return Err(bad("A budget is a number of tokens up to a trillion and an amount in dollars from 0 up. 0 means no limit."));
    }
    let budget = Budget { daily_tokens: b.daily_tokens, daily_cost_micro: (cost * 1_000_000.0).round() as u64 };
    store::set_budget(&app.db, &format!("agent:{}", c.id), &budget).await?;
    app.commit().await?;
    log(&app, &op, "agent.budget", &c.slug, budget_view(&budget)).await?;
    get_budget(State(app), op, Path(c.id)).await
}
