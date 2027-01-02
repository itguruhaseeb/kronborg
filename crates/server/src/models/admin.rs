//! The management API of the model gateway, under `/api`: providers, routes, budgets and usage.

use super::store::{self, Docs};
use super::{Budget, Format, ModelRule, Price, Provider, ProviderWaits, Route, RouteWaits, secret_context};
use crate::audit::{AuditUnavailable, Event};
use crate::auth::{self, Operator};
use crate::db::{Table, is_unique_violation};
use crate::domain::{Consumer, Role, new_id, now, valid_slug};
use crate::egress::origin;
use crate::state::App;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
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
        .route("/model-providers/{id}/approve-credential-change", post(approve_change))
        .route("/model-providers/{id}/reject-credential-change", post(reject_change))
        .route("/model-routes", get(list_routes).post(create_route))
        .route("/model-routes/{id}", get(get_route).put(put_route).delete(delete_route))
        .route("/model-routes/{id}/approve-providers", post(approve_providers))
        .route("/model-routes/{id}/reject-providers", post(reject_providers))
        .route("/model-budgets", get(list_budgets))
        .route("/agents/{id}/budget", get(get_budget).put(put_budget))
        .route("/consumers/{id}/budget", get(get_budget).put(put_budget))
}

// ---------- Providers ----------

/// A provider as the API shows it: everything but the credential, of which it says only that one
/// is stored, for which host, by whom and when.
fn provider_view(app: &App, p: &Provider, routes: &[Route]) -> Value {
    let mut v = json!(p);
    for k in ["sealed", "credential_origin", "credential_by", "credential_at", "credential_change"] {
        v.as_object_mut().expect("a provider is an object").shift_remove(k);
    }
    let bound = origin(&p.base_url);
    v["credential"] = json!({
        "stored": p.sealed.is_some(), "host": p.credential_origin, "by": p.credential_by, "at": p.credential_at,
        // Stored for another host than the one the provider has now: nothing is sent until it is stored again.
        "usable": p.sealed.is_none() || p.credential_origin == bound,
    });
    if let Some(c) = &p.credential_change {
        v["credential_change"] = c.shown(p);
    }
    v["routes"] = routes.iter().filter(|r| r.providers.contains(&p.id)).map(|r| r.slug.clone()).collect();
    let live = app.models.snap();
    let breaker = live.routes.values().flat_map(|r| r.providers.iter()).find(|l| l.provider.id == p.id).map(|l| l.breaker.state());
    v["breaker"] = breaker.unwrap_or("closed").into();
    v
}

async fn find_provider(app: &App, id: &str) -> Result<Provider, Fail> {
    store::providers(&app.db).await?.into_iter().find(|p| p.id == id || p.slug == id).ok_or_else(|| missing("model provider"))
}

/// Adds, for the one who asks, whether the change that waits is their own.
fn yours(mut v: Value, p: &Provider, op: &Operator) -> Value {
    if let Some(c) = &p.credential_change {
        v["credential_change"]["stored_by_you"] = json!(auth::same_person(&c.by, &op.label));
    }
    v
}

async fn list_providers(State(app): State<App>, op: Operator) -> Api {
    let routes = store::routes(&app.db).await?;
    let out: Vec<Value> = store::providers(&app.db).await?.iter().map(|p| yours(provider_view(&app, p, &routes), p, &op)).collect();
    Ok(Json(json!(out)))
}

async fn get_provider(State(app): State<App>, op: Operator, Path(id): Path<String>) -> Api {
    let p = find_provider(&app, &id).await?;
    Ok(Json(yours(provider_view(&app, &p, &store::routes(&app.db).await?), &p, &op)))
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
            credential_change: None,
            created_at: String::new(),
        };
        Ok((p, self.secret.filter(|s| !s.is_empty())))
    }
}

/// Seals a credential for the host of an address. It is of no use for any other. Gives it with that host.
fn sealed_for(app: &App, id: &str, base_url: &str, secret: &str) -> Result<(String, String), Fail> {
    if secret.len() > 8192 || HeaderValue::from_str(secret).is_err() {
        return Err(bad("The credential must be one line of at most 8192 characters."));
    }
    let bound = origin(base_url).ok_or_else(|| bad("The base URL has no host to bind the credential to."))?;
    Ok((app.keys.seal(&secret_context(id, &bound), secret.as_bytes()), bound))
}

/// Seals a credential for the host the provider has now.
fn seal(app: &App, op: &Operator, p: &mut Provider, secret: &str) -> Result<(), Fail> {
    let (sealed, bound) = sealed_for(app, &p.id, &p.base_url, secret)?;
    p.sealed = Some(sealed);
    (p.credential_origin, p.credential_by, p.credential_at) = (Some(bound), Some(op.label.clone()), Some(now()));
    Ok(())
}

/// With two-person review, where the prompts of a route that exists go is not one person's to change.
async fn held(app: &App, p: &Provider) -> Result<bool, Fail> {
    Ok(app.config.two_person_review && store::routes(&app.db).await?.iter().any(|r| r.providers.contains(&p.id)))
}

/// What a record keeps of a change that waits or waited: where prompts would go, never the credential.
fn change_record(c: &ProviderWaits, p: &Provider, note: &str) -> Value {
    json!({ "base_url": c.base_url, "format": c.format, "credential": c.shown(p)["credential"], "base_url_before": p.base_url,
            "format_before": p.format, "mark": c.mark, "stored_by": c.by, "stored_at": c.at, "note": note })
}

const LAPSED: &str = "the provider no longer has what this change was stored against";

fn ended_record(c: &ProviderWaits, before: &Provider) -> Value {
    let mut detail = change_record(c, before, "");
    detail["reason"] = LAPSED.into();
    detail
}

const NO_SUCH_CHANGE: &str = "No such change waits for this provider. It was decided, replaced or taken away. Load the provider again.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decide {
    /// The `credential_change.mark` that the decision is about.
    mark: String,
    #[serde(default)]
    note: String,
}

/// A second person puts a waiting change in effect. Over another setting than the one it was
/// stored against it is taken away instead, with a record, and nobody can approve it.
async fn approve_change(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<Decide>) -> Api {
    if !op.has(Role::Reviewer) && !op.has(Role::Admin) {
        return Err(Fail(StatusCode::FORBIDDEN, "This needs the reviewer or the admin role.".into()));
    }
    let old = find_provider(&app, &id).await?;
    let Some(c) = old.credential_change.clone().filter(|c| c.mark == b.mark) else {
        return Err(Fail(StatusCode::CONFLICT, NO_SUCH_CHANGE.into()));
    };
    if c.against == old.setting() && app.config.two_person_review && auth::same_person(&c.by, &op.label) {
        return Err(Fail(
            StatusCode::FORBIDDEN,
            "Two-person review is on, so someone other than the person who stored this change has to approve it. Every prompt of the routes that use this provider would go where it says.".into(),
        ));
    }
    // Asked again where it is written: a provider that was changed in this moment is noticed there.
    let mut lapsed = false;
    let changed = store::modify(&app.db, Docs::Providers, &old.id, |p: &mut Provider| {
        if p.credential_change.as_ref().is_none_or(|w| w.mark != c.mark) {
            return Err(Fail(StatusCode::CONFLICT, NO_SUCH_CHANGE.into()));
        }
        lapsed = c.against != p.setting();
        p.credential_change = None;
        if lapsed {
            return Ok(());
        }
        (p.base_url, p.format) = (c.base_url.clone(), c.format);
        if let Some(sealed) = &c.sealed {
            p.sealed = Some(sealed.clone());
            // Whoever stored it stays the one who set the credential.
            (p.credential_origin, p.credential_by, p.credential_at) = (origin(&c.base_url), Some(c.by.clone()), Some(now()));
        } else if c.removes {
            p.sealed = None;
            (p.credential_origin, p.credential_by, p.credential_at) = (None, Some(c.by.clone()), Some(now()));
        }
        Ok(())
    })
    .await?;
    let p = changed.ok_or_else(|| missing("model provider"))??;
    if !lapsed {
        follow(&app, &p.id, &c.against, &p.setting()).await?;
    }
    app.commit().await?;
    if lapsed {
        let mut detail = change_record(&c, &old, &b.note);
        detail["reason"] = LAPSED.into();
        log(&app, &op, "model_provider.credential.ended", &p.slug, detail).await?;
        return Err(Fail(
            StatusCode::CONFLICT,
            "This change was stored against an address or a credential that the provider no longer has, so nobody can approve it. It was taken away. Store it again if it is still wanted.".into(),
        ));
    }
    log(&app, &op, "model_provider.credential.approved", &p.slug, change_record(&c, &old, &b.note)).await?;
    Ok(Json(yours(provider_view(&app, &p, &store::routes(&app.db).await?), &p, &op)))
}

/// A waiting change is turned down, or taken back by whoever stored it. The provider keeps what it has.
async fn reject_change(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<Decide>) -> Api {
    if !op.has(Role::Reviewer) && !op.has(Role::Admin) {
        return Err(Fail(StatusCode::FORBIDDEN, "This needs the reviewer or the admin role.".into()));
    }
    let old = find_provider(&app, &id).await?;
    let mut gone = None;
    let changed = store::modify(&app.db, Docs::Providers, &old.id, |p: &mut Provider| {
        gone = p.credential_change.take_if(|c| c.mark == b.mark);
        Ok::<_, Fail>(())
    })
    .await?;
    let p = changed.ok_or_else(|| missing("model provider"))??;
    let Some(c) = gone else { return Err(Fail(StatusCode::CONFLICT, NO_SUCH_CHANGE.into())) };
    app.commit().await?;
    log(&app, &op, "model_provider.credential.rejected", &p.slug, change_record(&c, &old, &b.note)).await?;
    Ok(Json(yours(provider_view(&app, &p, &store::routes(&app.db).await?), &p, &op)))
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

async fn put_provider(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<ProviderInput>) -> Api<Response> {
    admin(&op)?;
    let old = find_provider(&app, &id).await?;
    let (new, secret) = b.checked(&app)?;
    if secret.is_some() {
        return Err(bad("Store a credential with PUT /api/model-providers/<id>/credential."));
    }
    let review = held(&app, &old).await?;
    let (mut proposed, mut ended): (Option<ProviderWaits>, Option<ProviderWaits>) = (None, None);
    let changed = store::modify(&app.db, Docs::Providers, &old.id, |p: &mut Provider| {
        let other = new.base_url != p.base_url || new.format != p.format;
        let waiting = p.credential_change.take();
        let (base_url, format) = (p.base_url.clone(), p.format);
        let against = p.setting();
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
        (proposed, ended) = (None, None);
        if review && other {
            // Where prompts go stays as it is until a second person has looked. The rest is in effect.
            (p.base_url, p.format) = (base_url, format);
            p.credential_change = Some(match waiting {
                // Asked for a second time: the change that waits, with the credential stored for it, stays.
                Some(w) if w.base_url == new.base_url && w.format == new.format && w.against == against => w,
                _ => {
                    let w = ProviderWaits {
                        base_url: new.base_url.clone(),
                        format: new.format,
                        sealed: None,
                        removes: false,
                        by: op.label.clone(),
                        at: now(),
                        mark: new_id("pcc"),
                        against,
                    };
                    proposed = Some(w.clone());
                    w
                }
            });
        } else if !other {
            // A change that waits is about the address, and that is as it was.
            p.credential_change = waiting;
        } else {
            // One person's to change here, and what waited was stored beside the address that is now replaced.
            ended = waiting;
        }
        Ok::<_, Fail>(())
    })
    .await?;
    let p = changed.ok_or_else(|| missing("model provider"))??;
    if !app.config.two_person_review {
        follow(&app, &p.id, &old.setting(), &p.setting()).await?;
    }
    app.commit().await?;
    if provider_record(&p) != provider_record(&old) {
        log(&app, &op, "model_provider.update", &p.slug, provider_record(&p)).await?;
    }
    if let Some(c) = &proposed {
        log(&app, &op, "model_provider.credential.proposed", &p.slug, change_record(c, &p, "")).await?;
    }
    if let Some(c) = &ended {
        log(&app, &op, "model_provider.credential.ended", &p.slug, ended_record(c, &old)).await?;
    }
    // What was asked about the address is not in effect: it waits.
    let waits = p.base_url != new.base_url || p.format != new.format;
    let mut v = yours(provider_view(&app, &p, &store::routes(&app.db).await?), &p, &op);
    if waits {
        v["waits"] = json!(true);
        return Ok((StatusCode::ACCEPTED, Json(v)).into_response());
    }
    Ok(Json(v).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetCredential {
    /// Empty removes the credential.
    secret: String,
}

async fn set_credential(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<SetCredential>) -> Api<Response> {
    admin(&op)?;
    let old = find_provider(&app, &id).await?;
    let review = held(&app, &old).await?;
    let (mut proposed, mut ended): (Option<ProviderWaits>, Option<ProviderWaits>) = (None, None);
    let changed = store::modify(&app.db, Docs::Providers, &old.id, |p: &mut Provider| {
        (proposed, ended) = (None, None);
        let against = p.setting();
        // A change of the address that waits: the credential is for where prompts would go, and waits with it.
        let moving =
            p.credential_change.as_ref().filter(|w| w.against == against && (w.base_url != p.base_url || w.format != p.format)).cloned();
        // A new secret for the same host is no other setting: a leaked one is replaced without waiting.
        // Nor is taking away one that is sent nowhere.
        if !review || (moving.is_none() && p.credential_usable() != b.secret.is_empty()) {
            if b.secret.is_empty() {
                p.sealed = None;
                (p.credential_origin, p.credential_by, p.credential_at) = (None, Some(op.label.clone()), Some(now()));
            } else {
                seal(&app, &op, p, &b.secret)?;
            }
            // What waited was stored beside another state of the credential.
            if p.setting() != against {
                ended = p.credential_change.take();
            }
            return Ok::<(), Fail>(());
        }
        let (base_url, format) = moving.map_or((p.base_url.clone(), p.format), |w| (w.base_url, w.format));
        let sealed = if b.secret.is_empty() { None } else { Some(sealed_for(&app, &p.id, &base_url, &b.secret)?.0) };
        let w = ProviderWaits {
            base_url,
            format,
            removes: sealed.is_none(),
            sealed,
            by: op.label.clone(),
            at: now(),
            mark: new_id("pcc"),
            against,
        };
        proposed = Some(w.clone());
        p.credential_change = Some(w);
        Ok(())
    })
    .await?;
    let p = changed.ok_or_else(|| missing("model provider"))??;
    if !app.config.two_person_review {
        follow(&app, &p.id, &old.setting(), &p.setting()).await?;
    }
    app.commit().await?;
    let mut v = yours(provider_view(&app, &p, &store::routes(&app.db).await?), &p, &op);
    if let Some(c) = &proposed {
        log(&app, &op, "model_provider.credential.proposed", &p.slug, change_record(c, &p, "")).await?;
        v["waits"] = json!(true);
        return Ok((StatusCode::ACCEPTED, Json(v)).into_response());
    }
    log(&app, &op, "model_provider.credential", &p.slug, json!({ "stored": p.sealed.is_some(), "host": p.credential_origin })).await?;
    if let Some(c) = &ended {
        log(&app, &op, "model_provider.credential.ended", &p.slug, ended_record(c, &old)).await?;
    }
    Ok(Json(v).into_response())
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
    // Providers of the list that get no prompt, each with the reason.
    // Only where there is one, and the stored settings not at all: a client that reads a route
    // and stores it again meets no key it did not meet before.
    if let Some(stored) = v.as_object_mut() {
        stored.remove("let_in");
    }
    let held_back: Vec<Value> = match app.config.two_person_review {
        true => of.iter().filter(|p| r.holds_back(p)).map(|p| json!({ "id": p.id, "slug": p.slug, "name": p.name })).collect(),
        false => vec![],
    };
    if !held_back.is_empty() {
        v["held_back"] = held_back.into();
    }
    v["attention"] = attention.into();
    if let Some(c) = &r.providers_change {
        v["providers_change"] = json!({
            "providers": c.providers.iter().map(|id| {
                let p = providers.iter().find(|p| p.id == *id);
                json!({ "id": id, "slug": p.map(|p| &p.slug), "name": p.map(|p| &p.name), "base_url": p.map(|p| &p.base_url),
                        "format": p.map(|p| p.format), "adds": c.settings.contains_key(id) })
            }).collect::<Vec<_>>(),
            "by": c.by, "at": c.at, "mark": c.mark, "lapsed": c.lapsed(providers),
        });
    }
    v
}

/// A route with whose providers changed for an operator: whether a waiting change is their own.
fn route_yours(mut v: Value, r: &Route, op: &Operator) -> Value {
    if let Some(c) = &r.providers_change {
        v["providers_change"]["stored_by_you"] = json!(auth::same_person(&c.by, &op.label));
    }
    v
}

/// Takes the providers a route would have and gives what is in effect at once and what waits.
/// Taking a provider out and another order are in effect at once. One more provider, or one that
/// comes back, waits for a second person under two-person review.
fn split(
    app: &App,
    op: &Operator,
    wanted: &[String],
    has: &[String],
    waiting: Option<RouteWaits>,
    providers: &[Provider],
) -> (Vec<String>, Option<RouteWaits>) {
    if !app.config.two_person_review {
        return (wanted.to_vec(), None);
    }
    let adds: Vec<&String> = wanted.iter().filter(|id| !has.contains(id)).collect();
    if adds.is_empty() {
        return (wanted.to_vec(), None);
    }
    let settings: std::collections::BTreeMap<String, String> =
        adds.iter().filter_map(|id| providers.iter().find(|p| p.id == **id)).map(|p| (p.id.clone(), p.setting())).collect();
    let now_in_effect = wanted.iter().filter(|id| has.contains(id)).cloned().collect();
    // The same list at the same addresses again stays the change of whoever stored it first.
    let change = match waiting {
        Some(w) if w.providers == wanted && w.settings == settings => w,
        _ => RouteWaits { providers: wanted.to_vec(), settings, by: op.label.clone(), at: now(), mark: new_id("rpc") },
    };
    (now_in_effect, Some(change))
}

/// What each of these providers has now, for a route that takes them as they are.
fn settings_of(ids: &[String], providers: &[Provider]) -> std::collections::BTreeMap<String, String> {
    ids.iter().filter_map(|id| providers.iter().find(|p| p.id == *id)).map(|p| (p.id.clone(), p.setting())).collect()
}

/// A provider has another address, kind or credential, by a second person's approval or, without
/// two-person review, at once. The routes that let it in with what it had before now let it in
/// with what it has. Only from exactly the setting the change was made against: a route that let
/// in something else is left as it is, and sends this provider nothing. A route that is not
/// reached here, because the gateway stopped in between, does the same until it is stored again.
async fn follow(app: &App, id: &str, before: &str, after: &str) -> Result<(), Fail> {
    if before == after {
        return Ok(());
    }
    for r in store::routes(&app.db).await?.iter().filter(|r| r.let_in.get(id).is_some_and(|was| was == before)) {
        store::modify(&app.db, Docs::Routes, &r.id, |r: &mut Route| {
            if let Some(was) = r.let_in.get_mut(id).filter(|was| **was == before) {
                *was = after.to_string();
            }
            Ok::<_, Fail>(())
        })
        .await?;
    }
    Ok(())
}

/// What a record keeps of a change of a route's providers that waits or waited.
fn providers_record(r: &Route, c: &RouteWaits, providers: &[Provider], note: &str) -> Value {
    let named = |ids: &[String]| -> Vec<Value> {
        ids.iter()
            .map(|id| match providers.iter().find(|p| p.id == *id) {
                Some(p) => json!({ "id": id, "slug": p.slug, "base_url": p.base_url }),
                None => json!({ "id": id }),
            })
            .collect()
    };
    json!({ "providers": named(&c.providers), "providers_before": named(&r.providers), "adds": c.settings.keys().collect::<Vec<_>>(),
            "mark": c.mark, "stored_by": c.by, "stored_at": c.at, "note": note })
}

const NO_SUCH_ROUTE_CHANGE: &str = "No such change waits for this route. It was decided, replaced or taken away. Load the route again.";

/// A second person lets a route send to the providers that were added to it. Where one of them has
/// another address or credential than when the change was stored, or is gone, it is taken away
/// instead, with a record, and nobody can approve it.
async fn approve_providers(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<Decide>) -> Api {
    if !op.has(Role::Reviewer) && !op.has(Role::Admin) {
        return Err(Fail(StatusCode::FORBIDDEN, "This needs the reviewer or the admin role.".into()));
    }
    let old = find_route(&app, &id).await?;
    let Some(c) = old.providers_change.clone().filter(|c| c.mark == b.mark) else {
        return Err(Fail(StatusCode::CONFLICT, NO_SUCH_ROUTE_CHANGE.into()));
    };
    let providers = store::providers(&app.db).await?;
    let lapsed = c.lapsed(&providers);
    if !lapsed && app.config.two_person_review && auth::same_person(&c.by, &op.label) {
        return Err(Fail(
            StatusCode::FORBIDDEN,
            "Two-person review is on, so someone other than the person who stored this change has to approve it. Prompts of this route would go to the providers it adds.".into(),
        ));
    }
    let changed = store::modify(&app.db, Docs::Routes, &old.id, |r: &mut Route| {
        if r.providers_change.as_ref().is_none_or(|w| w.mark != c.mark) {
            return Err(Fail(StatusCode::CONFLICT, NO_SUCH_ROUTE_CHANGE.into()));
        }
        r.providers_change = None;
        if !lapsed {
            r.providers = c.providers.clone();
            // What the second person saw is what the route sends to, and nothing else: the addresses
            // as they were stored with the change, not as they are read now. A provider that is moved
            // in this moment has another setting than the route let in, and gets no prompt.
            r.let_in.retain(|id, _| c.providers.contains(id));
            r.let_in.extend(c.settings.clone());
        }
        Ok(())
    })
    .await?;
    let r = changed.ok_or_else(|| missing("model route"))??;
    app.commit().await?;
    if lapsed {
        let mut detail = providers_record(&old, &c, &providers, &b.note);
        detail["reason"] = "a provider it adds is gone, or has another address or credential than when this was stored".into();
        log(&app, &op, "model_route.providers.ended", &r.slug, detail).await?;
        return Err(Fail(
            StatusCode::CONFLICT,
            "A provider this change adds is gone, or has another address or credential than when the change was stored, so nobody can approve it. It was taken away. Store it again if it is still wanted.".into(),
        ));
    }
    log(&app, &op, "model_route.providers.approved", &r.slug, providers_record(&old, &c, &providers, &b.note)).await?;
    Ok(Json(route_yours(route_view(&app, &r, &providers), &r, &op)))
}

/// A waiting change of a route's providers is turned down, or taken back by whoever stored it.
async fn reject_providers(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<Decide>) -> Api {
    if !op.has(Role::Reviewer) && !op.has(Role::Admin) {
        return Err(Fail(StatusCode::FORBIDDEN, "This needs the reviewer or the admin role.".into()));
    }
    let old = find_route(&app, &id).await?;
    let mut gone = None;
    let changed = store::modify(&app.db, Docs::Routes, &old.id, |r: &mut Route| {
        gone = r.providers_change.take_if(|c| c.mark == b.mark);
        Ok::<_, Fail>(())
    })
    .await?;
    let r = changed.ok_or_else(|| missing("model route"))??;
    let Some(c) = gone else { return Err(Fail(StatusCode::CONFLICT, NO_SUCH_ROUTE_CHANGE.into())) };
    app.commit().await?;
    let providers = store::providers(&app.db).await?;
    log(&app, &op, "model_route.providers.rejected", &r.slug, providers_record(&old, &c, &providers, &b.note)).await?;
    Ok(Json(route_yours(route_view(&app, &r, &providers), &r, &op)))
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
            providers_change: None,
            let_in: Default::default(),
        })
    }
}

async fn find_route(app: &App, id: &str) -> Result<Route, Fail> {
    store::routes(&app.db).await?.into_iter().find(|r| r.id == id || r.slug == id).ok_or_else(|| missing("model route"))
}

async fn list_routes(State(app): State<App>, _op: Operator) -> Api {
    let providers = store::providers(&app.db).await?;
    let out: Vec<Value> = store::routes(&app.db).await?.iter().map(|r| route_yours(route_view(&app, r, &providers), r, &_op)).collect();
    Ok(Json(json!(out)))
}

async fn get_route(State(app): State<App>, _op: Operator, Path(id): Path<String>) -> Api {
    let r = find_route(&app, &id).await?;
    Ok(Json(route_yours(route_view(&app, &r, &store::providers(&app.db).await?), &r, &_op)))
}

async fn create_route(State(app): State<App>, op: Operator, Json(b): Json<RouteInput>) -> Api<Response> {
    admin(&op)?;
    let providers = store::providers(&app.db).await?;
    let mut r = b.checked(&providers)?;
    (r.id, r.created_at) = (new_id("mrt"), now());
    // A new route sends nowhere before. Under two-person review its providers wait like any that are
    // added: a route that was removed and made again under its name would otherwise send elsewhere.
    (r.providers, r.providers_change) = split(&app, &op, &r.providers.clone(), &[], None, &providers);
    r.let_in = settings_of(&r.providers, &providers);
    store::insert(&app.db, Docs::Routes, &r.id, &r.slug, &r.created_at, &r).await?;
    app.commit().await?;
    log(&app, &op, "model_route.create", &r.slug, json!(r)).await?;
    if let Some(c) = &r.providers_change {
        log(&app, &op, "model_route.providers.proposed", &r.slug, providers_record(&r, c, &providers, "")).await?;
    }
    Ok((StatusCode::CREATED, Json(route_yours(route_view(&app, &r, &providers), &r, &op))).into_response())
}

async fn put_route(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<RouteInput>) -> Api<Response> {
    admin(&op)?;
    let old = find_route(&app, &id).await?;
    let providers = store::providers(&app.db).await?;
    let new = b.checked(&providers)?;
    let mut replaced = None;
    let changed = store::modify(&app.db, Docs::Routes, &old.id, |r: &mut Route| {
        let waiting = r.providers_change.take();
        // A provider that the route holds back is not one it has: named again, it waits like one that is added.
        let has: Vec<String> = match app.config.two_person_review {
            true => {
                r.providers.iter().filter(|id| providers.iter().find(|p| p.id == **id).is_none_or(|p| !r.holds_back(p))).cloned().collect()
            }
            false => r.providers.clone(),
        };
        let (in_effect, change) = split(&app, &op, &new.providers, &has, waiting.clone(), &providers);
        replaced = waiting.filter(|w| change.as_ref().is_none_or(|c| c.mark != w.mark));
        // What was let in stays as it was let in. Without two-person review one person's word is
        // enough, and every provider is taken as it is now.
        let mut let_in = std::mem::take(&mut r.let_in);
        let_in.retain(|id, _| in_effect.contains(id));
        if !app.config.two_person_review {
            let_in = settings_of(&in_effect, &providers);
        }
        *r = Route {
            id: r.id.clone(),
            created_at: r.created_at.clone(),
            providers: in_effect,
            providers_change: change,
            let_in,
            ..new.clone()
        };
        Ok::<_, Fail>(())
    })
    .await?;
    let r = changed.ok_or_else(|| missing("model route"))??;
    app.commit().await?;
    log(&app, &op, "model_route.update", &r.slug, json!(r)).await?;
    if let Some(w) = &replaced {
        let mut detail = providers_record(&old, w, &providers, "");
        detail["reason"] = "the route's providers were stored again".into();
        log(&app, &op, "model_route.providers.ended", &r.slug, detail).await?;
    }
    let v = route_yours(route_view(&app, &r, &providers), &r, &op);
    match &r.providers_change {
        Some(c) if old.providers_change.as_ref().is_none_or(|w| w.mark != c.mark) => {
            log(&app, &op, "model_route.providers.proposed", &r.slug, providers_record(&old, c, &providers, "")).await?;
            Ok((StatusCode::ACCEPTED, Json(v)).into_response())
        }
        Some(_) => Ok((StatusCode::ACCEPTED, Json(v)).into_response()),
        None => Ok(Json(v).into_response()),
    }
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
