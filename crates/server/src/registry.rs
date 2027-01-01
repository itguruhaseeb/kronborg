//! Turning definitions into revisions, and noticing when a source changes.

use crate::audit::Event;
use crate::db::Table;
use crate::domain::*;
use crate::egress::origin;
use crate::state::{App, secret_context};
use crate::upstream;
use kronborg_compiler::{Catalog, diff};
use serde_json::json;
use std::collections::BTreeMap;

/// The stored credential and the origin it is bound to.
pub async fn stored_secret(app: &App, service_id: &str) -> anyhow::Result<Option<(String, String)>> {
    for (id, bound, sealed) in app.db.secrets().await? {
        if id == service_id {
            let plain = app.keys.open(&secret_context(&id, &bound), &sealed)?;
            return Ok(Some((String::from_utf8(plain)?, bound)));
        }
    }
    Ok(None)
}

/// Fetches and compiles a service's current definition from its source.
pub async fn fetch(app: &App, svc: &Service, base_url: &str) -> anyhow::Result<(Catalog, String)> {
    let secret = stored_secret(app, &svc.id).await?;
    match svc.kind {
        ServiceKind::Mcp => {
            let usable = secret.as_ref().filter(|(_, bound)| origin(base_url).as_deref() == Some(bound)).map(|(s, _)| s.as_str());
            let auth = if usable.is_some() { &svc.auth } else { &UpstreamAuth::None };
            let (info, tools) = upstream::fetch_tools(app, base_url, auth, usable).await?;
            let get = |k: &str| info[k].as_str().unwrap_or_default().to_string();
            let c = kronborg_compiler::mcp::catalog(&get("name"), &get("version"), &tools);
            anyhow::ensure!(!c.tools.is_empty(), "the MCP server lists no usable tools");
            Ok((c, base_url.to_string()))
        }
        ServiceKind::Http => {
            anyhow::ensure!(!svc.source_url.is_empty(), "this service has no source URL; upload the definition instead");
            let creds = secret.as_ref().map(|(s, bound)| (&svc.auth, s.as_str(), bound.as_str()));
            let (found, text) = upstream::fetch_definition(app, &svc.source_url, creds).await?;
            Ok((kronborg_compiler::compile(&text)?, found))
        }
    }
}

/// Resolves a definition's server URL, which may be relative to where it was found.
pub fn base_url(catalog: &Catalog, source: &str) -> Option<String> {
    let first = catalog.servers.first().map_or("", String::as_str);
    if origin(first).is_some() {
        return Some(first.to_string());
    }
    let joined = url::Url::parse(source).ok()?.join(if first.is_empty() { "/" } else { first }).ok()?;
    Some(joined.as_str().trim_end_matches('/').to_string())
}

/// The operators who chose the address that a service's definition is read from.
///
/// Whoever controls where a definition comes from controls what it says, so for two-person review
/// they are authors of everything read from there. An API's definition comes from its source URL.
/// An MCP server's tools come from the server, which is the base URL.
pub fn source_choosers(svc: &Service, history: &[Revision], base_url: &str) -> Vec<String> {
    let mut out: Vec<String> = match svc.kind {
        // A service from before this was recorded: whoever registered it chose the source.
        ServiceKind::Http => {
            svc.source_set_by.clone().or_else(|| history.iter().find(|r| r.number == 1).map(|r| r.created_by.clone())).into_iter().collect()
        }
        ServiceKind::Mcp => history
            .iter()
            .filter(|r| r.base_url == base_url)
            .min_by_key(|r| r.number)
            .into_iter()
            .flat_map(|r| std::iter::once(&r.created_by).chain(&r.contributors).cloned())
            .collect(),
    };
    out.retain(|x| x != GATEWAY);
    out.sort_unstable();
    out.dedup();
    out
}

/// The author of revisions that nobody submitted.
pub const GATEWAY: &str = "gateway";

/// Creates a pending revision. Overrides carry over only for tools whose definition is unchanged.
#[allow(clippy::too_many_arguments)]
pub async fn submit(
    app: &App,
    svc: &Service,
    catalog: Catalog,
    base_url: String,
    source: &str,
    by: &str,
    note: &str,
    contributors: Vec<String>,
) -> anyhow::Result<Revision> {
    let history = app.db.revisions(&svc.id).await?;
    let live = history.iter().find(|r| r.status == Status::Live);
    let mut overrides = BTreeMap::new();
    if let Some(live) = live {
        for t in &catalog.tools {
            let Some(o) = live.overrides.get(&t.name) else { continue };
            let same = live.catalog.tools.iter().any(|x| x.name == t.name && x.hash == t.hash);
            if same {
                overrides.insert(t.name.clone(), o.clone());
            } else if o.enabled == Some(false) {
                // Turning a tool off is always safe to keep.
                overrides.insert(t.name.clone(), Override { enabled: Some(false), ..Default::default() });
            }
        }
    }
    let r = Revision {
        id: new_id("rev"),
        service_id: svc.id.clone(),
        number: history.iter().map(|r| r.number).max().unwrap_or(0) + 1,
        status: Status::Pending,
        base_url,
        catalog_hash: catalog.hash(),
        diff: live.map(|l| diff(&l.catalog, &catalog)),
        catalog,
        overrides,
        origin: source.into(),
        created_by: by.into(),
        edited_by: vec![],
        contributors: contributors.into_iter().filter(|c| c != by).collect(),
        created_at: now(),
        decided_by: None,
        decided_at: None,
        note: note.into(),
    };
    app.db.insert_revision(&r).await?;
    app.commit().await?;
    Ok(r)
}

/// The tools of `live` that `found` defines differently or not at all.
fn differing(live: &Catalog, found: &Catalog) -> Vec<String> {
    let d = diff(live, found);
    d.changed.into_iter().map(|c| c.name).chain(d.removed).collect()
}

/// Compares a service with its source. A difference becomes a pending revision, never a live change.
///
/// `asked_by` is the operator who asked for this check, if one did.
pub async fn check_drift(app: &App, svc: &Service, asked_by: Option<&str>) -> anyhow::Result<DriftCheck> {
    let history = app.db.revisions(&svc.id).await?;
    let live = history.iter().find(|r| r.status == Status::Live);
    // What agents use is what has to be watched, whatever else is waiting for review. Before anything
    // is live, that is the revision waiting.
    let Some(target) = live.or_else(|| history.iter().find(|r| r.status == Status::Pending)) else {
        anyhow::bail!("there is no revision to compare with");
    };
    // `Some` replaces the service's record of an unreviewed difference. `None` leaves it as it is.
    let mut record: Option<Option<Drift>> = None;
    let changed = |message: String| DriftCheck { at: now(), result: "changed".into(), message };
    let check = match fetch(app, svc, &target.base_url).await {
        Err(e) => DriftCheck { at: now(), result: "error".into(), message: e.to_string() },
        Ok((catalog, _)) => {
            let hash = catalog.hash();
            let same = |r: &&Revision| r.catalog_hash == hash && r.base_url == target.base_url;
            if hash == target.catalog_hash {
                record = Some(None);
                DriftCheck { at: now(), result: "unchanged".into(), message: String::new() }
            } else if history.iter().filter(same).any(|r| r.status == Status::Rejected) {
                // A reviewer decided against this content. It is not raised again.
                record = Some(None);
                changed(String::new())
            } else {
                if let Some(l) = live {
                    let since = svc.drift.as_ref().filter(|d| d.catalog == hash).map_or_else(now, |d| d.since.clone());
                    record = Some(Some(Drift { catalog: hash.clone(), tools: differing(&l.catalog, &catalog), since }));
                }
                if history.iter().filter(same).any(|r| r.status == Status::Pending) {
                    changed(String::new())
                } else {
                    let mut authors = source_choosers(svc, &history, &target.base_url);
                    authors.extend(asked_by.map(String::from));
                    let r = submit(app, svc, catalog, target.base_url.clone(), "drift", GATEWAY, "The source changed.", authors).await?;
                    app.audit
                        .record(Event {
                            kind: "system",
                            actor: GATEWAY.into(),
                            action: "drift.detected".into(),
                            target: svc.slug.clone(),
                            outcome: "ok".into(),
                            detail: json!({ "revision": r.number, "from": target.catalog_hash, "to": r.catalog_hash, "asked_by": asked_by }),
                        })
                        .await?;
                    changed(format!("Revision {} is waiting for review.", r.number))
                }
            }
        }
    };
    // The fetch may have taken a while, so the service is changed as it is stored now.
    let mut moved = false;
    app.db
        .modify(Table::Services, &svc.id, |s: &mut Service| {
            s.last_check = Some(check.clone());
            // If another revision went live meanwhile, the comparison above was with the wrong one.
            let still = s.live_revision.as_deref() == live.map(|l| l.id.as_str());
            moved = matches!(&record, Some(r) if still && *r != s.drift);
            if let (true, Some(r)) = (moved, &record) {
                s.drift = r.clone();
            }
            true
        })
        .await?;
    if moved {
        app.commit().await?;
    }
    Ok(check)
}

/// Updates the record of an unreviewed difference when a revision goes live.
///
/// It ends if the reviewer approved what the source says. Otherwise the source still differs from
/// what is now live, and the tools it differs in stay withheld.
pub fn settle_drift(svc: &mut Service, approved: &Revision, history: &[Revision]) {
    let Some(d) = &mut svc.drift else { return };
    if d.catalog == approved.catalog_hash {
        svc.drift = None;
    } else if let Some(found) = history.iter().find(|r| r.catalog_hash == d.catalog) {
        d.tools = differing(&approved.catalog, &found.catalog);
    }
}

/// Keeps this replica current and runs the periodic work.
pub async fn background(app: App) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut n: u64 = 0;
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = app.shutdown.cancelled() => return,
        }
        n += 1;
        if let Err(e) = app.refresh().await {
            tracing::warn!(error = %e, "cannot check for configuration changes; serving the last known one");
        }
        app.note_config_age().await;
        let now = chrono::Utc::now().timestamp();
        if n.is_multiple_of(60) {
            app.limiter.sweep(now);
            if let Err(e) = app.db.sweep(now).await {
                tracing::warn!(error = %e, "cleanup failed");
            }
        }
        if n % 15 == 1
            && let Ok(p) = app.db.revisions_with(Status::Pending).await
        {
            app.metrics.pending_revisions.set(p.len() as i64);
        }
        let every = app.config.drift_interval as i64;
        if every > 0 && n.is_multiple_of(5) && app.db.claim_drift_check(now, every).await.unwrap_or(false) {
            tokio::spawn(check_all(app.clone()));
        }
    }
}

async fn check_all(app: App) {
    let Ok(services) = app.db.list::<Service>(Table::Services).await else { return };
    for s in services.iter().filter(|s| s.kind == ServiceKind::Mcp || !s.source_url.is_empty()) {
        if app.shutdown.is_cancelled() {
            return;
        }
        if let Err(e) = check_drift(&app, s, None).await {
            tracing::warn!(service = %s.slug, error = %e, "drift check failed");
        }
    }
}
