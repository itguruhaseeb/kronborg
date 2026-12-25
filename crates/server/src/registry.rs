//! Turning definitions into revisions, and noticing when a source changes.

use crate::audit::Event;
use crate::db::Table;
use crate::domain::*;
use crate::egress::origin;
use crate::state::{App, secret_context};
use crate::upstream;
use serde_json::json;
use std::collections::BTreeMap;
use toolgantry_compiler::{Catalog, diff};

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
            let c = toolgantry_compiler::mcp::catalog(&get("name"), &get("version"), &tools);
            anyhow::ensure!(!c.tools.is_empty(), "the MCP server lists no usable tools");
            Ok((c, base_url.to_string()))
        }
        ServiceKind::Http => {
            anyhow::ensure!(!svc.source_url.is_empty(), "this service has no source URL; upload the definition instead");
            let creds = secret.as_ref().map(|(s, bound)| (&svc.auth, s.as_str(), bound.as_str()));
            let (found, text) = upstream::fetch_definition(app, &svc.source_url, creds).await?;
            Ok((toolgantry_compiler::compile(&text)?, found))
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

/// Creates a pending revision. Overrides carry over only for tools whose definition is unchanged.
pub async fn submit(
    app: &App,
    svc: &Service,
    catalog: Catalog,
    base_url: String,
    source: &str,
    by: &str,
    note: &str,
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
        created_at: now(),
        decided_by: None,
        decided_at: None,
        note: note.into(),
    };
    app.db.insert_revision(&r).await?;
    app.commit().await?;
    Ok(r)
}

/// Compares a service with its source. A difference becomes a pending revision, never a live change.
pub async fn check_drift(app: &App, svc: &Service) -> anyhow::Result<DriftCheck> {
    let history = app.db.revisions(&svc.id).await?;
    let Some(latest) = history.iter().find(|r| matches!(r.status, Status::Pending | Status::Live)) else {
        anyhow::bail!("there is no revision to compare with");
    };
    let check = match fetch(app, svc, &latest.base_url).await {
        Err(e) => DriftCheck { at: now(), result: "error".into(), message: e.to_string() },
        Ok((catalog, _)) => {
            let hash = catalog.hash();
            // A change that was already rejected is not raised again.
            let known = history.iter().any(|r| r.catalog_hash == hash && r.status != Status::Superseded);
            if hash == latest.catalog_hash || known {
                DriftCheck {
                    at: now(),
                    result: if hash == latest.catalog_hash { "unchanged" } else { "changed" }.into(),
                    message: String::new(),
                }
            } else {
                let r = submit(app, svc, catalog, latest.base_url.clone(), "drift", "gateway", "The source changed.").await?;
                app.audit
                    .record(Event {
                        kind: "system",
                        actor: "gateway".into(),
                        action: "drift.detected".into(),
                        target: svc.slug.clone(),
                        outcome: "ok".into(),
                        detail: json!({ "revision": r.number, "from": latest.catalog_hash, "to": r.catalog_hash }),
                    })
                    .await?;
                DriftCheck { at: now(), result: "changed".into(), message: format!("Revision {} is waiting for review.", r.number) }
            }
        }
    };
    // Read again before writing, because the fetch may have taken a while.
    if let Some(mut s) = app.db.get::<Service>(Table::Services, &svc.id).await? {
        s.last_check = Some(check.clone());
        app.db.put(Table::Services, &s.id, &s.slug, &s).await?;
    }
    Ok(check)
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
        if let Err(e) = check_drift(&app, s).await {
            tracing::warn!(service = %s.slug, error = %e, "drift check failed");
        }
    }
}
