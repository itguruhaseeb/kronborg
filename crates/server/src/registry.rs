//! Turning definitions into revisions, and noticing when a source changes.

use crate::audit::Event;
use crate::db::{AuditRow, Table};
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
        ServiceKind::Http => svc.source_set_by.clone().unwrap_or_else(|| registrar(history).into_iter().collect()),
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

/// Whoever registered the service, which its first revision shows.
fn registrar(history: &[Revision]) -> Option<String> {
    history.iter().find(|r| r.number == 1).map(|r| r.created_by.clone())
}

/// Who chose the source of a service that 0.1.0 registered, as far as its audit log can say.
///
/// 0.1.0 logged the address after every change to a service, and not whether that change set it.
/// So the answer can be two people, where the log cannot tell them apart, and everyone who changed
/// the service, where the log and the service disagree.
fn source_setters(svc: &Service, registrar: Option<String>, updates: &[AuditRow]) -> Vec<String> {
    let mine: Vec<&AuditRow> = updates.iter().filter(|u| u.target == svc.slug && u.at >= svc.created_at).collect();
    let current = |u: &&AuditRow| u.detail["source_url"].as_str() == Some(svc.source_url.as_str());
    let everyone = || registrar.clone().into_iter().chain(mine.iter().map(|u| u.actor.clone())).collect();
    let mut out: Vec<String> = match mine.iter().rposition(|u| !current(u)) {
        // Every change shows today's address: it was registered with it, or the first change set it.
        None => registrar.clone().into_iter().chain(mine.first().map(|u| u.actor.clone())).collect(),
        // The change after the last one that shows another address set today's.
        Some(last_other) => mine.get(last_other + 1).map_or_else(everyone, |u| vec![u.actor.clone()]),
    };
    out.retain(|x| x != GATEWAY);
    out.sort_unstable();
    out.dedup();
    out
}

/// The difference that a waiting revision from a check stands for.
///
/// 0.1.0 kept no record on the service: the revision was the record for as long as it waited, and
/// a replica that still runs 0.1.0 during an upgrade works that way too.
fn waiting_difference(history: &[Revision]) -> Option<Drift> {
    let live = history.iter().find(|r| r.status == Status::Live)?;
    let found = history.iter().find(|r| r.status == Status::Pending && r.origin == "drift")?;
    Some(Drift { catalog: found.catalog_hash.clone(), tools: differing(&live.catalog, &found.catalog), since: found.created_at.clone() })
}

/// Whether a check found a difference from the live revision that still waits for a reviewer.
pub fn difference_waits(svc: &Service, history: &[Revision]) -> bool {
    svc.drift.is_some() || waiting_difference(history).is_some()
}

/// The difference that 0.1.0 found, raised, and let go of without a review, if there is one.
///
/// Besides a revision from a check that still waits, that is one which another revision replaced
/// before anyone decided about it. 0.1.0 put the changed tools back into service at that moment.
fn unreviewed_at_upgrade(history: &[Revision]) -> Option<Drift> {
    let live = history.iter().find(|r| r.status == Status::Live)?;
    let open = |r: &&Revision| {
        r.origin == "drift"
            && r.number > live.number
            && (r.status == Status::Pending || (r.status == Status::Superseded && r.decided_by.is_none()))
    };
    let found = history.iter().filter(open).max_by_key(|r| r.number)?;
    Some(Drift { catalog: found.catalog_hash.clone(), tools: differing(&live.catalog, &found.catalog), since: found.created_at.clone() })
}

/// Gives a database that 0.1.0 wrote what this version relies on, before anything is served.
pub async fn upgrade(db: &crate::db::Db) -> anyhow::Result<()> {
    if !db.has_records().await? {
        write_records(db).await?;
        db.note_records().await?;
    }
    Ok(())
}

/// What the first start after 0.1.0 writes: who chose each service's source, and a record of each
/// difference that a check found and nobody reviewed. It changes nothing that is already there.
pub async fn write_records(db: &crate::db::Db) -> anyhow::Result<()> {
    let services: Vec<Service> = db.list(Table::Services).await?;
    let mut updates: Option<Vec<AuditRow>> = None;
    let mut changed = false;
    for s in &services {
        let history = db.revisions(&s.id).await?;
        let mut setters = None;
        if s.kind == ServiceKind::Http && s.source_set_by.is_none() {
            if updates.is_none() {
                updates = Some(db.audit_of("service.update").await?);
            }
            setters = Some(source_setters(s, registrar(&history), updates.as_deref().unwrap_or_default()));
        }
        let difference = if s.drift.is_none() { unreviewed_at_upgrade(&history) } else { None };
        if setters.is_none() && difference.is_none() {
            continue;
        }
        if setters.as_ref().is_some_and(|who| who.is_empty()) {
            tracing::warn!(service = %s.slug, "nobody is on record as having chosen this service's source, so two-person review cannot count that person");
        }
        db.modify(Table::Services, &s.id, |x: &mut Service| {
            let (a, b) = (setters.is_some() && x.source_set_by.is_none(), difference.is_some() && x.drift.is_none());
            if a {
                x.source_set_by = setters.clone();
            }
            if b {
                x.drift = difference.clone();
            }
            a || b
        })
        .await?;
        changed = true;
    }
    if changed {
        db.bump().await?;
    }
    Ok(())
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
    Ok(place(app, svc, catalog, base_url, source, by, note, contributors).await?.0)
}

/// Creates a pending revision, or finds the one that already waits with this content from a check.
/// `true` says it was created here.
#[allow(clippy::too_many_arguments)]
async fn place(
    app: &App,
    svc: &Service,
    catalog: Catalog,
    base_url: String,
    source: &str,
    by: &str,
    note: &str,
    contributors: Vec<String>,
) -> anyhow::Result<(Revision, bool)> {
    let hash = catalog.hash();
    let mut contributors: Vec<String> = contributors.into_iter().filter(|c| c != by).collect();
    contributors.sort_unstable();
    contributors.dedup();
    // Another request or replica can take the next number first. Then everything is read again.
    for _ in 0..8 {
        let history = app.db.revisions(&svc.id).await?;
        let live = history.iter().find(|r| r.status == Status::Live);
        let waits = |r: &&Revision| r.status == Status::Pending && r.catalog_hash == hash && r.base_url == base_url;
        if source == "drift"
            && let Some(same) = history.iter().find(waits)
        {
            return Ok((same.clone(), false));
        }
        // A waiting revision from a check is about to be replaced. What it found stays on record.
        if let Some(d) = waiting_difference(&history) {
            let keep = |x: &mut Service| {
                let kept = x.kept_over.as_ref().is_some_and(|k| k.catalog == d.catalog);
                let missing = x.drift.is_none() && !kept && x.live_revision.as_deref() == live.map(|l| l.id.as_str());
                if missing {
                    x.drift = Some(d.clone());
                }
                missing
            };
            app.db.modify(Table::Services, &svc.id, keep).await?;
        }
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
            base_url: base_url.clone(),
            catalog_hash: hash.clone(),
            diff: live.map(|l| diff(&l.catalog, &catalog)),
            catalog: catalog.clone(),
            overrides,
            origin: source.into(),
            created_by: by.into(),
            edited_by: vec![],
            contributors: contributors.clone(),
            created_at: now(),
            decided_by: None,
            decided_at: None,
            note: note.into(),
        };
        if app.db.insert_revision(&r).await? {
            app.commit().await?;
            return Ok((r, true));
        }
    }
    anyhow::bail!("other revisions of this service were stored at the same moment, eight times in a row; try again")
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
    let done = |result: &str, message: String| DriftCheck { at: now(), result: result.into(), message };
    let catalog = match fetch(app, svc, &target.base_url).await {
        Ok((catalog, _)) => catalog,
        // Nothing was learned, so a recorded difference stays as it is.
        Err(e) => return note_check(app, svc, done("error", e.to_string())).await,
    };
    let hash = catalog.hash();
    let same = |r: &&Revision| r.catalog_hash == hash && r.base_url == target.base_url;
    if hash == target.catalog_hash {
        record_difference(app, svc, live, None).await?;
        return note_check(app, svc, done("unchanged", String::new())).await;
    }
    // Reading the source can take a while, and a scheduled check got its copy of the service before
    // that. What a reviewer decided in the meantime counts.
    let Some(svc) = &app.db.get::<Service>(Table::Services, &svc.id).await? else {
        anyhow::bail!("the service was deleted during the check");
    };
    // A reviewer decided against this content, by rejecting it or by keeping the live revision
    // instead. It is not raised again.
    let decided =
        history.iter().filter(same).any(|r| r.status == Status::Rejected) || svc.kept_over.as_ref().is_some_and(|k| k.catalog == hash);
    if decided {
        record_difference(app, svc, live, None).await?;
        return note_check(app, svc, done("changed", String::new())).await;
    }
    // The record comes before the revision. Whatever happens to the revision, or to the attempt to
    // store it, the changed tools are withheld from here on where the service asks for that.
    let known = svc.drift.as_ref().filter(|d| d.catalog == hash);
    if let Some(l) = live {
        let since = known.map_or_else(now, |d| d.since.clone());
        let found = Drift { catalog: hash.clone(), tools: differing(&l.catalog, &catalog), since };
        if !record_difference(app, svc, live, Some(found)).await? {
            // Another revision went live, or a reviewer decided, while the source was being read.
            // The next check compares again.
            return note_check(app, svc, done("changed", String::new())).await;
        }
    }
    let waiting = history.iter().find(|r| r.status == Status::Pending);
    let message = match waiting {
        Some(w) if same(&w) => String::new(),
        // An earlier check recorded this difference, and someone has put another revision up for
        // review since. Replacing that one at every check would leave nothing to review.
        Some(w) if known.is_some() => {
            format!("Revision {} is waiting for review and was left in place. The difference from the source is on record.", w.number)
        }
        _ => {
            let mut authors = source_choosers(svc, &history, &target.base_url);
            authors.extend(asked_by.map(String::from));
            let (r, new) = place(app, svc, catalog, target.base_url.clone(), "drift", GATEWAY, "The source changed.", authors).await?;
            if new {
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
            }
            format!("Revision {} is waiting for review.", r.number)
        }
    };
    note_check(app, svc, done("changed", message)).await
}

/// Sets or ends the service's record of an unreviewed difference from the live revision `live`.
///
/// `false` means the record is not what was asked for: another revision went live meanwhile, so
/// the comparison was with the wrong one, or a reviewer has just decided to keep the live revision
/// over this very content.
async fn record_difference(app: &App, svc: &Service, live: Option<&Revision>, record: Option<Drift>) -> anyhow::Result<bool> {
    let (mut moved, mut stands) = (false, false);
    // The service is changed as it is stored now, not as it was when the check began.
    app.db
        .modify(Table::Services, &svc.id, |s: &mut Service| {
            let still = s.live_revision.as_deref() == live.map(|l| l.id.as_str());
            let kept = record.as_ref().is_some_and(|r| s.kept_over.as_ref().is_some_and(|k| k.catalog == r.catalog));
            moved = still && !kept && s.drift != record;
            if moved {
                s.drift = record.clone();
            }
            stands = s.drift == record;
            moved
        })
        .await?;
    if moved {
        app.commit().await?;
    }
    Ok(stands)
}

async fn note_check(app: &App, svc: &Service, check: DriftCheck) -> anyhow::Result<DriftCheck> {
    app.db
        .modify(Table::Services, &svc.id, |s: &mut Service| {
            s.last_check = Some(check.clone());
            true
        })
        .await?;
    Ok(check)
}

/// Updates the record of an unreviewed difference when a revision goes live.
///
/// It ends if the reviewer approved what the source says. It ends too when an MCP server at another
/// address goes live, because the record was about the tools at the address that is no longer
/// read. Otherwise the source still differs from what is now live, and the tools it differs in
/// stay withheld.
pub fn settle_drift(svc: &mut Service, approved: &Revision, history: &[Revision]) {
    let Some(d) = &mut svc.drift else { return };
    let found: Vec<&Revision> = history.iter().filter(|r| r.catalog_hash == d.catalog).collect();
    let here = found.iter().find(|r| r.base_url == approved.base_url);
    if d.catalog == approved.catalog_hash || (svc.kind == ServiceKind::Mcp && here.is_none() && !found.is_empty()) {
        svc.drift = None;
    } else if let Some(found) = here.or(found.first()) {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// What the audit log of 0.1.0 can say about who chose a service's source.
    #[test]
    fn who_chose_the_source_before_the_upgrade() {
        let svc: Service = serde_json::from_value(json!({ "id": "svc_1", "slug": "shop", "name": "Shop", "kind": "http",
            "source_url": "https://now.example/openapi.json", "created_at": "2026-12-26T10:00:00.000Z" }))
        .unwrap();
        let update = |at: &str, target: &str, actor: &str, url: &str| AuditRow {
            chain: "c".into(),
            seq: 0,
            at: at.into(),
            kind: "admin".into(),
            actor: actor.into(),
            action: "service.update".into(),
            target: target.into(),
            outcome: "ok".into(),
            detail: json!({ "source_url": url, "settings": {} }),
            hash: String::new(),
        };
        let (now, then) = ("https://now.example/openapi.json", "https://then.example/openapi.json");
        let bob = || Some("operator:bob".to_string());
        // Nobody changed the service: whoever registered it chose the source.
        assert_eq!(source_setters(&svc, bob(), &[]), ["operator:bob"]);
        // Every change shows today's address. The first may have set it, or only a setting. Both count.
        let log = [
            update("2026-12-27T10:00:00.000Z", "shop", "operator:ann", now),
            update("2026-12-28T10:00:00.000Z", "shop", "operator:cat", now),
        ];
        assert_eq!(source_setters(&svc, bob(), &log), ["operator:ann", "operator:bob"]);
        // The log shows another address first: the change after it set today's, and nobody else did.
        let log = [
            update("2026-12-27T10:00:00.000Z", "shop", "operator:ann", then),
            update("2026-12-28T10:00:00.000Z", "shop", "operator:cat", now),
            update("2026-12-29T10:00:00.000Z", "shop", "operator:dan", now),
        ];
        assert_eq!(source_setters(&svc, bob(), &log), ["operator:cat"]);
        // The log's last word is another address than the service has: it cannot say, so everyone counts.
        let log = [
            update("2026-12-27T10:00:00.000Z", "shop", "operator:ann", now),
            update("2026-12-28T10:00:00.000Z", "shop", "operator:cat", then),
        ];
        assert_eq!(source_setters(&svc, bob(), &log), ["operator:ann", "operator:bob", "operator:cat"]);
        // Records of another service, and of one that had this name before, do not count.
        let log = [
            update("2026-12-27T10:00:00.000Z", "other", "operator:eve", now),
            update("2026-12-25T10:00:00.000Z", "shop", "operator:old", now),
        ];
        assert_eq!(source_setters(&svc, bob(), &log), ["operator:bob"]);
        // Nothing to go by.
        assert!(source_setters(&svc, None, &[]).is_empty());
    }
}
