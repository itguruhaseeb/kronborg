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

/// What was read from a service's source: the tools, the address they were found at, and for an
/// upstream MCP server where people sign in, who connected the reading account that listed them.
/// What such a server lists depends on the account, so that person is an author of what was read.
pub struct Read {
    pub catalog: Catalog,
    pub found: String,
    pub reader_by: Option<String>,
}

/// Fetches and compiles a service's current definition from its source.
pub async fn fetch(app: &App, svc: &Service, base_url: &str) -> anyhow::Result<Read> {
    let secret = stored_secret(app, &svc.id).await?;
    match svc.kind {
        ServiceKind::Mcp => {
            let signs_in = crate::connections::settings(svc.identity.as_ref()).filter(crate::connections::Settings::for_mcp);
            let mut reader_by = None;
            let (info, tools) = if let Some(set) = signs_in {
                // A server where people sign in lists its tools for the reading account, whose
                // token goes to the address that it was signed in for and to no other.
                anyhow::ensure!(
                    crate::connections::same_address(set.resource, base_url),
                    "the revision names another address than the MCP server that people signed in for"
                );
                let (info, tools, by) = read_as_reader(app, svc, base_url).await?;
                reader_by = Some(by);
                (info, tools)
            } else {
                let usable = secret.as_ref().filter(|(_, bound)| origin(base_url).as_deref() == Some(bound)).map(|(s, _)| s.as_str());
                let auth = if usable.is_some() { &svc.auth } else { &UpstreamAuth::None };
                upstream::fetch_tools(app, base_url, auth, usable, None).await?
            };
            let get = |k: &str| info[k].as_str().unwrap_or_default().to_string();
            let c = kronborg_compiler::mcp::catalog(&get("name"), &get("version"), &tools);
            anyhow::ensure!(!c.tools.is_empty(), "the MCP server lists no usable tools");
            Ok(Read { catalog: c, found: base_url.to_string(), reader_by })
        }
        ServiceKind::Http => {
            anyhow::ensure!(!svc.source_url.is_empty(), "this service has no source URL; upload the definition instead");
            let creds = secret.as_ref().map(|(s, bound)| (&svc.auth, s.as_str(), bound.as_str()));
            let (found, text) = upstream::fetch_definition(app, &svc.source_url, creds).await?;
            Ok(Read { catalog: kronborg_compiler::compile(&text)?, found, reader_by: None })
        }
    }
}

/// Lists the tools of an upstream MCP server with its reading account. Where the server answers
/// 401, the token is renewed if that can be done and the list is asked for once more. Says also
/// who connected the account whose token the server took.
async fn read_as_reader(app: &App, svc: &Service, base_url: &str) -> anyhow::Result<(serde_json::Value, Vec<serde_json::Value>, String)> {
    use upstream::UpstreamError;
    let unconnected = || {
        anyhow::anyhow!(
            "no reading account is connected, or the one that was could not be renewed. An administrator connects one on the service's page"
        )
    };
    let token = |e: UpstreamError| match e {
        UpstreamError::ConnectionNeeded => unconnected(),
        other => anyhow::anyhow!(other.to_string()),
    };
    let reader = crate::connections::reader_token(app, svc).await.map_err(token)?;
    match upstream::fetch_tools(app, base_url, &UpstreamAuth::None, None, Some(&reader.token)).await {
        Err(UpstreamError::AccountRefused) => {
            crate::connections::refused_by_api(app, &reader).await;
            let renewed = crate::connections::reader_token(app, svc).await.map_err(token)?;
            match upstream::fetch_tools(app, base_url, &UpstreamAuth::None, None, Some(&renewed.token)).await {
                Err(UpstreamError::AccountRefused) => {
                    crate::connections::refused_by_api(app, &renewed).await;
                    anyhow::bail!(
                        "the MCP server did not take the reading account's token, nor a renewed one. An administrator connects the reading account again on the service's page"
                    )
                }
                other => other.map(|(info, tools)| (info, tools, renewed.made_by)).map_err(Into::into),
            }
        }
        other => other.map(|(info, tools)| (info, tools, reader.made_by)).map_err(Into::into),
    }
}

/// Reads the tools of an upstream MCP server where people sign in, now that its reading account
/// is connected, and puts them up for review as the service's first revision. `None` where the
/// service has a revision already: from then on the checks compare what the server lists.
pub async fn first_read(app: &App, svc: &Service, by: &str) -> anyhow::Result<Option<Revision>> {
    let Some(address) =
        crate::connections::settings(svc.identity.as_ref()).filter(crate::connections::Settings::for_mcp).map(|s| s.resource.to_string())
    else {
        return Ok(None);
    };
    if !app.db.revisions(&svc.id).await?.is_empty() {
        return Ok(None);
    }
    let read = fetch(app, svc, &address).await;
    let Read { catalog, found: base, reader_by } = match read {
        Ok(read) => read,
        Err(e) => {
            // Said on the service's page, where the administrator who connected the account is sent back to.
            note_check(app, svc, DriftCheck { at: now(), result: "error".into(), message: e.to_string() }).await?;
            return Err(e);
        }
    };
    // Whoever registered the address chose where the tools come from, and is an author of what is read there.
    let mut chose = app.db.watch(&svc.id).await?.chosen(svc).cloned().unwrap_or_default();
    chose.extend(reader_by);
    let r = submit(app, svc, catalog, base, "upload", by, "Read with the reading account.", chose).await?;
    app.audit
        .record(Event {
            kind: "admin",
            actor: by.into(),
            action: "service.read".into(),
            target: svc.slug.clone(),
            outcome: "ok".into(),
            detail: json!({ "revision": r.number, "tools": r.catalog.tools.len(), "catalog": r.catalog_hash, "as": "the reading account" }),
        })
        .await?;
    Ok(Some(r))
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
///
/// None of this is read off a list of revisions, which holds the latest ones only. A source that
/// changes often must not be able to push out of sight who chose it.
pub async fn source_choosers(db: &crate::db::Db, svc: &Service, watch: &Watch, base_url: &str) -> anyhow::Result<Vec<String>> {
    let mut out: Vec<String> = match svc.kind {
        ServiceKind::Http => match watch.chosen(svc) {
            Some(by) => by.clone(),
            None => registrar(db, svc).await?.into_iter().collect(),
        },
        ServiceKind::Mcp => address_choosers(db, svc, watch, base_url).await?,
    };
    out.retain(|x| x != GATEWAY);
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// Everyone who submitted a revision of an MCP server with this address, and who else had a hand
/// in such a revision. Nobody, while no revision has the address.
///
/// Whoever submits a revision with an address chooses that address: the first time, and each time
/// someone points the service back to it. A copy of the live revision that someone opened to change
/// its settings keeps the address it has, and a revision that a check raised has nobody who chose.
async fn address_choosers(db: &crate::db::Db, svc: &Service, watch: &Watch, base_url: &str) -> anyhow::Result<Vec<String>> {
    // Revisions are numbered upwards and keep their address and authors, so what is counted holds
    // for good, and only the revisions since then are read.
    let new = db.submitted_after(&svc.id, watch.addresses_through).await?;
    let Some(through) = new.last().map(|r| r.number) else {
        return Ok(watch.addresses.get(base_url).cloned().unwrap_or_default());
    };
    let mut found: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for r in new.into_iter().filter(|r| r.origin != "edit" && r.origin != "drift" && r.created_by != GATEWAY) {
        found.entry(r.base_url).or_default().extend(std::iter::once(r.created_by).chain(r.contributors));
    }
    let note = |w: &mut Watch| {
        if w.addresses_through >= through {
            return false;
        }
        for (address, by) in &found {
            let known = w.addresses.entry(address.clone()).or_default();
            known.extend(by.iter().cloned());
            known.sort_unstable();
            known.dedup();
        }
        w.addresses_through = through;
        true
    };
    let w = db.modify_watch(&svc.id, note).await?;
    Ok(w.addresses.get(base_url).cloned().unwrap_or_default())
}

/// Whoever registered the service, which its first revision shows.
async fn registrar(db: &crate::db::Db, svc: &Service) -> anyhow::Result<Option<String>> {
    Ok(db.first_revision(&svc.id).await?.map(|r| r.created_by))
}

/// Who chose a service's source address, as far as the audit log can say, and whether it says so.
///
/// This is for an address that a replica without a watch set: 0.1.0, before the upgrade or beside
/// this version during one. 0.1.0 logged the address after every change to a service, and not
/// whether that change set it. So the answer can be two people, where the log cannot tell them
/// apart. Where the log and the service disagree, it is everyone the log and the watch name, and
/// `false`: the log does not show the change that set this address.
fn source_setters(svc: &Service, registrar: Option<String>, updates: &[AuditRow], before: Option<&Chosen>) -> (Vec<String>, bool) {
    let mine: Vec<&AuditRow> = updates.iter().filter(|u| u.target == svc.slug && u.at >= svc.created_at).collect();
    let current = |u: &&AuditRow| u.detail["source_url"].as_str() == Some(svc.source_url.as_str());
    let everyone = || {
        let earlier = before.into_iter().flat_map(|c| c.by.iter().cloned());
        registrar.clone().into_iter().chain(mine.iter().map(|u| u.actor.clone())).chain(earlier).collect()
    };
    let (mut out, shown): (Vec<String>, bool) = match mine.iter().rposition(|u| !current(u)) {
        // The watch knows an earlier address, and the log shows no change at all.
        None if mine.is_empty() && before.is_some() => (everyone(), false),
        // Every change shows today's address: it was registered with it, or the first change set it.
        None => (registrar.clone().into_iter().chain(mine.first().map(|u| u.actor.clone())).collect(), true),
        // The change after the last one that shows another address set today's.
        Some(last_other) => match mine.get(last_other + 1) {
            Some(u) => (vec![u.actor.clone()], true),
            None => (everyone(), false),
        },
    };
    out.retain(|x| x != GATEWAY);
    out.sort_unstable();
    out.dedup();
    (out, shown)
}

/// The audit log's records of changes to services, read at most once for a pass over many services.
type Updates = Option<Vec<AuditRow>>;

/// Works out from the audit log who chose the address a service has now.
///
/// Where the log does not show the change that set the address, the answer is marked as a guess.
/// `wait` gives a replica that set the address a moment ago the time to write its record.
async fn who_chose(
    db: &crate::db::Db,
    svc: &Service,
    before: Option<&Chosen>,
    updates: &mut Updates,
    wait: bool,
) -> anyhow::Result<Chosen> {
    let registrar = registrar(db, svc).await?;
    let (mut by, mut shown) = (vec![], false);
    for attempt in 0..2 {
        if updates.is_none() || attempt > 0 {
            *updates = Some(db.audit_of("service.update").await?);
        }
        (by, shown) = source_setters(svc, registrar.clone(), updates.as_deref().unwrap_or_default(), before);
        if shown || !wait {
            break;
        }
        if attempt == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
    }
    if by.is_empty() {
        tracing::warn!(service = %svc.slug, "nobody is on record as having chosen this service's source, so two-person review cannot count that person");
    }
    Ok(Chosen { url: svc.source_url.clone(), by, guessed_at: (!shown).then(now) })
}

/// The difference that a waiting revision from a check stands for.
///
/// 0.1.0 kept no record of its own: the revision was the record for as long as it waited, and a
/// replica that still runs 0.1.0 during an upgrade works that way too.
fn waiting_difference(history: &[Revision]) -> Option<Drift> {
    let live = history.iter().find(|r| r.status == Status::Live)?;
    let found = history.iter().find(|r| r.status == Status::Pending && r.origin == "drift")?;
    Some(Drift { catalog: found.catalog_hash.clone(), tools: differing(&live.catalog, &found.catalog), since: found.created_at.clone() })
}

/// Whether a check found a difference from the live revision that still waits for a reviewer.
pub fn difference_waits(watch: &Watch, history: &[Revision]) -> bool {
    watch.drift.is_some() || waiting_difference(history).is_some()
}

/// What a service's watch has to say, given the service's revisions as they are now.
///
/// This version keeps the watch current as it goes. A replica that runs 0.1.0 does not: it puts
/// revisions live, and raises and replaces revisions from a check, without a word here. A database
/// that only 0.1.0 wrote has no watch at all. So this reads off the revisions what such a replica
/// did, and it is safe to repeat.
fn brought_up(watch: &Watch, svc: &Service, history: &[Revision]) -> Watch {
    let mut w = watch.clone();
    let live = history.iter().find(|r| r.status == Status::Live);
    // Another revision is live than the one the watch is about.
    if w.live.as_deref() != live.map(|l| l.id.as_str()) {
        match live {
            Some(l) => settle_drift(&mut w, svc, l, history),
            None => (w.drift, w.kept_over, w.live) = (None, None, None),
        }
    }
    if let Some(live) = live {
        // A reviewer rejected the content that the record is about, since this revision went live.
        let rejected =
            |d: &Drift| history.iter().any(|r| r.status == Status::Rejected && r.catalog_hash == d.catalog && r.number > live.number);
        if w.drift.as_ref().is_some_and(rejected) {
            w.drift = None;
        }
        // A difference that 0.1.0 found and raised. It may have let go of it without a review too:
        // when another revision replaced that one, 0.1.0 put the changed tools back into service.
        let open = |r: &&Revision| {
            r.number > w.seen
                && r.number > live.number
                && r.origin == "drift"
                && (r.status == Status::Pending || (r.status == Status::Superseded && r.decided_by.is_none()))
        };
        if let Some(found) = history.iter().filter(open).max_by_key(|r| r.number) {
            let kept = w.kept_over.as_ref().is_some_and(|k| k.catalog == found.catalog_hash);
            let mut tools = differing(&live.catalog, &found.catalog);
            match &mut w.drift {
                _ if kept => {}
                Some(d) if d.catalog == found.catalog_hash => {}
                // Two differences, and only the next check can say which the source has now.
                Some(d) => {
                    tools.append(&mut d.tools);
                    tools.sort_unstable();
                    tools.dedup();
                    (d.catalog, d.tools) = (found.catalog_hash.clone(), tools);
                }
                None => w.drift = Some(Drift { catalog: found.catalog_hash.clone(), tools, since: found.created_at.clone() }),
            }
        }
    }
    w.seen = w.seen.max(history.iter().map(|r| r.number).max().unwrap_or(0));
    w
}

/// A service's watch, brought in line with the service and its revisions first. `true` says that
/// this changed it.
pub async fn watch_of(db: &crate::db::Db, svc: &Service, history: &[Revision]) -> anyhow::Result<(Watch, bool)> {
    watch_with(db, svc, history, &mut None).await
}

async fn watch_with(db: &crate::db::Db, svc: &Service, history: &[Revision], updates: &mut Updates) -> anyhow::Result<(Watch, bool)> {
    let mut changed = false;
    let mut w = db
        .modify_watch(&svc.id, |w| {
            let next = brought_up(w, svc, history);
            let differs = next != *w;
            *w = next;
            changed |= differs;
            differs
        })
        .await?;
    // An address that a replica without a watch set, before the upgrade or beside this version.
    if svc.kind == ServiceKind::Http && !svc.source_url.is_empty() && w.chosen(svc).is_none() {
        let chosen = who_chose(db, svc, w.source.as_ref(), updates, true).await?;
        w = db
            .modify_watch(&svc.id, |w| {
                let missing = w.chosen(svc).is_none();
                if missing {
                    w.source = Some(chosen.clone());
                }
                missing
            })
            .await?;
        changed = true;
    } else if let Some(guess) = w.source.as_ref().filter(|c| c.url == svc.source_url && c.may_still_show()) {
        // The log did not show who set this address. It may by now.
        let earlier = Chosen { guessed_at: None, ..guess.clone() };
        let chosen = who_chose(db, svc, Some(&earlier), &mut None, false).await?;
        if chosen.guessed_at.is_none() {
            let mut replaced = false;
            w = db
                .modify_watch(&svc.id, |w| {
                    replaced = w.source.as_ref().is_some_and(|c| c.url == svc.source_url && c.guessed_at.is_some());
                    if replaced {
                        w.source = Some(chosen.clone());
                    }
                    replaced
                })
                .await?;
            changed |= replaced;
        }
    }
    Ok((w, changed))
}

/// A service's watch for a request that is about to rely on it.
pub async fn current(app: &App, svc: &Service, history: &[Revision]) -> anyhow::Result<Watch> {
    let (w, changed) = watch_of(&app.db, svc, history).await?;
    if changed {
        app.commit().await?;
    }
    Ok(w)
}

/// Brings every watch in line with its service, where a replica without watches wrote since.
///
/// It runs before anything is served and before every reload of the configuration, so what 0.1.0
/// left open counts from the first request, and what a 0.1.0 replica does during an upgrade counts
/// as soon as this replica hears of it.
pub async fn reconcile(db: &crate::db::Db) -> anyhow::Result<()> {
    let services: Vec<Service> = db.list(Table::Services).await?;
    let watches = db.watches().await?;
    let tops = db.revision_tops().await?;
    let mut changed = false;
    // The audit log is read once for all services, and only if one of them needs it.
    let mut updates = None;
    for s in &services {
        let w = watches.get(&s.id).cloned().unwrap_or_default();
        let unnamed = s.kind == ServiceKind::Http && !s.source_url.is_empty() && w.chosen(s).is_none();
        let guessed = w.source.as_ref().is_some_and(|c| c.url == s.source_url && c.may_still_show());
        if tops.get(&s.id).copied().unwrap_or(0) > w.seen || w.live != s.live_revision || unnamed || guessed {
            changed |= watch_with(db, s, &db.revisions(&s.id).await?, &mut updates).await?.1;
        }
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
        current(app, svc, &history).await?;
        // A waiting revision from a check is about to be replaced. What it found stays on record.
        if let Some(d) = waiting_difference(&history) {
            let keep = |w: &mut Watch| {
                let kept = w.kept_over.as_ref().is_some_and(|k| k.catalog == d.catalog);
                let missing = w.drift.is_none() && !kept && w.live.as_deref() == live.map(|l| l.id.as_str());
                if missing {
                    w.drift = Some(d.clone());
                }
                missing
            };
            app.db.modify_watch(&svc.id, keep).await?;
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
        // A reviewer's declaration goes along while the texts it was made for are the same. Where
        // the vendor changed the tool or the tool that undoes it, the new revision has none, and the
        // reviewer is shown what was declared before.
        let (mut declared, mut declared_before) = (BTreeMap::new(), BTreeMap::new());
        for (name, d) in live.iter().flat_map(|l| &l.declared).filter(|(name, _)| live.is_some_and(|l| l.declaration(name).is_some())) {
            if d.fits(&catalog, name) {
                declared.insert(name.clone(), d.clone());
            } else if catalog.tools.iter().any(|t| t.name == *name) {
                declared_before.insert(name.clone(), d.clone());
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
            declared,
            declared_before,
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
            // This revision is accounted for. One that the watch has not seen comes from a replica without watches.
            let seen = |w: &mut Watch| {
                let behind = w.seen < r.number;
                w.seen = w.seen.max(r.number);
                behind
            };
            app.db.modify_watch(&svc.id, seen).await?;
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
    // A scheduled check got its copy of the service a while ago, with the source address it had then.
    let Some(svc) = &app.db.get::<Service>(Table::Services, &svc.id).await? else {
        anyhow::bail!("the service was deleted");
    };
    let history = app.db.revisions(&svc.id).await?;
    let live = history.iter().find(|r| r.status == Status::Live);
    // What agents use is what has to be watched, whatever else is waiting for review. Before anything
    // is live, that is the revision waiting.
    let done = |result: &str, message: String| DriftCheck { at: now(), result: result.into(), message };
    // Where people sign in for an upstream MCP server, what the server says about that is read
    // again first. It is compared whether or not the tools can be read just now.
    if let Err(e) = sign_in_check(app, svc).await {
        tracing::warn!(service = %svc.slug, error = %e, "cannot note what an MCP server says about signing in");
    }
    let Some(target) = live.or_else(|| history.iter().find(|r| r.status == Status::Pending)) else {
        // An MCP server where people sign in has nothing to compare before its reading account
        // has listed the tools. A check reads them then, if the account is connected by now.
        if history.is_empty() && crate::connections::settings(svc.identity.as_ref()).is_some_and(|set| set.for_mcp()) {
            return match first_read(app, svc, asked_by.unwrap_or(GATEWAY)).await {
                Ok(Some(r)) => note_check(app, svc, done("changed", format!("Revision {} is waiting for review.", r.number))).await,
                Ok(None) => Ok(done("unchanged", String::new())),
                // Noted on the service already.
                Err(e) => Ok(done("error", e.to_string())),
            };
        }
        anyhow::bail!("there is no revision to compare with");
    };
    current(app, svc, &history).await?;
    let (catalog, reader_by) = match fetch(app, svc, &target.base_url).await {
        Ok(read) => (read.catalog, read.reader_by),
        // Nothing was learned, so a recorded difference stays as it is.
        Err(e) => return note_check(app, svc, done("error", e.to_string())).await,
    };
    let hash = catalog.hash();
    let same = |r: &&Revision| r.catalog_hash == hash && r.base_url == target.base_url;
    if hash == target.catalog_hash {
        record_difference(app, svc, live, None).await?;
        return note_check(app, svc, done("unchanged", String::new())).await;
    }
    // Reading the source can take a while. What a reviewer decided in the meantime counts.
    let watch = app.db.watch(&svc.id).await?;
    // A reviewer decided against this content while this revision was live, by rejecting it or by
    // keeping the live revision instead. It is not raised again. A decision from the time when
    // another revision was live was about another difference, and says nothing here.
    let since_live = |r: &&Revision| live.is_none_or(|l| r.number > l.number);
    let rejected = history.iter().filter(same).filter(since_live).any(|r| r.status == Status::Rejected);
    let kept = watch.kept_over.as_ref().is_some_and(|k| k.catalog == hash && live.is_some_and(|l| k.holds_for(l)));
    let decided = rejected || kept;
    if decided {
        record_difference(app, svc, live, None).await?;
        return note_check(app, svc, done("changed", String::new())).await;
    }
    // The record comes before the revision. Whatever happens to the revision, or to the attempt to
    // store it, the changed tools are withheld from here on where the service asks for that.
    let known = watch.drift.as_ref().filter(|d| d.catalog == hash);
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
            let mut authors = source_choosers(&app.db, svc, &watch, &target.base_url).await?;
            authors.extend(asked_by.map(String::from));
            // What a server where people sign in lists depends on the account it is listed with.
            authors.extend(reader_by);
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

/// Reads again where people sign in for an upstream MCP server whose addresses the gateway read
/// itself, and notes when the server names other addresses than the service is set to.
///
/// People who are connected go on renewing their tokens at the addresses that were approved.
/// While the note stands and no reviewer has kept those addresses, nobody new is signed in. A
/// reading that fails says nothing: what was noted before stays.
pub async fn sign_in_check(app: &App, svc: &Service) -> anyhow::Result<()> {
    use crate::domain::SignInMoved;
    let read = crate::connections::settings(svc.identity.as_ref()).filter(|set| set.for_mcp() && !set.found_at.is_empty());
    let Some(set) = read else { return Ok(()) };
    let found = match crate::discovery::probe(app, set.resource).await {
        Ok(found) => found,
        Err(e) => {
            tracing::info!(service = %svc.slug, reason = e.words(), "what an MCP server says about signing in could not be read");
            return Ok(());
        }
    };
    let (mark, approved) = (found.mark(), set.addresses_mark());
    let (mut noted, mut changed) = (None, false);
    app.db
        .modify_watch(&svc.id, |w| {
            let next = match &w.sign_in {
                _ if mark == approved => None,
                // The same addresses as at the last check: since when, and what a reviewer decided, stay.
                Some(known) if known.mark == mark => Some(known.clone()),
                _ => Some(SignInMoved {
                    issuer: found.issuer.clone(),
                    authorization_url: found.authorization_url.clone(),
                    token_url: found.token_url.clone(),
                    revocation_url: found.revocation_url.clone(),
                    mark: mark.clone(),
                    since: now(),
                    kept_by: None,
                }),
            };
            changed = w.sign_in != next;
            w.sign_in = next.clone();
            noted = next;
            changed
        })
        .await?;
    if !changed {
        return Ok(());
    }
    app.commit().await?;
    let named = |issuer: &str, authorization_url: &str, token_url: &str, revocation_url: &str| json!({ "issuer": issuer, "authorization_url": authorization_url, "token_url": token_url, "revocation_url": revocation_url });
    let approved = named(set.issuer, set.authorization_url, set.token_url, set.revocation_url);
    let (action, detail) = match &noted {
        Some(m) => (
            "sign_in.moved",
            json!({ "read_at": set.found_at, "approved": approved, "mark": m.mark,
                "named_by_the_server": named(&m.issuer, &m.authorization_url, &m.token_url, &m.revocation_url) }),
        ),
        None => ("sign_in.back", json!({ "read_at": set.found_at, "approved": approved })),
    };
    app.audit
        .record(Event {
            kind: "system",
            actor: GATEWAY.into(),
            action: action.into(),
            target: svc.slug.clone(),
            outcome: "ok".into(),
            detail,
        })
        .await?;
    Ok(())
}

/// Sets or ends the record of an unreviewed difference between the source and the live revision `live`.
///
/// `false` means the record is not what was asked for: another revision went live meanwhile, so
/// the comparison was with the wrong one, or a reviewer has just decided to keep the live revision
/// over this very content.
async fn record_difference(app: &App, svc: &Service, live: Option<&Revision>, record: Option<Drift>) -> anyhow::Result<bool> {
    let (mut moved, mut stands) = (false, false);
    // The watch is changed as it is stored now, not as it was when the check began.
    app.db
        .modify_watch(&svc.id, |w| {
            let still = w.live.as_deref() == live.map(|l| l.id.as_str());
            let kept = record.as_ref().is_some_and(|r| w.kept_over.as_ref().is_some_and(|k| k.catalog == r.catalog));
            moved = still && !kept && w.drift != record;
            if moved {
                w.drift = record.clone();
            }
            stands = w.drift == record;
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

/// Makes a watch be about the revision that has gone live.
///
/// A reviewer's decision against a change was made while another revision was live. It goes over to
/// this one only when the two are the same in everything a call depends on, and otherwise it ends:
/// the same content at the source is then a difference again, which a reviewer decides about again.
/// A decision that is taken over keeps its person and its time, and says which revision it was
/// taken over for. It never ends the record of a difference that nobody has decided about.
/// The record of an unreviewed difference ends if the reviewer approved what the source says. It
/// ends too when an MCP server at another address goes live, because the record was about the
/// tools at the address that is no longer read. Otherwise the source still differs from what is
/// now live, and the tools it differs in stay withheld.
fn settle_drift(w: &mut Watch, svc: &Service, approved: &Revision, history: &[Revision]) {
    let before = w.live.replace(approved.id.clone());
    let held = |k: &Kept| before.as_deref().is_some_and(|b| k.live == b || k.carried_to.as_deref() == Some(b));
    w.kept_over =
        w.kept_over.take().filter(|k| held(k) && k.carries_to(approved, svc)).map(|k| Kept { carried_to: Some(approved.id.clone()), ..k });
    let Some(d) = &mut w.drift else { return };
    let found: Vec<&Revision> = history.iter().filter(|r| r.catalog_hash == d.catalog).collect();
    let here = found.iter().find(|r| r.base_url == approved.base_url);
    if d.catalog == approved.catalog_hash || (svc.kind == ServiceKind::Mcp && here.is_none() && !found.is_empty()) {
        w.drift = None;
    } else if let Some(found) = here.or(found.first()) {
        d.tools = differing(&approved.catalog, &found.catalog);
    }
}

/// How often a replica asks the database for stops and for a newer configuration. A stop that one
/// replica took holds on the others after at most this long and the time the question takes.
const REFRESH_EVERY: std::time::Duration = std::time::Duration::from_millis(500);

/// Keeps this replica current. It does nothing else, so that no other work can hold up a stop.
async fn keep_current(app: App) {
    let mut tick = tokio::time::interval(REFRESH_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let (mut failing, mut stale) = (false, false);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = app.shutdown.cancelled() => return,
        }
        match app.refresh().await {
            Ok(()) => failing = false,
            // Said once for each outage, not twice a second.
            Err(e) if !failing => {
                failing = true;
                tracing::warn!(error = %e, "cannot check for stops and configuration changes; serving the last known state for a while");
            }
            Err(_) => {}
        }
        app.note_config_age().await;
        if app.stale() != stale {
            stale = !stale;
            if stale {
                let limit = app.config.max_config_age;
                tracing::error!(
                    limit,
                    "the configuration could not be confirmed for longer than the limit; refusing agent traffic until it can"
                );
                app.note_stale();
            }
        }
    }
}

/// Keeps this replica current and runs the periodic work.
pub async fn background(app: App) {
    tokio::spawn(keep_current(app.clone()));
    // After the start, not during it: on a large log this takes a while.
    tokio::spawn({
        let db = app.db.clone();
        async move { db.index_audit_by_actor().await }
    });
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut n: u64 = 0;
    let mut reported = false;
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = app.shutdown.cancelled() => {
                // What was counted and not yet recorded goes into the log before the process ends.
                app.record_refused(i64::MAX).await;
                return;
            }
        }
        n += 1;
        let now = chrono::Utc::now().timestamp();
        app.record_refused(now).await;
        // The calls this replica has at upstreams, for an operator who stops an agent or a service on another one.
        let (mine, services) = (app.at_upstreams(), app.at_services());
        let any = !mine.is_empty() || !services.is_empty();
        if any || reported {
            let _ = app.db.report(&app.replica, now, &json!({ "at_upstream": mine, "at_service": services }).to_string()).await;
            reported = any;
        }
        // Requests that nobody decided in time are ended, by whichever replica gets to them first.
        if n.is_multiple_of(5) {
            crate::approvals::sweep(&app, n.is_multiple_of(3600)).await;
        }
        // Kept arguments whose time ended while no replica ran are erased as soon as one starts.
        if n == 1 || n.is_multiple_of(5) {
            crate::undo::sweep(&app, n.is_multiple_of(3600)).await;
        }
        if n.is_multiple_of(3600) {
            crate::signin::sweep(&app).await;
        }
        // Accounts that nobody used for long, and those of a service that is gone.
        if n == 1 || n.is_multiple_of(3600) {
            crate::connections::sweep(&app).await;
        }
        // Audit records past their time go, two minutes after the start and every hour from then.
        if n % 3600 == 120 {
            crate::retention::pass(&app, now).await;
        }
        if n.is_multiple_of(60) {
            let _ = app.db.forget_replicas(now - 300).await;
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

pub async fn check_all(app: App) {
    let Ok(services) = app.db.list::<Service>(Table::Services).await else { return };
    for s in services.iter().filter(|s| s.kind == ServiceKind::Mcp || !s.source_url.is_empty()) {
        if app.shutdown.is_cancelled() {
            return;
        }
        // A service is stopped because its API or its credential is in doubt. A check can carry
        // the stored credential, or the reading account's token, to that API, so the gateway
        // makes none on its own while the stop holds. A person who asks for a check gets one.
        if app.service_stopped(&s.id) {
            continue;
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
        let names = |by: &[&str]| by.iter().map(|x| format!("operator:{x}")).collect::<Vec<_>>();
        // Nobody changed the service: whoever registered it chose the source.
        assert_eq!(source_setters(&svc, bob(), &[], None), (names(&["bob"]), true));
        // Every change shows today's address. The first may have set it, or only a setting. Both count.
        let log = [
            update("2026-12-27T10:00:00.000Z", "shop", "operator:ann", now),
            update("2026-12-28T10:00:00.000Z", "shop", "operator:cat", now),
        ];
        assert_eq!(source_setters(&svc, bob(), &log, None), (names(&["ann", "bob"]), true));
        // The log shows another address first: the change after it set today's, and nobody else did.
        let log = [
            update("2026-12-27T10:00:00.000Z", "shop", "operator:ann", then),
            update("2026-12-28T10:00:00.000Z", "shop", "operator:cat", now),
            update("2026-12-29T10:00:00.000Z", "shop", "operator:dan", now),
        ];
        assert_eq!(source_setters(&svc, bob(), &log, None), (names(&["cat"]), true));
        // The log's last word is another address than the service has: it cannot say, so everyone counts.
        let log = [
            update("2026-12-27T10:00:00.000Z", "shop", "operator:ann", now),
            update("2026-12-28T10:00:00.000Z", "shop", "operator:cat", then),
        ];
        assert_eq!(source_setters(&svc, bob(), &log, None), (names(&["ann", "bob", "cat"]), false));
        // Records of another service, and of one that had this name before, do not count.
        let log = [
            update("2026-12-27T10:00:00.000Z", "other", "operator:eve", now),
            update("2026-12-25T10:00:00.000Z", "shop", "operator:old", now),
        ];
        assert_eq!(source_setters(&svc, bob(), &log, None), (names(&["bob"]), true));
        // Nothing to go by.
        assert_eq!(source_setters(&svc, None, &[], None), (vec![], true));
        // The watch knows who chose an earlier address, so someone changed it since. While the log
        // does not show that change, it cannot say who, and everyone it could have been counts.
        let earlier = Chosen { url: then.into(), by: names(&["fay"]), guessed_at: None };
        assert_eq!(source_setters(&svc, bob(), &[], Some(&earlier)), (names(&["bob", "fay"]), false));
        let log = [update("2026-12-27T10:00:00.000Z", "shop", "operator:ann", now)];
        assert_eq!(source_setters(&svc, bob(), &log, Some(&earlier)), (names(&["ann", "bob"]), true));
    }
}
