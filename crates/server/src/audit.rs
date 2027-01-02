//! Tamper-evident audit log.
//!
//! Each process writes its own chain. A record's hash is an HMAC over the previous
//! hash and the record, keyed by the master key, so someone with database access
//! alone cannot edit, insert or remove a record in the middle unnoticed. A chain
//! opens by recording the heads of the chains before it, which exposes later
//! truncation of those. Truncating the newest chain can only be caught by
//! comparing with the copy in the process log.
//!
//! Records can be removed for their age, the oldest part of a chain at a time. What is left in
//! their place is a checkpoint: how many records there were, the hash of the last one, which the
//! next record is chained to, and its time, signed with the same key. Verification starts there.
//! Each removal is also a record, so a checkpoint that is taken away or put back is seen for as
//! long as that record is kept.

use crate::crypto::Keys;
use crate::db::{AuditRow, Checkpoint, Db};
use crate::domain::now;
use kronborg_compiler::canonical;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

#[derive(Debug, Clone)]
pub struct Event {
    /// `call` for tool calls, `admin` for changes, `system` for the gateway itself.
    pub kind: &'static str,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub detail: Value,
}

/// A change that is stored in one transaction with its record: both are there afterwards, or
/// neither. For a change that something else may act on at once, on another replica, so that the
/// record can never be the later of the two and never be missing.
#[derive(Debug, Clone)]
pub enum Together {
    /// An approver's decision on a request that still waits. `until` is how long the decision holds.
    Decision { id: String, approve: bool, doc: String, now: i64, until: i64 },
    /// The end of a request whose time is over.
    Expiry { id: String, now: i64 },
    /// An approver starts to take a call back. It applies only while nobody else has, so that of
    /// many who press at once one goes on. `again` also takes a call whose last undo has no known end.
    UndoStart { id: String, doc: String, now: i64, again: bool },
    /// What became of an undo that was started: `done`, `open` for one that may be tried again, or
    /// `unknown`. A finished one empties the kept arguments.
    UndoEnd { id: String, doc: String, status: &'static str },
    /// A console session that begins, with the record of the sign-in. Without the record nobody is signed in.
    Session(Box<crate::db::SessionRow>),
    /// An account connected at an API, in place of the one its owner had there, with the record of it.
    Connection(Box<crate::db::ConnectionRow>),
    /// The end of a connection: its tokens leave the database with the record of why. It applies to the one that ends it.
    ConnectionEnd { id: String },
    /// The oldest records of a chain are removed, after `from` and through the checkpoint's number,
    /// and the checkpoint takes their place. It applies only while the chain is as it was found:
    /// those records all there, and its checkpoint at `from`.
    Removal { from: i64, checkpoint: Box<Checkpoint> },
}

/// What became of a change that was to be stored with its record.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Stored {
    /// Both are stored.
    Yes,
    /// The change found nothing to change any more. Nothing was stored.
    NoLonger,
    /// The database did not take it. Nothing was stored, and nothing will be: a change is not
    /// made later than it was asked for.
    Failed,
}

/// What the sender of a record waits for, if anything.
enum Done {
    Nothing,
    /// Told once the record is committed.
    Written(oneshot::Sender<()>),
    /// Told what became of the change. Where it was not made, nothing was stored, the record included.
    Changed(Together, oneshot::Sender<Stored>),
}

type Item = (Event, String, Done);

#[derive(Clone)]
pub struct Audit {
    tx: mpsc::Sender<Item>,
}

#[derive(Debug, thiserror::Error)]
#[error("the audit log is not accepting records")]
pub struct AuditUnavailable;

impl Audit {
    pub async fn start(db: Db, keys: Keys) -> anyhow::Result<(Self, tokio::task::JoinHandle<()>)> {
        Self::start_exporting(db, keys, None).await
    }

    /// As `start`, and every signed record of a call is also handed to the span exporter.
    pub async fn start_exporting(
        db: Db,
        keys: Keys,
        export: Option<crate::otel::Export>,
    ) -> anyhow::Result<(Self, tokio::task::JoinHandle<()>)> {
        let heads = db.audit_heads().await?;
        let (tx, rx) = mpsc::channel(8_192);
        let chain = uuid::Uuid::now_v7().to_string();
        let task = tokio::spawn(write_loop(db, keys, chain, rx, export));
        let audit = Self { tx };
        let heads: Vec<Value> = heads.iter().map(|(c, s, h)| json!({ "chain": c, "seq": s, "hash": h })).collect();
        audit
            .record(Event {
                kind: "system",
                actor: "gateway".into(),
                action: "chain.open".into(),
                target: "audit".into(),
                outcome: "ok".into(),
                detail: json!({ "previous": heads, "version": env!("CARGO_PKG_VERSION") }),
            })
            .await?;
        Ok((audit, task))
    }

    /// Reserves room before the work happens, so a call that cannot be recorded never runs.
    pub async fn reserve(&self) -> Result<Slot, AuditUnavailable> {
        let permit = tokio::time::timeout(Duration::from_secs(2), self.tx.clone().reserve_owned())
            .await
            .map_err(|_| AuditUnavailable)?
            .map_err(|_| AuditUnavailable)?;
        Ok(Slot { permit })
    }

    pub async fn record(&self, e: Event) -> Result<(), AuditUnavailable> {
        self.reserve().await?.fill(e);
        Ok(())
    }
}

pub struct Slot {
    permit: mpsc::OwnedPermit<Item>,
}

tokio::task_local! {
    /// The run of `kronborg apply` that the request being answered belongs to: a digest of its files.
    pub static APPLY: String;
}

/// The header by which `kronborg apply` names its run on every request: the SHA-256 of its files, in hex.
pub const APPLY_HEADER: &str = "x-kronborg-apply";

/// A record of a change made by a run of `kronborg apply` names the run, by the digest of its
/// files and nothing of their content. It is otherwise the record of the same change made by hand.
fn of_run(mut e: Event) -> Event {
    if let Ok(run) = APPLY.try_with(String::clone) {
        if e.detail.is_null() {
            e.detail = json!({});
        }
        if let Some(detail) = e.detail.as_object_mut() {
            detail.insert("apply".into(), run.into());
        }
    }
    e
}

impl Slot {
    pub fn fill(self, e: Event) {
        self.permit.send((of_run(e), now(), Done::Nothing));
    }

    /// Resolves once the record is committed.
    pub fn fill_sync(self, e: Event) -> oneshot::Receiver<()> {
        let (tx, rx) = oneshot::channel();
        self.permit.send((of_run(e), now(), Done::Written(tx)));
        rx
    }

    /// Stores a change and its record in one transaction, and resolves to what became of them.
    /// Where the change was not made there is no record either.
    pub fn fill_with(self, e: Event, change: Together) -> oneshot::Receiver<Stored> {
        let (tx, rx) = oneshot::channel();
        self.permit.send((of_run(e), now(), Done::Changed(change, tx)));
        rx
    }
}

fn body(r: &AuditRow) -> String {
    canonical(&json!({
        "chain": r.chain, "seq": r.seq, "at": r.at, "kind": r.kind, "actor": r.actor,
        "action": r.action, "target": r.target, "outcome": r.outcome, "detail": r.detail,
    }))
}

/// Writes records, and does not give up: records are never dropped. While the database is down
/// the channel fills and calls are refused.
async fn store(db: &Db, rows: &mut Vec<AuditRow>, waiting: &mut Vec<oneshot::Sender<()>>) {
    if !rows.is_empty() {
        let mut delay = Duration::from_millis(100);
        while let Err(e) = db.insert_audit(rows).await {
            tracing::error!(error = %e, records = rows.len(), "cannot write the audit log; retrying");
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(10));
        }
        rows.clear();
    }
    for w in waiting.drain(..) {
        let _ = w.send(());
    }
}

/// Stores a change with its record. It is tried once: a record of something that happened is
/// written however long that takes, but a change that the database does not take is not made later.
///
/// A commit can go through and its answer be lost. Whether the record is there says which it was,
/// and the chain cannot go on before that is known: its next record takes this number or the next.
async fn store_with(db: &Db, row: &AuditRow, change: &Together) -> Stored {
    let failed = match db.insert_audit_with(row, change).await {
        Ok(true) => return Stored::Yes,
        Ok(false) => return Stored::NoLonger,
        Err(e) => e,
    };
    tracing::error!(error = %failed, "cannot write a change and its audit record");
    let mut delay = Duration::from_millis(100);
    loop {
        match db.audit_has(&row.chain, row.seq).await {
            Ok(true) => return Stored::Yes,
            Ok(false) => return Stored::Failed,
            Err(e) => {
                tracing::error!(error = %e, "cannot read the audit log; asking again");
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(10));
            }
        }
    }
}

async fn write_loop(db: Db, keys: Keys, chain: String, mut rx: mpsc::Receiver<Item>, export: Option<crate::otel::Export>) {
    let (spans, sender) = export.unzip();
    let (mut seq, mut prev) = (0i64, String::new());
    let mut batch = Vec::with_capacity(256);
    // The whole record, so that a copy of the process log is a copy of the audit log. A record
    // holds no argument values and no secrets, so neither does this line.
    let said = |row: &AuditRow| {
        tracing::info!(target: "audit", chain = %row.chain, seq = row.seq, at = %row.at, kind = %row.kind, actor = %row.actor,
            action = %row.action, on = %row.target, outcome = %row.outcome, detail = %row.detail, hash = %row.hash, "audit");
        if let Some(spans) = &spans {
            spans.observe(row);
        }
    };
    while rx.recv_many(&mut batch, 256).await > 0 {
        let mut waiting = vec![];
        let mut rows = Vec::with_capacity(batch.len());
        for (e, at, done) in batch.drain(..) {
            let mut row = AuditRow {
                chain: chain.clone(),
                seq: seq + 1,
                at,
                kind: e.kind.into(),
                actor: e.actor,
                action: e.action,
                target: e.target,
                outcome: e.outcome,
                detail: e.detail,
                hash: String::new(),
            };
            row.hash = keys.audit_mac(&prev, &body(&row));
            match done {
                Done::Changed(change, answer) => {
                    // In its place in the chain: what came before it is written first. The record
                    // takes its number only if the change applied, so the chain has no gap.
                    store(&db, &mut rows, &mut waiting).await;
                    let stored = store_with(&db, &row, &change).await;
                    if stored == Stored::Yes {
                        (seq, prev) = (row.seq, row.hash.clone());
                        said(&row);
                    }
                    let _ = answer.send(stored);
                }
                done => {
                    (seq, prev) = (row.seq, row.hash.clone());
                    said(&row);
                    rows.push(row);
                    if let Done::Written(w) = done {
                        waiting.push(w);
                    }
                }
            }
        }
        store(&db, &mut rows, &mut waiting).await;
    }
    // The last spans go out before the gateway ends, within a time that shutting down can afford.
    drop(spans);
    if let Some(sender) = sender {
        let _ = tokio::time::timeout(Duration::from_secs(5), sender).await;
    }
}

/// The signature of a checkpoint. It begins with a word that no record's signature begins with:
/// a record is signed after the hash before it, or after nothing.
fn checkpoint_mac(mac: &dyn Fn(&str, &str) -> String, c: &Checkpoint) -> String {
    mac("checkpoint", &canonical(&json!({ "chain": c.chain, "seq": c.seq, "hash": c.hash, "through": c.through, "made": c.made })))
}

/// Whether the audit log in this database was written with this key, judged by the first thing of
/// its newest chain that is still there. `None` when there is no record yet. Changes nothing.
pub async fn key_fits(db: &Db, keys: &Keys) -> anyhow::Result<Option<bool>> {
    let mac = |prev: &str, body: &str| keys.audit_mac(prev, body);
    Ok(match db.audit_newest().await? {
        None => None,
        Some((_, Some(c))) => Some(checkpoint_mac(&mac, &c) == c.mac),
        Some((chain, None)) => db.audit_first(&chain).await?.map(|r| mac("", &body(&r)) == r.hash),
    })
}

/// Whether the first thing of a chain that is still there verifies under `mac`: its checkpoint
/// where it has one, otherwise its first record. `mac` takes the hash before and the body, as
/// `Keys::audit_mac` does. For telling which key a chain was written with.
pub async fn chain_fits(db: &Db, chain: &str, mac: &dyn Fn(&str, &str) -> String) -> anyhow::Result<bool> {
    if let Some(c) = db.audit_checkpoint(chain).await? {
        return Ok(checkpoint_mac(mac, &c) == c.mac);
    }
    Ok(db.audit_first(chain).await?.is_some_and(|r| mac("", &body(&r)) == r.hash))
}

/// What a pass that removes old records did.
#[derive(Debug, Default)]
pub struct Removed {
    pub records: i64,
    /// Chains that were left whole because their oldest part does not verify, and why.
    pub refused: Vec<(String, String)>,
}

/// How many records one removal takes. Each is one short transaction in the writer's own order,
/// so records of calls are written between two of them.
const STEP: i64 = 20_000;

/// Removes from every chain its records from before `before`, the oldest part and nothing after
/// the first record that is younger, and leaves a checkpoint in their place.
///
/// The part to be removed is verified first, all of it. A checkpoint vouches for what it replaces,
/// so one made over a record that was changed would sign the change away. Such a chain is left
/// whole and named in the answer.
pub async fn remove_before(db: &Db, keys: &Keys, audit: &Audit, before: &str) -> anyhow::Result<Removed> {
    remove_in_steps(db, keys, audit, before, STEP).await
}

/// As `remove_before`, with at most `step` records to a removal.
pub async fn remove_in_steps(db: &Db, keys: &Keys, audit: &Audit, before: &str, step: i64) -> anyhow::Result<Removed> {
    let mac = |prev: &str, body: &str| keys.audit_mac(prev, body);
    let mut out = Removed::default();
    for chain in db.audit_chains().await? {
        let at = db.audit_checkpoint(&chain).await?;
        if let Some(c) = &at
            && checkpoint_mac(&mac, c) != c.mac
        {
            out.refused.push((chain, "its checkpoint was altered".into()));
            continue;
        }
        let (mut prev, mut seq) = at.map(|c| (c.hash, c.seq)).unwrap_or_default();
        let mut from = seq;
        // Where each removal ends: the record's number, hash and time.
        let mut ends: Vec<(i64, String, String)> = vec![];
        let (mut last, mut problem) = (None, None);
        'pages: loop {
            let page = db.audit_page(&chain, seq).await?;
            if page.is_empty() {
                break;
            }
            for r in page {
                if r.seq != seq + 1 {
                    problem = Some(format!("records {} to {} are missing", seq + 1, r.seq - 1));
                    break 'pages;
                }
                if mac(&prev, &body(&r)) != r.hash {
                    problem = Some(format!("record {} was altered", r.seq));
                    break 'pages;
                }
                // The time is read after the signature was found good: it is part of what is signed.
                if r.at.as_str() >= before {
                    break 'pages;
                }
                (prev, seq) = (r.hash.clone(), r.seq);
                if (seq - from) % step.max(1) == 0 {
                    ends.push((r.seq, r.hash, r.at));
                    last = None;
                } else {
                    last = Some((r.seq, r.hash, r.at));
                }
            }
        }
        if let Some(problem) = problem {
            // Another replica may have removed records while this one read them. Then the
            // checkpoint has moved, nothing is wrong, and that replica goes on with this chain.
            if db.audit_checkpoint(&chain).await?.map_or(0, |c| c.seq) == from {
                out.refused.push((chain, problem));
            }
            continue;
        }
        ends.extend(last);
        for (seq, hash, through) in ends {
            let mut c = Checkpoint { chain: chain.clone(), seq, hash, through, made: now(), mac: String::new() };
            c.mac = checkpoint_mac(&mac, &c);
            let event = Event {
                kind: "system",
                actor: "gateway".into(),
                action: "audit.remove".into(),
                target: chain.clone(),
                outcome: "ok".into(),
                detail: json!({ "chain": c.chain, "seq": c.seq, "hash": c.hash, "through": c.through, "removed": seq - from, "before": before }),
            };
            let change = Together::Removal { from, checkpoint: Box::new(c) };
            match audit.reserve().await?.fill_with(event, change).await {
                Ok(Stored::Yes) => {
                    out.records += seq - from;
                    from = seq;
                }
                // Another replica was there first, or the database did not take it. The next pass goes on.
                _ => break,
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Serialize)]
pub struct ChainReport {
    pub chain: String,
    /// The records that are there.
    pub records: i64,
    pub ok: bool,
    pub problem: Option<String>,
    pub head: String,
    /// How many of the chain's oldest records were removed for their age. Verification started after them.
    pub removed: i64,
    /// The time of the last removed record, and when it was removed.
    pub removed_through: Option<String>,
    pub removed_at: Option<String>,
}

/// What a verified record says about another chain.
struct Anchor {
    hash: String,
    by: String,
    /// The record says that the chain's records through this one were removed. Otherwise: that this
    /// record was the chain's last when the other chain opened.
    removed: bool,
}

pub async fn verify(db: &Db, keys: &Keys) -> anyhow::Result<Vec<ChainReport>> {
    let mac = |prev: &str, body: &str| keys.audit_mac(prev, body);
    let mut reports = vec![];
    let mut anchors: HashMap<(String, i64), Anchor> = HashMap::new();
    let mut seen: HashMap<(String, i64), String> = HashMap::new();
    let mut checkpoints: HashMap<String, Checkpoint> = db.audit_checkpoints().await?.into_iter().map(|c| (c.chain.clone(), c)).collect();
    let mut chains = db.audit_chains().await?;
    // Later chains vouch for earlier ones, and chain ids sort by time.
    chains.sort_unstable_by(|a, b| b.cmp(a));
    for chain in chains {
        // Records can be removed while they are read here. Then the checkpoint has moved, and the
        // chain is read again from where it is now.
        let (at, from, seq, prev, problem) = loop {
            let at = checkpoints.get(&chain).cloned();
            let (mut prev, mut seq) = at.as_ref().map(|c| (c.hash.clone(), c.seq)).unwrap_or_default();
            let from = seq;
            let mut problem = at.as_ref().filter(|c| checkpoint_mac(&mac, c) != c.mac).map(|_| "its checkpoint was altered".to_string());
            'pages: while problem.is_none() {
                let page = db.audit_page(&chain, seq).await?;
                if page.is_empty() {
                    break;
                }
                for r in page {
                    if r.seq != seq + 1 {
                        problem = Some(format!("records {} to {} are missing", seq + 1, r.seq - 1));
                        break 'pages;
                    }
                    if mac(&prev, &body(&r)) != r.hash {
                        problem = Some(format!("record {} was altered", r.seq));
                        break 'pages;
                    }
                    let said: Vec<&Value> = match r.action.as_str() {
                        "chain.open" => r.detail["previous"].as_array().into_iter().flatten().collect(),
                        "audit.remove" => vec![&r.detail],
                        _ => vec![],
                    };
                    for p in said {
                        if let (Some(c), Some(s), Some(h)) = (p["chain"].as_str(), p["seq"].as_i64(), p["hash"].as_str()) {
                            // What says that records were removed stays, whatever else is said of the same record.
                            let removed = r.action == "audit.remove";
                            if removed || !anchors.get(&(c.to_string(), s)).is_some_and(|a| a.removed) {
                                anchors.insert((c.into(), s), Anchor { hash: h.into(), by: chain.clone(), removed });
                            }
                        }
                    }
                    let key = (chain.clone(), r.seq);
                    if anchors.contains_key(&key) {
                        seen.insert(key, r.hash.clone());
                    }
                    (prev, seq) = (r.hash, r.seq);
                }
            }
            if problem.is_some()
                && let Some(now) = db.audit_checkpoint(&chain).await?
                && now.seq != from
            {
                checkpoints.insert(chain.clone(), now);
                continue;
            }
            break (at, from, seq, prev, problem);
        };
        reports.push(ChainReport {
            chain,
            records: seq - from,
            ok: problem.is_none(),
            problem,
            head: prev,
            removed: from,
            removed_through: at.as_ref().map(|c| c.through.clone()),
            removed_at: at.map(|c| c.made),
        });
    }
    // A removal that was recorded after the checkpoints were read: they are read once more for what does not fit.
    let mut fresh: Option<HashMap<String, Checkpoint>> = None;
    let doubtful: Vec<(String, i64)> = anchors.keys().cloned().collect();
    for (chain, seq) in &doubtful {
        let a = &anchors[&(chain.clone(), *seq)];
        let fits = |at: Option<&Checkpoint>| match at {
            Some(c) if c.seq > *seq => Some(true),
            Some(c) if c.seq == *seq => Some(c.hash == a.hash),
            _ => None,
        };
        let mut by_checkpoint = fits(checkpoints.get(chain));
        if by_checkpoint != Some(true) {
            if fresh.is_none() {
                fresh = Some(db.audit_checkpoints().await?.into_iter().map(|c| (c.chain.clone(), c)).collect());
            }
            by_checkpoint = fits(fresh.as_ref().and_then(|f| f.get(chain)));
        }
        let msg = if a.removed {
            // The checkpoint is where the record says, or further on.
            if by_checkpoint == Some(true) {
                continue;
            }
            format!(
                "chain {} recorded that records through {seq} were removed, but the checkpoint that says so is gone or different now",
                a.by
            )
        } else {
            let there = match by_checkpoint {
                Some(there) => there,
                None => match seen.get(&(chain.clone(), *seq)) {
                    Some(hash) => *hash == a.hash,
                    // Not read yet when the record that names it was: a chain that is younger than the one that speaks of it.
                    None => db.audit_hash(chain, *seq).await?.is_some_and(|hash| hash == a.hash),
                },
            };
            if there {
                continue;
            }
            format!("record {seq} existed when chain {} opened, but is gone or different now", a.by)
        };
        match reports.iter_mut().find(|r| r.chain == *chain) {
            Some(r) if r.ok => (r.ok, r.problem) = (false, Some(msg)),
            Some(_) => {}
            None => reports.push(ChainReport {
                chain: chain.clone(),
                records: 0,
                ok: false,
                problem: Some(msg),
                head: String::new(),
                removed: 0,
                removed_through: None,
                removed_at: None,
            }),
        }
    }
    Ok(reports)
}
