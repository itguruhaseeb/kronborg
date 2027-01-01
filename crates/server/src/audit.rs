//! Tamper-evident audit log.
//!
//! Each process writes its own chain. A record's hash is an HMAC over the previous
//! hash and the record, keyed by the master key, so someone with database access
//! alone cannot edit, insert or remove a record in the middle unnoticed. A chain
//! opens by recording the heads of the chains before it, which exposes later
//! truncation of those. Truncating the newest chain can only be caught by
//! comparing with the copy in the process log.

use crate::crypto::Keys;
use crate::db::{AuditRow, Db};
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

impl Slot {
    pub fn fill(self, e: Event) {
        self.permit.send((e, now(), Done::Nothing));
    }

    /// Resolves once the record is committed.
    pub fn fill_sync(self, e: Event) -> oneshot::Receiver<()> {
        let (tx, rx) = oneshot::channel();
        self.permit.send((e, now(), Done::Written(tx)));
        rx
    }

    /// Stores a change and its record in one transaction, and resolves to what became of them.
    /// Where the change was not made there is no record either.
    pub fn fill_with(self, e: Event, change: Together) -> oneshot::Receiver<Stored> {
        let (tx, rx) = oneshot::channel();
        self.permit.send((e, now(), Done::Changed(change, tx)));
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

/// Whether the audit log in this database was written with this key, judged by the first record
/// of its newest chain. `None` when there is no record yet. Reads one record and changes nothing.
pub async fn key_fits(db: &Db, keys: &Keys) -> anyhow::Result<Option<bool>> {
    let Some(chain) = db.audit_chains().await?.pop() else { return Ok(None) };
    Ok(db.audit_first(&chain).await?.map(|r| keys.audit_mac("", &body(&r)) == r.hash))
}

#[derive(Debug, Serialize)]
pub struct ChainReport {
    pub chain: String,
    pub records: i64,
    pub ok: bool,
    pub problem: Option<String>,
    pub head: String,
}

pub async fn verify(db: &Db, keys: &Keys) -> anyhow::Result<Vec<ChainReport>> {
    let mut reports = vec![];
    // (chain, seq) -> (hash, chain that vouches for it)
    let mut anchors: HashMap<(String, i64), (String, String)> = HashMap::new();
    let mut seen: HashMap<(String, i64), String> = HashMap::new();
    let mut chains = db.audit_chains().await?;
    // Later chains vouch for earlier ones, and chain ids sort by time.
    chains.sort_unstable_by(|a, b| b.cmp(a));
    for chain in chains {
        let (mut prev, mut seq) = (String::new(), 0i64);
        let mut problem = None;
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
                if keys.audit_mac(&prev, &body(&r)) != r.hash {
                    problem = Some(format!("record {} was altered", r.seq));
                    break 'pages;
                }
                if r.action == "chain.open" {
                    for p in r.detail["previous"].as_array().into_iter().flatten() {
                        if let (Some(c), Some(s), Some(h)) = (p["chain"].as_str(), p["seq"].as_i64(), p["hash"].as_str()) {
                            anchors.insert((c.into(), s), (h.into(), chain.clone()));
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
        reports.push(ChainReport { chain, records: seq, ok: problem.is_none(), problem, head: prev });
    }
    for ((chain, seq), (hash, by)) in &anchors {
        if seen.get(&(chain.clone(), *seq)) == Some(hash) {
            continue;
        }
        let msg = format!("record {seq} existed when chain {by} opened, but is gone or different now");
        match reports.iter_mut().find(|r| r.chain == *chain) {
            Some(r) if r.ok => (r.ok, r.problem) = (false, Some(msg)),
            Some(_) => {}
            None => reports.push(ChainReport { chain: chain.clone(), records: 0, ok: false, problem: Some(msg), head: String::new() }),
        }
    }
    Ok(reports)
}
