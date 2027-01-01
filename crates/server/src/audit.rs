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

type Item = (Event, String, Option<oneshot::Sender<()>>);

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
        self.permit.send((e, now(), None));
    }

    /// Resolves once the record is committed.
    pub fn fill_sync(self, e: Event) -> oneshot::Receiver<()> {
        let (tx, rx) = oneshot::channel();
        self.permit.send((e, now(), Some(tx)));
        rx
    }
}

fn body(r: &AuditRow) -> String {
    canonical(&json!({
        "chain": r.chain, "seq": r.seq, "at": r.at, "kind": r.kind, "actor": r.actor,
        "action": r.action, "target": r.target, "outcome": r.outcome, "detail": r.detail,
    }))
}

async fn write_loop(db: Db, keys: Keys, chain: String, mut rx: mpsc::Receiver<Item>, export: Option<crate::otel::Export>) {
    let (spans, sender) = export.unzip();
    let (mut seq, mut prev) = (0i64, String::new());
    let mut batch = Vec::with_capacity(256);
    while rx.recv_many(&mut batch, 256).await > 0 {
        let mut waiting = vec![];
        let mut rows = Vec::with_capacity(batch.len());
        for (e, at, done) in batch.drain(..) {
            seq += 1;
            let mut row = AuditRow {
                chain: chain.clone(),
                seq,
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
            prev.clone_from(&row.hash);
            // The whole record, so that a copy of the process log is a copy of the audit log. A
            // record holds no argument values and no secrets, so neither does this line.
            tracing::info!(target: "audit", chain = %row.chain, seq = row.seq, at = %row.at, kind = %row.kind, actor = %row.actor,
                action = %row.action, on = %row.target, outcome = %row.outcome, detail = %row.detail, hash = %row.hash, "audit");
            if let Some(spans) = &spans {
                spans.observe(&row);
            }
            rows.push(row);
            waiting.extend(done);
        }
        // Records are never dropped. While the database is down the channel fills and calls are refused.
        let mut delay = Duration::from_millis(100);
        while let Err(e) = db.insert_audit(&rows).await {
            tracing::error!(error = %e, records = rows.len(), "cannot write the audit log; retrying");
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(10));
        }
        for w in waiting {
            let _ = w.send(());
        }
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
