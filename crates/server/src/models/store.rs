//! What the model gateway stores: providers, routes, budgets, and each caller's usage by day.
//!
//! The same statements serve SQLite and PostgreSQL. Sums are cast to BIGINT because PostgreSQL
//! would otherwise answer with a numeric.

use super::{Budget, Provider, Route, Used};
use crate::db::Db;
use anyhow::Context;
use serde::Serialize;
use serde::de::DeserializeOwned;
use sqlx::{AssertSqlSafe, Row};
use std::collections::HashMap;

const TABLES: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS model_providers (id TEXT PRIMARY KEY, slug TEXT NOT NULL UNIQUE, doc TEXT NOT NULL, created_at TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS model_routes (id TEXT PRIMARY KEY, slug TEXT NOT NULL UNIQUE, doc TEXT NOT NULL, created_at TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS model_budgets (subject TEXT PRIMARY KEY, doc TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS model_usage (subject TEXT NOT NULL, day BIGINT NOT NULL, input BIGINT NOT NULL, output BIGINT NOT NULL, \
     cached BIGINT NOT NULL, cost BIGINT NOT NULL, requests BIGINT NOT NULL, estimated BIGINT NOT NULL, PRIMARY KEY (subject, day))",
    "CREATE TABLE IF NOT EXISTS model_reservations (id TEXT PRIMARY KEY, subject TEXT NOT NULL, day BIGINT NOT NULL, \
     tokens BIGINT NOT NULL, cost BIGINT NOT NULL, expires_at BIGINT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS model_reservations_subject ON model_reservations (subject)",
];

/// Creates the tables. Not a migration: earlier versions never touch them, and still start on this database.
pub async fn prepare(db: &Db) -> anyhow::Result<()> {
    for q in TABLES {
        sqlx::query(*q).execute(&db.pool).await.context("cannot prepare the database for the model gateway")?;
    }
    Ok(())
}

/// The two tables of documents with an identifier.
#[derive(Clone, Copy)]
pub enum Docs {
    Providers,
    Routes,
}

impl Docs {
    fn table(self) -> &'static str {
        match self {
            Self::Providers => "model_providers",
            Self::Routes => "model_routes",
        }
    }
}

fn text(v: &impl Serialize) -> String {
    serde_json::to_string(v).expect("documents always serialize")
}

async fn list<T: DeserializeOwned>(db: &Db, t: Docs) -> anyhow::Result<Vec<T>> {
    let q = format!("SELECT doc FROM {} ORDER BY created_at, id", t.table());
    let rows = sqlx::query(AssertSqlSafe(q)).fetch_all(&db.pool).await?;
    rows.iter().map(|r| serde_json::from_str(r.try_get::<&str, _>("doc")?).context("a stored document cannot be read")).collect()
}

pub async fn providers(db: &Db) -> anyhow::Result<Vec<Provider>> {
    list(db, Docs::Providers).await
}

pub async fn routes(db: &Db) -> anyhow::Result<Vec<Route>> {
    list(db, Docs::Routes).await
}

/// Stores a new document. A taken identifier is a unique violation, which the API answers with 409.
pub async fn insert(db: &Db, t: Docs, id: &str, slug: &str, created_at: &str, v: &impl Serialize) -> anyhow::Result<()> {
    let q = format!("INSERT INTO {} (id, slug, doc, created_at) VALUES ($1, $2, $3, $4)", t.table());
    sqlx::query(AssertSqlSafe(q)).bind(id).bind(slug).bind(text(v)).bind(created_at).execute(&db.pool).await?;
    Ok(())
}

/// Changes a stored document without losing what another request or replica wrote in between: the
/// write happens only if the document is still the one that was read, and otherwise `change` runs
/// again on what is there now. `change` refuses with an error. `None` means there is no such document.
pub async fn modify<T: DeserializeOwned + Serialize, E>(
    db: &Db,
    t: Docs,
    id: &str,
    mut change: impl FnMut(&mut T) -> Result<(), E>,
) -> anyhow::Result<Option<Result<T, E>>> {
    let read = format!("SELECT doc FROM {} WHERE id = $1", t.table());
    let write = format!("UPDATE {} SET slug = $1, doc = $2 WHERE id = $3 AND doc = $4", t.table());
    loop {
        let Some(row) = sqlx::query(AssertSqlSafe(read.clone())).bind(id).fetch_optional(&db.pool).await? else { return Ok(None) };
        let before: String = row.try_get("doc")?;
        let mut v: T = serde_json::from_str(&before).context("a stored document cannot be read")?;
        if let Err(e) = change(&mut v) {
            return Ok(Some(Err(e)));
        }
        let after = text(&v);
        let slug = serde_json::to_value(&v).ok().and_then(|d| d["slug"].as_str().map(String::from)).unwrap_or_default();
        let q = sqlx::query(AssertSqlSafe(write.clone())).bind(slug).bind(&after).bind(id).bind(&before);
        if after == before || q.execute(&db.pool).await?.rows_affected() == 1 {
            return Ok(Some(Ok(v)));
        }
    }
}

pub async fn delete(db: &Db, t: Docs, id: &str) -> anyhow::Result<bool> {
    let q = format!("DELETE FROM {} WHERE id = $1", t.table());
    Ok(sqlx::query(AssertSqlSafe(q)).bind(id).execute(&db.pool).await?.rows_affected() > 0)
}

pub async fn budgets(db: &Db) -> anyhow::Result<HashMap<String, Budget>> {
    let rows = sqlx::query("SELECT subject, doc FROM model_budgets").fetch_all(&db.pool).await?;
    rows.iter()
        .map(|r| {
            Ok((
                r.try_get::<String, _>("subject")?,
                serde_json::from_str(r.try_get::<&str, _>("doc")?).context("a stored budget cannot be read")?,
            ))
        })
        .collect()
}

/// Stores a budget. One without any limit is no budget, and is removed.
pub async fn set_budget(db: &Db, subject: &str, b: &Budget) -> anyhow::Result<()> {
    if b.is_none() {
        sqlx::query("DELETE FROM model_budgets WHERE subject = $1").bind(subject).execute(&db.pool).await?;
        return Ok(());
    }
    let q = "INSERT INTO model_budgets (subject, doc) VALUES ($1, $2) ON CONFLICT (subject) DO UPDATE SET doc = excluded.doc";
    sqlx::query(q).bind(subject).bind(text(b)).execute(&db.pool).await?;
    Ok(())
}

/// What a request holds back from a budget while it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation {
    pub id: String,
    pub subject: String,
    pub day: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Admit {
    Reserved(Reservation),
    /// Used and reserved tokens, for the refusal's words.
    OverTokens {
        used: i64,
        reserved: i64,
    },
    OverCost,
    /// As many requests of this caller run already as may run at once.
    TooMany,
}

/// What one request asks to be admitted with.
pub struct Ask<'a> {
    pub subject: &'a str,
    pub now: i64,
    /// `R` of the requirement, and what it would cost at most.
    pub tokens: i64,
    pub cost: i64,
    pub budget: Budget,
    pub max_at_once: i64,
    /// Seconds after which the reservation counts no more, should the replica that made it die.
    pub lifetime: i64,
}

/// Reserves, or says why not. One caller's requests are admitted one at a time, on every replica:
/// the first statement takes the row of the caller's day, and whoever comes next waits for it.
pub async fn admit(db: &Db, a: &Ask<'_>) -> anyhow::Result<Admit> {
    let day = a.now / 86_400;
    let mut tx = db.pool.begin().await?;
    let row = sqlx::query(
        "INSERT INTO model_usage (subject, day, input, output, cached, cost, requests, estimated) VALUES ($1, $2, 0, 0, 0, 0, 0, 0) \
         ON CONFLICT (subject, day) DO UPDATE SET requests = model_usage.requests RETURNING input + output, cost",
    )
    .bind(a.subject)
    .bind(day)
    .fetch_one(&mut *tx)
    .await?;
    let (used, used_cost): (i64, i64) = (row.try_get(0)?, row.try_get(1)?);
    // Left by a replica that died, or by a request that outlived the longest time allowed.
    sqlx::query("DELETE FROM model_reservations WHERE subject = $1 AND expires_at < $2")
        .bind(a.subject)
        .bind(a.now)
        .execute(&mut *tx)
        .await?;
    let row = sqlx::query(
        "SELECT CAST(COALESCE(SUM(CASE WHEN day = $1 THEN tokens ELSE 0 END), 0) AS BIGINT), \
         CAST(COALESCE(SUM(CASE WHEN day = $2 THEN cost ELSE 0 END), 0) AS BIGINT), CAST(COUNT(*) AS BIGINT) \
         FROM model_reservations WHERE subject = $3",
    )
    .bind(day)
    .bind(day)
    .bind(a.subject)
    .fetch_one(&mut *tx)
    .await?;
    let (reserved, reserved_cost, running): (i64, i64, i64) = (row.try_get(0)?, row.try_get(1)?, row.try_get(2)?);
    let over = |used: i64, reserved: i64, ask: i64, limit: u64| limit > 0 && (used + reserved + ask) as u64 > limit;
    let verdict = if running >= a.max_at_once {
        Some(Admit::TooMany)
    } else if over(used, reserved, a.tokens, a.budget.daily_tokens) {
        Some(Admit::OverTokens { used, reserved })
    } else if over(used_cost, reserved_cost, a.cost, a.budget.daily_cost_micro) {
        Some(Admit::OverCost)
    } else {
        None
    };
    if let Some(v) = verdict {
        tx.commit().await?;
        return Ok(v);
    }
    let r = Reservation { id: crate::domain::new_id("rsv"), subject: a.subject.into(), day };
    sqlx::query("INSERT INTO model_reservations (id, subject, day, tokens, cost, expires_at) VALUES ($1, $2, $3, $4, $5, $6)")
        .bind(&r.id)
        .bind(&r.subject)
        .bind(day)
        .bind(a.tokens)
        .bind(a.cost)
        .bind(a.now + a.lifetime)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Admit::Reserved(r))
}

/// What a request used in the end.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Spent {
    pub input: i64,
    pub output: i64,
    pub cached: i64,
    pub cost: i64,
    pub estimated: bool,
    /// False for a request that never reached a provider: it gives back what it reserved and is not counted.
    pub counted: bool,
}

/// Replaces a reservation with what was really used, on the day the request was admitted.
pub async fn settle(db: &Db, reservation: Option<&Reservation>, subject: &str, day: i64, s: &Spent) -> anyhow::Result<()> {
    let mut tx = db.pool.begin().await?;
    if let Some(r) = reservation {
        sqlx::query("DELETE FROM model_reservations WHERE id = $1").bind(&r.id).execute(&mut *tx).await?;
    }
    if s.counted {
        sqlx::query(
            "INSERT INTO model_usage (subject, day, input, output, cached, cost, requests, estimated) VALUES ($1, $2, $3, $4, $5, $6, 1, $7) \
             ON CONFLICT (subject, day) DO UPDATE SET input = model_usage.input + excluded.input, output = model_usage.output + excluded.output, \
             cached = model_usage.cached + excluded.cached, cost = model_usage.cost + excluded.cost, \
             requests = model_usage.requests + 1, estimated = model_usage.estimated + excluded.estimated",
        )
        .bind(subject)
        .bind(day)
        .bind(s.input)
        .bind(s.output)
        .bind(s.cached)
        .bind(s.cost)
        .bind(i64::from(s.estimated))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

fn used_from(r: &sqlx::any::AnyRow, at: usize) -> anyhow::Result<Used> {
    let (input, output): (i64, i64) = (r.try_get(at)?, r.try_get(at + 1)?);
    Ok(Used {
        input_tokens: input,
        output_tokens: output,
        cached_tokens: r.try_get(at + 2)?,
        tokens: input + output,
        cost_micro: r.try_get(at + 3)?,
        requests: r.try_get(at + 4)?,
        estimated_requests: r.try_get(at + 5)?,
        reserved_tokens: 0,
    })
}

/// What one caller used on a day, and what its running requests hold back.
pub async fn used(db: &Db, subject: &str, day: i64, now: i64) -> anyhow::Result<Used> {
    let row = sqlx::query("SELECT input, output, cached, cost, requests, estimated FROM model_usage WHERE subject = $1 AND day = $2")
        .bind(subject)
        .bind(day)
        .fetch_optional(&db.pool)
        .await?;
    let mut u = row.as_ref().map(|r| used_from(r, 0)).transpose()?.unwrap_or_default();
    let q = "SELECT CAST(COALESCE(SUM(tokens), 0) AS BIGINT) FROM model_reservations WHERE subject = $1 AND day = $2 AND expires_at >= $3";
    u.reserved_tokens = sqlx::query(q).bind(subject).bind(day).bind(now).fetch_one(&db.pool).await?.try_get(0)?;
    Ok(u)
}

/// What every caller used on a day, by the name its usage is kept under.
pub async fn used_by_all(db: &Db, day: i64, now: i64) -> anyhow::Result<HashMap<String, Used>> {
    let rows = sqlx::query("SELECT subject, input, output, cached, cost, requests, estimated FROM model_usage WHERE day = $1")
        .bind(day)
        .fetch_all(&db.pool)
        .await?;
    let mut all: HashMap<String, Used> =
        rows.iter().map(|r| Ok((r.try_get::<String, _>(0)?, used_from(r, 1)?))).collect::<anyhow::Result<_>>()?;
    let q = "SELECT subject, CAST(COALESCE(SUM(tokens), 0) AS BIGINT) FROM model_reservations WHERE day = $1 AND expires_at >= $2 GROUP BY subject";
    for r in sqlx::query(q).bind(day).bind(now).fetch_all(&db.pool).await? {
        all.entry(r.try_get(0)?).or_default().reserved_tokens = r.try_get(1)?;
    }
    Ok(all)
}

/// Clears away usage of long ago and reservations nobody holds any more.
pub async fn sweep(db: &Db, now: i64) -> anyhow::Result<()> {
    sqlx::query("DELETE FROM model_usage WHERE day < $1").bind(now / 86_400 - 40).execute(&db.pool).await?;
    sqlx::query("DELETE FROM model_reservations WHERE expires_at < $1").bind(now).execute(&db.pool).await?;
    Ok(())
}
