//! Storage. One set of queries serves SQLite and PostgreSQL.

use crate::domain::*;
use anyhow::Context;
use serde::Serialize;
use serde::de::DeserializeOwned;
use sqlx::any::{AnyPoolOptions, AnyRow};
use sqlx::{AnyPool, AssertSqlSafe, Row};

/// The length in seconds of the window a rate limit looks at.
pub const WINDOW: i64 = 60;

/// One change of a service's credential.
pub struct CredentialWrite<'a> {
    /// The host that the secret is bound to and the sealed secret. `None` removes the credential.
    pub secret: Option<(&'a str, &'a str)>,
    /// How the secret is sent from now on.
    pub auth: &'a UpstreamAuth,
    /// Whose identity the API sees from now on. `None` is the shared credential.
    pub identity: Option<&'a UpstreamIdentity>,
    /// Who makes the change.
    pub by: &'a str,
    /// Change nothing if the service has a live revision at the moment of the write.
    pub unless_live: bool,
    /// What becomes of a change that waits for a second person.
    pub waiting: Waiting<'a>,
    /// The setting that whoever decided this write was looking at, as `setting_mark` names it.
    /// Nothing is written over another one: what one person may put in effect over one setting
    /// is not theirs to put in effect over another. `None` for a service that was just made, and
    /// for an approval, which names the setting by the change it puts in effect.
    pub over: Option<&'a str>,
}

/// What a write of a credential does with a change that waits on the service for a second person.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Waiting<'a> {
    /// It stays: this write does not touch the setting it would replace.
    Stays,
    /// It goes: this write replaces the setting, so the change was about one that is no more.
    Goes,
    /// This write is the change with this mark, approved. Nothing is written unless exactly that
    /// change still waits, and it is taken away in the same step.
    Is(&'a str),
}

/// What came of a change of a service's credential.
#[derive(Debug, Clone, PartialEq)]
pub enum Written {
    /// It is written. With it, the change of the sign-in setting that waited and went with this
    /// one, because this one replaced the setting it was about.
    Done(Option<Box<CredentialWaits>>),
    /// Nothing is written: the service has a live revision, and the change was not to touch one.
    Live,
    /// Nothing is written: the waiting change that this was to put in effect is not there.
    Gone,
    /// Nothing is written: the waiting change was stored against another setting than the one
    /// the service has now. It still waits, for whoever asked to end it.
    Lapsed,
    /// Nothing is written: the service has another setting than the one this write was decided over.
    Moved,
}

/// What came of an approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Approved {
    /// The revision is live.
    Live,
    /// Someone decided on the revision first.
    Decided,
    /// The service's credential is no longer the one the reviewer saw.
    CredentialChanged,
}

#[derive(Clone)]
pub struct Db {
    pub pool: AnyPool,
    sqlite: bool,
}

/// Document tables that share one shape.
#[derive(Clone, Copy)]
pub enum Table {
    Services,
    Servers,
    Consumers,
}

impl Table {
    fn name(self) -> &'static str {
        match self {
            Table::Services => "services",
            Table::Servers => "servers",
            Table::Consumers => "consumers",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditRow {
    pub chain: String,
    pub seq: i64,
    pub at: String,
    pub kind: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub detail: serde_json::Value,
    pub hash: String,
}

/// What is left of the oldest records of a chain after they were removed: the number of the last
/// one, its hash, which the next record is chained to, and its time.
#[derive(Debug, Clone, Serialize)]
pub struct Checkpoint {
    pub chain: String,
    pub seq: i64,
    pub hash: String,
    pub through: String,
    pub made: String,
    pub mac: String,
}

/// A call that can be taken back, or could.
#[derive(Debug, Clone)]
pub struct UndoRow {
    pub id: String,
    pub caller: String,
    /// The id of the MCP server the call was made on.
    pub server: String,
    /// `open`, `claimed` while an undo is at the API, `done` or `unknown`.
    pub status: String,
    pub created_at: i64,
    /// Until when the call can be undone. The arguments are erased then.
    pub expires_at: i64,
    pub claimed_at: i64,
    pub doc: String,
    /// The arguments, sealed. Empty once the call is undone, its time is over or the server stops keeping them.
    pub sealed: String,
}

fn undo_row(r: &sqlx::any::AnyRow) -> anyhow::Result<UndoRow> {
    Ok(UndoRow {
        id: r.try_get("id")?,
        caller: r.try_get("caller")?,
        server: r.try_get("server")?,
        status: r.try_get("status")?,
        created_at: r.try_get("created_at")?,
        expires_at: r.try_get("expires_at")?,
        claimed_at: r.try_get("claimed_at")?,
        doc: r.try_get("doc")?,
        sealed: r.try_get("sealed")?,
    })
}

impl Db {
    pub async fn keep_undo(&self, r: &UndoRow) -> anyhow::Result<()> {
        let q = "INSERT INTO undoables (id, caller, server, status, created_at, expires_at, claimed_at, doc, sealed) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)";
        let q = sqlx::query(q).bind(&r.id).bind(&r.caller).bind(&r.server).bind(&r.status).bind(r.created_at).bind(r.expires_at);
        q.bind(r.claimed_at).bind(&r.doc).bind(&r.sealed).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn undoable(&self, id: &str) -> anyhow::Result<Option<UndoRow>> {
        sqlx::query("SELECT * FROM undoables WHERE id = $1").bind(id).fetch_optional(&self.pool).await?.as_ref().map(undo_row).transpose()
    }

    /// Erases the kept arguments of calls whose time is over. Returns how many.
    pub async fn erase_undo_overdue(&self, now: i64) -> anyhow::Result<u64> {
        let q = "UPDATE undoables SET sealed = '' WHERE sealed <> '' AND expires_at < $1";
        Ok(sqlx::query(q).bind(now).execute(&self.pool).await?.rows_affected())
    }

    /// Erases the kept arguments of one server's calls. Returns how many.
    pub async fn erase_undo_of(&self, server: &str) -> anyhow::Result<u64> {
        let q = "UPDATE undoables SET sealed = '' WHERE sealed <> '' AND server = $1";
        Ok(sqlx::query(q).bind(server).execute(&self.pool).await?.rows_affected())
    }

    /// What one server keeps now: bytes of sealed arguments, how many calls, and when the oldest was made.
    pub async fn undo_kept(&self, server: &str) -> anyhow::Result<(i64, i64, Option<i64>)> {
        let q = "SELECT CAST(COALESCE(SUM(LENGTH(sealed)), 0) AS BIGINT) AS bytes, COUNT(*) AS calls, MIN(created_at) AS oldest \
                 FROM undoables WHERE server = $1 AND sealed <> ''";
        let r = sqlx::query(q).bind(server).fetch_one(&self.pool).await?;
        Ok((r.try_get("bytes")?, r.try_get("calls")?, r.try_get("oldest")?))
    }

    /// The servers that have kept arguments now.
    pub async fn undo_servers(&self) -> anyhow::Result<Vec<String>> {
        Ok(sqlx::query_scalar("SELECT DISTINCT server FROM undoables WHERE sealed <> ''").fetch_all(&self.pool).await?)
    }

    /// The rows of these ids that exist, for a page that shows many calls.
    pub async fn undoables(&self, ids: &[String]) -> anyhow::Result<Vec<UndoRow>> {
        let mut out = vec![];
        for part in ids.chunks(200) {
            let marks: Vec<String> = (1..=part.len()).map(|i| format!("${i}")).collect();
            let q = format!("SELECT * FROM undoables WHERE id IN ({})", marks.join(", "));
            let mut q = sqlx::query(AssertSqlSafe(q));
            for id in part {
                q = q.bind(id);
            }
            for r in q.fetch_all(&self.pool).await? {
                out.push(undo_row(&r)?);
            }
        }
        Ok(out)
    }

    pub async fn forget_undo(&self, before: i64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM undoables WHERE expires_at < $1").bind(before).execute(&self.pool).await?;
        Ok(())
    }
}

/// A call that waits, or waited, for an approver.
#[derive(Debug, Clone)]
pub struct ApprovalRow {
    pub id: String,
    /// What the request is bound to: caller, server, tool definition and arguments, as one keyed digest.
    pub binding: String,
    pub caller: String,
    /// `waiting`, `approved`, `refused`, `used` or `expired`.
    pub status: String,
    pub created_at: i64,
    /// Until when the request waits, or a decision holds.
    pub expires_at: i64,
    pub decided_at: i64,
    pub doc: String,
    /// The arguments, sealed. Empty once the request is used, refused or expired.
    pub sealed: String,
}

/// What came of asking for an approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Requested {
    Created,
    /// A request for the same call is there already.
    Exists,
    /// The caller has as many open requests as it may have.
    Full,
}

fn approval_row(r: &AnyRow) -> anyhow::Result<ApprovalRow> {
    Ok(ApprovalRow {
        id: r.try_get("id")?,
        binding: r.try_get("binding")?,
        caller: r.try_get("caller")?,
        status: r.try_get("status")?,
        created_at: r.try_get("created_at")?,
        expires_at: r.try_get("expires_at")?,
        decided_at: r.try_get("decided_at")?,
        doc: r.try_get("doc")?,
        sealed: r.try_get("sealed")?,
    })
}

/// What a revision says about who submitted it, read without its content.
#[derive(serde::Deserialize)]
pub struct Submitted {
    pub number: i64,
    pub base_url: String,
    pub created_by: String,
    #[serde(default)]
    pub contributors: Vec<String>,
    #[serde(default)]
    pub origin: String,
}

fn doc<T: DeserializeOwned>(r: &AnyRow) -> anyhow::Result<T> {
    serde_json::from_str(r.try_get::<&str, _>("doc")?).context("a stored document cannot be read")
}

fn text(v: &impl Serialize) -> String {
    serde_json::to_string(v).expect("documents always serialize")
}

pub fn is_unique_violation(e: &anyhow::Error) -> bool {
    e.downcast_ref::<sqlx::Error>().and_then(|e| e.as_database_error()).is_some_and(|d| d.is_unique_violation())
}

impl Db {
    pub async fn connect(url: &str) -> anyhow::Result<Self> {
        sqlx::any::install_default_drivers();
        let sqlite = url.starts_with("sqlite");
        let pool = AnyPoolOptions::new()
            // SQLite allows one writer. A single connection queues instead of failing.
            .max_connections(if sqlite { 1 } else { 20 })
            .acquire_timeout(std::time::Duration::from_secs(5))
            .after_connect(move |c, _| {
                Box::pin(async move {
                    if sqlite {
                        for p in ["PRAGMA journal_mode = WAL", "PRAGMA synchronous = NORMAL", "PRAGMA foreign_keys = ON"] {
                            sqlx::query(p).execute(&mut *c).await?;
                        }
                    }
                    Ok(())
                })
            })
            .connect(url)
            .await
            .context("cannot connect to the database")?;
        sqlx::migrate!("./migrations").run(&pool).await.context("cannot migrate the database")?;
        let db = Self { pool, sqlite };
        db.prepare(&[
            // Not a migration, so that 0.1.0 still starts on this database: its replicas keep running
            // during an upgrade, and may have to restart. It never reads or writes this table.
            "CREATE TABLE IF NOT EXISTS watches (service_id TEXT PRIMARY KEY REFERENCES services (id) ON DELETE CASCADE, doc TEXT NOT NULL)",
            // The same holds for these: earlier versions never touch them.
            "CREATE TABLE IF NOT EXISTS pauses (subject TEXT PRIMARY KEY, doc TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS replicas (id TEXT PRIMARY KEY, at BIGINT NOT NULL, doc TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS credential_changes (service_id TEXT PRIMARY KEY REFERENCES services (id) ON DELETE CASCADE, n BIGINT NOT NULL)",
            // Calls that wait for an approver. `sealed` holds the arguments and is emptied when the
            // request is used, refused or expires. Times are seconds, because they are compared.
            "CREATE TABLE IF NOT EXISTS approvals (id TEXT PRIMARY KEY, binding TEXT NOT NULL, caller TEXT NOT NULL, \
             status TEXT NOT NULL, created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, decided_at BIGINT NOT NULL, \
             doc TEXT NOT NULL, sealed TEXT NOT NULL)",
            // One request at a time for one call: the same caller, server, tool definition and arguments.
            "CREATE UNIQUE INDEX IF NOT EXISTS approvals_open ON approvals (binding) WHERE status IN ('waiting', 'approved')",
            "CREATE INDEX IF NOT EXISTS approvals_caller ON approvals (caller, status)",
            // A row per caller that asks, taken before its open requests are counted.
            "CREATE TABLE IF NOT EXISTS approval_callers (caller TEXT PRIMARY KEY, n BIGINT NOT NULL)",
            // Counts decisions, so that a replica that holds a call open hears of one taken elsewhere.
            "INSERT INTO meta (name, value) VALUES ('approvals', 0) ON CONFLICT (name) DO NOTHING",
            // Calls that an approver can take back. `sealed` holds the arguments and is emptied when
            // the call is undone, its time is over or its server stops keeping them.
            "CREATE TABLE IF NOT EXISTS undoables (id TEXT PRIMARY KEY, caller TEXT NOT NULL, server TEXT NOT NULL, \
             status TEXT NOT NULL, created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, claimed_at BIGINT NOT NULL, \
             doc TEXT NOT NULL, sealed TEXT NOT NULL)",
            "CREATE INDEX IF NOT EXISTS undoables_expiry ON undoables (expires_at)",
            // Console sessions of people who signed in through the company's provider. `id` is a hash of
            // what the browser's cookie holds, never that value. `refresh` is sealed or empty.
            "CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, label TEXT NOT NULL, issuer TEXT NOT NULL, subject TEXT NOT NULL, \
             roles TEXT NOT NULL, csrf TEXT NOT NULL, created_at BIGINT NOT NULL, renew_at BIGINT NOT NULL, hard_end BIGINT NOT NULL, \
             renewing_until BIGINT NOT NULL, refresh TEXT NOT NULL, ended_at BIGINT NOT NULL)",
            "CREATE INDEX IF NOT EXISTS sessions_label ON sessions (label)",
            // What the provider called each person when they last signed in to the console, so that pages can
            // show it beside the subject after the session is gone. For display only, and forgotten in time.
            "CREATE TABLE IF NOT EXISTS people (label TEXT PRIMARY KEY, name TEXT NOT NULL, seen BIGINT NOT NULL)",
            // The account that a person, or an agent, connected at an API. One for each service and owner.
            // `access` and `refresh` are sealed, and a connection that ends is removed with them.
            "CREATE TABLE IF NOT EXISTS connections (id TEXT PRIMARY KEY, service TEXT NOT NULL, owner TEXT NOT NULL, \
             made_by TEXT NOT NULL, access TEXT NOT NULL, refresh TEXT NOT NULL, expires_at BIGINT NOT NULL, scope TEXT NOT NULL, \
             upstream_subject TEXT NOT NULL, account_name TEXT NOT NULL, account_key TEXT NOT NULL, created_at BIGINT NOT NULL, \
             used_at BIGINT NOT NULL, renewing_until BIGINT NOT NULL)",
            "CREATE UNIQUE INDEX IF NOT EXISTS connections_owner ON connections (service, owner)",
            // What stands in place of the oldest records of a chain once they were removed for their age:
            // how many there were, the hash of the last of them and when it was written, signed with the key.
            "CREATE TABLE IF NOT EXISTS audit_checkpoints (chain TEXT PRIMARY KEY, seq BIGINT NOT NULL, hash TEXT NOT NULL, \
             through TEXT NOT NULL, made TEXT NOT NULL, mac TEXT NOT NULL)",
            // 1 while operator tokens are refused, except an emergency token.
            "INSERT INTO meta (name, value) VALUES ('tokens_off', 0) ON CONFLICT (name) DO NOTHING",
        ])
        .await
        .context("cannot prepare the database")?;
        // What the provider calls the person, for display only. The column came after the table. PostgreSQL adds
        // it only where it is missing, as part of the prepared work. SQLite cannot say that, so there the refusal
        // of a second time is expected.
        if db.sqlite {
            let _ = sqlx::query("ALTER TABLE sessions ADD COLUMN name TEXT NOT NULL DEFAULT ''").execute(&db.pool).await;
        } else {
            db.prepare(&["ALTER TABLE sessions ADD COLUMN IF NOT EXISTS name TEXT NOT NULL DEFAULT ''"])
                .await
                .context("cannot prepare the database")?;
        }
        Ok(db)
    }

    /// Runs the statements that create what is not a migration, as one piece of work.
    ///
    /// Replicas start together: a chart is installed, a node comes back. On PostgreSQL two of them
    /// can both find a table missing and both create it, and the second one fails, although the
    /// statement says IF NOT EXISTS. So one replica at a time prepares. The lock belongs to the
    /// transaction and ends with it, also when the replica dies in the middle. An earlier version
    /// beside this one takes no lock, and needs none: on a database that it can start on, these
    /// tables are either its own and there, or not its own.
    pub async fn prepare(&self, statements: &[&'static str]) -> anyhow::Result<()> {
        // SQLite: a transaction that begins by reading cannot turn into a writing one once another
        // replica has written in between, and gives up at once instead of waiting. One that says
        // from the start that it will write waits its turn.
        let mut tx = if self.sqlite { self.pool.begin_with("BEGIN IMMEDIATE").await? } else { self.pool.begin().await? };
        if !self.sqlite {
            sqlx::query("SELECT pg_advisory_xact_lock(4120340027001)::text").execute(&mut *tx).await?;
        }
        for q in statements {
            sqlx::query(*q).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn epoch(&self) -> anyhow::Result<i64> {
        Ok(sqlx::query("SELECT value FROM meta WHERE name = 'epoch'").fetch_one(&self.pool).await?.try_get(0)?)
    }

    /// Tells every replica to reload.
    pub async fn bump(&self) -> anyhow::Result<()> {
        sqlx::query("UPDATE meta SET value = value + 1 WHERE name = 'epoch'").execute(&self.pool).await?;
        Ok(())
    }

    /// True for exactly one replica per interval.
    pub async fn claim_drift_check(&self, now: i64, interval: i64) -> anyhow::Result<bool> {
        let r = sqlx::query("UPDATE meta SET value = $1 WHERE name = 'drift_checked_at' AND value <= $2")
            .bind(now)
            .bind(now - interval)
            .execute(&self.pool)
            .await?;
        Ok(r.rows_affected() == 1)
    }

    pub async fn list<T: DeserializeOwned>(&self, t: Table) -> anyhow::Result<Vec<T>> {
        let q = format!("SELECT doc FROM {} ORDER BY created_at, id", t.name());
        sqlx::query(AssertSqlSafe(q)).fetch_all(&self.pool).await?.iter().map(doc).collect()
    }

    pub async fn get<T: DeserializeOwned>(&self, t: Table, id: &str) -> anyhow::Result<Option<T>> {
        let q = format!("SELECT doc FROM {} WHERE id = $1", t.name());
        sqlx::query(AssertSqlSafe(q)).bind(id).fetch_optional(&self.pool).await?.as_ref().map(doc).transpose()
    }

    pub async fn put(&self, t: Table, id: &str, slug: &str, v: &impl Serialize) -> anyhow::Result<()> {
        let q = format!(
            "INSERT INTO {} (id, slug, doc, created_at) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (id) DO UPDATE SET slug = excluded.slug, doc = excluded.doc",
            t.name()
        );
        sqlx::query(AssertSqlSafe(q)).bind(id).bind(slug).bind(text(v)).bind(now()).execute(&self.pool).await?;
        Ok(())
    }

    /// Changes a stored document without losing what another request or replica wrote in between.
    ///
    /// The write happens only if the document is still the one that was read. Otherwise it is read
    /// again and `change` runs again. `change` returns `false` to leave the document as it is.
    pub async fn modify<T: DeserializeOwned + Serialize>(
        &self,
        t: Table,
        id: &str,
        mut change: impl FnMut(&mut T) -> bool,
    ) -> anyhow::Result<Option<T>> {
        let read = format!("SELECT doc FROM {} WHERE id = $1", t.name());
        let write = format!("UPDATE {} SET doc = $1 WHERE id = $2 AND doc = $3", t.name());
        loop {
            let Some(row) = sqlx::query(AssertSqlSafe(read.clone())).bind(id).fetch_optional(&self.pool).await? else { return Ok(None) };
            let before: String = row.try_get("doc")?;
            let mut v: T = serde_json::from_str(&before).context("a stored document cannot be read")?;
            if !change(&mut v) {
                return Ok(Some(v));
            }
            let after = text(&v);
            let written = after == before
                || sqlx::query(AssertSqlSafe(write.clone())).bind(&after).bind(id).bind(&before).execute(&self.pool).await?.rows_affected()
                    == 1;
            if written {
                return Ok(Some(v));
            }
        }
    }

    pub async fn delete(&self, t: Table, id: &str) -> anyhow::Result<bool> {
        let q = format!("DELETE FROM {} WHERE id = $1", t.name());
        Ok(sqlx::query(AssertSqlSafe(q)).bind(id).execute(&self.pool).await?.rows_affected() > 0)
    }

    /// A service's newest revisions, newest first, and the live one however old it is.
    ///
    /// Everything that compares a source with what is live reads the live revision from this list.
    /// A source that changes often enough must not be able to push it out of sight.
    pub async fn revisions(&self, service_id: &str) -> anyhow::Result<Vec<Revision>> {
        let q = "SELECT doc FROM revisions WHERE service_id = $1 \
                 AND (status = 'live' OR number > (SELECT COALESCE(MAX(number), 0) - 100 FROM revisions WHERE service_id = $2)) \
                 ORDER BY number DESC";
        sqlx::query(q).bind(service_id).bind(service_id).fetch_all(&self.pool).await?.iter().map(doc).collect()
    }

    /// The first revision of a service, which shows who registered it.
    pub async fn first_revision(&self, service_id: &str) -> anyhow::Result<Option<Submitted>> {
        let q = "SELECT doc FROM revisions WHERE service_id = $1 ORDER BY number LIMIT 1";
        sqlx::query(q).bind(service_id).fetch_optional(&self.pool).await?.as_ref().map(doc).transpose()
    }

    /// What every revision of a service after this number says about who submitted it, oldest first.
    pub async fn submitted_after(&self, service_id: &str, mut after: i64) -> anyhow::Result<Vec<Submitted>> {
        let q = "SELECT doc FROM revisions WHERE service_id = $1 AND number > $2 ORDER BY number LIMIT 50";
        let mut all = vec![];
        loop {
            let rows = sqlx::query(q).bind(service_id).bind(after).fetch_all(&self.pool).await?;
            let page: Vec<Submitted> = rows.iter().map(doc).collect::<anyhow::Result<_>>()?;
            let Some(last) = page.last() else { return Ok(all) };
            after = last.number;
            all.extend(page);
        }
    }

    pub async fn revisions_with(&self, status: Status) -> anyhow::Result<Vec<Revision>> {
        sqlx::query("SELECT doc FROM revisions WHERE status = $1 ORDER BY created_at")
            .bind(status.as_str())
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(doc)
            .collect()
    }

    pub async fn revision(&self, id: &str) -> anyhow::Result<Option<Revision>> {
        sqlx::query("SELECT doc FROM revisions WHERE id = $1").bind(id).fetch_optional(&self.pool).await?.as_ref().map(doc).transpose()
    }

    /// Adds a pending revision and supersedes any earlier one, so a service has at most one to review.
    /// Stores a new pending revision, which replaces the ones that waited before it.
    ///
    /// `false` means its number was taken a moment ago, by another request or another replica, and
    /// nothing was changed. The caller reads the service's revisions again and decides again.
    pub async fn insert_revision(&self, r: &Revision) -> anyhow::Result<bool> {
        let stored = sqlx::query("INSERT INTO revisions (id, service_id, number, status, doc, created_at) VALUES ($1,$2,$3,$4,$5,$6)")
            .bind(&r.id)
            .bind(&r.service_id)
            .bind(r.number)
            .bind(r.status.as_str())
            .bind(text(r))
            .bind(&r.created_at)
            .execute(&self.pool)
            .await;
        match stored {
            Ok(_) => {}
            Err(e) if e.as_database_error().is_some_and(|d| d.is_unique_violation()) => return Ok(false),
            Err(e) => return Err(e.into()),
        }
        // Only earlier ones: of two revisions stored at the same moment, the later number stays.
        let earlier = |o: &Revision| o.service_id == r.service_id && o.number < r.number;
        for mut old in self.revisions_with(Status::Pending).await?.into_iter().filter(earlier) {
            old.status = Status::Superseded;
            old.note = format!("Replaced by revision {} before review.", r.number);
            self.update_pending(&old).await?;
        }
        Ok(true)
    }

    /// Updates a revision only if it is still pending, so two reviewers cannot both decide.
    pub async fn update_pending(&self, r: &Revision) -> anyhow::Result<bool> {
        let res = sqlx::query("UPDATE revisions SET status = $1, doc = $2 WHERE id = $3 AND status = 'pending'")
            .bind(r.status.as_str())
            .bind(text(r))
            .bind(&r.id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() == 1)
    }

    /// Makes `r` live and supersedes the previous live revision, or changes nothing.
    ///
    /// `change` is applied to the service as it is stored at that moment, so nothing that another
    /// request wrote to it meanwhile is lost.
    ///
    /// `seen` is the credential as the reviewer saw it. The revision goes live only if that is still
    /// the service's credential at this moment. The first statement takes the row that every change
    /// of the credential writes to, so such a change either came before, and is noticed here, or
    /// waits until the revision is live, and is then judged as a change under tools in use.
    pub async fn approve(&self, r: &Revision, seen: &CredentialSeen, mut change: impl FnMut(&mut Service)) -> anyhow::Result<Approved> {
        loop {
            let mut tx = self.pool.begin().await?;
            let q = "INSERT INTO credential_changes (service_id, n) VALUES ($1, 0) \
                     ON CONFLICT (service_id) DO UPDATE SET n = credential_changes.n RETURNING n";
            let n: i64 = sqlx::query(q).bind(&r.service_id).fetch_one(&mut *tx).await?.try_get(0)?;
            let row = sqlx::query("SELECT origin, updated_at FROM secrets WHERE service_id = $1")
                .bind(&r.service_id)
                .fetch_optional(&mut *tx)
                .await?;
            let stored: Option<(String, String)> = row.map(|r| Ok::<_, sqlx::Error>((r.try_get(0)?, r.try_get(1)?))).transpose()?;
            if n != seen.version || stored != seen.stored {
                return Ok(Approved::CredentialChanged);
            }
            // Who changed it decides whether this reviewer may approve, so that is asked again as well.
            let row = sqlx::query("SELECT doc FROM watches WHERE service_id = $1").bind(&r.service_id).fetch_optional(&mut *tx).await?;
            let watch: Option<Watch> = row.as_ref().map(doc).transpose()?;
            if watch.and_then(|w| w.credential) != seen.noted {
                return Ok(Approved::CredentialChanged);
            }
            let res = sqlx::query("UPDATE revisions SET status = 'live', doc = $1 WHERE id = $2 AND status = 'pending'")
                .bind(text(r))
                .bind(&r.id)
                .execute(&mut *tx)
                .await?;
            if res.rows_affected() != 1 {
                return Ok(Approved::Decided);
            }
            let previous = sqlx::query("SELECT doc FROM revisions WHERE service_id = $1 AND status = 'live' AND id <> $2")
                .bind(&r.service_id)
                .bind(&r.id)
                .fetch_all(&mut *tx)
                .await?;
            for row in &previous {
                let mut p: Revision = doc(row)?;
                p.status = Status::Superseded;
                sqlx::query("UPDATE revisions SET status = 'superseded', doc = $1 WHERE id = $2")
                    .bind(text(&p))
                    .bind(&p.id)
                    .execute(&mut *tx)
                    .await?;
            }
            let row = sqlx::query("SELECT doc FROM services WHERE id = $1").bind(&r.service_id).fetch_one(&mut *tx).await?;
            let before: String = row.try_get("doc")?;
            let mut svc: Service = serde_json::from_str(&before).context("a stored document cannot be read")?;
            if svc.auth != seen.auth {
                return Ok(Approved::CredentialChanged);
            }
            change(&mut svc);
            let res = sqlx::query("UPDATE services SET doc = $1 WHERE id = $2 AND doc = $3")
                .bind(text(&svc))
                .bind(&svc.id)
                .bind(&before)
                .execute(&mut *tx)
                .await?;
            if res.rows_affected() != 1 {
                // Someone changed the service between the two statements. Start again.
                tx.rollback().await?;
                continue;
            }
            sqlx::query("UPDATE meta SET value = value + 1 WHERE name = 'epoch'").execute(&mut *tx).await?;
            tx.commit().await?;
            return Ok(Approved::Live);
        }
    }

    pub async fn credentials(&self) -> anyhow::Result<Vec<(String, Credential)>> {
        sqlx::query("SELECT hash, doc FROM credentials ORDER BY created_at, id")
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(|r| Ok((r.try_get::<String, _>("hash")?, doc(r)?)))
            .collect()
    }

    pub async fn insert_credential(&self, hash: &str, c: &Credential) -> anyhow::Result<()> {
        sqlx::query("INSERT INTO credentials (id, hash, doc, created_at) VALUES ($1,$2,$3,$4)")
            .bind(&c.id)
            .bind(hash)
            .bind(text(c))
            .bind(&c.created_at)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn update_credential(&self, c: &Credential) -> anyhow::Result<()> {
        sqlx::query("UPDATE credentials SET doc = $1 WHERE id = $2").bind(text(c)).bind(&c.id).execute(&self.pool).await?;
        Ok(())
    }

    /// Stores, replaces or removes a service's credential, or changes nothing, and says which.
    ///
    /// The secret, how it is sent, who changed it and the number that counts the changes are
    /// written together or not at all. So a reviewer's page and an approval never meet a
    /// credential that is half changed. An approval takes the same row of `credential_changes`
    /// first: a change either came before it, whole, and is noticed, or waits until the revision
    /// is live, and is then judged as a change under tools in use.
    pub async fn change_credential(&self, service_id: &str, w: &CredentialWrite<'_>) -> anyhow::Result<Written> {
        loop {
            let mut tx = self.pool.begin().await?;
            let q = "INSERT INTO credential_changes (service_id, n) VALUES ($1, 1) \
                     ON CONFLICT (service_id) DO UPDATE SET n = credential_changes.n + 1";
            sqlx::query(q).bind(service_id).execute(&mut *tx).await?;
            if w.unless_live {
                let live = sqlx::query("SELECT 1 FROM revisions WHERE service_id = $1 AND status = 'live'")
                    .bind(service_id)
                    .fetch_optional(&mut *tx)
                    .await?;
                if live.is_some() {
                    tx.rollback().await?;
                    return Ok(Written::Live);
                }
            }
            // How it is sent now. Read before anything is written: a waiting change is put in
            // effect only over the setting it was stored against.
            let row = sqlx::query("SELECT doc FROM services WHERE id = $1").bind(service_id).fetch_optional(&mut *tx).await?;
            let service: String = row.context("the service is gone")?.try_get("doc")?;
            let mut svc: Service = serde_json::from_str(&service).context("a stored document cannot be read")?;
            // The host that the stored secret is bound to is a part of that setting.
            let row = sqlx::query("SELECT origin FROM secrets WHERE service_id = $1").bind(service_id).fetch_optional(&mut *tx).await?;
            let bound: Option<String> = row.as_ref().map(|r| r.try_get("origin")).transpose()?;
            // Somebody else changed the setting between the question whether this may be written and the write.
            if w.over.is_some_and(|seen| seen != setting_mark(&svc.auth, svc.identity.as_ref(), bound.as_deref())) {
                tx.rollback().await?;
                return Ok(Written::Moved);
            }
            let at = now();
            match w.secret {
                Some((origin, sealed)) => {
                    let q = "INSERT INTO secrets (service_id, origin, sealed, updated_at) VALUES ($1,$2,$3,$4) \
                             ON CONFLICT (service_id) DO UPDATE SET origin = excluded.origin, sealed = excluded.sealed, \
                             updated_at = excluded.updated_at";
                    sqlx::query(q).bind(service_id).bind(origin).bind(sealed).bind(&at).execute(&mut *tx).await?;
                }
                None => {
                    sqlx::query("DELETE FROM secrets WHERE service_id = $1").bind(service_id).execute(&mut *tx).await?;
                }
            }
            // Who did it. Written only if the watch is still the one that was read, like every change of a watch.
            let row = sqlx::query("SELECT doc FROM watches WHERE service_id = $1").bind(service_id).fetch_optional(&mut *tx).await?;
            let before: Option<String> = row.as_ref().map(|r| r.try_get("doc")).transpose()?;
            let mut watch: Watch = match &before {
                Some(b) => serde_json::from_str(b).context("a stored document cannot be read")?,
                None => Watch::default(),
            };
            let mut went = None;
            match w.waiting {
                Waiting::Stays => {}
                Waiting::Goes => went = watch.credential_change.take().map(Box::new),
                Waiting::Is(mark) => {
                    let Some(change) = watch.credential_change.take().filter(|c| c.mark == mark) else {
                        tx.rollback().await?;
                        return Ok(Written::Gone);
                    };
                    if !change.fits(&svc, bound.as_deref()) {
                        tx.rollback().await?;
                        return Ok(Written::Lapsed);
                    }
                }
            }
            // A sign-in for the reading account that nobody confirmed yet was made with the setting
            // as it was. With another setting it can become no connection, like the ones that end.
            if !matches!(w.waiting, Waiting::Stays) {
                watch.reader_waits = None;
            }
            watch.credential = Some(CredentialChange { by: w.by.to_string(), at, stored: w.secret.is_some() });
            let noted = match &before {
                Some(b) => {
                    let q = "UPDATE watches SET doc = $1 WHERE service_id = $2 AND doc = $3";
                    sqlx::query(q).bind(text(&watch)).bind(service_id).bind(b).execute(&mut *tx).await?.rows_affected()
                }
                None => {
                    let q = "INSERT INTO watches (service_id, doc) VALUES ($1, $2) ON CONFLICT (service_id) DO NOTHING";
                    sqlx::query(q).bind(service_id).bind(text(&watch)).execute(&mut *tx).await?.rows_affected()
                }
            };
            if noted != 1 {
                // Someone changed the watch between the two statements. Start again.
                tx.rollback().await?;
                continue;
            }
            // How it is sent.
            svc.auth = w.auth.clone();
            svc.identity = w.identity.cloned();
            let after = text(&svc);
            if after != service {
                let q = "UPDATE services SET doc = $1 WHERE id = $2 AND doc = $3";
                if sqlx::query(q).bind(&after).bind(service_id).bind(&service).execute(&mut *tx).await?.rows_affected() != 1 {
                    tx.rollback().await?;
                    continue;
                }
            }
            sqlx::query("UPDATE meta SET value = value + 1 WHERE name = 'epoch'").execute(&mut *tx).await?;
            tx.commit().await?;
            return Ok(Written::Done(went));
        }
    }

    /// A service's credential as it is at one moment: its number, the stored secret's host and
    /// time, who changed it last and how it is sent. `None` where there is no such service.
    ///
    /// One statement, so that the four are from one moment. A page that read them one by one could
    /// show a credential that never was.
    pub async fn credential_seen(&self, service_id: &str) -> anyhow::Result<Option<CredentialSeen>> {
        let q = "SELECT (SELECT n FROM credential_changes WHERE service_id = $1) AS n, \
                 (SELECT origin FROM secrets WHERE service_id = $2) AS origin, \
                 (SELECT updated_at FROM secrets WHERE service_id = $3) AS stored_at, \
                 (SELECT doc FROM watches WHERE service_id = $4) AS watch, \
                 (SELECT doc FROM services WHERE id = $5) AS service";
        let row = sqlx::query(q)
            .bind(service_id)
            .bind(service_id)
            .bind(service_id)
            .bind(service_id)
            .bind(service_id)
            .fetch_one(&self.pool)
            .await?;
        let Some(service) = row.try_get::<Option<String>, _>("service")? else { return Ok(None) };
        let service: Service = serde_json::from_str(&service).context("a stored document cannot be read")?;
        let watch: Option<Watch> = match row.try_get::<Option<String>, _>("watch")? {
            Some(w) => Some(serde_json::from_str(&w).context("a stored document cannot be read")?),
            None => None,
        };
        let stored = row.try_get::<Option<String>, _>("origin")?.zip(row.try_get::<Option<String>, _>("stored_at")?);
        Ok(Some(CredentialSeen {
            version: row.try_get::<Option<i64>, _>("n")?.unwrap_or(0),
            auth: service.auth,
            identity: service.identity,
            stored,
            noted: watch.and_then(|w| w.credential),
        }))
    }

    /// The host that a service's credential is for, and when it was stored.
    pub async fn secret_stored(&self, service_id: &str) -> anyhow::Result<Option<(String, String)>> {
        let row =
            sqlx::query("SELECT origin, updated_at FROM secrets WHERE service_id = $1").bind(service_id).fetch_optional(&self.pool).await?;
        row.map(|r| Ok((r.try_get(0)?, r.try_get(1)?))).transpose()
    }

    /// `(service_id, origin, sealed)`.
    pub async fn secrets(&self) -> anyhow::Result<Vec<(String, String, String)>> {
        let rows = sqlx::query("SELECT service_id, origin, sealed FROM secrets").fetch_all(&self.pool).await?;
        rows.iter().map(|r| Ok((r.try_get(0)?, r.try_get(1)?, r.try_get(2)?))).collect()
    }

    /// Adds one to a counter shared by all replicas and returns the new value.
    pub async fn count(&self, name: &str, bucket: i64) -> anyhow::Result<i64> {
        let row = sqlx::query(
            "INSERT INTO counters (name, bucket, n) VALUES ($1, $2, 1) \
             ON CONFLICT (name, bucket) DO UPDATE SET n = counters.n + 1 RETURNING n",
        )
        .bind(name)
        .bind(bucket)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.try_get(0)?)
    }

    /// Adds one to the counter of this second, unless the 60 seconds that end with it already
    /// hold `limit`. Says whether it was added, and which second it took as now.
    ///
    /// On PostgreSQL the second is the database's, not the replica's, and the count is made
    /// under a lock for this name. Replicas whose clocks differ would otherwise write into
    /// different seconds, and a statement does not see what another has not committed yet, so
    /// each would take the last place. The lock is held until the count is committed, and the
    /// statement after it starts with everything the holder before it wrote.
    pub async fn count_within(&self, name: &str, now: i64, limit: i64) -> anyhow::Result<(bool, i64)> {
        const ADD: &str = "INSERT INTO counters (name, bucket, n) \
             SELECT $1, $2, 1 WHERE \
               (SELECT COALESCE(SUM(p.n), 0) FROM counters p WHERE p.name = $1 AND p.bucket > $3 AND p.bucket < $2) < $4 \
             ON CONFLICT (name, bucket) DO UPDATE SET n = counters.n + 1 WHERE counters.n + \
               (SELECT COALESCE(SUM(p.n), 0) FROM counters p WHERE p.name = $1 AND p.bucket > $3 AND p.bucket < $2) < $4 \
             RETURNING n";
        if self.sqlite {
            // One process writes at a time, and it has one clock.
            let row = sqlx::query(ADD).bind(name).bind(now).bind(now - WINDOW).bind(limit).fetch_optional(&self.pool).await?;
            return Ok((row.is_some(), now));
        }
        let mut tx = self.pool.begin().await?;
        // The lock first and the clock after it: a wait for the lock must not make the second old.
        let now: i64 = sqlx::query(
            "SELECT CAST(floor(extract(epoch FROM clock_timestamp())) AS BIGINT) \
             FROM (SELECT pg_advisory_xact_lock(4120340, hashtext($1)) OFFSET 0) held",
        )
        .bind(name)
        .fetch_one(&mut *tx)
        .await?
        .try_get(0)?;
        let row = sqlx::query(ADD).bind(name).bind(now).bind(now - WINDOW).bind(limit).fetch_optional(&mut *tx).await?;
        tx.commit().await?;
        Ok((row.is_some(), now))
    }

    /// What was counted in the 60 seconds that end with `now`, oldest first.
    pub async fn counted_within(&self, name: &str, now: i64) -> anyhow::Result<Vec<(i64, i64)>> {
        let rows = sqlx::query("SELECT bucket, n FROM counters WHERE name = $1 AND bucket > $2 AND bucket <= $3 ORDER BY bucket")
            .bind(name)
            .bind(now - WINDOW)
            .bind(now)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(|r| Ok((r.try_get(0)?, r.try_get(1)?))).collect()
    }

    /// Records a one-time token. False if it was already used.
    pub async fn redeem(&self, nonce: &str, expires_at: i64) -> anyhow::Result<bool> {
        let r = sqlx::query("INSERT INTO redeemed (nonce, expires_at) VALUES ($1, $2) ON CONFLICT (nonce) DO NOTHING")
            .bind(nonce)
            .bind(expires_at)
            .execute(&self.pool)
            .await?;
        Ok(r.rows_affected() == 1)
    }

    pub async fn sweep(&self, now: i64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM redeemed WHERE expires_at < $1").bind(now).execute(&self.pool).await?;
        // Buckets of one second are named "s:...", day buckets "d:...". Minute buckets, "m:...",
        // are written by 0.2 and older, which may still run beside this version. The seconds are
        // the database's and `now` is this replica's, so what is deleted is well out of any window.
        sqlx::query("DELETE FROM counters WHERE name LIKE 's:%' AND bucket < $1").bind(now - 10 * WINDOW).execute(&self.pool).await?;
        sqlx::query("DELETE FROM counters WHERE name LIKE 'm:%' AND bucket < $1").bind(now / 60 - 5).execute(&self.pool).await?;
        sqlx::query("DELETE FROM counters WHERE name LIKE 'd:%' AND bucket < $1").bind(now / 86_400 - 40).execute(&self.pool).await?;
        Ok(())
    }

    /// Safe to repeat: a chain has one writer, so a conflict means the record is already there.
    pub async fn insert_audit(&self, rows: &[AuditRow]) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        for r in rows {
            insert_audit_row(&mut tx, r).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Stores a change and its record in one transaction. `false` says that the change found
    /// nothing to change any more, and then nothing was stored, the record included.
    pub async fn insert_audit_with(&self, row: &AuditRow, change: &crate::audit::Together) -> anyhow::Result<bool> {
        let mut tx = self.pool.begin().await?;
        let applied = match change {
            crate::audit::Together::Decision { id, approve, doc, now, until } => {
                // A refusal empties the stored arguments. The count tells the other replicas that there was a decision.
                let q = if *approve {
                    "UPDATE approvals SET status = 'approved', decided_at = $1, expires_at = $2, doc = $3 WHERE id = $4 AND status = 'waiting' AND expires_at >= $5"
                } else {
                    "UPDATE approvals SET status = 'refused', decided_at = $1, expires_at = $2, doc = $3, sealed = '' WHERE id = $4 AND status = 'waiting' AND expires_at >= $5"
                };
                let decided =
                    sqlx::query(q).bind(now).bind(until).bind(doc).bind(id).bind(now).execute(&mut *tx).await?.rows_affected() == 1;
                if decided {
                    sqlx::query("UPDATE meta SET value = value + 1 WHERE name = 'approvals'").execute(&mut *tx).await?;
                }
                decided
            }
            crate::audit::Together::Expiry { id, now } => {
                let q = "UPDATE approvals SET status = 'expired', sealed = '' WHERE id = $1 AND status IN ('waiting', 'approved') AND expires_at < $2";
                sqlx::query(q).bind(id).bind(now).execute(&mut *tx).await?.rows_affected() == 1
            }
            crate::audit::Together::UndoStart { id, doc, now, again } => {
                // One statement decides who goes on. A call whose undo was started and never ended
                // counts as one with an unknown end once the upstream's time is surely over.
                let q = if *again {
                    "UPDATE undoables SET status = 'claimed', claimed_at = $1, doc = $2 WHERE id = $3 AND sealed <> '' AND expires_at >= $4 \
                     AND (status IN ('open', 'unknown') OR (status = 'claimed' AND claimed_at < $5))"
                } else {
                    "UPDATE undoables SET status = 'claimed', claimed_at = $1, doc = $2 WHERE id = $3 AND sealed <> '' AND expires_at >= $4 \
                     AND status = 'open' AND $5 > 0"
                };
                let stale = (now - crate::undo::CLAIM_SECONDS).max(1);
                sqlx::query(q).bind(now).bind(doc).bind(id).bind(now).bind(stale).execute(&mut *tx).await?.rows_affected() == 1
            }
            crate::audit::Together::UndoEnd { id, doc, status } => {
                let q = if *status == "done" {
                    "UPDATE undoables SET status = $1, doc = $2, sealed = '' WHERE id = $3 AND status = 'claimed'"
                } else {
                    "UPDATE undoables SET status = $1, doc = $2 WHERE id = $3 AND status = 'claimed'"
                };
                sqlx::query(q).bind(*status).bind(doc).bind(id).execute(&mut *tx).await?.rows_affected() == 1
            }
            crate::audit::Together::Session(row) => {
                Self::session_insert(&mut tx, row).await?;
                true
            }
            crate::audit::Together::Connection(row) => {
                Self::connection_put(&mut tx, row).await?;
                true
            }
            crate::audit::Together::ConnectionEnd { id } => {
                sqlx::query("DELETE FROM connections WHERE id = $1").bind(id).execute(&mut *tx).await?.rows_affected() == 1
            }
            crate::audit::Together::Removal { from, checkpoint: c } => {
                // One replica at a time. Every statement here writes, so that SQLite takes its turn
                // from the first one, and each says by its count whether the chain is still as the
                // replica that asks found it: exactly these records there, and the checkpoint where it was.
                if !self.sqlite {
                    sqlx::query("SELECT pg_advisory_xact_lock(4120340028001)::text").execute(&mut *tx).await?;
                }
                let gone = sqlx::query("DELETE FROM audit WHERE chain = $1 AND seq > $2 AND seq <= $3")
                    .bind(&c.chain)
                    .bind(from)
                    .bind(c.seq)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
                let moved = if gone != (c.seq - from).max(0) as u64 || c.seq <= *from {
                    0
                } else if *from == 0 {
                    let q = "INSERT INTO audit_checkpoints (chain, seq, hash, through, made, mac) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (chain) DO NOTHING";
                    let q = sqlx::query(q).bind(&c.chain).bind(c.seq).bind(&c.hash).bind(&c.through).bind(&c.made).bind(&c.mac);
                    q.execute(&mut *tx).await?.rows_affected()
                } else {
                    let q =
                        "UPDATE audit_checkpoints SET seq = $1, hash = $2, through = $3, made = $4, mac = $5 WHERE chain = $6 AND seq = $7";
                    let q = sqlx::query(q).bind(c.seq).bind(&c.hash).bind(&c.through).bind(&c.made).bind(&c.mac).bind(&c.chain);
                    q.bind(from).execute(&mut *tx).await?.rows_affected()
                };
                moved == 1
            }
        };
        if !applied {
            tx.rollback().await?;
            return Ok(false);
        }
        insert_audit_row(&mut tx, row).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Whether a chain has the record with this number.
    pub async fn audit_has(&self, chain: &str, seq: i64) -> anyhow::Result<bool> {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit WHERE chain = $1 AND seq = $2")
            .bind(chain)
            .bind(seq)
            .fetch_one(&self.pool)
            .await?;
        Ok(n == 1)
    }

    /// Newest first. Empty filters match everything; `before` is exclusive.
    /// Records before the time `before`, newest first.
    ///
    /// Several records can share a time, and the next page starts before the time of this page's
    /// last record. So a page never stops inside such a group: it takes all of it, and can be
    /// longer than `limit` by that much.
    pub async fn audit(&self, kind: &str, outcome: &str, search: &str, before: &str, limit: i64) -> anyhow::Result<Vec<AuditRow>> {
        // Several outcomes can be asked for at once, with commas between them. They are bound as
        // one value in which every name stands between two commas, and a record matches when its
        // outcome, between commas, is found in there. Not with LIKE: an underscore would match a comma.
        let found = if self.sqlite { "INSTR($2, ',' || outcome || ',') > 0" } else { "STRPOS($2, ',' || outcome || ',') > 0" };
        let filter = format!("($1 = '' OR kind = $1) AND ($2 = '' OR {found}) AND (actor LIKE $3 OR target LIKE $3 OR action LIKE $3)");
        let names: Vec<&str> = outcome
            .split(',')
            .map(str::trim)
            .filter(|o| !o.is_empty() && o.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
            .collect();
        // A list that was given and holds no name matches nothing. Only no list at all is no filter.
        let outcome = if outcome.trim().is_empty() { String::new() } else { format!(",{},", names.join(",")) };
        let outcome = outcome.as_str();
        const ORDER: &str = "ORDER BY at DESC, chain DESC, seq DESC";
        let like = format!("%{}%", search.replace(['%', '_'], ""));
        let page = format!("SELECT * FROM audit WHERE {filter} AND ($4 = '' OR at < $4) {ORDER} LIMIT $5");
        let rows =
            sqlx::query(AssertSqlSafe(page)).bind(kind).bind(outcome).bind(&like).bind(before).bind(limit).fetch_all(&self.pool).await?;
        let mut out: Vec<AuditRow> = rows.iter().map(audit_row).collect::<anyhow::Result<_>>()?;
        if out.len() as i64 == limit
            && let Some(last) = out.last().map(|r| r.at.clone())
        {
            let group = format!("SELECT * FROM audit WHERE {filter} AND at = $4 {ORDER}");
            let rows = sqlx::query(AssertSqlSafe(group)).bind(kind).bind(outcome).bind(&like).bind(&last).fetch_all(&self.pool).await?;
            out.retain(|r| r.at != last);
            for r in &rows {
                out.push(audit_row(r)?);
            }
        }
        Ok(out)
    }

    /// Builds the index that answers "when did this caller last call" without reading the whole log.
    ///
    /// Called after the start and not during it: on a large log it takes minutes, and a replica
    /// must not wait for it to serve. Until it is there, and if it cannot be built, the question
    /// is answered more slowly and nothing else changes.
    pub async fn index_audit_by_actor(&self) {
        if let Err(e) = self.build_audit_index().await {
            tracing::warn!(error = %e, "cannot index the audit log by caller; the list of agents will be slower");
        }
    }

    async fn build_audit_index(&self) -> anyhow::Result<()> {
        if self.sqlite {
            sqlx::query("CREATE INDEX IF NOT EXISTS audit_actor_at ON audit (actor, at)").execute(&self.pool).await?;
            return Ok(());
        }
        // On PostgreSQL it is built without holding up writes to the log, so that replicas keep
        // serving meanwhile. One replica builds it: a lock of the session says which, and is gone
        // with that replica if it dies.
        const LOCK: &str = "820701101";
        let mut conn = self.pool.acquire().await?;
        let got: bool =
            sqlx::query(AssertSqlSafe(format!("SELECT pg_try_advisory_lock({LOCK})"))).fetch_one(&mut *conn).await?.try_get(0)?;
        if !got {
            return Ok(());
        }
        let built = async {
            let q = "SELECT i.indisvalid FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = 'audit_actor_at'";
            let valid: Option<bool> = sqlx::query(q).fetch_optional(&mut *conn).await?.map(|r| r.try_get(0)).transpose()?;
            // A build that was cut short leaves an index that is never used and stands in the way of a new one.
            if valid == Some(false) {
                sqlx::query("DROP INDEX CONCURRENTLY IF EXISTS audit_actor_at").execute(&mut *conn).await?;
            }
            if valid != Some(true) {
                sqlx::query("CREATE INDEX CONCURRENTLY IF NOT EXISTS audit_actor_at ON audit (actor, at)").execute(&mut *conn).await?;
            }
            anyhow::Ok(())
        }
        .await;
        let _ = sqlx::query(AssertSqlSafe(format!("SELECT pg_advisory_unlock({LOCK})"))).execute(&mut *conn).await;
        built
    }

    /// When each agent last called a tool or a model, by its identifier. Agents that never called are left out.
    ///
    /// Read from the audit log through the index by caller, one step for each agent.
    pub async fn last_calls(&self) -> anyhow::Result<std::collections::HashMap<String, String>> {
        let q = "SELECT c.slug, (SELECT MAX(a.at) FROM audit a WHERE a.actor = 'consumer:' || c.slug AND a.kind IN ('call', 'model')) FROM consumers c";
        let rows = sqlx::query(q).fetch_all(&self.pool).await?;
        Ok(rows.iter().filter_map(|r| Some((r.try_get::<String, _>(0).ok()?, r.try_get::<Option<String>, _>(1).ok()??))).collect())
    }

    /// The stored epoch, every stop in force and the number of approval decisions so far, in one
    /// question and from one moment.
    ///
    /// Every replica asks this twice a second. It is what carries a stop from one to the others,
    /// and what tells a replica that holds a call open that an approver has decided somewhere.
    pub async fn epoch_and_pauses(&self) -> anyhow::Result<(i64, Vec<Pause>, i64)> {
        let q = "SELECT name AS what, CAST(value AS TEXT) AS doc FROM meta WHERE name IN ('epoch', 'approvals') \
                 UNION ALL SELECT 'pause', doc FROM pauses";
        let (mut epoch, mut pauses, mut decisions) = (None, vec![], 0);
        for row in sqlx::query(q).fetch_all(&self.pool).await? {
            let text: String = row.try_get("doc")?;
            match row.try_get::<String, _>("what")?.as_str() {
                "epoch" => epoch = Some(text.trim().parse()?),
                "approvals" => decisions = text.trim().parse()?,
                _ => pauses.push(serde_json::from_str(&text)?),
            }
        }
        Ok((epoch.context("the database has no epoch")?, pauses, decisions))
    }

    /// The request that stands for a call now: one that waits or is approved, or a refusal that
    /// still holds. A request whose time is over is returned too, so that the caller can end it.
    pub async fn approval_open(&self, binding: &str, now: i64) -> anyhow::Result<Option<ApprovalRow>> {
        let q = "SELECT * FROM approvals WHERE binding = $1 AND (status IN ('waiting', 'approved') OR (status = 'refused' AND expires_at >= $2)) \
                 ORDER BY created_at DESC LIMIT 1";
        sqlx::query(q).bind(binding).bind(now).fetch_optional(&self.pool).await?.as_ref().map(approval_row).transpose()
    }

    pub async fn approval(&self, id: &str) -> anyhow::Result<Option<ApprovalRow>> {
        sqlx::query("SELECT * FROM approvals WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .as_ref()
            .map(approval_row)
            .transpose()
    }

    /// The requests that wait for a decision, oldest first.
    pub async fn approvals_waiting(&self, now: i64) -> anyhow::Result<Vec<ApprovalRow>> {
        let q = "SELECT * FROM approvals WHERE status = 'waiting' AND expires_at >= $1 ORDER BY created_at, id LIMIT 200";
        sqlx::query(q).bind(now).fetch_all(&self.pool).await?.iter().map(approval_row).collect()
    }

    pub async fn approvals_waiting_count(&self, now: i64) -> anyhow::Result<i64> {
        let q = "SELECT COUNT(*) FROM approvals WHERE status = 'waiting' AND expires_at >= $1";
        Ok(sqlx::query(q).bind(now).fetch_one(&self.pool).await?.try_get(0)?)
    }

    /// The requests that no longer wait, the latest first.
    pub async fn approvals_closed(&self, now: i64, limit: i64) -> anyhow::Result<Vec<ApprovalRow>> {
        let q = "SELECT * FROM approvals WHERE status <> 'waiting' OR expires_at < $1 ORDER BY created_at DESC, id LIMIT $2";
        sqlx::query(q).bind(now).bind(limit).fetch_all(&self.pool).await?.iter().map(approval_row).collect()
    }

    /// Stores a request, unless the caller has `most` open ones or there is one for this call.
    ///
    /// The caller's own row is taken first. Two requests of one caller that arrive together, on
    /// one replica or on two, are thereby counted one after the other, and the limit holds.
    pub async fn request_approval(&self, a: &ApprovalRow, most: i64, now: i64) -> anyhow::Result<Requested> {
        let mut tx = self.pool.begin().await?;
        let lock =
            "INSERT INTO approval_callers (caller, n) VALUES ($1, 0) ON CONFLICT (caller) DO UPDATE SET n = approval_callers.n RETURNING n";
        sqlx::query(lock).bind(&a.caller).fetch_one(&mut *tx).await?;
        let exists = sqlx::query("SELECT 1 FROM approvals WHERE binding = $1 AND status IN ('waiting', 'approved')")
            .bind(&a.binding)
            .fetch_optional(&mut *tx)
            .await?
            .is_some();
        if exists {
            return Ok(Requested::Exists);
        }
        let open: i64 =
            sqlx::query("SELECT COUNT(*) FROM approvals WHERE caller = $1 AND status IN ('waiting', 'approved') AND expires_at >= $2")
                .bind(&a.caller)
                .bind(now)
                .fetch_one(&mut *tx)
                .await?
                .try_get(0)?;
        if open >= most {
            return Ok(Requested::Full);
        }
        let stored = sqlx::query(
            "INSERT INTO approvals (id, binding, caller, status, created_at, expires_at, decided_at, doc, sealed) \
             VALUES ($1, $2, $3, 'waiting', $4, $5, 0, $6, $7)",
        )
        .bind(&a.id)
        .bind(&a.binding)
        .bind(&a.caller)
        .bind(a.created_at)
        .bind(a.expires_at)
        .bind(&a.doc)
        .bind(&a.sealed)
        .execute(&mut *tx)
        .await;
        match stored {
            Ok(_) => {}
            // Another caller's request for a call with the same binding cannot exist: the caller is part of it.
            Err(e) if e.as_database_error().is_some_and(|d| d.is_unique_violation()) => return Ok(Requested::Exists),
            Err(e) => return Err(e.into()),
        }
        tx.commit().await?;
        Ok(Requested::Created)
    }

    /// Uses an approval up. `true` for exactly one of all the calls that try, on whatever replica.
    pub async fn use_approval(&self, id: &str, now: i64) -> anyhow::Result<bool> {
        let q = "UPDATE approvals SET status = 'used', sealed = '' WHERE id = $1 AND status = 'approved' AND expires_at >= $2";
        Ok(sqlx::query(q).bind(id).bind(now).execute(&self.pool).await?.rows_affected() == 1)
    }

    /// Requests whose time is over and that nobody has ended yet.
    pub async fn approvals_overdue(&self, now: i64) -> anyhow::Result<Vec<ApprovalRow>> {
        let q = "SELECT * FROM approvals WHERE status IN ('waiting', 'approved') AND expires_at < $1 ORDER BY expires_at LIMIT 100";
        sqlx::query(q).bind(now).fetch_all(&self.pool).await?.iter().map(approval_row).collect()
    }

    /// The requests decided since `since`, whatever became of them after.
    pub async fn approvals_decided_since(&self, since: i64) -> anyhow::Result<Vec<String>> {
        let rows = sqlx::query("SELECT id FROM approvals WHERE decided_at >= $1").bind(since).fetch_all(&self.pool).await?;
        rows.iter().map(|r| Ok(r.try_get(0)?)).collect()
    }

    /// Forgets requests that ended before `before`. The audit log keeps what happened to them.
    pub async fn forget_approvals(&self, before: i64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM approvals WHERE status IN ('used', 'refused', 'expired') AND expires_at < $1")
            .bind(before)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Every stop that is in force.
    pub async fn pauses(&self) -> anyhow::Result<Vec<Pause>> {
        sqlx::query("SELECT doc FROM pauses ORDER BY subject").fetch_all(&self.pool).await?.iter().map(doc).collect()
    }

    /// Stores a stop. `false` says that one was in force already, and that it was left as it was.
    pub async fn pause(&self, p: &Pause) -> anyhow::Result<bool> {
        let q = "INSERT INTO pauses (subject, doc) VALUES ($1, $2) ON CONFLICT (subject) DO NOTHING";
        Ok(sqlx::query(q).bind(&p.subject).bind(text(p)).execute(&self.pool).await?.rows_affected() == 1)
    }

    /// Lifts a stop and returns it, if there was one.
    pub async fn resume(&self, subject: &str) -> anyhow::Result<Option<Pause>> {
        let row = sqlx::query("SELECT doc FROM pauses WHERE subject = $1").bind(subject).fetch_optional(&self.pool).await?;
        let Some(was) = row.as_ref().map(doc::<Pause>).transpose()? else { return Ok(None) };
        let gone = sqlx::query("DELETE FROM pauses WHERE subject = $1").bind(subject).execute(&self.pool).await?.rows_affected();
        Ok((gone == 1).then_some(was))
    }

    /// What this replica says about itself, for the others to read: the calls it has at upstreams.
    pub async fn report(&self, replica: &str, now: i64, doc: &str) -> anyhow::Result<()> {
        let q =
            "INSERT INTO replicas (id, at, doc) VALUES ($1, $2, $3) ON CONFLICT (id) DO UPDATE SET at = excluded.at, doc = excluded.doc";
        sqlx::query(q).bind(replica).bind(now).bind(doc).execute(&self.pool).await?;
        Ok(())
    }

    /// What the other replicas said about themselves since `since`.
    pub async fn reports(&self, except: &str, since: i64) -> anyhow::Result<Vec<String>> {
        let rows =
            sqlx::query("SELECT doc FROM replicas WHERE id <> $1 AND at >= $2").bind(except).bind(since).fetch_all(&self.pool).await?;
        rows.iter().map(|r| Ok(r.try_get::<String, _>(0)?)).collect()
    }

    /// Forgets replicas that have said nothing for a while.
    pub async fn forget_replicas(&self, before: i64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM replicas WHERE at < $1").bind(before).execute(&self.pool).await?;
        Ok(())
    }

    /// What is kept about each service's source, by service id.
    pub async fn watches(&self) -> anyhow::Result<std::collections::HashMap<String, Watch>> {
        let rows = sqlx::query("SELECT service_id, doc FROM watches").fetch_all(&self.pool).await?;
        rows.iter().map(|r| Ok((r.try_get::<String, _>("service_id")?, doc(r)?))).collect()
    }

    /// What is kept about one service's source. Nothing yet is an empty watch.
    pub async fn watch(&self, service_id: &str) -> anyhow::Result<Watch> {
        let row = sqlx::query("SELECT doc FROM watches WHERE service_id = $1").bind(service_id).fetch_optional(&self.pool).await?;
        Ok(row.as_ref().map(doc).transpose()?.unwrap_or_default())
    }

    /// Changes a service's watch without losing what another request or replica wrote in between,
    /// as `modify` does for a document. `change` returns `false` to leave it as it is.
    pub async fn modify_watch(&self, service_id: &str, mut change: impl FnMut(&mut Watch) -> bool) -> anyhow::Result<Watch> {
        loop {
            let row = sqlx::query("SELECT doc FROM watches WHERE service_id = $1").bind(service_id).fetch_optional(&self.pool).await?;
            let before: Option<String> = row.as_ref().map(|r| r.try_get("doc")).transpose()?;
            let mut w: Watch = match &before {
                Some(b) => serde_json::from_str(b).context("a stored document cannot be read")?,
                None => Watch::default(),
            };
            if !change(&mut w) {
                return Ok(w);
            }
            let after = text(&w);
            let written = match &before {
                Some(b) if *b == after => 1,
                Some(b) => {
                    let q = "UPDATE watches SET doc = $1 WHERE service_id = $2 AND doc = $3";
                    sqlx::query(q).bind(&after).bind(service_id).bind(b).execute(&self.pool).await?.rows_affected()
                }
                None => {
                    let q = "INSERT INTO watches (service_id, doc) VALUES ($1, $2) ON CONFLICT (service_id) DO NOTHING";
                    sqlx::query(q).bind(service_id).bind(&after).execute(&self.pool).await?.rows_affected()
                }
            };
            if written == 1 {
                return Ok(w);
            }
        }
    }

    /// The highest revision number of each service.
    pub async fn revision_tops(&self) -> anyhow::Result<std::collections::HashMap<String, i64>> {
        let rows = sqlx::query("SELECT service_id, MAX(number) AS top FROM revisions GROUP BY service_id").fetch_all(&self.pool).await?;
        rows.iter().map(|r| Ok((r.try_get::<String, _>("service_id")?, r.try_get::<i64, _>("top")?))).collect()
    }

    /// Every record of one action, oldest first.
    pub async fn audit_of(&self, action: &str) -> anyhow::Result<Vec<AuditRow>> {
        let rows = sqlx::query("SELECT * FROM audit WHERE action = $1 ORDER BY at, chain, seq").bind(action).fetch_all(&self.pool).await?;
        rows.iter().map(audit_row).collect()
    }

    /// Tool calls since `from`, grouped by hour and outcome.
    /// Tool calls and model requests since a time, counted by hour, kind and outcome.
    pub async fn traffic_by_hour(&self, from: &str) -> anyhow::Result<Vec<(String, String, String, i64)>> {
        let rows = sqlx::query(
            "SELECT SUBSTR(at, 1, 13) AS hour, kind, outcome, COUNT(*) AS n FROM audit WHERE kind IN ('call', 'model') AND at >= $1 \
             GROUP BY SUBSTR(at, 1, 13), kind, outcome ORDER BY 1",
        )
        .bind(from)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(|r| Ok((r.try_get(0)?, r.try_get(1)?, r.try_get(2)?, r.try_get(3)?))).collect()
    }

    /// Who called tools or models since a time: how often and when last, the busiest first.
    pub async fn callers_since(&self, from: &str) -> anyhow::Result<Vec<(String, i64, String)>> {
        let rows = sqlx::query(
            "SELECT actor, COUNT(*) AS n, MAX(at) FROM audit WHERE kind IN ('call', 'model') AND at >= $1 GROUP BY actor ORDER BY n DESC, actor",
        )
        .bind(from)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(|r| Ok((r.try_get(0)?, r.try_get(1)?, r.try_get(2)?))).collect()
    }

    pub async fn busiest_tools(&self, from: &str) -> anyhow::Result<Vec<(String, i64)>> {
        let rows = sqlx::query(
            "SELECT action, COUNT(*) AS n FROM audit WHERE kind = 'call' AND at >= $1 AND action <> 'unknown' \
             GROUP BY action ORDER BY n DESC, action LIMIT 8",
        )
        .bind(from)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(|r| Ok((r.try_get(0)?, r.try_get(1)?))).collect()
    }

    /// Every chain, oldest first: those with records and those of which only a checkpoint is left.
    pub async fn audit_chains(&self) -> anyhow::Result<Vec<String>> {
        let rows =
            sqlx::query("SELECT chain FROM audit UNION SELECT chain FROM audit_checkpoints ORDER BY 1").fetch_all(&self.pool).await?;
        rows.iter().map(|r| Ok(r.try_get(0)?)).collect()
    }

    pub async fn audit_checkpoints(&self) -> anyhow::Result<Vec<Checkpoint>> {
        let rows =
            sqlx::query("SELECT chain, seq, hash, through, made, mac FROM audit_checkpoints ORDER BY chain").fetch_all(&self.pool).await?;
        rows.iter().map(checkpoint).collect()
    }

    pub async fn audit_checkpoint(&self, chain: &str) -> anyhow::Result<Option<Checkpoint>> {
        let q = "SELECT chain, seq, hash, through, made, mac FROM audit_checkpoints WHERE chain = $1";
        sqlx::query(q).bind(chain).fetch_optional(&self.pool).await?.as_ref().map(checkpoint).transpose()
    }

    /// The hash of one record, if it is there.
    pub async fn audit_hash(&self, chain: &str, seq: i64) -> anyhow::Result<Option<String>> {
        Ok(sqlx::query_scalar("SELECT hash FROM audit WHERE chain = $1 AND seq = $2")
            .bind(chain)
            .bind(seq)
            .fetch_optional(&self.pool)
            .await?)
    }

    /// When the oldest call was made that an approver can still take back, or that still waits
    /// for an approver or for its approved run: the log's records about it are still read.
    pub async fn audit_needed_since(&self, now: i64) -> anyhow::Result<Option<i64>> {
        let q = "SELECT MIN(t) FROM (SELECT MIN(created_at) AS t FROM undoables WHERE sealed <> '' AND expires_at >= $1 \
                 UNION ALL SELECT MIN(created_at) AS t FROM approvals WHERE status IN ('waiting', 'approved') AND expires_at >= $2) x";
        Ok(sqlx::query_scalar::<_, Option<i64>>(q).bind(now).bind(now).fetch_one(&self.pool).await?)
    }

    pub async fn audit_page(&self, chain: &str, after: i64) -> anyhow::Result<Vec<AuditRow>> {
        let rows = sqlx::query("SELECT * FROM audit WHERE chain = $1 AND seq > $2 ORDER BY seq LIMIT 1000")
            .bind(chain)
            .bind(after)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(audit_row).collect()
    }

    /// The last record of every chain. Of a chain whose records were all removed for their age,
    /// the last one that it had, as its checkpoint says.
    pub async fn audit_heads(&self) -> anyhow::Result<Vec<(String, i64, String)>> {
        let rows = sqlx::query(
            "SELECT a.chain, a.seq, a.hash FROM audit a JOIN (SELECT chain, MAX(seq) AS seq FROM audit GROUP BY chain) m \
             ON a.chain = m.chain AND a.seq = m.seq \
             UNION ALL SELECT c.chain, c.seq, c.hash FROM audit_checkpoints c WHERE NOT EXISTS (SELECT 1 FROM audit a WHERE a.chain = c.chain) \
             ORDER BY 1 DESC LIMIT 200",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(|r| Ok((r.try_get(0)?, r.try_get(1)?, r.try_get(2)?))).collect()
    }
}

/// For `kronborg doctor`, which looks and changes nothing.
impl Db {
    /// Connects without creating, migrating or preparing anything.
    pub async fn look(url: &str) -> anyhow::Result<Self> {
        sqlx::any::install_default_drivers();
        // One plain connection first: it says why it failed, where a pool only says that it waited.
        use sqlx::Connection;
        let mut one = sqlx::AnyConnection::connect(url).await?;
        sqlx::query("SELECT 1").execute(&mut one).await?;
        one.close().await?;
        let pool = AnyPoolOptions::new().max_connections(1).acquire_timeout(std::time::Duration::from_secs(5)).connect(url).await?;
        Ok(Self { pool, sqlite: url.starts_with("sqlite") })
    }

    /// The first record of a chain.
    pub async fn audit_first(&self, chain: &str) -> anyhow::Result<Option<AuditRow>> {
        let row = sqlx::query("SELECT * FROM audit WHERE chain = $1 AND seq = 1").bind(chain).fetch_optional(&self.pool).await?;
        row.as_ref().map(audit_row).transpose()
    }

    /// The newest chain and its checkpoint, on a database that may be of a version without checkpoints.
    pub async fn audit_newest(&self) -> anyhow::Result<Option<(String, Option<Checkpoint>)>> {
        let with: Option<String> = sqlx::query_scalar("SELECT MAX(chain) FROM audit").fetch_one(&self.pool).await?;
        let q = "SELECT chain, seq, hash, through, made, mac FROM audit_checkpoints ORDER BY chain DESC LIMIT 1";
        // No such table: nothing was ever removed here.
        let left = sqlx::query(q).fetch_optional(&self.pool).await.ok().flatten().as_ref().map(checkpoint).transpose()?;
        Ok(match (with, left) {
            (Some(w), Some(c)) if c.chain >= w => Some((c.chain.clone(), Some(c))),
            (Some(w), _) => {
                let q = "SELECT chain, seq, hash, through, made, mac FROM audit_checkpoints WHERE chain = $1";
                let c = sqlx::query(q).bind(&w).fetch_optional(&self.pool).await.ok().flatten().as_ref().map(checkpoint).transpose()?;
                Some((w, c))
            }
            (None, Some(c)) => Some((c.chain.clone(), Some(c))),
            (None, None) => None,
        })
    }
}

/// Writes one record. Safe to repeat: a chain has one writer, so a conflict means the record is already there.
async fn insert_audit_row(tx: &mut sqlx::AnyConnection, r: &AuditRow) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO audit (chain, seq, at, kind, actor, action, target, outcome, detail, hash) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) \
         ON CONFLICT (chain, seq) DO NOTHING",
    )
    .bind(&r.chain)
    .bind(r.seq)
    .bind(&r.at)
    .bind(&r.kind)
    .bind(&r.actor)
    .bind(&r.action)
    .bind(&r.target)
    .bind(&r.outcome)
    .bind(r.detail.to_string())
    .bind(&r.hash)
    .execute(tx)
    .await?;
    Ok(())
}

fn checkpoint(r: &AnyRow) -> anyhow::Result<Checkpoint> {
    Ok(Checkpoint {
        chain: r.try_get("chain")?,
        seq: r.try_get("seq")?,
        hash: r.try_get("hash")?,
        through: r.try_get("through")?,
        made: r.try_get("made")?,
        mac: r.try_get("mac")?,
    })
}

fn audit_row(r: &AnyRow) -> anyhow::Result<AuditRow> {
    Ok(AuditRow {
        chain: r.try_get("chain")?,
        seq: r.try_get("seq")?,
        at: r.try_get("at")?,
        kind: r.try_get("kind")?,
        actor: r.try_get("actor")?,
        action: r.try_get("action")?,
        target: r.try_get("target")?,
        outcome: r.try_get("outcome")?,
        detail: serde_json::from_str(r.try_get::<&str, _>("detail")?)?,
        hash: r.try_get("hash")?,
    })
}

/// What the run pages read. Each question is answered through an index, by caller or by time.
impl Db {
    /// A caller's calls whose record matches `like`, oldest first.
    pub async fn run_calls(&self, caller: &str, like: &str, limit: i64) -> anyhow::Result<Vec<AuditRow>> {
        let q = "SELECT * FROM audit WHERE actor = $1 AND kind IN ('call', 'model') AND detail LIKE $2 ORDER BY at, chain, seq LIMIT $3";
        sqlx::query(q).bind(caller).bind(like).bind(limit).fetch_all(&self.pool).await?.iter().map(audit_row).collect()
    }

    /// Decisions on requests for approval, and requests that ran out, from `from` on, whose record matches `like`.
    pub async fn run_decisions(&self, from: &str, like: &str) -> anyhow::Result<Vec<AuditRow>> {
        let q = "SELECT * FROM audit WHERE at >= $1 AND kind IN ('admin', 'system') AND action IN ('approval.approve', 'approval.refuse', 'approval.expire') \
                 AND detail LIKE $2 ORDER BY at, chain, seq LIMIT 500";
        sqlx::query(q).bind(from).bind(like).fetch_all(&self.pool).await?.iter().map(audit_row).collect()
    }

    /// Pauses, resumes and stops between two times, both included.
    pub async fn run_stops(&self, from: &str, to: &str) -> anyhow::Result<Vec<AuditRow>> {
        let q = "SELECT * FROM audit WHERE at >= $1 AND at <= $2 AND kind = 'admin' \
                 AND action IN ('agent.pause', 'agent.resume', 'user.pause', 'user.resume', 'gateway.stop', 'gateway.resume') ORDER BY at, chain, seq LIMIT 500";
        sqlx::query(q).bind(from).bind(to).fetch_all(&self.pool).await?.iter().map(audit_row).collect()
    }

    /// The newest calls of all callers before one record, newest first. An empty time means from
    /// the end, and a time alone means before that time.
    pub async fn recent_calls(&self, at: &str, chain: &str, seq: i64, limit: i64) -> anyhow::Result<Vec<AuditRow>> {
        let q = "SELECT * FROM audit WHERE kind IN ('call', 'model') AND ($1 = '' OR at < $1 OR (at = $1 AND (chain < $2 OR (chain = $2 AND seq < $3)))) \
                 ORDER BY at DESC, chain DESC, seq DESC LIMIT $4";
        sqlx::query(q).bind(at).bind(chain).bind(seq).bind(limit).fetch_all(&self.pool).await?.iter().map(audit_row).collect()
    }

    /// The newest decisions on requests for approval, and requests that ran out, from `from` on.
    pub async fn decisions_since(&self, from: &str) -> anyhow::Result<Vec<AuditRow>> {
        let q = "SELECT * FROM audit WHERE at >= $1 AND kind IN ('admin', 'system') AND action IN ('approval.approve', 'approval.refuse', 'approval.expire') \
                 ORDER BY at DESC, chain DESC, seq DESC LIMIT 5000";
        sqlx::query(q).bind(from).fetch_all(&self.pool).await?.iter().map(audit_row).collect()
    }

    /// The newest calls of one caller, newest first.
    pub async fn calls_of(&self, caller: &str, limit: i64) -> anyhow::Result<Vec<AuditRow>> {
        let q = "SELECT * FROM audit WHERE actor = $1 AND kind IN ('call', 'model') ORDER BY at DESC, chain DESC, seq DESC LIMIT $2";
        sqlx::query(q).bind(caller).bind(limit).fetch_all(&self.pool).await?.iter().map(audit_row).collect()
    }
}

/// A console session of a person who signed in through the company's provider.
#[derive(Debug, Clone)]
pub struct SessionRow {
    /// A hash of the value in the browser's cookie.
    pub id: String,
    /// The person, as `user:<issuer>#<subject>` or its short form.
    pub label: String,
    pub issuer: String,
    pub subject: String,
    /// Console roles as a JSON list, read from the person's groups at sign-in and at each renewal. It can be empty.
    pub roles: String,
    /// What a changing request has to repeat in a header, to show that the console sent it.
    pub csrf: String,
    pub created_at: i64,
    /// From this time on, the session has to be renewed at the provider before it is used again.
    pub renew_at: i64,
    /// From this time on, the session is over whatever the provider says.
    pub hard_end: i64,
    /// A replica is renewing the session until this time at the latest.
    pub renewing_until: i64,
    /// The sealed refresh token, or empty.
    pub refresh: String,
    /// 0 while the session is open.
    pub ended_at: i64,
    /// What the provider calls the person. For display only: nothing is decided or recorded by it.
    pub name: String,
}

fn session_row(r: &sqlx::any::AnyRow) -> anyhow::Result<SessionRow> {
    Ok(SessionRow {
        id: r.try_get("id")?,
        label: r.try_get("label")?,
        issuer: r.try_get("issuer")?,
        subject: r.try_get("subject")?,
        roles: r.try_get("roles")?,
        csrf: r.try_get("csrf")?,
        created_at: r.try_get("created_at")?,
        renew_at: r.try_get("renew_at")?,
        hard_end: r.try_get("hard_end")?,
        renewing_until: r.try_get("renewing_until")?,
        refresh: r.try_get("refresh")?,
        ended_at: r.try_get("ended_at")?,
        name: r.try_get("name")?,
    })
}

impl Db {
    /// A new session. It is stored only with the record of the sign-in, in one transaction (`Together::Session`).
    async fn session_insert(tx: &mut sqlx::Transaction<'_, sqlx::Any>, r: &SessionRow) -> anyhow::Result<()> {
        let q = "INSERT INTO sessions (id, label, issuer, subject, roles, csrf, created_at, renew_at, hard_end, renewing_until, refresh, ended_at, name) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)";
        let q = sqlx::query(q).bind(&r.id).bind(&r.label).bind(&r.issuer).bind(&r.subject).bind(&r.roles).bind(&r.csrf).bind(r.created_at);
        q.bind(r.renew_at)
            .bind(r.hard_end)
            .bind(r.renewing_until)
            .bind(&r.refresh)
            .bind(r.ended_at)
            .bind(&r.name)
            .execute(&mut **tx)
            .await?;
        Ok(())
    }

    pub async fn session(&self, id: &str) -> anyhow::Result<Option<SessionRow>> {
        sqlx::query("SELECT * FROM sessions WHERE id = $1").bind(id).fetch_optional(&self.pool).await?.as_ref().map(session_row).transpose()
    }

    /// Takes the renewal of a session for this replica until `until`. False where another replica has it, or the session has ended.
    pub async fn session_claim(&self, id: &str, now: i64, until: i64) -> anyhow::Result<bool> {
        let q = "UPDATE sessions SET renewing_until = $1 WHERE id = $2 AND ended_at = 0 AND renewing_until < $3 AND renew_at <= $3";
        Ok(sqlx::query(q).bind(until).bind(id).bind(now).execute(&self.pool).await?.rows_affected() == 1)
    }

    /// Stores what a renewal brought, and gives the renewal up. Nothing changes for a session that ended meanwhile.
    ///
    /// `claim` is what `session_claim` was given as `until`. A replica that held the provider's answer
    /// for longer than its claim lasted writes nothing: another replica has renewed the session since,
    /// and this answer is the older one.
    pub async fn session_renewed(&self, id: &str, roles: &str, renew_at: i64, refresh: &str, claim: i64) -> anyhow::Result<bool> {
        let q = "UPDATE sessions SET roles = $1, renew_at = $2, refresh = $3, renewing_until = 0 WHERE id = $4 AND ended_at = 0 AND renewing_until = $5";
        Ok(sqlx::query(q).bind(roles).bind(renew_at).bind(refresh).bind(id).bind(claim).execute(&self.pool).await?.rows_affected() == 1)
    }

    /// Gives up a renewal that brought nothing, so that the next request can try again. Another replica's claim is left alone.
    pub async fn session_unclaim(&self, id: &str, claim: i64) -> anyhow::Result<()> {
        sqlx::query("UPDATE sessions SET renewing_until = 0 WHERE id = $1 AND renewing_until = $2")
            .bind(id)
            .bind(claim)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Ends a session and erases its refresh token. True for the one call that ended it.
    pub async fn session_end(&self, id: &str, now: i64) -> anyhow::Result<bool> {
        let q = "UPDATE sessions SET ended_at = $1, refresh = '' WHERE id = $2 AND ended_at = 0";
        Ok(sqlx::query(q).bind(now).bind(id).execute(&self.pool).await?.rows_affected() == 1)
    }

    /// Ends every open session of one person. Returns how many.
    pub async fn sessions_end_of(&self, label: &str, now: i64) -> anyhow::Result<u64> {
        let q = "UPDATE sessions SET ended_at = $1, refresh = '' WHERE label = $2 AND ended_at = 0";
        Ok(sqlx::query(q).bind(now).bind(label).execute(&self.pool).await?.rows_affected())
    }

    /// The open sessions, newest first, without anything a session could be taken over with.
    pub async fn sessions_open(&self, now: i64) -> anyhow::Result<Vec<SessionRow>> {
        let q = "SELECT * FROM sessions WHERE ended_at = 0 AND hard_end > $1 ORDER BY created_at DESC LIMIT 500";
        sqlx::query(q).bind(now).fetch_all(&self.pool).await?.iter().map(session_row).collect()
    }

    /// Removes sessions that ended, or reached their hard end, before `before`.
    pub async fn sessions_forget(&self, before: i64) -> anyhow::Result<u64> {
        let q = "DELETE FROM sessions WHERE (ended_at <> 0 AND ended_at < $1) OR hard_end < $1";
        Ok(sqlx::query(q).bind(before).execute(&self.pool).await?.rows_affected())
    }

    /// Keeps what the provider calls a person, as of now. A person the provider gives no name has none kept.
    pub async fn person_seen(&self, label: &str, name: &str, at: i64) -> anyhow::Result<()> {
        if name.is_empty() {
            sqlx::query("DELETE FROM people WHERE label = $1").bind(label).execute(&self.pool).await?;
            return Ok(());
        }
        let q = "INSERT INTO people (label, name, seen) VALUES ($1, $2, $3) ON CONFLICT (label) DO UPDATE SET name = excluded.name, seen = excluded.seen";
        sqlx::query(q).bind(label).bind(name).bind(at).execute(&self.pool).await?;
        Ok(())
    }

    /// The names of the people who signed in since a time, newest first, and no more than `most`.
    pub async fn people(&self, since: i64, most: i64) -> anyhow::Result<Vec<(String, String)>> {
        let rows = sqlx::query("SELECT label, name FROM people WHERE seen >= $1 ORDER BY seen DESC, label LIMIT $2").bind(since).bind(most);
        Ok(rows.fetch_all(&self.pool).await?.iter().map(|r| (r.get("label"), r.get("name"))).collect())
    }

    /// Forgets the names of people who have not signed in since a time.
    pub async fn people_forget(&self, before: i64) -> anyhow::Result<u64> {
        Ok(sqlx::query("DELETE FROM people WHERE seen < $1").bind(before).execute(&self.pool).await?.rows_affected())
    }

    /// Forgets one person's name at once, also in their open sessions. Whether a name was kept.
    pub async fn person_forget(&self, label: &str) -> anyhow::Result<bool> {
        let mut tx = self.pool.begin().await?;
        let kept = sqlx::query("DELETE FROM people WHERE label = $1").bind(label).execute(&mut *tx).await?.rows_affected();
        let open = sqlx::query("UPDATE sessions SET name = '' WHERE label = $1 AND name <> ''")
            .bind(label)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        tx.commit().await?;
        Ok(kept + open > 0)
    }

    /// Whether operator tokens are refused, except the first administrator's.
    pub async fn tokens_off(&self) -> anyhow::Result<bool> {
        let v: i64 = sqlx::query("SELECT value FROM meta WHERE name = 'tokens_off'")
            .fetch_optional(&self.pool)
            .await?
            .map(|r| r.try_get(0))
            .transpose()?
            .unwrap_or(0);
        Ok(v != 0)
    }

    pub async fn set_tokens_off(&self, off: bool) -> anyhow::Result<()> {
        sqlx::query("UPDATE meta SET value = $1 WHERE name = 'tokens_off'").bind(i64::from(off)).execute(&self.pool).await?;
        Ok(())
    }
}

/// The account that a person, or an agent, connected at an API, with the tokens the gateway calls with.
#[derive(Clone)]
pub struct ConnectionRow {
    pub id: String,
    /// The service's id.
    pub service: String,
    /// Whose it is: `user:<issuer>#<subject>` or `agent:<id>`. See `connections::Owner`.
    pub owner: String,
    /// Who connected it: the person themselves, or the administrator who connected an agent.
    pub made_by: String,
    /// The sealed access token.
    pub access: String,
    /// The sealed refresh token, or empty.
    pub refresh: String,
    /// When the access token ends, in seconds since 1970. 0 where the API's authorization server did not say.
    pub expires_at: i64,
    pub scope: String,
    /// Who the API's authorization server says this is, where the token names it. For the record only.
    pub upstream_subject: String,
    /// What the API's authorization server calls the account, where it says: a user name or an address.
    /// For people to read on the pages that list connections. Not in any record.
    pub account_name: String,
    /// A keyed digest of the account's id exactly as the API's token says it, or empty where the token names none.
    /// Two connections at one service with the same value are the same account. Shown nowhere.
    pub account_key: String,
    pub created_at: i64,
    pub used_at: i64,
    /// A replica is renewing the access token until this time at the latest.
    pub renewing_until: i64,
}

impl std::fmt::Debug for ConnectionRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Sealed or not, the tokens are never printed.
        f.debug_struct("ConnectionRow")
            .field("id", &self.id)
            .field("service", &self.service)
            .field("owner", &self.owner)
            .finish_non_exhaustive()
    }
}

fn connection_row(r: &sqlx::any::AnyRow) -> anyhow::Result<ConnectionRow> {
    Ok(ConnectionRow {
        id: r.try_get("id")?,
        service: r.try_get("service")?,
        owner: r.try_get("owner")?,
        made_by: r.try_get("made_by")?,
        access: r.try_get("access")?,
        refresh: r.try_get("refresh")?,
        expires_at: r.try_get("expires_at")?,
        scope: r.try_get("scope")?,
        upstream_subject: r.try_get("upstream_subject")?,
        account_name: r.try_get("account_name")?,
        account_key: r.try_get("account_key")?,
        created_at: r.try_get("created_at")?,
        used_at: r.try_get("used_at")?,
        renewing_until: r.try_get("renewing_until")?,
    })
}

impl Db {
    /// Stores a connection in place of the one this owner had at the service. Only with its record (`Together::Connection`).
    async fn connection_put(tx: &mut sqlx::Transaction<'_, sqlx::Any>, r: &ConnectionRow) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM connections WHERE service = $1 AND owner = $2").bind(&r.service).bind(&r.owner).execute(&mut **tx).await?;
        let q = "INSERT INTO connections (id, service, owner, made_by, access, refresh, expires_at, scope, upstream_subject, account_name, \
                 account_key, created_at, used_at, renewing_until) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 0)";
        let q = sqlx::query(q).bind(&r.id).bind(&r.service).bind(&r.owner).bind(&r.made_by).bind(&r.access).bind(&r.refresh);
        let q = q.bind(r.expires_at).bind(&r.scope).bind(&r.upstream_subject).bind(&r.account_name).bind(&r.account_key);
        q.bind(r.created_at).bind(r.used_at).execute(&mut **tx).await?;
        Ok(())
    }

    /// The connection of one owner at one service.
    pub async fn connection(&self, service: &str, owner: &str) -> anyhow::Result<Option<ConnectionRow>> {
        let q = "SELECT * FROM connections WHERE service = $1 AND owner = $2";
        sqlx::query(q).bind(service).bind(owner).fetch_optional(&self.pool).await?.as_ref().map(connection_row).transpose()
    }

    pub async fn connection_by_id(&self, id: &str) -> anyhow::Result<Option<ConnectionRow>> {
        sqlx::query("SELECT * FROM connections WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .as_ref()
            .map(connection_row)
            .transpose()
    }

    /// Every connection of one owner.
    pub async fn connections_of(&self, owner: &str) -> anyhow::Result<Vec<ConnectionRow>> {
        let q = "SELECT * FROM connections WHERE owner = $1 ORDER BY created_at";
        sqlx::query(q).bind(owner).fetch_all(&self.pool).await?.iter().map(connection_row).collect()
    }

    /// The services at which a connection other than `except` has the account key `key`: where
    /// else the gateway is connected as the same account. A key of nothing names no account, and
    /// finds nothing. Asked when tokens are about to be handed back, which is seldom: the table
    /// is read through, and needs no index for it.
    pub async fn services_with_account(&self, key: &str, except: &str) -> anyhow::Result<Vec<String>> {
        if key.is_empty() {
            return Ok(vec![]);
        }
        let q = "SELECT DISTINCT service FROM connections WHERE account_key = $1 AND id <> $2";
        let rows = sqlx::query(q).bind(key).bind(except).fetch_all(&self.pool).await?;
        rows.iter().map(|r| Ok(r.try_get("service")?)).collect()
    }

    /// The connections at one service, or all of them, the newest first. At most 1,000.
    pub async fn connections(&self, service: Option<&str>) -> anyhow::Result<Vec<ConnectionRow>> {
        let rows = match service {
            Some(s) => {
                sqlx::query("SELECT * FROM connections WHERE service = $1 ORDER BY created_at DESC LIMIT 1000")
                    .bind(s)
                    .fetch_all(&self.pool)
                    .await?
            }
            None => sqlx::query("SELECT * FROM connections ORDER BY created_at DESC LIMIT 1000").fetch_all(&self.pool).await?,
        };
        rows.iter().map(connection_row).collect()
    }

    /// Whether anybody has a connection that was last used before `before`, and which.
    pub async fn connections_unused_since(&self, before: i64) -> anyhow::Result<Vec<ConnectionRow>> {
        let q = "SELECT * FROM connections WHERE used_at < $1 ORDER BY used_at LIMIT 200";
        sqlx::query(q).bind(before).fetch_all(&self.pool).await?.iter().map(connection_row).collect()
    }

    /// Takes the renewal of a connection's token for this replica until `until`. False where another replica has it, or the connection is gone.
    pub async fn connection_claim(&self, id: &str, now: i64, until: i64) -> anyhow::Result<bool> {
        let q = "UPDATE connections SET renewing_until = $1 WHERE id = $2 AND renewing_until < $3";
        Ok(sqlx::query(q).bind(until).bind(id).bind(now).execute(&self.pool).await?.rows_affected() == 1)
    }

    /// Stores what a renewal brought, and gives the renewal up. `claim` is what `connection_claim` was given as `until`:
    /// a replica that held the answer for longer than its claim lasted writes nothing.
    pub async fn connection_renewed(&self, id: &str, access: &str, refresh: &str, expires_at: i64, claim: i64) -> anyhow::Result<bool> {
        let q =
            "UPDATE connections SET access = $1, refresh = $2, expires_at = $3, renewing_until = 0 WHERE id = $4 AND renewing_until = $5";
        Ok(sqlx::query(q).bind(access).bind(refresh).bind(expires_at).bind(id).bind(claim).execute(&self.pool).await?.rows_affected() == 1)
    }

    /// Gives up a renewal that brought nothing. Another replica's claim is left alone.
    pub async fn connection_unclaim(&self, id: &str, claim: i64) -> anyhow::Result<()> {
        sqlx::query("UPDATE connections SET renewing_until = 0 WHERE id = $1 AND renewing_until = $2")
            .bind(id)
            .bind(claim)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Notes that a connection was used, once an hour at most, so that a busy caller writes nothing more.
    pub async fn connection_used(&self, id: &str, now: i64) -> anyhow::Result<()> {
        sqlx::query("UPDATE connections SET used_at = $1 WHERE id = $2 AND used_at < $3")
            .bind(now)
            .bind(id)
            .bind(now - 3600)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Marks the access token as over, after the API refused it, so that the next call renews it first.
    /// Only while the token is the one that was refused: another replica may have renewed it since.
    pub async fn connection_refused(&self, id: &str, access: &str) -> anyhow::Result<()> {
        sqlx::query("UPDATE connections SET expires_at = 1 WHERE id = $1 AND access = $2")
            .bind(id)
            .bind(access)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}
