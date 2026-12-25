//! Rate limits and quotas.
//!
//! With PostgreSQL, counts are shared by all replicas. With SQLite there is one
//! process, so per-minute counts stay in memory and only daily quotas are stored.

use crate::db::Db;
use dashmap::DashMap;

pub struct Limiter {
    db: Db,
    shared: bool,
    local: DashMap<String, (i64, i64)>,
}

#[derive(Debug, PartialEq)]
pub enum Verdict {
    Allowed,
    /// Seconds until the window resets.
    Limited(i64),
}

impl Limiter {
    pub fn new(db: Db, shared: bool) -> Self {
        Self { db, shared, local: DashMap::new() }
    }

    /// Fixed one-minute windows. A burst across a boundary can briefly reach twice the limit.
    pub async fn per_minute(&self, key: &str, limit: u32, now: i64) -> Verdict {
        if limit == 0 {
            return Verdict::Allowed;
        }
        let bucket = now / 60;
        let n = if self.shared {
            match self.db.count(&format!("m:{key}"), bucket).await {
                Ok(n) => n,
                Err(e) => {
                    // Each replica then enforces the limit on its own, which is looser but not open.
                    tracing::warn!(error = %e, "shared rate limit unavailable; counting locally");
                    self.count_local(key, bucket)
                }
            }
        } else {
            self.count_local(key, bucket)
        };
        if n > i64::from(limit) { Verdict::Limited(60 - now % 60) } else { Verdict::Allowed }
    }

    /// Fails closed: a quota that cannot be checked is treated as spent.
    pub async fn per_day(&self, key: &str, limit: u64, now: i64) -> Verdict {
        if limit == 0 {
            return Verdict::Allowed;
        }
        match self.db.count(&format!("d:{key}"), now / 86_400).await {
            Ok(n) if n as u64 <= limit => Verdict::Allowed,
            Ok(_) => Verdict::Limited(86_400 - now % 86_400),
            Err(e) => {
                tracing::error!(error = %e, "cannot check the daily quota; refusing the call");
                Verdict::Limited(5)
            }
        }
    }

    fn count_local(&self, key: &str, bucket: i64) -> i64 {
        let mut e = self.local.entry(key.to_string()).or_insert((bucket, 0));
        if e.0 != bucket {
            *e = (bucket, 0);
        }
        e.1 += 1;
        e.1
    }

    pub fn sweep(&self, now: i64) {
        self.local.retain(|_, (b, _)| *b >= now / 60 - 1);
    }
}
