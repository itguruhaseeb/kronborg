//! Rate limits and quotas.
//!
//! With PostgreSQL, counts are shared by all replicas. With SQLite there is one
//! process, so rate-limit counts stay in memory and only daily quotas are stored.
//!
//! Replicas that share counts take the time from the database, so that clocks which differ
//! do not matter. Without the database each replica counts by itself and starts from nothing:
//! a caller can then have one allowance from each replica, on top of what it had used.
//!
//! A rate limit looks at the 60 seconds that end now, counted second by second, so it holds
//! across the turn of a minute as well. Only calls that were let through are counted: a caller
//! who keeps asking while refused does not push the end of the refusal away.

use crate::db::{Db, WINDOW};
use dashmap::DashMap;
use std::collections::VecDeque;

pub struct Limiter {
    db: Db,
    shared: bool,
    /// For each key the seconds in which it was let through, oldest first, and how often.
    local: DashMap<String, VecDeque<(i64, i64)>>,
}

#[derive(Debug, PartialEq)]
pub enum Verdict {
    Allowed,
    /// Seconds until a call is let through again, or until the day's quota starts anew.
    Limited(i64),
    /// The count could not be read.
    Unavailable,
}

impl Limiter {
    pub fn new(db: Db, shared: bool) -> Self {
        Self { db, shared, local: DashMap::new() }
    }

    /// At most `limit` calls in any 60 seconds, measured in whole seconds: the second a call
    /// arrives in counts as its time, so a stretch of exactly 60 seconds that starts inside a
    /// second can hold what that one second held on top.
    pub async fn per_minute(&self, key: &str, limit: u32, now: i64) -> Verdict {
        if limit == 0 {
            return Verdict::Allowed;
        }
        let limit = i64::from(limit);
        if !self.shared {
            return self.count_local(key, limit, now);
        }
        let name = format!("s:{key}");
        match self.db.count_within(&name, now, limit).await {
            Ok((true, _)) => Verdict::Allowed,
            // `at` is the second the count was made in, which is the database's where replicas share it.
            Ok((false, at)) => Verdict::Limited(match self.db.counted_within(&name, at).await {
                Ok(counted) => wait(counted, limit, at),
                Err(_) => WINDOW,
            }),
            Err(e) => {
                // Each replica then enforces the limit on its own, which is looser but not open.
                tracing::warn!(error = %e, "shared rate limit unavailable; counting locally");
                self.count_local(key, limit, now)
            }
        }
    }

    /// Fails closed: a call whose quota cannot be checked is refused.
    pub async fn per_day(&self, key: &str, limit: u64, now: i64) -> Verdict {
        if limit == 0 {
            return Verdict::Allowed;
        }
        match self.db.count(&format!("d:{key}"), now / 86_400).await {
            Ok(n) if n as u64 <= limit => Verdict::Allowed,
            Ok(_) => Verdict::Limited(86_400 - now % 86_400),
            Err(e) => {
                tracing::error!(error = %e, "cannot check the daily quota; refusing the call");
                Verdict::Unavailable
            }
        }
    }

    fn count_local(&self, key: &str, limit: i64, now: i64) -> Verdict {
        let mut seconds = self.local.entry(key.to_string()).or_default();
        while seconds.front().is_some_and(|(at, _)| *at <= now - WINDOW) {
            seconds.pop_front();
        }
        if seconds.iter().map(|(_, n)| n).sum::<i64>() >= limit {
            return Verdict::Limited(wait(seconds.iter().copied(), limit, now));
        }
        match seconds.back_mut() {
            Some((at, n)) if *at >= now => *n += 1,
            _ => seconds.push_back((now, 1)),
        }
        Verdict::Allowed
    }

    pub fn sweep(&self, now: i64) {
        self.local.retain(|_, seconds| seconds.back().is_some_and(|(at, _)| *at > now - WINDOW));
    }
}

/// Seconds until enough of what was counted is older than the window for one more call to fit.
fn wait(counted: impl IntoIterator<Item = (i64, i64)>, limit: i64, now: i64) -> i64 {
    let counted: Vec<_> = counted.into_iter().collect();
    let mut over = counted.iter().map(|(_, n)| n).sum::<i64>() - limit + 1;
    for (at, n) in counted {
        over -= n;
        if over <= 0 {
            return (at + WINDOW - now).clamp(1, WINDOW);
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_outage_loosens_rate_limits_and_stops_quotas() {
        let db = Db::connect("sqlite::memory:").await.unwrap();
        db.pool.close().await;
        let l = Limiter::new(db, true);
        assert_eq!(l.per_minute("a", 1, 0).await, Verdict::Allowed);
        assert_eq!(l.per_minute("a", 1, 0).await, Verdict::Limited(60));
        assert_eq!(l.per_day("a", 1, 0).await, Verdict::Unavailable);
        assert_eq!(l.per_day("a", 0, 0).await, Verdict::Allowed);
    }

    /// Both ways of counting: in memory, and in the database as several replicas do.
    async fn both() -> Vec<Limiter> {
        let mut all = Vec::new();
        for shared in [false, true] {
            all.push(Limiter::new(Db::connect("sqlite::memory:").await.unwrap(), shared));
        }
        all
    }

    async fn let_through(l: &Limiter, key: &str, limit: u32, now: i64, tries: usize) -> usize {
        let mut n = 0;
        for _ in 0..tries {
            if l.per_minute(key, limit, now).await == Verdict::Allowed {
                n += 1;
            }
        }
        n
    }

    #[tokio::test]
    async fn a_burst_across_the_turn_of_a_minute_stays_within_the_limit() {
        for l in both().await {
            // The last second of one minute and the first seconds of the next.
            assert_eq!(let_through(&l, "a", 10, 119, 30).await, 10);
            for now in 120..179 {
                assert_eq!(let_through(&l, "a", 10, now, 30).await, 0, "at {now}");
            }
            // Sixty seconds after the burst its place is free again, and no more than that.
            assert_eq!(let_through(&l, "a", 10, 179, 30).await, 10);
            assert_eq!(let_through(&l, "a", 10, 180, 30).await, 0);
        }
    }

    #[tokio::test]
    async fn no_sixty_seconds_hold_more_than_the_limit() {
        for l in both().await {
            // A caller that asks three times in every second for five minutes, with a limit of 7.
            let mut passed = Vec::new();
            for now in 1000..1300 {
                passed.push(let_through(&l, "a", 7, now, 3).await);
            }
            for window in passed.windows(60) {
                assert!(window.iter().sum::<usize>() <= 7, "{window:?}");
            }
            // And the limit is reached, not undercut: seven in each full minute.
            assert_eq!(passed.iter().sum::<usize>(), 35);
        }
    }

    #[tokio::test]
    async fn a_refused_caller_is_told_when_a_call_fits_again() {
        for l in both().await {
            assert_eq!(let_through(&l, "a", 3, 100, 2).await, 2);
            assert_eq!(let_through(&l, "a", 3, 110, 1).await, 1);
            // The two calls of second 100 leave the window at 160.
            assert_eq!(l.per_minute("a", 3, 130).await, Verdict::Limited(30));
            assert_eq!(l.per_minute("a", 3, 159).await, Verdict::Limited(1));
            // Asking while refused did not move that.
            assert_eq!(l.per_minute("a", 3, 160).await, Verdict::Allowed);
            assert_eq!(l.per_minute("a", 3, 160).await, Verdict::Allowed);
            assert_eq!(l.per_minute("a", 3, 160).await, Verdict::Limited(10));
            // A limit that was lowered meanwhile: two of the three counted must go first.
            assert_eq!(l.per_minute("a", 1, 165).await, Verdict::Limited(55));
            // Another caller has a count of its own.
            assert_eq!(l.per_minute("b", 3, 160).await, Verdict::Allowed);
        }
    }

    #[tokio::test]
    async fn what_is_over_is_forgotten() {
        for l in both().await {
            assert_eq!(l.per_minute("a", 1, 100).await, Verdict::Allowed);
            l.sweep(130);
            assert_eq!(l.per_minute("a", 1, 130).await, Verdict::Limited(30));
            l.sweep(800);
            l.db.sweep(800).await.unwrap();
            assert!(l.local.is_empty());
            assert!(l.db.counted_within("s:a", 159).await.unwrap().is_empty());
        }
    }
}
