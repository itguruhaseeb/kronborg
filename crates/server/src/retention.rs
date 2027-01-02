//! Removes audit records that are older than the operator wants kept.
//!
//! The audit log is also what some rules read, so age alone does not decide. Removal stops before
//! the records of a call that an approver can still take back, of a request that still waits, and
//! of the issue of a key that does not itself say who issued it.

use crate::audit;
use crate::state::App;
use std::collections::HashSet;

/// How long before a call was kept or held its first record can have been written.
const BEFORE_A_CALL: i64 = 300;

fn time(seconds: i64) -> String {
    chrono::DateTime::from_timestamp(seconds, 0).unwrap_or_default().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// The time before which records may go, for a limit in days, or nothing to do.
pub async fn before(app: &App, now: i64) -> anyhow::Result<Option<String>> {
    let Some(days) = app.config.audit_retention_days else { return Ok(None) };
    let mut before = time(now - days * 86_400);
    if let Some(open) = app.db.audit_needed_since(now).await? {
        before = before.min(time(open - BEFORE_A_CALL));
    }
    // A key from before 0.2 does not say who issued it, and two-person review reads that off the log.
    let snap = app.snap();
    let unnamed: HashSet<&str> = snap.credentials.values().filter(|c| c.active() && c.issued_by.is_none()).map(|c| c.id.as_str()).collect();
    if !unnamed.is_empty() {
        let issues = app.db.audit_of("key.create").await?;
        if let Some(first) = issues.iter().find(|r| r.detail["key"].as_str().is_some_and(|k| unnamed.contains(k))) {
            before = before.min(first.at.clone());
        }
    }
    Ok(Some(before))
}

/// One pass. Whatever goes wrong is said and left for the next one: nothing here stops a call.
pub async fn pass(app: &App, now: i64) {
    let done = async {
        let Some(before) = before(app, now).await? else { return anyhow::Ok(None) };
        audit::remove_before(&app.db, &app.keys, &app.audit, &before).await.map(|r| Some((r, before)))
    };
    match done.await {
        Ok(None) => {}
        Ok(Some((removed, before))) => {
            // Said also when nothing was old enough to go: that a limit is set and that nothing is
            // removed look the same from outside until a pass says it ran.
            app.metrics.audit_retention_passes.with_label_values(&["finished"]).inc();
            tracing::info!(removed = removed.records, left_whole = removed.refused.len(), before = %before, "a pass over audit records past their time is finished");
            if removed.records > 0 {
                app.metrics.audit_removals.with_label_values(&["removed"]).inc_by(removed.records as u64);
                tracing::info!(records = removed.records, before = %before, "audit records past their time were removed");
            }
            for (chain, why) in &removed.refused {
                app.metrics.audit_removals.with_label_values(&["refused"]).inc();
                tracing::error!(chain = %chain, problem = %why, "the oldest part of an audit chain does not verify, so nothing of it was removed");
            }
        }
        Err(e) => {
            app.metrics.audit_retention_passes.with_label_values(&["failed"]).inc();
            tracing::warn!(error = %e, "could not remove audit records past their time");
        }
    }
}
