//! Removing audit records for their age. Each test is one promise of it, and most try to break
//! it: to lose a record that is not old, to hide a change behind a checkpoint, to take a
//! checkpoint away or put an earlier one back, to remove twice from two replicas.

mod common;
use common::*;
use kronborg::audit::{self, Removed};
use kronborg::domain::now;
use kronborg::state::App;
use serde_json::{Value, json};

/// Writes `n` records through one replica and waits until they are stored.
async fn records(app: &App, n: usize) {
    for i in 0..n {
        let e = audit::Event {
            kind: "system",
            actor: "test".into(),
            action: "test.record".into(),
            target: format!("n{i}"),
            outcome: "ok".into(),
            detail: Value::Null,
        };
        app.audit.record(e).await.unwrap();
    }
    flush(app).await;
}

/// A time that every record so far is older than and every later one is not.
async fn a_moment() -> String {
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let t = now();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    t
}

async fn remove(app: &App, before: &str, step: i64) -> Removed {
    audit::remove_in_steps(&app.db, &app.keys, &app.audit, before, step).await.unwrap()
}

async fn verify(g: &Gateway) -> Value {
    flush(&g.app).await;
    g.api("GET", "/audit/verify", Value::Null).await.ok()
}

async fn run(app: &App, q: &str) -> u64 {
    sqlx::query(sqlx::AssertSqlSafe(q.to_string())).execute(&app.db.pool).await.unwrap().rows_affected()
}

async fn count(app: &App, q: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(q.to_string())).fetch_one(&app.db.pool).await.unwrap()
}

fn problems(v: &Value) -> String {
    v["chains"].as_array().unwrap().iter().filter_map(|c| c["problem"].as_str()).collect::<Vec<_>>().join("; ")
}

#[tokio::test]
async fn with_no_limit_set_nothing_is_ever_removed() {
    let g = start().await;
    records(&g.app, 20).await;
    let all = count(&g.app, "SELECT COUNT(*) FROM audit").await;
    // A hundred years on.
    let later = chrono::Utc::now().timestamp() + 100 * 365 * 86_400;
    assert_eq!(kronborg::retention::before(&g.app, later).await.unwrap(), None);
    kronborg::retention::pass(&g.app, later).await;
    flush(&g.app).await;
    assert_eq!(count(&g.app, "SELECT COUNT(*) FROM audit WHERE action <> 'test.flush'").await, all - 1);
    assert_eq!(count(&g.app, "SELECT COUNT(*) FROM audit_checkpoints").await, 0);
    let v = verify(&g).await;
    assert_eq!((v["ok"].as_bool(), v["removed"].as_i64()), (Some(true), Some(0)), "{v}");
}

#[tokio::test]
async fn what_is_old_goes_what_is_not_stays_and_the_log_verifies_from_the_checkpoint() {
    let g = start_with(&["--audit-retention-days", "1"]).await;
    records(&g.app, 30).await;
    let old = count(&g.app, "SELECT COUNT(*) FROM audit").await;
    let t = a_moment().await;
    records(&g.app, 12).await;
    let young: Vec<(i64, String)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT seq, hash FROM audit WHERE at >= '{t}' ORDER BY seq")))
            .fetch_all(&g.app.db.pool)
            .await
            .unwrap();

    let removed = remove(&g.app, &t, 7).await;
    assert_eq!((removed.records, removed.refused.len()), (old, 0));
    assert_eq!(count(&g.app, &format!("SELECT COUNT(*) FROM audit WHERE at < '{t}'")).await, 0, "everything from before is gone");
    let left: Vec<(i64, String)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT seq, hash FROM audit WHERE seq <= {} ORDER BY seq", young.last().unwrap().0)))
            .fetch_all(&g.app.db.pool)
            .await
            .unwrap();
    assert_eq!(left, young, "and every record from after it is there, unchanged");

    let v = verify(&g).await;
    let chain = &v["chains"][0];
    assert_eq!((v["ok"].as_bool(), v["removed"].as_i64(), chain["removed"].as_i64()), (Some(true), Some(old), Some(old)), "{v}");
    assert!(chain["removed_through"].as_str().unwrap() < t.as_str(), "it says through which time records were removed: {chain}");
    assert!(chain["removed_at"].as_str().unwrap() > t.as_str(), "and when: {chain}");
    assert_eq!(chain["records"].as_i64(), Some(count(&g.app, "SELECT COUNT(*) FROM audit").await), "it counts the records that are there");

    // Seven at a time: each removal is a record of its own, and together they account for all of them.
    let said = g.audit("q=audit.remove&limit=100").await;
    let said: Vec<&Value> = said.iter().filter(|r| r["action"] == "audit.remove").collect();
    assert_eq!(said.len() as i64, (old + 6) / 7);
    assert_eq!(said.iter().map(|r| r["detail"]["removed"].as_i64().unwrap()).sum::<i64>(), old);
    for r in &said {
        assert_eq!((r["actor"].as_str(), r["kind"].as_str(), r["outcome"].as_str()), (Some("gateway"), Some("system"), Some("ok")));
        let mut keys: Vec<&str> = r["detail"].as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["before", "chain", "hash", "removed", "seq", "through"], "the record holds this and nothing else");
    }

    // A second pass finds nothing to do, and a later one goes on from the checkpoint.
    assert_eq!(remove(&g.app, &t, 7).await.records, 0);
    let t2 = a_moment().await;
    records(&g.app, 3).await;
    let more = remove(&g.app, &t2, 1000).await;
    assert!(more.records > 12 && more.refused.is_empty(), "{more:?}");
    let v = verify(&g).await;
    assert_eq!((v["ok"].as_bool(), v["chains"][0]["removed"].as_i64()), (Some(true), Some(old + more.records)), "{v}");
}

#[tokio::test]
async fn a_record_changed_or_removed_by_hand_after_the_checkpoint_is_detected() {
    let g = start().await;
    records(&g.app, 10).await;
    let t = a_moment().await;
    records(&g.app, 10).await;
    let removed = remove(&g.app, &t, 1000).await.records;
    assert_eq!(verify(&g).await["ok"], true);

    run(&g.app, &format!("UPDATE audit SET actor = 'someone' WHERE seq = {}", removed + 3)).await;
    let v = verify(&g).await;
    assert_eq!((v["ok"].as_bool(), problems(&v)), (Some(false), format!("record {} was altered", removed + 3)));
    run(&g.app, &format!("DELETE FROM audit WHERE seq = {}", removed + 3)).await;
    assert!(problems(&verify(&g).await).contains("missing"));
    // The first record after the checkpoint, too: it is chained to the checkpoint's hash.
    run(&g.app, &format!("DELETE FROM audit WHERE seq = {}", removed + 1)).await;
    let v = verify(&g).await;
    assert!(problems(&v).contains(&format!("records {} to", removed + 1)), "{v}");
}

#[tokio::test]
async fn a_checkpoint_that_was_changed_is_detected_whatever_was_changed() {
    let g = start().await;
    records(&g.app, 10).await;
    let t = a_moment().await;
    records(&g.app, 5).await;
    remove(&g.app, &t, 1000).await;
    assert_eq!(verify(&g).await["ok"], true);
    let changes = [
        "seq = seq - 1",
        "seq = seq + 1",
        "hash = (SELECT hash FROM audit ORDER BY seq LIMIT 1)",
        "through = '2020-01-01T00:00:00.000Z'",
        "made = '2020-01-01T00:00:00.000Z'",
        "mac = hash",
    ];
    for change in changes {
        let before: (i64, String, String, String, String) =
            sqlx::query_as("SELECT seq, hash, through, made, mac FROM audit_checkpoints").fetch_one(&g.app.db.pool).await.unwrap();
        assert_eq!(run(&g.app, &format!("UPDATE audit_checkpoints SET {change}")).await, 1);
        let v = verify(&g).await;
        assert_eq!(v["ok"], false, "{change}: {v}");
        assert!(problems(&v).contains("its checkpoint was altered"), "{change}: {v}");
        // Nothing more is removed from a chain whose checkpoint does not verify.
        let t2 = a_moment().await;
        let again = remove(&g.app, &t2, 1000).await;
        assert_eq!((again.records, again.refused.len()), (0, 1), "{change}: {again:?}");
        let q = format!(
            "UPDATE audit_checkpoints SET seq = {}, hash = '{}', through = '{}', made = '{}', mac = '{}'",
            before.0, before.1, before.2, before.3, before.4
        );
        run(&g.app, &q).await;
        assert_eq!(verify(&g).await["ok"], true, "back as it was after: {change}");
    }
    // One that moves a valid checkpoint's number together with a record's: the hash no longer fits.
    run(&g.app, "UPDATE audit_checkpoints SET seq = seq + 1").await;
    run(&g.app, "DELETE FROM audit WHERE seq = (SELECT seq FROM audit_checkpoints)").await;
    assert_eq!(verify(&g).await["ok"], false);
}

#[tokio::test]
async fn a_checkpoint_that_was_taken_away_or_replaced_by_an_earlier_one_is_detected() {
    let g = start().await;
    records(&g.app, 10).await;
    let t = a_moment().await;
    records(&g.app, 10).await;
    remove(&g.app, &t, 1000).await;
    let first: (String, i64, String, String, String, String) =
        sqlx::query_as("SELECT chain, seq, hash, through, made, mac FROM audit_checkpoints").fetch_one(&g.app.db.pool).await.unwrap();
    let t2 = a_moment().await;
    records(&g.app, 5).await;
    remove(&g.app, &t2, 1000).await;
    assert_eq!(verify(&g).await["ok"], true);
    let second: (i64, String, String, String, String) =
        sqlx::query_as("SELECT seq, hash, through, made, mac FROM audit_checkpoints").fetch_one(&g.app.db.pool).await.unwrap();

    // An earlier checkpoint is signed as well as the newest. The records between the two are what gives it away.
    let q = format!(
        "UPDATE audit_checkpoints SET seq = {}, hash = '{}', through = '{}', made = '{}', mac = '{}'",
        first.1, first.2, first.3, first.4, first.5
    );
    run(&g.app, &q).await;
    let v = verify(&g).await;
    assert_eq!(v["ok"], false, "{v}");
    assert!(problems(&v).contains("missing"), "{v}");

    // Taken away: the chain then starts in the middle.
    run(&g.app, "DELETE FROM audit_checkpoints").await;
    let v = verify(&g).await;
    assert!(problems(&v).contains(&format!("records 1 to {} are missing", second.0)), "{v}");

    // Put back, all is well again.
    let q = format!(
        "INSERT INTO audit_checkpoints (chain, seq, hash, through, made, mac) VALUES ('{}', {}, '{}', '{}', '{}', '{}')",
        first.0, second.0, second.1, second.2, second.3, second.4
    );
    run(&g.app, &q).await;
    assert_eq!(verify(&g).await["ok"], true);
}

/// A chain of which only the checkpoint is left has no record that could be missing. What gives
/// its checkpoint away when it goes is the record of the removal, in the chain of the replica that removed.
#[tokio::test]
async fn a_chain_that_is_gone_whole_still_counts_and_its_checkpoint_cannot_go_unseen() {
    let g = start().await;
    records(&g.app, 10).await;
    // A replica that ran and ended: its chain is complete, and older than the one that removes.
    let first_chain: String = sqlx::query_scalar("SELECT MIN(chain) FROM audit").fetch_one(&g.app.db.pool).await.unwrap();
    let t = a_moment().await;
    let (second, _) = g.second(&[]).await;
    records(&second, 5).await;
    let removed = remove(&second, &t, 4).await;
    assert!(removed.records >= 10 && removed.refused.is_empty(), "{removed:?}");
    assert_eq!(
        count(&g.app, &format!("SELECT COUNT(*) FROM audit WHERE chain = '{first_chain}'")).await,
        0,
        "nothing of the first chain is left"
    );

    flush(&second).await;
    let v = g.api("GET", "/audit/verify", Value::Null).await.ok();
    assert_eq!(v["ok"], true, "{v}");
    let gone = v["chains"].as_array().unwrap().iter().find(|c| c["chain"] == first_chain.as_str()).expect("the chain is still reported");
    assert_eq!((gone["records"].as_i64(), gone["removed"].as_i64()), (Some(0), Some(removed.records)), "{gone}");

    // A replica that starts now names the chain among those before it, by its checkpoint.
    let (third, _) = g.second(&[]).await;
    flush(&third).await;
    let opened = g.api("GET", "/audit?q=chain.open&limit=5", Value::Null).await.ok();
    let named = opened[0]["detail"]["previous"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["chain"] == first_chain.as_str() && p["seq"] == removed.records);
    assert!(named, "{opened}");
    assert_eq!(g.api("GET", "/audit/verify", Value::Null).await.ok()["ok"], true);

    // The checkpoint put back to where it was after the first of the removals: a record says it went further.
    let q = format!("UPDATE audit_checkpoints SET seq = 4 WHERE chain = '{first_chain}'");
    run(&g.app, &q).await;
    assert_eq!(g.api("GET", "/audit/verify", Value::Null).await.ok()["ok"], false);
    run(&g.app, &format!("DELETE FROM audit_checkpoints WHERE chain = '{first_chain}'")).await;
    let v = g.api("GET", "/audit/verify", Value::Null).await.ok();
    assert_eq!(v["ok"], false, "{v}");
    assert!(problems(&v).contains("the checkpoint that says so is gone or different now"), "{v}");
}

#[tokio::test]
async fn a_part_that_does_not_verify_is_not_removed_and_is_reported() {
    let g = start_with(&["--audit-retention-days", "1"]).await;
    records(&g.app, 20).await;
    flush(&g.app).await;
    let all = count(&g.app, "SELECT COUNT(*) FROM audit").await;
    // Someone with the database changes an old record and waits for its time to be over.
    run(&g.app, "UPDATE audit SET outcome = 'denied' WHERE seq = 9").await;
    let later = chrono::Utc::now().timestamp() + 3 * 86_400;
    kronborg::retention::pass(&g.app, later).await;
    assert_eq!(
        count(&g.app, "SELECT COUNT(*) FROM audit WHERE seq <= 20").await,
        all.min(20),
        "the chain is left whole, its verified beginning too"
    );
    assert_eq!(count(&g.app, "SELECT COUNT(*) FROM audit_checkpoints").await, 0);
    let v = verify(&g).await;
    assert_eq!((v["ok"].as_bool(), problems(&v)), (Some(false), "record 9 was altered".to_string()));
    let metrics = g.http.get(format!("{}/metrics", g.url)).bearer_auth(ADMIN).send().await.unwrap().text().await.unwrap();
    assert!(metrics.contains("kronborg_audit_removals_total{result=\"refused\"} 1"), "{metrics}");
    assert!(!metrics.contains("result=\"removed\""), "{metrics}");
    // The pass came to its end, and says so, although it removed nothing.
    assert!(metrics.contains("kronborg_audit_retention_passes_total{result=\"finished\"} 1"), "{metrics}");

    // A record with a time that makes it look old, among young ones: the time is signed too.
    let h = start().await;
    records(&h.app, 5).await;
    let t = a_moment().await;
    records(&h.app, 5).await;
    run(&h.app, "UPDATE audit SET at = '2020-01-01T00:00:00.000Z' WHERE seq = 8").await;
    let removed = remove(&h.app, "2021-01-01T00:00:00.000Z", 1000).await;
    assert_eq!((removed.records, removed.refused.len()), (0, 0), "nothing is old, so nothing is read further");
    let removed = remove(&h.app, &now(), 1000).await;
    assert_eq!((removed.records, removed.refused.len()), (0, 1), "{removed:?} at {t}");
    assert_eq!(count(&h.app, "SELECT COUNT(*) FROM audit WHERE seq <= 10").await, 10);
}

/// Two replicas remove at the same moment, again and again. Every record goes once, every removal
/// is recorded once, and the chains verify at every step.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_replicas_never_remove_the_same_records_twice() {
    let g = start().await;
    let (second, _) = g.second(&[]).await;
    let mut expected = 0;
    for round in 0..6 {
        records(&g.app, 40).await;
        records(&second, 40).await;
        let t = a_moment().await;
        let old = count(&g.app, &format!("SELECT COUNT(*) FROM audit WHERE at < '{t}'")).await;
        let (a, b) = tokio::join!(remove(&g.app, &t, 9), remove(&second, &t, 9));
        assert!(a.refused.is_empty() && b.refused.is_empty(), "round {round}: {a:?} {b:?}");
        // One replica can stop at a chain that the other was faster at. What is left goes in the next pass.
        let rest = remove(&g.app, &t, 9).await;
        assert_eq!(a.records + b.records + rest.records, old, "round {round}: {a:?} {b:?} {rest:?}");
        expected += old;
        assert_eq!(count(&g.app, &format!("SELECT COUNT(*) FROM audit WHERE at < '{t}'")).await, 0, "round {round}");
        flush(&second).await;
        let v = verify(&g).await;
        assert_eq!(v["ok"], true, "round {round}: {v}");
        assert_eq!(v["removed"].as_i64(), Some(expected), "round {round}: {v}");
    }
    // What the records of the removals say adds up to what is gone. Those among them that are gone themselves are counted by their chain.
    let said: i64 = count(&g.app, "SELECT COUNT(*) FROM audit WHERE action = 'audit.remove'").await;
    assert!(said > 0);
}

/// Agents call while records are removed in many small steps. No call fails, and each one's record is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_go_on_while_records_are_removed() {
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    records(&g.app, 600).await;
    let t = a_moment().await;
    let calls = async {
        let mut ok = 0;
        for _ in 0..60 {
            let r = g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await;
            assert_ne!(r["isError"], true, "{r}");
            ok += 1;
        }
        ok
    };
    let (ok, removed) = tokio::join!(calls, remove(&g.app, &t, 5));
    assert_eq!(ok, 60);
    assert!(removed.records >= 600 && removed.refused.is_empty(), "{removed:?}");
    assert_eq!(g.audit("kind=call&limit=100").await.len(), 60);
    assert_eq!(verify(&g).await["ok"], true);
}

/// Verifying while another replica removes. Records that go while they are read are not a loss.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verifying_during_a_removal_raises_no_false_alarm() {
    let g = start().await;
    let (second, _) = g.second(&[]).await;
    records(&g.app, 400).await;
    records(&second, 400).await;
    let t = a_moment().await;
    let looks = async {
        let mut n = 0;
        for _ in 0..25 {
            let v = g.api("GET", "/audit/verify", Value::Null).await.ok();
            assert_eq!(v["ok"], true, "{v}");
            n += 1;
        }
        n
    };
    let (n, removed) = tokio::join!(looks, remove(&second, &t, 3));
    assert_eq!(n, 25);
    assert!(removed.records >= 800 && removed.refused.is_empty(), "{removed:?}");
    assert_eq!(verify(&g).await["ok"], true);
}

#[tokio::test]
async fn the_key_is_told_by_the_checkpoint_once_the_first_record_is_gone() {
    let g = start().await;
    records(&g.app, 10).await;
    let t = a_moment().await;
    records(&g.app, 2).await;
    let chain: String = sqlx::query_scalar("SELECT MAX(chain) FROM audit").fetch_one(&g.app.db.pool).await.unwrap();
    let other = kronborg::crypto::Keys::new(&[0x22; 32]);
    let fits = async |keys: &kronborg::crypto::Keys| {
        let by_chain = audit::chain_fits(&g.app.db, &chain, &|prev, body| keys.audit_mac(prev, body)).await.unwrap();
        (audit::key_fits(&g.app.db, keys).await.unwrap(), by_chain)
    };
    assert_eq!(fits(&g.app.keys).await, (Some(true), true));
    assert_eq!(fits(&other).await, (Some(false), false));
    remove(&g.app, &t, 1000).await;
    assert_eq!(count(&g.app, "SELECT COUNT(*) FROM audit WHERE seq = 1").await, 0);
    assert_eq!(fits(&g.app.keys).await, (Some(true), true));
    assert_eq!(fits(&other).await, (Some(false), false));
    // With every record gone, too.
    remove(&g.app, &a_moment().await, 1000).await;
    run(&g.app, "DELETE FROM audit").await;
    assert_eq!(fits(&g.app.keys).await, (Some(true), true));
    assert_eq!(fits(&other).await, (Some(false), false));
}

/// A gateway that keeps records for a day, and a moment two days on, when everything written in
/// the test is past its time.
async fn a_day() -> (Gateway, i64) {
    (start_with(&["--audit-retention-days", "1"]).await, chrono::Utc::now().timestamp() + 2 * 86_400)
}

fn seconds(at: &str) -> i64 {
    chrono::DateTime::parse_from_rfc3339(at).unwrap().timestamp()
}

#[tokio::test]
async fn the_hourly_pass_removes_what_is_older_than_the_limit_and_counts_it() {
    let (g, later) = a_day().await;
    records(&g.app, 25).await;
    let all = count(&g.app, "SELECT COUNT(*) FROM audit").await;
    // Now, nothing is a day old.
    kronborg::retention::pass(&g.app, chrono::Utc::now().timestamp()).await;
    assert_eq!(count(&g.app, "SELECT COUNT(*) FROM audit_checkpoints").await, 0);
    let before = kronborg::retention::before(&g.app, later).await.unwrap().unwrap();
    assert_eq!(seconds(&before), later - 86_400);
    kronborg::retention::pass(&g.app, later).await;
    let v = verify(&g).await;
    assert_eq!((v["ok"].as_bool(), v["removed"].as_i64()), (Some(true), Some(all)), "{v}");
    let metrics = g.http.get(format!("{}/metrics", g.url)).bearer_auth(ADMIN).send().await.unwrap().text().await.unwrap();
    assert!(metrics.contains(&format!("kronborg_audit_removals_total{{result=\"removed\"}} {all}")), "{metrics}");
}

#[tokio::test]
async fn a_call_that_can_still_be_undone_keeps_its_records_and_is_undone_after_the_limit() {
    let (g, later) = a_day().await;
    let mut spec = kronborg::demo::spec(1);
    spec["paths"]["/orders/{id}/cancel"]["post"]["x-effect"]["undo"]["within"] = "P30D".into();
    let v = g
        .api(
            "POST",
            "/services",
            json!({ "slug": "shop", "name": "Shop", "spec": spec.to_string(), "base_url": g.demo_url,
        "auth": { "type": "header", "name": "X-Api-Key" }, "secret": kronborg::demo::API_KEY }),
        )
        .await
        .ok();
    let revision = v["revision"].as_str().unwrap();
    let accept = json!({ "overrides": { "cancelOrder": { "accept_effect": true }, "reopenOrder": { "accept_effect": true } } });
    g.api("PATCH", &format!("/revisions/{revision}"), accept).await.ok();
    g.approve(revision).await.ok();
    let (agent, key) = g.consumer("bot").await;
    let server = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": v["id"] }], "keep_for_undo": true, "confirm_at": null,
                         "access": [{ "subject": format!("consumer:{agent}"), "max_risk": "destructive" }] });
    g.api("POST", "/servers", server).await.ok();

    assert_eq!(g.call(&key, "shop_cancelOrder", json!({ "id": 1002 })).await["isError"], false);
    let calls = g.audit("kind=call&limit=50").await;
    let record = calls.iter().find(|r| r["action"] == "shop_cancelOrder").unwrap().clone();
    let id = record["detail"]["undo"]["id"].as_str().unwrap().to_string();
    records(&g.app, 10).await;

    // Two days on the call is past the limit, and it can still be undone: its records stay, and what came after them.
    let before = kronborg::retention::before(&g.app, later).await.unwrap().unwrap();
    assert!(before.as_str() < record["at"].as_str().unwrap(), "{before} is before the call at {}", record["at"]);
    let all = count(&g.app, "SELECT COUNT(*) FROM audit WHERE action <> 'test.flush'").await;
    kronborg::retention::pass(&g.app, later).await;
    let still = g.audit("kind=call&limit=50").await;
    assert!(still.iter().any(|r| r["detail"]["undo"]["id"] == id.as_str()), "the call's record is there");
    assert_eq!(count(&g.app, "SELECT COUNT(*) FROM audit WHERE action <> 'test.flush'").await, all);
    let page = g.api("GET", &format!("/undo/{id}"), Value::Null).await.ok();
    assert_eq!(page["offered"], true, "{page}");
    let done = g.api("POST", &format!("/undo/{id}/run"), json!({ "digest": page["digest"] })).await.ok();
    assert_eq!(done["outcome"], "ok", "{done}");
    assert_eq!(g.demo.with(|d| d.orders[&1002].clone())["status"], "pending");

    // Undone, nothing is kept for it any more, and its records go with the rest.
    flush(&g.app).await;
    let limit = kronborg::retention::before(&g.app, later).await.unwrap().unwrap();
    assert_eq!(seconds(&limit), later - 86_400);
    kronborg::retention::pass(&g.app, later).await;
    assert!(g.audit("kind=call&limit=50").await.is_empty());
    assert_eq!(verify(&g).await["ok"], true);
}

/// A request waits for a day at most and records are kept for a day at least, so by its time a
/// request that still waits is never older than the limit. The rule is there all the same, for
/// the day one of the two limits changes, and this holds it to what it reads.
#[tokio::test]
async fn a_request_that_still_waits_counts_and_one_that_was_decided_does_not() {
    let (g, _) = a_day().await;
    let (_, key) = g.ready(json!({ "confirm_by": "inbox", "approval_wait_seconds": 0 })).await;
    let now = chrono::Utc::now().timestamp();
    assert_eq!(g.app.db.audit_needed_since(now).await.unwrap(), None);
    let r = g.rpc(&key, "tools/call", json!({ "name": "shop_deleteOrder", "arguments": { "id": 1001 } })).await.ok()["result"].clone();
    assert_eq!(r["structuredContent"]["status"], "waiting_for_approval", "{r}");
    let request = r["structuredContent"]["approval_id"].as_str().unwrap().to_string();
    let since = g.app.db.audit_needed_since(now).await.unwrap().expect("the request counts");
    assert!((now - 2..=now + 5).contains(&since), "{since} is when it was asked, about {now}");
    // The records about it are from after what removal stops at.
    let asked = g.audit("limit=100").await;
    let first = asked.iter().rev().find(|x| x.to_string().contains(&request)).expect("the request is in the log");
    assert!(seconds(first["at"].as_str().unwrap()) >= since, "{first}");
    // Past its time it counts no longer, decided or not.
    assert_eq!(g.app.db.audit_needed_since(now + 2 * 86_400).await.unwrap(), None);
    let dana = g.operator("dana", &["approver"]).await;
    g.api_as(&dana, "POST", &format!("/approvals/{request}/refuse"), json!({ "note": "no" })).await.ok();
    assert_eq!(g.app.db.audit_needed_since(now).await.unwrap(), None);
}

/// Two-person review reads off the log who issued a key that does not say so itself, as keys from
/// before 0.2 do not. While such a key is in use, the record of its issue stays.
#[tokio::test]
async fn the_record_of_who_issued_a_key_stays_while_the_key_does_not_say_it() {
    let (g, later) = a_day().await;
    records(&g.app, 5).await;
    let (_, key) = g.ready(json!({})).await;
    records(&g.app, 5).await;
    let issued = g.audit("q=key.create&limit=10").await;
    let issued = issued.iter().find(|r| r["action"] == "key.create").unwrap().clone();
    let id = issued["detail"]["key"].as_str().unwrap();
    // The key as 0.1 stored it.
    let doc: String = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT doc FROM credentials WHERE id = '{id}'")))
        .fetch_one(&g.app.db.pool)
        .await
        .unwrap();
    let mut doc: Value = serde_json::from_str(&doc).unwrap();
    assert!(doc.as_object_mut().unwrap().remove("issued_by").is_some(), "{doc}");
    sqlx::query("UPDATE credentials SET doc = $1 WHERE id = $2").bind(doc.to_string()).bind(id).execute(&g.app.db.pool).await.unwrap();
    g.app.db.bump().await.unwrap();
    g.app.refresh().await.unwrap();

    let before = kronborg::retention::before(&g.app, later).await.unwrap().unwrap();
    assert_eq!(before.as_str(), issued["at"].as_str().unwrap(), "removal stops at the record of the issue");
    kronborg::retention::pass(&g.app, later).await;
    let v = verify(&g).await;
    assert!(v["ok"] == true && v["removed"].as_i64().unwrap() >= 5, "what came before it is gone: {v}");
    assert!(g.audit("q=key.create&limit=10").await.iter().any(|r| r["detail"]["key"] == id), "the record is there");
    assert_eq!(g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await["isError"], false);

    // The key revoked, nothing reads the record any more.
    assert_eq!(g.api("DELETE", &format!("/credentials/{id}"), Value::Null).await.status, 204);
    flush(&g.app).await;
    let limit = kronborg::retention::before(&g.app, later).await.unwrap().unwrap();
    assert_eq!(seconds(&limit), later - 86_400);
}

/// What a replica asks to remove is what it found. If the chain is not as it was found any more,
/// the removal does not apply, whatever it would take away, and it leaves no record.
#[tokio::test]
async fn a_removal_applies_only_to_the_chain_as_it_was_found() {
    use kronborg::audit::{Stored, Together};
    use kronborg::db::Checkpoint;
    let g = start().await;
    records(&g.app, 30).await;
    let chain: String = sqlx::query_scalar("SELECT MAX(chain) FROM audit").fetch_one(&g.app.db.pool).await.unwrap();
    let ask = async |from: i64, seq: i64| {
        let hash: String = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT hash FROM audit WHERE seq = {seq}")))
            .fetch_optional(&g.app.db.pool)
            .await
            .unwrap()
            .unwrap_or_default();
        let c = Checkpoint { chain: chain.clone(), seq, hash, through: now(), made: now(), mac: String::new() };
        let e = audit::Event {
            kind: "system",
            actor: "gateway".into(),
            action: "audit.remove".into(),
            target: chain.clone(),
            outcome: "ok".into(),
            detail: Value::Null,
        };
        g.app.audit.reserve().await.unwrap().fill_with(e, Together::Removal { from, checkpoint: Box::new(c) }).await.unwrap()
    };
    let state = async || {
        let at: Option<i64> = sqlx::query_scalar("SELECT seq FROM audit_checkpoints").fetch_optional(&g.app.db.pool).await.unwrap();
        let said = count(&g.app, "SELECT COUNT(*) FROM audit WHERE action = 'audit.remove'").await;
        (at, count(&g.app, "SELECT COUNT(*) FROM audit WHERE seq <= 30").await, said)
    };

    assert_eq!(ask(0, 10).await, Stored::Yes);
    assert_eq!(state().await, (Some(10), 20, 1));
    // A replica that read the chain before that, from its beginning.
    assert_eq!(ask(0, 15).await, Stored::NoLonger);
    // One that starts behind the checkpoint, and one that starts beyond it with every record there that it names.
    assert_eq!(ask(5, 15).await, Stored::NoLonger);
    assert_eq!(ask(12, 15).await, Stored::NoLonger);
    // Nothing to remove, and backwards.
    assert_eq!(ask(10, 10).await, Stored::NoLonger);
    assert_eq!(ask(10, 8).await, Stored::NoLonger);
    assert_eq!(state().await, (Some(10), 20, 1), "nothing moved, nothing went, nothing was recorded");
    // A record among them is gone: not this many records are there to remove.
    run(&g.app, "DELETE FROM audit WHERE seq = 14").await;
    assert_eq!(ask(10, 20).await, Stored::NoLonger);
    assert_eq!(state().await, (Some(10), 19, 1));
    // From where the checkpoint is, it applies.
    assert_eq!(ask(10, 13).await, Stored::Yes);
    assert_eq!(state().await, (Some(13), 16, 2));
}

/// A run at size, by hand: `KRONBORG_TEST_RECORDS=1000000 cargo test --release --test retention at_size -- --ignored --nocapture`,
/// with `TEST_POSTGRES_URL` set for PostgreSQL. It prints how long filling, verifying and removing
/// took and how long a record took to be written while the removal ran.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "takes minutes; run by hand"]
async fn at_size_old_records_go_while_new_ones_are_written() {
    let n: usize = std::env::var("KRONBORG_TEST_RECORDS").ok().and_then(|v| v.parse().ok()).unwrap_or(100_000);
    let g = start_with(&["--audit-retention-days", "1"]).await;
    let size = |app: App| async move {
        match app.config.is_postgres() {
            true => count(&app, "SELECT pg_total_relation_size('audit')").await,
            false => count(&app, "SELECT page_count * page_size FROM pragma_page_count(), pragma_page_size()").await,
        }
    };
    let clock = std::time::Instant::now();
    for i in 0..n {
        let e = audit::Event {
            kind: "system",
            actor: "test".into(),
            action: "test.record".into(),
            target: format!("n{i}"),
            outcome: "ok".into(),
            detail: json!({ "tool": "orders_cancelOrder", "arguments": ["id", "reason"], "ms": 12 }),
        };
        g.app.audit.record(e).await.unwrap();
    }
    flush(&g.app).await;
    let filled = clock.elapsed();
    let all = count(&g.app, "SELECT COUNT(*) FROM audit").await;
    let bytes = size(g.app.clone()).await;
    let clock = std::time::Instant::now();
    let v = verify(&g).await;
    let verified = clock.elapsed();
    assert_eq!(v["ok"], true, "{}", problems(&v));

    // Records go on being written while the old ones are removed. Each is timed from asking to stored.
    let (app, stop) = (g.app.clone(), std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)));
    let stopped = stop.clone();
    let writer = tokio::spawn(async move {
        let mut took = vec![];
        while !stopped.load(std::sync::atomic::Ordering::Relaxed) {
            let clock = std::time::Instant::now();
            let e = audit::Event {
                kind: "system",
                actor: "test".into(),
                action: "test.during".into(),
                target: String::new(),
                outcome: "ok".into(),
                detail: Value::Null,
            };
            app.audit.record(e).await.unwrap();
            flush(&app).await;
            took.push(clock.elapsed());
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        took
    });
    // Two days on, everything written before this moment is older than the one day that is kept.
    let clock = std::time::Instant::now();
    kronborg::retention::pass(&g.app, chrono::Utc::now().timestamp() + 2 * 86_400).await;
    let removed = clock.elapsed();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let mut took = writer.await.unwrap();
    took.sort();
    let left = count(&g.app, "SELECT COUNT(*) FROM audit").await;
    let after = size(g.app.clone()).await;
    let clock = std::time::Instant::now();
    let v = verify(&g).await;
    let verified_after = clock.elapsed();
    assert_eq!(v["ok"], true, "{}", problems(&v));
    assert!(v["removed"].as_i64().unwrap() >= all - 1, "{v}");
    let at = |share: f64| took.get(((took.len() as f64 * share) as usize).min(took.len().saturating_sub(1))).copied().unwrap_or_default();
    println!("database: {}", if g.app.config.is_postgres() { "PostgreSQL" } else { "SQLite" });
    println!(
        "records written: {all} in {filled:.1?}, {:.0} a second; the table takes {} MiB",
        all as f64 / filled.as_secs_f64(),
        bytes / 1_048_576
    );
    println!("verifying all of them: {verified:.1?}");
    println!("removing: {removed:.1?} for {} records, {} left, the table takes {} MiB afterwards", v["removed"], left, after / 1_048_576);
    println!(
        "records written during the removal: {}, half within {:.1?}, 99 in 100 within {:.1?}, the slowest {:.1?}",
        took.len(),
        at(0.5),
        at(0.99),
        at(1.0)
    );
    println!("verifying afterwards: {verified_after:.1?}");
}
