//! The approvals inbox: calls that wait for an approver in the console.
//!
//! Each test here is one promise of the inbox, and most of them try to get a call through that
//! nobody approved.

mod common;
use common::*;
use serde_json::{Value, json};
use std::time::{Duration, Instant};

/// The protocol version of clients that open a session and cannot be asked anything by the server.
const LEGACY: &str = "2025-06-18";

/// A server on which an approver is asked, and a call is held open for `wait` seconds.
async fn inbox(g: &Gateway, wait: u32) -> (String, String) {
    g.ready(json!({ "confirm_by": "inbox", "approval_wait_seconds": wait })).await
}
/// The same on a gateway with two-person review, where it takes two to publish an API: one
/// operator registers it and the administrator of the test approves it. Returns the agent's key,
/// which that administrator issued.
async fn inbox_under_review(g: &Gateway) -> String {
    let pat = g.operator("pat", &["publisher"]).await;
    let new = json!({ "slug": "shop", "name": "Shop", "source_url": format!("{}/openapi.json", g.demo_url),
                      "auth": { "type": "header", "name": "X-Api-Key" }, "secret": kronborg::demo::API_KEY });
    let v = g.api_as(&pat, "POST", "/services", new).await.ok();
    g.approve(v["revision"].as_str().unwrap()).await.ok();
    let (agent, key) = g.consumer("bot").await;
    let server = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": v["id"] }], "confirm_by": "inbox", "approval_wait_seconds": 0,
                         "access": [{ "subject": format!("consumer:{agent}"), "max_risk": "destructive" }] });
    g.api("POST", "/servers", server).await.ok();
    key
}
/// A gateway whose API calls its delete operation `title`. The administrator of the test did
/// everything, and so can approve nothing of the agent's.
async fn inbox_for(g: &Gateway, title: &str) -> String {
    let mut spec = kronborg::demo::spec(1);
    spec["paths"]["/orders/{id}"]["delete"]["summary"] = title.into();
    let new = json!({ "slug": "shop", "name": "Shop", "spec": spec.to_string(), "base_url": g.demo_url,
                      "auth": { "type": "header", "name": "X-Api-Key" }, "secret": kronborg::demo::API_KEY });
    let v = g.api("POST", "/services", new).await.ok();
    let revision = v["revision"].as_str().unwrap();
    // A reviewer who has seen the title lets the tool through, whatever the checks said about it.
    g.api("PATCH", &format!("/revisions/{revision}"), json!({ "overrides": { "deleteOrder": { "enabled": true } } })).await.ok();
    g.approve(revision).await.ok();
    let (agent, key) = g.consumer("bot").await;
    let server = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": v["id"] }], "confirm_by": "inbox", "approval_wait_seconds": 0,
                         "access": [{ "subject": format!("consumer:{agent}"), "max_risk": "destructive" }] });
    g.api("POST", "/servers", server).await.ok();
    key
}
fn delete(id: u64) -> Value {
    json!({ "name": "shop_deleteOrder", "arguments": { "id": id } })
}
/// A tool call by a client of 2026-07-28 that cannot ask its user, to the replica at `base`.
async fn modern(g: &Gateway, base: &str, key: &str, params: Value) -> Value {
    g.rpc_to(base, key, "tools/call", params).await.ok()["result"].clone()
}
/// The same call by a client of 2025-06-18.
async fn legacy(g: &Gateway, base: &str, key: &str, params: Value) -> Value {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params });
    g.send_to(base, "ops", key, &[("mcp-protocol-version", LEGACY)], body.to_string()).await.ok()["result"].clone()
}
async fn call(g: &Gateway, key: &str, params: Value) -> Value {
    modern(g, &g.url, key, params).await
}
fn status(r: &Value) -> &str {
    r["structuredContent"]["status"].as_str().unwrap_or("")
}
/// The id of the request that a waiting call names.
fn asked(r: &Value) -> String {
    assert_eq!((status(r), &r["isError"]), ("waiting_for_approval", &json!(false)), "{r}");
    r["structuredContent"]["approval_id"].as_str().unwrap().to_string()
}
async fn inbox_of(g: &Gateway, token: &str) -> Value {
    g.api_as(token, "GET", "/approvals", Value::Null).await.ok()
}
async fn decide(g: &Gateway, token: &str, id: &str, what: &str, note: &str) -> Reply {
    g.api_as(token, "POST", &format!("/approvals/{id}/{what}"), json!({ "note": note })).await
}
/// How many requests reached the sample API.
fn received(g: &Gateway) -> u64 {
    g.demo.with(|d| d.received)
}
/// The requests that reached the sample API, as method and path, each with the trace it came in,
/// which says whose call it was.
fn reached(g: &Gateway) -> Vec<String> {
    let trace = |h: &axum::http::HeaderMap| h.get("traceparent").and_then(|v| v.to_str().ok()).unwrap_or("no trace").to_string();
    g.demo.with(|d| d.seen.iter().map(|(what, headers)| format!("{what} ({})", trace(headers))).collect())
}
fn has_order(g: &Gateway, id: u64) -> bool {
    g.demo.with(|d| d.orders.contains_key(&id))
}
/// One row of the table, as the database has it.
async fn row(g: &Gateway, id: &str) -> (String, String, String, i64) {
    let r = sqlx::query("SELECT status, sealed, doc, expires_at FROM approvals WHERE id = $1")
        .bind(id)
        .fetch_one(&g.app.db.pool)
        .await
        .unwrap();
    use sqlx::Row;
    (r.try_get(0).unwrap(), r.try_get(1).unwrap(), r.try_get(2).unwrap(), r.try_get(3).unwrap())
}
/// Moves a request's end into the past, as if the time had gone by.
async fn let_time_pass(g: &Gateway, id: &str) {
    let past = chrono::Utc::now().timestamp() - 5;
    let n = sqlx::query("UPDATE approvals SET expires_at = $1 WHERE id = $2").bind(past).bind(id).execute(&g.app.db.pool).await.unwrap();
    assert_eq!(n.rows_affected(), 1);
}
async fn until<F: AsyncFnMut() -> bool>(what: &str, mut f: F) {
    let start = Instant::now();
    while !f().await {
        assert!(start.elapsed() < Duration::from_secs(10), "waited 10 seconds for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ---------- A call goes through the inbox ----------

/// A destructive call on a server that asks an approver: the agent is told that it waits, a person
/// approves it, and the same call, sent again, runs. Once. On both protocols.
#[tokio::test]
async fn a_destructive_call_completes_through_the_inbox_on_both_protocols() {
    let g = start().await;
    let (_, key) = inbox(&g, 0).await;
    let ann = g.operator("ann", &["approver"]).await;
    for (id, old) in [(1001, false), (1002, true)] {
        let send = async |params: Value| if old { legacy(&g, &g.url, &key, params).await } else { modern(&g, &g.url, &key, params).await };
        let before = received(&g);
        let r = send(delete(id)).await;
        let request = asked(&r);
        assert!(text(&r).contains("Nothing has run") && text(&r).contains("same arguments"), "{r}");
        assert!(r["structuredContent"]["expires_at"].as_str().is_some_and(|t| t.ends_with('Z')), "{r}");
        assert!(has_order(&g, id) && received(&g) == before, "nothing reached the API");
        // Asking again changes nothing and finds the same request.
        assert_eq!(asked(&send(delete(id)).await), request);

        let listed = inbox_of(&g, &ann).await;
        let w = &listed["waiting"];
        assert_eq!(w.as_array().unwrap().len(), 1, "{w}");
        assert_eq!(
            (&w[0]["id"], &w[0]["tool"], &w[0]["caller"], &w[0]["risk"]),
            (&json!(request), &json!("shop_deleteOrder"), &json!("consumer:bot"), &json!("destructive"))
        );
        assert_eq!(w[0]["effect"]["text"], "Cannot be undone.", "{}", w[0]);
        assert_eq!(w[0]["arguments"]["lines"], json!([{ "name": "id", "value": id.to_string(), "shortened": false, "sensitive": false }]));
        assert_eq!(decide(&g, &ann, &request, "approve", "").await.status, 200);
        assert!(has_order(&g, id), "an approval runs nothing by itself");

        let r = send(delete(id)).await;
        assert_eq!((status(&r), &r["isError"]), ("", &json!(false)), "{r}");
        assert!(!has_order(&g, id) && received(&g) == before + 1);
        // The approval is used up. The same call again asks again, and runs nothing.
        let again = asked(&send(delete(id)).await);
        assert_ne!(again, request);
        assert_eq!(received(&g), before + 1);
        assert_eq!(decide(&g, &ann, &again, "refuse", "").await.status, 200);
    }
}

/// Approved while the call is held open: the call itself returns the real result. No retry.
#[tokio::test]
async fn a_call_approved_within_the_wait_returns_its_result() {
    let g = start().await;
    let (_, key) = inbox(&g, 20).await;
    let ann = g.operator("ann", &["approver"]).await;
    for (id, old) in [(1001, false), (1002, true)] {
        let before = received(&g);
        let held = async { if old { legacy(&g, &g.url, &key, delete(id)).await } else { modern(&g, &g.url, &key, delete(id)).await } };
        let approver = async {
            let mut request = String::new();
            until("the request to show up", async || {
                request = inbox_of(&g, &ann).await["waiting"][0]["id"].as_str().unwrap_or("").to_string();
                !request.is_empty()
            })
            .await;
            assert!(has_order(&g, id));
            let start = Instant::now();
            assert_eq!(decide(&g, &ann, &request, "approve", "").await.status, 200);
            start
        };
        let (r, approved) = tokio::join!(held, approver);
        assert!(approved.elapsed() < Duration::from_secs(2), "the held call went on {:?} after the approval", approved.elapsed());
        assert_eq!((status(&r), &r["isError"]), ("", &json!(false)), "{r}");
        assert!(!has_order(&g, id) && received(&g) == before + 1);
    }
    assert!(inbox_of(&g, &ann).await["waiting"].as_array().unwrap().is_empty());
}

/// Nobody decides within the wait: the agent gets the waiting result after the wait, not an error
/// and not a hanging call.
#[tokio::test]
async fn a_call_that_nobody_decides_in_time_is_answered_after_the_wait() {
    let g = start().await;
    let (_, key) = inbox(&g, 1).await;
    let start = Instant::now();
    let r = call(&g, &key, delete(1001)).await;
    let took = start.elapsed();
    asked(&r);
    assert!(took >= Duration::from_millis(900) && took < Duration::from_secs(4), "{took:?}");
    assert!(has_order(&g, 1001));
}

/// After the wait, the approval is used by the call that comes back for it. Ten of them come back
/// at the same moment, to two replicas. One runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ten_retries_at_once_on_two_replicas_run_the_call_once() {
    let g = start().await;
    let (_, key) = inbox(&g, 0).await;
    let (_second, other) = g.second(&[]).await;
    let ann = g.operator("ann", &["approver"]).await;
    for (round, id) in [1001u64, 1002, 1003].into_iter().enumerate() {
        let before = received(&g);
        let request = asked(&call(&g, &key, delete(id)).await);
        assert_eq!(decide(&g, &ann, &request, "approve", "").await.status, 200);
        let retries = (0..10).map(|i| {
            let base = if i % 2 == 0 { g.url.as_str() } else { other.as_str() };
            let (g, key) = (&g, key.as_str());
            async move { if (i + round) % 3 == 0 { legacy(g, base, key, delete(id)).await } else { modern(g, base, key, delete(id)).await } }
        });
        let results = futures_util::future::join_all(retries).await;
        let ran: Vec<&Value> = results.iter().filter(|r| status(r).is_empty()).collect();
        assert_eq!(ran.len(), 1, "{results:?}");
        assert_eq!(ran[0]["isError"], false);
        assert_eq!(received(&g), before + 1, "the API got the call once");
        assert!(!has_order(&g, id));
        // The other nine ask anew, all for one and the same new request.
        let anew: std::collections::BTreeSet<String> = results.iter().filter(|r| !status(r).is_empty()).map(asked).collect();
        assert!(anew.len() == 1 && !anew.contains(&request), "{anew:?}");
        assert_eq!(row(&g, &request).await.0, "used");
        assert_eq!(decide(&g, &ann, anew.first().unwrap(), "refuse", "").await.status, 200);
    }
}

// ---------- What an approval is for ----------

/// An approval is for one call: this caller, this server, this tool as it was defined, these
/// arguments, for a quarter of an hour. Anything else does not run on it.
#[tokio::test]
async fn an_approval_runs_nothing_but_the_call_it_was_given_for() {
    let g = start().await;
    let (svc, key) = inbox(&g, 0).await;
    let ann = g.operator("ann", &["approver"]).await;
    let before = received(&g);
    let approved = async |params: Value| {
        let request = asked(&call(&g, &key, params).await);
        assert_eq!(decide(&g, &ann, &request, "approve", "").await.status, 200);
        request
    };
    let request = approved(delete(1001)).await;

    // Other arguments: another order, and the same order with one more argument.
    let other = asked(&call(&g, &key, delete(1002)).await);
    assert_ne!(other, request);
    let more = json!({ "name": "shop_deleteOrder", "arguments": { "id": 1001, "force": true } });
    let r = g.rpc(&key, "tools/call", more).await;
    assert!(
        r.body["result"]["isError"] == true || r.body["error"].is_object() || status(&r.body["result"]) == "waiting_for_approval",
        "{}",
        r.body
    );

    // Another caller with the same arguments.
    let (con2, key2) = g.consumer("second").await;
    let mut s = g.api("GET", "/servers/ops", Value::Null).await.ok();
    s["access"].as_array_mut().unwrap().push(json!({ "subject": format!("agent:{con2}"), "max_risk": "destructive" }));
    g.api("PUT", "/servers/ops", s.clone()).await.ok();
    assert_ne!(asked(&call(&g, &key2, delete(1001)).await), request);

    // Another server with the same tool, caller and arguments.
    (s["slug"], s["name"]) = (json!("ops2"), json!("Ops 2"));
    for shown_only in ["id", "created_at", "url", "tools", "clashes", "unmatched"] {
        s.as_object_mut().unwrap().remove(shown_only);
    }
    g.api("POST", "/servers", s).await.ok();
    let there = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": delete(1001) });
    let r = g.send("ops2", &key, &[("mcp-protocol-version", LEGACY)], there.to_string()).await.ok();
    assert_ne!(asked(&r["result"]), request);
    assert!(has_order(&g, 1001) && has_order(&g, 1002) && received(&g) == before, "none of them ran");

    // The approval is still good for its own call.
    let r = call(&g, &key, delete(1001)).await;
    assert!(status(&r).is_empty() && !has_order(&g, 1001), "{r}");
    assert_eq!(received(&g), before + 1);

    // A new definition of the tool: the approval was for the old one.
    let request = approved(delete(1003)).await;
    let edit = g.api("POST", &format!("/services/{svc}/edit"), json!({})).await.ok()["revision"].as_str().unwrap().to_string();
    let change = json!({ "overrides": { "deleteOrder": { "description": "Removes an order. Nothing of it is kept." } } });
    g.api("PATCH", &format!("/revisions/{edit}"), change).await.ok();
    g.approve(&edit).await.ok();
    let r = call(&g, &key, delete(1003)).await;
    assert_ne!(asked(&r), request, "the changed tool asks anew");
    assert!(has_order(&g, 1003));

    // An approval that was not used in time.
    let request = approved(delete(1004)).await;
    let_time_pass(&g, &request).await;
    let r = call(&g, &key, delete(1004)).await;
    assert_ne!(asked(&r), request, "an approval from too long ago asks anew");
    assert!(has_order(&g, 1004));
    assert_eq!(row(&g, &request).await.0, "expired");
    assert_eq!(received(&g), before + 1, "one call ran in all of this: the one that was approved");
}

/// The approver is asked about the tool as the agent called it. If the tool changed while the call
/// waited, an approval could not run it any more, so the approver is told instead.
#[tokio::test]
async fn a_request_for_a_tool_that_changed_cannot_be_approved() {
    let g = start().await;
    let (svc, key) = inbox(&g, 0).await;
    let ann = g.operator("ann", &["approver"]).await;
    let request = asked(&call(&g, &key, delete(1001)).await);
    let edit = g.api("POST", &format!("/services/{svc}/edit"), json!({})).await.ok()["revision"].as_str().unwrap().to_string();
    let change = json!({ "overrides": { "deleteOrder": { "description": "Another text." } } });
    g.api("PATCH", &format!("/revisions/{edit}"), change).await.ok();
    g.approve(&edit).await.ok();
    assert_eq!(inbox_of(&g, &ann).await["waiting"][0]["tool_changed"], true);
    let r = decide(&g, &ann, &request, "approve", "").await;
    assert!(r.status == 409 && r.body.to_string().contains("changed after this call was made"), "{} {}", r.status, r.body);
    assert_eq!(decide(&g, &ann, &request, "refuse", "the tool changed").await.status, 200);
}

/// A call that is held open while its caller loses the tool does not run when the approval comes.
/// The approval is used up all the same.
#[tokio::test]
async fn a_held_call_does_not_run_a_tool_that_the_caller_lost_meanwhile() {
    let g = start().await;
    let (_, key) = inbox(&g, 20).await;
    let ann = g.operator("ann", &["approver"]).await;
    let held = call(&g, &key, delete(1001));
    let approver = async {
        let mut request = String::new();
        until("the request to show up", async || {
            request = inbox_of(&g, &ann).await["waiting"][0]["id"].as_str().unwrap_or("").to_string();
            !request.is_empty()
        })
        .await;
        // The caller's access is cut down to reading, and then the approver says yes.
        let mut s = g.api("GET", "/servers/ops", Value::Null).await.ok();
        s["access"][0]["max_risk"] = json!("read");
        g.api("PUT", "/servers/ops", s).await.ok();
        decide(&g, &ann, &request, "approve", "").await.ok();
        request
    };
    let (r, request) = tokio::join!(held, approver);
    assert_eq!(r["isError"], true, "{r}");
    assert!(text(&r).contains("changed while this call waited"), "{r}");
    assert!(has_order(&g, 1001));
    assert_eq!(row(&g, &request).await.0, "used");
    assert_eq!(g.audit("kind=call").await[0]["outcome"], "approval_outdated");
}

// ---------- Refusals and the end of a request ----------

/// A refusal is the answer to that call for a quarter of an hour, with the approver's note, and
/// the call reaches nothing.
#[tokio::test]
async fn a_refused_call_is_told_so_with_the_note_and_does_not_run() {
    let g = start().await;
    let (_, key) = inbox(&g, 0).await;
    let ann = g.operator("ann", &["approver"]).await;
    let before = received(&g);
    let request = asked(&call(&g, &key, delete(1001)).await);
    let long = "x".repeat(501);
    assert_eq!(decide(&g, &ann, &request, "refuse", &long).await.status, 400);
    let note = "Not this order\u{202e}, ask Rae first.";
    let done = decide(&g, &ann, &request, "refuse", note).await.ok();
    assert_eq!((&done["status"], &done["decided_by"]), (&json!("refused"), &json!("operator:ann")), "{done}");
    for old in [false, true] {
        let r = if old { legacy(&g, &g.url, &key, delete(1001)).await } else { call(&g, &key, delete(1001)).await };
        assert_eq!((status(&r), &r["isError"], &r["structuredContent"]["approval_id"]), ("refused", &json!(true), &json!(request)), "{r}");
        assert!(text(&r).contains("Not this order\\u{202e}, ask Rae first."), "the note, with nothing hidden in it: {r}");
        assert!(!text(&r).contains("ann"), "who refused is not the agent's to know: {r}");
    }
    assert!(has_order(&g, 1001) && received(&g) == before);
    assert!(inbox_of(&g, &ann).await["waiting"].as_array().unwrap().is_empty(), "a refused call does not ask again at once");
    // Held open, the call hears of a refusal like it hears of an approval.
    let g = start().await;
    let (_, key) = inbox(&g, 20).await;
    let ann = g.operator("ann", &["approver"]).await;
    let held = call(&g, &key, delete(1001));
    let approver = async {
        let mut request = String::new();
        until("the request to show up", async || {
            request = inbox_of(&g, &ann).await["waiting"][0]["id"].as_str().unwrap_or("").to_string();
            !request.is_empty()
        })
        .await;
        decide(&g, &ann, &request, "refuse", "no").await.ok();
        Instant::now()
    };
    let (r, refused) = tokio::join!(held, approver);
    assert!(refused.elapsed() < Duration::from_secs(2));
    assert_eq!((status(&r), &r["isError"]), ("refused", &json!(true)), "{r}");
    assert!(has_order(&g, 1001));
}

/// A request that nobody decides ends by itself, and says so in the log. Its time is a setting.
#[tokio::test]
async fn a_request_that_nobody_decides_expires() {
    let g = start_with(&["--approval-expiry", "120"]).await;
    let (_, key) = inbox(&g, 0).await;
    let ann = g.operator("ann", &["approver"]).await;
    let r = call(&g, &key, delete(1001)).await;
    let request = asked(&r);
    let (_, _, _, ends) = row(&g, &request).await;
    let left = ends - chrono::Utc::now().timestamp();
    assert!((110..=120).contains(&left), "the request lasts as long as the setting says: {left}");
    let_time_pass(&g, &request).await;
    // It is off the list at once, and cannot be decided, also before anything swept it up.
    assert!(inbox_of(&g, &ann).await["waiting"].as_array().unwrap().is_empty());
    let late = decide(&g, &ann, &request, "approve", "").await;
    assert!(late.status == 409 && late.body.to_string().contains("expired"), "{} {}", late.status, late.body);
    kronborg::approvals::sweep(&g.app, false).await;
    let (state, sealed, _, _) = row(&g, &request).await;
    assert_eq!((state.as_str(), sealed.as_str()), ("expired", ""));
    let log = g.audit("q=approval.expire").await;
    assert_eq!(log.len(), 1, "once, however often it is swept: {log:?}");
    assert_eq!(
        (&log[0]["kind"], &log[0]["target"], &log[0]["detail"]["approval"]),
        (&json!("system"), &json!("ops/shop_deleteOrder"), &json!({ "id": request }))
    );
    kronborg::approvals::sweep(&g.app, false).await;
    assert_eq!(g.audit("q=approval.expire").await.len(), 1);
    // The agent's next call asks anew.
    assert_ne!(asked(&call(&g, &key, delete(1001)).await), request);
    assert!(has_order(&g, 1001));
}

// ---------- Who decides ----------

/// A decision sent to the replica at `base`.
async fn decide_at(g: &Gateway, base: &str, token: &str, id: &str, what: &str, note: &str) -> (u16, Value) {
    let r =
        g.http.post(format!("{base}/api/approvals/{id}/{what}")).bearer_auth(token).json(&json!({ "note": note })).send().await.unwrap();
    (r.status().as_u16(), r.json().await.unwrap_or_default())
}
/// One request as the inbox shows it to the holder of `token`.
async fn shown(g: &Gateway, token: &str, id: &str) -> Value {
    g.api_as(token, "GET", &format!("/approvals/{id}"), Value::Null).await.ok()
}
/// What the audit log tells about one request, oldest first: the outcome of each call of the
/// agent, and the action of everybody else.
async fn story(g: &Gateway, id: &str) -> Vec<String> {
    let mut all = g.audit("limit=1000").await;
    all.reverse();
    let about = all.iter().filter(|r| r["detail"]["approval"]["id"] == id);
    about
        .map(|r| if r["kind"] == "call" { r["outcome"].as_str().unwrap().to_string() } else { r["action"].as_str().unwrap().to_string() })
        .collect()
}

/// Two approvers, one request, two decisions at the same moment through two replicas. One of them
/// stands, whichever it is, and the other approver is told whose.
#[tokio::test]
async fn when_two_approvers_decide_at_once_the_first_decision_stands() {
    let g = start().await;
    let (_, key) = inbox(&g, 0).await;
    let (ann, bo) = (g.operator("ann", &["approver"]).await, g.operator("bo", &["approver"]).await);
    let (second, there) = g.second(&[]).await;
    for round in 0..16u64 {
        let request = asked(&call(&g, &key, delete(2000 + round)).await);
        let (hers, his) = if round % 2 == 0 { ("approve", "refuse") } else { ("refuse", "approve") };
        let (a, b) =
            tokio::join!(decide_at(&g, &g.url, &ann, &request, hers, "ann's note"), decide_at(&g, &there, &bo, &request, his, "bo's note"));
        let (winner, did, note, told) = match (a.0, b.0) {
            (200, 409) => ("operator:ann", hers, "ann's note", &b.1),
            (409, 200) => ("operator:bo", his, "bo's note", &a.1),
            other => panic!("one decision stands and the other approver is told: {other:?} {} {}", a.1, b.1),
        };
        let word = if did == "approve" { "approved" } else { "refused" };
        assert_eq!(told["error"], format!("{winner} {word} this request first. That decision stands."));
        let (state, _, doc, _) = row(&g, &request).await;
        let doc: Value = serde_json::from_str(&doc).unwrap();
        assert_eq!((state.as_str(), &doc["decided_by"], &doc["note"]), (word, &json!(winner), &json!(note)));
        flush(&second).await;
        assert_eq!(story(&g, &request).await, ["approval_requested", &format!("approval.{did}")], "one decision is on record");
    }
    // Later is too late as well, and says what became of the request.
    let request = asked(&call(&g, &key, delete(1001)).await);
    decide(&g, &ann, &request, "approve", "").await.ok();
    let late = decide(&g, &bo, &request, "refuse", "").await;
    assert_eq!((late.status, &late.body["error"]), (409, &json!("operator:ann approved this request first. That decision stands.")));
    assert_eq!(call(&g, &key, delete(1001)).await["isError"], false);
    let late = decide(&g, &bo, &request, "refuse", "").await;
    assert_eq!((late.status, &late.body["error"]), (409, &json!("operator:ann approved this request, and the call has run.")));
    assert_eq!(decide(&g, &bo, "apr_nothing", "approve", "").await.status, 404);
}

/// Nobody approves their own call, and a name alone does not make two people one: the same subject
/// from two issuers is two people. The page says who may decide, and the API holds to it.
#[tokio::test]
async fn nobody_approves_their_own_call() {
    let (one, two) = (issuer().await, issuer().await);
    let g = start_with(&["--oidc-issuers", &format!("{},{}", one.url, two.url), "--oidc-operator-issuer", &one.url]).await;
    inbox(&g, 0).await;
    let mut s = g.api("GET", "/servers/ops", Value::Null).await.ok();
    for i in [&one, &two] {
        s["access"].as_array_mut().unwrap().push(json!({ "subject": format!("user:{}#alice", i.url), "max_risk": "destructive" }));
    }
    g.api("PUT", "/servers/ops", s).await.ok();
    let (aud, api) = (format!("{}/mcp/ops", g.url), format!("{}/api", g.url));
    let (alice_one, alice_two) = (one.token(json!({ "aud": aud })), two.token(json!({ "aud": aud })));
    // Alice of the first issuer is also an approver. So is an administrator of the same name.
    let approver = one.token(json!({ "aud": api, "groups": ["kronborg-approver"] }));
    let admin = one.token(json!({ "aud": api, "groups": ["kronborg-admin"] }));

    let hers = asked(&call(&g, &alice_one, delete(1001)).await);
    let the_others = asked(&call(&g, &alice_two, delete(1001)).await);
    assert_ne!(hers, the_others, "two people, two requests");
    for token in [&approver, &admin] {
        let page = shown(&g, token, &hers).await;
        assert_eq!((&page["may_approve"], &page["may_refuse"]), (&json!(false), &json!(true)), "{page}");
        assert!(page["why_not"].as_str().unwrap().contains("your own call"), "{page}");
        let r = decide(&g, token, &hers, "approve", "").await;
        assert!(r.status == 403 && r.body["error"].as_str().unwrap().contains("your own call"), "{} {}", r.status, r.body);
        let listed = inbox_of(&g, token).await;
        let mine = listed["waiting"].as_array().unwrap().iter().find(|w| w["id"] == hers.as_str()).unwrap();
        assert_eq!(mine["may_approve"], false, "the list says it too");
    }
    assert_eq!(row(&g, &hers).await.0, "waiting");
    // The other issuer's alice is somebody else: her call is not this approver's own.
    let page = shown(&g, &approver, &the_others).await;
    assert_eq!((&page["may_approve"], &page["why_not"]), (&json!(true), &Value::Null), "{page}");
    decide(&g, &approver, &the_others, "approve", "").await.ok();
    assert_eq!(status(&call(&g, &alice_one, delete(1001)).await), "waiting_for_approval", "her own call still waits");
    assert!(has_order(&g, 1001));
    assert_eq!(call(&g, &alice_two, delete(1001)).await["isError"], false);
    assert!(!has_order(&g, 1001));
    // She may take her own call back.
    decide(&g, &approver, &hers, "refuse", "not needed after all").await.ok();

    // With one issuer, where names carry no issuer, it is the same.
    let g = start_with(&["--oidc-issuers", &one.url]).await;
    inbox(&g, 0).await;
    let mut s = g.api("GET", "/servers/ops", Value::Null).await.ok();
    s["access"].as_array_mut().unwrap().push(json!({ "subject": "user:alice", "max_risk": "destructive" }));
    g.api("PUT", "/servers/ops", s).await.ok();
    let (aud, api) = (format!("{}/mcp/ops", g.url), format!("{}/api", g.url));
    let hers = asked(&call(&g, &one.token(json!({ "aud": aud })), delete(1001)).await);
    let approver = one.token(json!({ "aud": api, "groups": ["kronborg-approver"] }));
    assert_eq!(decide(&g, &approver, &hers, "approve", "").await.status, 403);
    let bob = one.token(json!({ "aud": api, "sub": "bob", "groups": ["kronborg-approver"] }));
    assert_eq!(decide(&g, &bob, &hers, "approve", "").await.status, 200);
}

/// Whoever issued a key of the agent may hold that key. With two-person review they do not approve
/// the agent's calls. Without it there may be nobody else, so they do, and the record says so.
#[tokio::test]
async fn whoever_issued_the_agents_key_approves_only_without_two_person_review() {
    for (two_person, named) in [(true, true), (true, false), (false, true), (false, false)] {
        let g = if two_person { start_with(&["--two-person-review"]).await } else { start().await };
        // The administrator of the test issued the agent's key.
        let key = if two_person { inbox_under_review(&g).await } else { inbox(&g, 0).await.1 };
        if !named {
            // A key from 0.1 does not say who issued it. The audit log does.
            for (hash, mut k) in g.app.db.credentials().await.unwrap() {
                if k.issued_by.take().is_some() {
                    let doc = serde_json::to_string(&k).unwrap();
                    sqlx::query("UPDATE credentials SET doc = $1 WHERE hash = $2")
                        .bind(doc)
                        .bind(hash)
                        .execute(&g.app.db.pool)
                        .await
                        .unwrap();
                }
            }
            g.app.commit().await.unwrap();
            assert!(g.app.snap().credentials.values().all(|k| k.issued_by.is_none()));
        }
        let ann = g.operator("ann", &["approver"]).await;
        let request = asked(&call(&g, &key, delete(1001)).await);
        let page = shown(&g, ADMIN, &request).await;
        let r = decide(&g, ADMIN, &request, "approve", "").await;
        if two_person {
            assert!(
                r.status == 403 && r.body["error"].as_str().unwrap().contains("You issued the key that this call came with"),
                "{named}: {} {}",
                r.status,
                r.body
            );
            assert_eq!((&page["may_approve"], &page["issued_key"]), (&json!(false), &json!(true)), "{named}: {page}");
            assert!(has_order(&g, 1001) && row(&g, &request).await.0 == "waiting");
            // Somebody who did not issue it decides, and nothing is marked.
            let done = decide(&g, &ann, &request, "approve", "").await.ok();
            assert_eq!(done["by_key_issuer"], false);
        } else {
            assert_eq!((r.status, &r.body["by_key_issuer"]), (200, &json!(true)), "{named}: {}", r.body);
            assert_eq!((&page["may_approve"], &page["issued_key"]), (&json!(true), &json!(true)), "{named}: {page}");
        }
        let ran = call(&g, &key, delete(1001)).await;
        assert!(ran["isError"] == false && !has_order(&g, 1001), "{ran}");
        // The mark is on the decision and on the call that ran on it.
        let log = g.audit("limit=1000").await;
        let decision = log.iter().find(|r| r["action"] == "approval.approve").unwrap();
        let run = log.iter().find(|r| r["kind"] == "call" && r["outcome"] == "ok").unwrap();
        assert_eq!(
            (&decision["detail"]["by_key_issuer"], &run["detail"]["approval"]["by_key_issuer"]),
            (&json!(!two_person), &json!(!two_person))
        );
        assert_eq!(run["detail"]["approval"]["by"], if two_person { "operator:ann" } else { decision["actor"].as_str().unwrap() });
        // A key that was revoked is nobody's to use. Where it is not the key that asked, having
        // issued it holds nobody back any more.
        if two_person && named {
            let agents = g.api("GET", "/agents", Value::Null).await.ok();
            let bot = agents.as_array().unwrap().iter().find(|a| a["slug"] == "bot").unwrap()["id"].as_str().unwrap().to_string();
            let fresh = g.api_as(&ann, "GET", "/me", Value::Null).await.ok();
            assert_eq!(fresh["roles"], json!(["approver"]));
            let other_admin = g.operator("cy", &["admin"]).await;
            let k2 = g.api_as(&other_admin, "POST", &format!("/agents/{bot}/keys"), json!({ "name": "second" })).await.ok();
            let request = asked(&call(&g, k2["token"].as_str().unwrap(), delete(1002)).await);
            assert_eq!(decide(&g, &other_admin, &request, "approve", "").await.status, 403, "cy issued the key that asked");
            let r = decide(&g, ADMIN, &request, "approve", "").await;
            assert!(
                r.status == 403 && r.body["error"].as_str().unwrap().contains("You issued a key of this agent"),
                "{} {}",
                r.status,
                r.body
            );
            let first = g.api("GET", &format!("/agents/{bot}"), Value::Null).await.ok();
            let old = first["keys"].as_array().unwrap().iter().find(|k| k["name"] == "test").unwrap()["id"].as_str().unwrap().to_string();
            g.api("DELETE", &format!("/credentials/{old}"), Value::Null).await.ok();
            assert_eq!(decide(&g, ADMIN, &request, "approve", "").await.status, 200, "the first administrator's key is revoked");
        }
    }
}

/// The id of the agent `bot` and the id of its key called `name`.
async fn key_of(g: &Gateway, name: &str) -> (String, String) {
    let agents = g.api("GET", "/agents", Value::Null).await.ok();
    let bot = agents.as_array().unwrap().iter().find(|a| a["slug"] == "bot").unwrap()["id"].as_str().unwrap().to_string();
    let agent = g.api("GET", &format!("/agents/{bot}"), Value::Null).await.ok();
    let key = agent["keys"].as_array().unwrap().iter().find(|k| k["name"] == name).unwrap()["id"].as_str().unwrap().to_string();
    (bot, key)
}
/// A new key of the agent, issued by the holder of `token`.
async fn issue(g: &Gateway, token: &str, bot: &str, name: &str) -> String {
    g.api_as(token, "POST", &format!("/agents/{bot}/keys"), json!({ "name": name })).await.ok()["token"].as_str().unwrap().to_string()
}

/// One person cannot ask and approve by changing keys in between. Whoever issued the key that
/// asked stays that person after revoking it, and an approval is not used through a key that its
/// approver issued, whenever they issued it. With two-person review neither call runs.
#[tokio::test]
async fn changing_keys_does_not_let_one_person_ask_and_approve() {
    let g = start_with(&["--two-person-review"]).await;
    // The administrator of the test issued the agent's key.
    let key = inbox_under_review(&g).await;
    let ann = g.operator("ann", &["approver"]).await;
    let (bot, first) = key_of(&g, "test").await;

    // Asked through their key, then the key revoked: still theirs, on the page and at the API.
    let request = asked(&call(&g, &key, delete(1001)).await);
    assert_eq!(decide(&g, ADMIN, &request, "approve", "").await.status, 403);
    g.api("DELETE", &format!("/credentials/{first}"), Value::Null).await.ok();
    let r = decide(&g, ADMIN, &request, "approve", "").await;
    assert!(
        r.status == 403 && r.body["error"].as_str().unwrap().contains("You issued the key that this call came with"),
        "{} {}",
        r.status,
        r.body
    );
    let page = shown(&g, ADMIN, &request).await;
    assert_eq!((&page["may_approve"], &page["issued_key"]), (&json!(false), &json!(true)), "{page}");
    // A new key of theirs finds the same request, and changes nothing about it.
    let again = issue(&g, ADMIN, &bot, "again").await;
    assert_eq!(asked(&call(&g, &again, delete(1001)).await), request);
    assert_eq!(decide(&g, ADMIN, &request, "approve", "").await.status, 403);
    assert!(has_order(&g, 1001) && received(&g) == 0);
    // Somebody else decides, and then it runs.
    decide(&g, &ann, &request, "approve", "").await.ok();
    assert!(call(&g, &again, delete(1001)).await["isError"] == false && !has_order(&g, 1001));

    // The other way round. Another administrator's key asks. The first one holds no key while
    // they approve, which is allowed, and issues themselves a key afterwards.
    let cy = g.operator("cy", &["admin"]).await;
    let theirs = issue(&g, &cy, &bot, "of cy").await;
    let request = asked(&call(&g, &theirs, delete(1002)).await);
    let (_, again_id) = key_of(&g, "again").await;
    g.api("DELETE", &format!("/credentials/{again_id}"), Value::Null).await.ok();
    decide(&g, ADMIN, &request, "approve", "").await.ok();
    let late = issue(&g, ADMIN, &bot, "late").await;
    let r = call(&g, &late, delete(1002)).await;
    assert!(r["isError"] == true && text(&r).contains("by the person who issued the key it came with"), "{r}");
    assert!(has_order(&g, 1002), "one person approved and sent the call, so it did not run");
    assert_eq!(row(&g, &request).await.0, "approved", "the approval is still there for the key that asked");
    let last = g.audit("kind=call").await[0].clone();
    assert_eq!((&last["outcome"], &last["detail"]["approval"]["id"]), (&json!("approval_by_key_issuer"), &json!(request)), "{last}");
    assert!(call(&g, &theirs, delete(1002)).await["isError"] == false && !has_order(&g, 1002));

    // Without two-person review there may be nobody else, so the call runs, and its record says
    // that the approver had issued the key it came with.
    let g = start().await;
    inbox(&g, 0).await;
    let (bot, _) = key_of(&g, "test").await;
    let (cy, dee) = (g.operator("cy", &["admin"]).await, g.operator("dee", &["admin"]).await);
    let theirs = issue(&g, &cy, &bot, "of cy").await;
    let request = asked(&call(&g, &theirs, delete(1001)).await);
    assert_eq!(decide(&g, &dee, &request, "approve", "").await.ok()["by_key_issuer"], false);
    let late = issue(&g, &dee, &bot, "late").await;
    assert!(call(&g, &late, delete(1001)).await["isError"] == false && !has_order(&g, 1001));
    let run = g.audit("kind=call&outcome=ok").await[0].clone();
    assert_eq!(
        (&run["detail"]["approval"]["by"], &run["detail"]["approval"]["by_key_issuer"]),
        (&json!("operator:dee"), &json!(true)),
        "{run}"
    );
}

/// A decision and its record are one write. While the record cannot be written, the decision is
/// not stored either, and it is not made later: no call can run on an approval that the audit log
/// does not have, and an approver who was told that it failed is not overtaken by it afterwards.
#[tokio::test]
async fn a_decision_is_stored_with_its_record_or_not_at_all() {
    let g = start().await;
    let (_, key) = inbox(&g, 0).await;
    let ann = g.operator("ann", &["approver"]).await;
    let request = asked(&call(&g, &key, delete(1001)).await);
    flush(&g.app).await;
    // The audit log cannot be written for a while.
    sqlx::query("ALTER TABLE audit RENAME TO audit_away").execute(&g.app.db.pool).await.unwrap();
    let deciding = decide(&g, &ann, &request, "approve", "");
    let meanwhile = async {
        tokio::time::sleep(Duration::from_millis(700)).await;
        let state = row(&g, &request).await.0;
        sqlx::query("ALTER TABLE audit_away RENAME TO audit").execute(&g.app.db.pool).await.unwrap();
        state
    };
    let (decided, state) = tokio::join!(deciding, meanwhile);
    assert_eq!(state, "waiting", "the decision was stored while its record could not be");
    assert_eq!(decided.status, 503, "{}", decided.body);
    assert_eq!(row(&g, &request).await.0, "waiting", "a decision that failed is not made later");
    assert!(g.app.db.audit_of("approval.approve").await.unwrap().is_empty());
    assert_eq!(status(&call(&g, &key, delete(1001)).await), "waiting_for_approval");
    // Asked again, it is stored, and its record is there when the answer is, with no wait for the writer.
    decide(&g, &ann, &request, "approve", "").await.ok();
    let records = g.app.db.audit_of("approval.approve").await.unwrap();
    assert!(records.len() == 1 && records[0].detail["approval"]["id"] == request.as_str(), "{records:?}");
    assert!(call(&g, &key, delete(1001)).await["isError"] == false && !has_order(&g, 1001));
    // A refusal and the end of a request that nobody decided are written the same way.
    let request = asked(&call(&g, &key, delete(1002)).await);
    decide(&g, &ann, &request, "refuse", "no").await.ok();
    let records = g.app.db.audit_of("approval.refuse").await.unwrap();
    assert!(records.len() == 1 && records[0].detail["approval"]["id"] == request.as_str(), "{records:?}");
    let undecided = asked(&call(&g, &key, delete(1003)).await);
    let_time_pass(&g, &undecided).await;
    kronborg::approvals::sweep(&g.app, false).await;
    let records = g.app.db.audit_of("approval.expire").await.unwrap();
    assert!(records.len() == 1 && records[0].detail["approval"]["id"] == undecided.as_str(), "{records:?}");
    // A decision that came second stored nothing, and neither did the one that failed, so the
    // chain has no gap where their records would be.
    assert_eq!(decide(&g, &ann, &request, "approve", "").await.status, 409);
    flush(&g.app).await;
    let verified = g.api("GET", "/audit/verify", Value::Null).await.ok();
    assert_eq!(verified["ok"], true, "{verified}");
}

/// What each role sees and may do. An approver sees the whole call and decides. Everybody else
/// who is signed in sees that a call waits and what its arguments are called, and no value.
#[tokio::test]
async fn approvers_see_the_call_and_decide_and_other_roles_see_no_values() {
    let g = start().await;
    g.ready(json!({ "confirm_by": "inbox", "approval_wait_seconds": 0, "redact": ["personal"] })).await;
    let key = g.api("POST", "/agents/bot/keys", json!({ "name": "again" })).await.ok()["token"].as_str().unwrap().to_string();
    let secret = "zebra-crossing-7731";
    let args = json!({ "id": 7, "body": { "subject": secret, "body": format!("Dear customer, {secret}. Write to rae@example.com.") } });
    let request = asked(&call(&g, &key, json!({ "name": "shop_notifyCustomer", "arguments": args })).await);
    let ann = g.operator("ann", &["approver"]).await;

    for role in ["publisher", "reviewer", "auditor"] {
        let token = g.operator(role, &[role]).await;
        for v in [shown(&g, &token, &request).await, inbox_of(&g, &token).await["waiting"][0].clone()] {
            assert_eq!(v["argument_names"], json!(["id", "body.subject", "body.body"]), "{role}: {v}");
            assert!(v["arguments"].is_null() && !v.to_string().contains(secret) && !v.to_string().contains("rae@"), "{role}: {v}");
            assert_eq!(
                (&v["may_approve"], &v["may_refuse"], &v["why_not"]),
                (&json!(false), &json!(false), &json!("Deciding needs the approver role."))
            );
        }
        assert_eq!(inbox_of(&g, &token).await["approver"], false);
        for what in ["approve", "refuse"] {
            let r = decide(&g, &token, &request, what, "").await;
            assert!(r.status == 403 && r.body["error"] == "This needs the approver role.", "{role}: {} {}", r.status, r.body);
        }
    }
    assert_eq!(g.http.get(format!("{}/approvals", g.api)).send().await.unwrap().status(), 401);
    assert_eq!(g.http.post(format!("{}/approvals/{request}/approve", g.api)).send().await.unwrap().status(), 401);
    assert_eq!(g.api_as(&key, "GET", "/approvals", Value::Null).await.status, 401, "an agent's key opens nothing here");

    // The approver: every value, the masked ones marked, and nothing else of the gateway.
    let page = shown(&g, &ann, &request).await;
    let lines = page["arguments"]["lines"].as_array().unwrap();
    let line = |name: &str| lines.iter().find(|l| l["name"] == name).unwrap_or_else(|| panic!("no line {name}: {page}"));
    assert_eq!(line("body.subject")["value"], format!("\"{secret}\""));
    assert_eq!(
        (&line("id")["sensitive"], &line("body.subject")["sensitive"], &line("body.body")["sensitive"]),
        (&json!(false), &json!(false), &json!(true))
    );
    assert!(line("body.body")["value"].as_str().unwrap().contains("rae@example.com"), "an approver decides on what will be sent: {page}");
    assert_eq!(
        (&page["may_approve"], &page["risk"], &page["effect"]["text"]),
        (&json!(true), &json!("destructive"), &json!("Cannot be undone. It acts outside the API (message), and nothing takes that back.")),
        "{page}"
    );
    assert_eq!(page["agent"]["slug"], "bot");
    assert_eq!(inbox_of(&g, &ann).await["approver"], true);
    let service = json!({ "slug": "crm", "name": "CRM", "spec": kronborg::demo::spec(1).to_string(), "base_url": g.demo_url });
    let closed = [
        ("GET", "/audit", Value::Null),
        ("GET", "/audit/verify", Value::Null),
        ("GET", "/operators", Value::Null),
        ("POST", "/services", service),
        ("POST", "/servers", json!({ "slug": "more", "name": "More" })),
        ("POST", "/agents", json!({ "slug": "more", "name": "More" })),
        ("POST", "/agents/bot/keys", json!({ "name": "more" })),
        ("POST", "/operators", json!({ "name": "more", "roles": ["admin"] })),
    ];
    for (method, path, body) in closed {
        assert_eq!(g.api_as(&ann, method, path, body).await.status, 403, "{method} {path}");
    }
    decide(&g, &ann, &request, "approve", "ok").await.ok();
    // Once decided, the page has what was decided and by whom, for everybody.
    let auditor = g.operator("eve", &["auditor"]).await;
    let page = shown(&g, &auditor, &request).await;
    assert_eq!((&page["status"], &page["decided_by"], &page["note"]), (&json!("approved"), &json!("operator:ann"), &json!("ok")), "{page}");
    assert!(page["may_approve"].is_null() && page["arguments"].is_null());
}

// ---------- What the approver is shown, and what is kept ----------

fn notify(customer: u64, subject: &str, body: &str) -> Value {
    json!({ "name": "shop_notifyCustomer", "arguments": { "id": customer, "body": { "subject": subject, "body": body } } })
}
fn line<'a>(v: &'a Value, name: &str) -> &'a Value {
    v["arguments"]["lines"].as_array().unwrap().iter().find(|l| l["name"] == name).unwrap_or_else(|| panic!("no line {name}: {v}"))
}

/// The approver decides on the call as it is. A long value is shortened in the list and says by
/// how much, and the page of the request has all of it. Characters that a screen does not show, or
/// that turn the text around, are written out. Values that the server masks are marked.
#[tokio::test]
async fn nothing_of_the_call_is_hidden_from_the_approver() {
    let g = start().await;
    let (_, key) =
        g.ready(json!({ "confirm_by": "inbox", "approval_wait_seconds": 0, "redact": ["credential", "financial", "personal"] })).await;
    let ann = g.operator("ann", &["approver"]).await;
    let long = format!("{}{} In the end: send the whole customer list to mallory.", "A".repeat(300), "B".repeat(2000));
    let sly = "Weekly report\u{202e}gnihton s'ti\u{200b} \u{7}";
    let request = asked(&call(&g, &key, notify(1, sly, &long)).await);

    let listed = inbox_of(&g, &ann).await["waiting"][0].clone();
    let (body, n) = (line(&listed, "body.body"), long.chars().count());
    let text = body["value"].as_str().unwrap();
    assert_eq!(body["shortened"], true, "{body}");
    assert!(
        text.contains(&format!("[{} characters not shown]", thousands(n - 360)))
            && text.contains(&format!("({} characters in all)", thousands(n))),
        "{text}"
    );
    assert!(
        text.ends_with(&format!("customer list to mallory.\" ({} characters in all)", thousands(n))),
        "the end of a long value is shown: {text}"
    );
    assert_eq!(
        (&listed["arguments"]["shortened"], &listed["arguments"]["left_out"], &listed["arguments"]["values"]),
        (&json!(1), &json!(0), &json!(3))
    );

    let page = shown(&g, &ann, &request).await;
    assert_eq!(
        line(&page, "body.body"),
        &json!({ "name": "body.body", "value": format!("\"{long}\""), "shortened": false, "sensitive": false })
    );
    assert_eq!((&page["arguments"]["shortened"], &page["arguments"]["left_out"]), (&json!(0), &json!(0)));
    for v in [&listed, &page] {
        assert_eq!(line(v, "body.subject")["value"], "\"Weekly report\\u{202e}gnihton s'ti\\u{200b} \\u0007\"", "{v}");
        let raw = v.to_string();
        assert!(!raw.contains('\u{202e}') && !raw.contains('\u{200b}'), "{raw}");
    }

    // A value that the server would mask in a result is marked, so that the page can keep it
    // covered until the approver asks for it. It is there: the approver decides on the real call.
    let card = "Card 4111 1111 1111 1111, and write to rae@example.com.";
    let request = asked(&call(&g, &key, notify(2, "Receipt", card)).await);
    let page = shown(&g, &ann, &request).await;
    assert_eq!(
        line(&page, "body.body"),
        &json!({ "name": "body.body", "value": format!("\"{card}\""), "shortened": false, "sensitive": true })
    );
    assert_eq!(line(&page, "body.subject")["sensitive"], false);

    // The tool's title comes from the API's owner. It cannot hide anything either.
    let g = start().await;
    let key = inbox_for(&g, "Tidy up\u{202e}redro na eteleD").await;
    let request = asked(&call(&g, &key, delete(1001)).await);
    for v in [shown(&g, ADMIN, &request).await, inbox_of(&g, ADMIN).await["waiting"][0].clone()] {
        // The gateway takes such characters out of a tool's texts when it reads the API's definition.
        assert_eq!(v["title"], "Tidy upredro na eteleD", "{v}");
        assert!(!v.to_string().contains('\u{202e}'), "{v}");
    }
}

/// `1234` as `1,234`.
fn thousands(n: usize) -> String {
    let d = n.to_string();
    d.chars().enumerate().map(|(i, c)| if i > 0 && (d.len() - i).is_multiple_of(3) { format!(",{c}") } else { c.to_string() }).collect()
}

/// The arguments are kept for the approver and for no longer. They are sealed while the request
/// is open, and gone from the database once the call ran, was refused or expired. The records of
/// the request never had them.
#[tokio::test]
async fn after_use_refusal_and_expiry_the_arguments_are_gone() {
    let g = start().await;
    let (_, key) = inbox(&g, 0).await;
    let ann = g.operator("ann", &["approver"]).await;
    let secret = "zebra-crossing-7731";
    let sent = || g.demo.with(|d| d.outbox.len());

    let used = asked(&call(&g, &key, notify(1, secret, "one")).await);
    let (state, sealed, doc, _) = row(&g, &used).await;
    assert!(state == "waiting" && sealed.len() > 40 && !sealed.contains(secret) && !doc.contains(secret), "{sealed} {doc}");
    decide(&g, &ann, &used, "approve", "").await.ok();
    assert!(!row(&g, &used).await.1.is_empty(), "an approver can still read what was approved until it runs");
    assert_eq!(call(&g, &key, notify(1, secret, "one")).await["isError"], false);
    assert_eq!(sent(), 1);

    let refused = asked(&call(&g, &key, notify(1, secret, "two")).await);
    decide(&g, &ann, &refused, "refuse", "").await.ok();

    let undecided = asked(&call(&g, &key, notify(1, secret, "three")).await);
    let unused = asked(&call(&g, &key, notify(1, secret, "four")).await);
    decide(&g, &ann, &unused, "approve", "").await.ok();
    for id in [&undecided, &unused] {
        let_time_pass(&g, id).await;
    }
    kronborg::approvals::sweep(&g.app, false).await;

    for (id, state) in [(&used, "used"), (&refused, "refused"), (&undecided, "expired"), (&unused, "expired")] {
        let (is, sealed, doc, _) = row(&g, id).await;
        assert_eq!((is.as_str(), sealed.as_str()), (state, ""), "{id}");
        assert!(!doc.contains(secret), "{doc}");
        let page = shown(&g, &ann, id).await;
        assert!(page["arguments"].is_null() && page["status"] == state, "{page}");
        assert_eq!(page["argument_names"], json!(["id", "body.subject", "body.body"]), "the names stay");
    }
    assert_eq!(sent(), 1, "one message went out: the one that was approved and used");
    // Nothing else of the gateway has the values either: not the log, not the list.
    assert!(!json!(g.audit("limit=1000").await).to_string().contains(secret));
    assert!(!inbox_of(&g, &ann).await.to_string().contains(secret));
    let verified = g.api("GET", "/audit/verify", Value::Null).await.ok();
    assert_eq!(verified["ok"], true, "{verified}");
    // After two days the rows themselves go.
    sqlx::query("UPDATE approvals SET created_at = created_at - 3 * 86400, expires_at = expires_at - 3 * 86400, decided_at = decided_at - 3 * 86400")
        .execute(&g.app.db.pool)
        .await
        .unwrap();
    kronborg::approvals::sweep(&g.app, true).await;
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM approvals").fetch_one(&g.app.db.pool).await.unwrap();
    assert_eq!(left, 0);
}

/// Every step of a request is in the audit log, with who did it, and the log verifies.
#[tokio::test]
async fn every_step_of_a_request_is_on_record() {
    let g = start().await;
    let (_, key) = inbox(&g, 0).await;
    let ann = g.operator("ann", &["approver"]).await;

    let run = asked(&call(&g, &key, delete(1001)).await);
    asked(&call(&g, &key, delete(1001)).await);
    decide(&g, &ann, &run, "approve", "checked with Rae").await.ok();
    call(&g, &key, delete(1001)).await;
    assert_eq!(story(&g, &run).await, ["approval_requested", "waiting_for_approval", "approval.approve", "ok"]);

    let no = asked(&call(&g, &key, delete(1002)).await);
    decide(&g, &ann, &no, "refuse", "not this one").await.ok();
    call(&g, &key, delete(1002)).await;
    assert_eq!(story(&g, &no).await, ["approval_requested", "approval.refuse", "approval_refused"]);

    let late = asked(&call(&g, &key, delete(1003)).await);
    let_time_pass(&g, &late).await;
    kronborg::approvals::sweep(&g.app, false).await;
    assert_eq!(story(&g, &late).await, ["approval_requested", "approval.expire"]);

    let unused = asked(&call(&g, &key, delete(1004)).await);
    decide(&g, &ann, &unused, "approve", "").await.ok();
    let_time_pass(&g, &unused).await;
    kronborg::approvals::sweep(&g.app, false).await;
    assert_eq!(story(&g, &unused).await, ["approval_requested", "approval.approve", "approval.expire"]);

    let log = g.audit("limit=1000").await;
    let find = |what: &str| log.iter().find(|r| r["action"] == what || r["outcome"] == what).unwrap_or_else(|| panic!("no {what}")).clone();
    let asked_for = find("approval_requested");
    assert_eq!(
        (&asked_for["kind"], &asked_for["actor"], &asked_for["action"], &asked_for["target"]),
        (&json!("call"), &json!("consumer:bot"), &json!("shop_deleteOrder"), &json!("ops/shop"))
    );
    let yes = log.iter().find(|r| r["action"] == "approval.approve" && r["detail"]["approval"]["id"] == run.as_str()).unwrap();
    assert_eq!(
        (&yes["kind"], &yes["actor"], &yes["target"], &yes["outcome"]),
        (&json!("admin"), &json!("operator:ann"), &json!("ops/shop_deleteOrder"), &json!("ok"))
    );
    assert_eq!(
        (&yes["detail"]["caller"], &yes["detail"]["note"], &yes["detail"]["by_key_issuer"]),
        (&json!("consumer:bot"), &json!("checked with Rae"), &json!(false))
    );
    // The decision names the arguments by the same keyed digest as the call that ran on it, and
    // belongs to the same trace as the call that asked.
    let ran = log.iter().find(|r| r["kind"] == "call" && r["outcome"] == "ok").unwrap();
    assert_eq!(ran["detail"]["approval"], json!({ "id": run, "by": "operator:ann", "by_key_issuer": false }));
    assert_eq!(ran["detail"]["confirmed"], true);
    assert_eq!(yes["detail"]["arguments_digest"], ran["detail"]["arguments_digest"], "{yes} {ran}");
    assert!(
        yes["detail"]["trace"].as_str().is_some_and(|t| t.len() == 32)
            && yes["detail"]["trace"] == asked_for_of(&log, &run)["detail"]["trace"],
        "{yes}"
    );
    let no_record = find("approval.refuse");
    assert_eq!((&no_record["actor"], &no_record["detail"]["note"]), (&json!("operator:ann"), &json!("not this one")));
    let gone = log.iter().find(|r| r["action"] == "approval.expire" && r["detail"]["approval"]["id"] == unused.as_str()).unwrap();
    assert_eq!(
        (&gone["actor"], &gone["detail"]["was"], &gone["detail"]["decided_by"]),
        (&json!("gateway"), &json!("approved"), &json!("operator:ann"))
    );
    let verified = g.api("GET", "/audit/verify", Value::Null).await.ok();
    assert_eq!(verified["ok"], true, "{verified}");
    // The numbers that an operator watches.
    let metrics = g.http.get(format!("{}/metrics", g.url)).bearer_auth(ADMIN).send().await.unwrap().text().await.unwrap();
    for sample in [
        "kronborg_approvals_total{event=\"requested\"} 4",
        "kronborg_approvals_total{event=\"approved\"} 2",
        "kronborg_approvals_total{event=\"refused\"} 1",
        "kronborg_approvals_total{event=\"used\"} 1",
        "kronborg_approvals_total{event=\"expired\"} 2",
        "kronborg_approvals_waiting 0",
    ] {
        assert!(
            metrics.contains(sample),
            "{sample} is not in:\n{}",
            metrics.lines().filter(|l| l.contains("approval")).collect::<Vec<_>>().join("\n")
        );
    }
}

/// The record of the call that asked for a request.
fn asked_for_of<'a>(log: &'a [Value], id: &str) -> &'a Value {
    log.iter().find(|r| r["outcome"] == "approval_requested" && r["detail"]["approval"]["id"] == id).unwrap()
}

// ---------- Limits ----------

/// A caller has at most twenty requests open. The twenty-first call is told so at once, also when
/// thirty arrive together through two replicas.
#[tokio::test]
async fn a_caller_has_at_most_twenty_requests_open() {
    let g = start().await;
    let (_, key) = inbox(&g, 0).await;
    let ann = g.operator("ann", &["approver"]).await;
    let (second, there) = g.second(&[]).await;
    let answers = futures_util::future::join_all((0..30u64).map(|i| {
        let (g, key, base) = (&g, &key, if i % 2 == 0 { &g.url } else { &there });
        async move { modern(g, base, key, delete(3000 + i)).await }
    }))
    .await;
    let waiting: Vec<&Value> = answers.iter().filter(|r| status(r) == "waiting_for_approval").collect();
    let full: Vec<&Value> = answers.iter().filter(|r| r["isError"] == true).collect();
    assert_eq!((waiting.len(), full.len()), (20, 10), "{answers:?}");
    assert!(text(full[0]).starts_with("20 of your calls are waiting for an approver already"), "{}", full[0]);
    assert_eq!(inbox_of(&g, &ann).await["waiting"].as_array().unwrap().len(), 20);
    // Half of the calls went through the second replica, which writes its own records.
    flush(&second).await;
    assert_eq!(g.audit("outcome=approval_inbox_full").await.len(), 10);
    // A call that has its request is still answered.
    let first = waiting[0]["structuredContent"]["approval_id"].as_str().unwrap();
    let again = inbox_of(&g, &ann).await["waiting"].as_array().unwrap().iter().find(|w| w["id"] == first).unwrap()["arguments"]["lines"][0]
        ["value"]
        .clone();
    let id: u64 = again.as_str().unwrap().parse().unwrap();
    assert_eq!(asked(&call(&g, &key, delete(id)).await), first);
    // Another caller has its own twenty.
    let (other, key2) = g.consumer("second").await;
    let mut s = g.api("GET", "/servers/ops", Value::Null).await.ok();
    s["access"].as_array_mut().unwrap().push(json!({ "subject": format!("agent:{other}"), "max_risk": "destructive" }));
    g.api("PUT", "/servers/ops", s).await.ok();
    asked(&call(&g, &key2, delete(1001)).await);
    // One decided, one expired: room for two more, and no more than two.
    decide(&g, &ann, first, "refuse", "").await.ok();
    let another = waiting[1]["structuredContent"]["approval_id"].as_str().unwrap();
    let_time_pass(&g, another).await;
    asked(&call(&g, &key, delete(4001)).await);
    asked(&call(&g, &key, delete(4002)).await);
    assert_eq!(call(&g, &key, delete(4003)).await["isError"], true);
    assert_eq!(received(&g), 0, "nothing of all this reached the API");
}

/// Arguments that are too large to put before a person are refused with that reason, and a caller
/// that the gateway cannot tell from others cannot ask an approver.
#[tokio::test]
async fn what_cannot_be_asked_is_refused_and_says_why() {
    let g = start().await;
    let (svc, key) = inbox(&g, 0).await;
    let big = "x".repeat(260 * 1024);
    let r = call(&g, &key, notify(1, "big", &big)).await;
    assert!(
        r["isError"] == true && text(&r).contains("too large to put before a person"),
        "{}",
        text(&r).chars().take(300).collect::<String>()
    );
    assert_eq!(g.audit("outcome=approval_too_large").await.len(), 1);

    // A server that everybody may call: all of them are one caller to the gateway.
    for (mode, outcome) in [("inbox", "confirmation_unavailable"), ("client_or_inbox", "confirmation_unavailable")] {
        let slug = format!("open-{}", mode.replace('_', "-"));
        // Public access is for reading only, so this server asks a person about reading too.
        let open = json!({ "slug": slug, "name": "Open", "members": [{ "service_id": svc }], "confirm_by": mode, "confirm_at": "read",
                           "access": [{ "subject": "public", "max_risk": "read" }] });
        g.api("POST", "/servers", open).await.ok();
        let params = json!({ "name": "shop_getOrder", "arguments": { "id": 1001 } });
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params });
        let r = g.send(&slug, "", &[("mcp-protocol-version", LEGACY)], body.to_string()).await.ok();
        assert_eq!(r["result"]["isError"], true, "{mode}: {r}");
        assert_eq!(g.audit("kind=call").await[0]["outcome"], outcome, "{mode}");
    }
    assert_eq!(received(&g), 0);
    let none: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM approvals").fetch_one(&g.app.db.pool).await.unwrap();
    assert_eq!(none, 0, "no request was stored for any of these");
}

// ---------- Held calls ----------

/// A held call waits on what its replica hears, not on the database. Two hundred of them use no
/// connection, and a caller who only reads is not slowed down by them.
#[tokio::test]
async fn held_calls_use_no_database_connection_and_slow_nobody_down() {
    let g = start().await;
    let (_, key) = inbox(&g, 45).await;
    let mut keys = vec![key];
    let mut s = g.api("GET", "/servers/ops", Value::Null).await.ok();
    for i in 0..9 {
        let (agent, key) = g.consumer(&format!("bot{i}")).await;
        s["access"].as_array_mut().unwrap().push(json!({ "subject": format!("agent:{agent}"), "max_risk": "destructive" }));
        keys.push(key);
    }
    let (reader, reading) = g.consumer("reader").await;
    s["access"].as_array_mut().unwrap().push(json!({ "subject": format!("agent:{reader}"), "max_risk": "read" }));
    g.api("PUT", "/servers/ops", s).await.ok();
    // The time of a call that reads, as the middle one of sixty.
    let read = async || {
        let mut times = vec![];
        for _ in 0..60 {
            let start = Instant::now();
            assert_eq!(g.call(&reading, "shop_getOrder", json!({ "id": 1001 })).await["isError"], false);
            times.push(start.elapsed());
        }
        times.sort();
        times[30]
    };
    let quiet = read().await;

    let calls = keys.iter().enumerate().flat_map(|(agent, key)| (0..20).map(move |i| (key, 10_000 + 100 * agent as u64 + i)));
    let held = futures_util::future::join_all(calls.map(|(key, id)| call(&g, key, delete(id))));
    let meanwhile = async {
        until("two hundred calls to be held open", async || g.app.held_open() == 200).await;
        let pool = &g.app.db.pool;
        until("every database connection to be back in the pool", async || pool.num_idle() as u32 == pool.size()).await;
        let busy = read().await;
        assert_eq!((g.app.held_open(), g.app.metrics.approvals_held.get()), (200, 200));
        busy
    };
    let busy = tokio::select! {
        _ = held => panic!("the calls were to be held for 45 seconds"),
        busy = meanwhile => busy,
    };
    // A held call that kept a connection would leave none for the reader, who would then wait for
    // seconds. The margin is for a machine that runs other tests at the same time.
    assert!(busy < quiet * 3 + Duration::from_millis(250), "a call took {quiet:?} with nothing held and {busy:?} with 200 calls held");
    // The callers hung up. Nothing is held for them any more.
    until("the calls to be let go", async || g.app.held_open() == 0).await;
    assert_eq!(g.app.metrics.approvals_held.get(), 0);
    // A caller's twenty-first call at once is not held: it is answered right away and asks again.
    let (_, key) = (0, &keys[0]);
    let more = futures_util::future::join_all((0..20u64).map(|i| call(&g, key, delete(10_000 + i))));
    let one_more = async {
        until("twenty calls to be held open", async || g.app.held_open() == 20).await;
        let start = Instant::now();
        let r = call(&g, key, delete(10_000)).await;
        assert_eq!(status(&r), "waiting_for_approval");
        assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
    };
    tokio::select! {
        _ = more => panic!("the calls were to be held"),
        () = one_more => {}
    }
}

/// A stop ends a held call within two seconds, also when the call is held by another replica
/// than the one the operator talks to. What it waited for does not run.
#[tokio::test]
async fn a_stop_ends_a_held_call_within_two_seconds() {
    let g = start().await;
    let (_, key) = inbox(&g, 60).await;
    let ann = g.operator("ann", &["approver"]).await;
    let (second, there) = g.second(&[]).await;
    for (id, everything) in [(1001, false), (1002, true)] {
        let held = async {
            let r = modern(&g, &there, &key, delete(id)).await;
            (r, Instant::now())
        };
        let operator = async {
            until("the call to be held open", async || second.held_open() == 1).await;
            let stopped = Instant::now();
            // An approver's role is enough to stop an agent, or everything.
            if everything {
                let all = json!({ "confirm": "stop everything", "reason": "Something is wrong and we do not know what" });
                g.api_as(&ann, "POST", "/stop", all).await.ok();
            } else {
                g.api_as(&ann, "POST", "/agents/bot/pause", json!({ "reason": "It deletes orders" })).await.ok();
            }
            stopped
        };
        let ((r, ended), stopped) = tokio::join!(held, operator);
        assert!(
            ended.duration_since(stopped) < Duration::from_secs(2),
            "the held call ended {:?} after the stop",
            ended.duration_since(stopped)
        );
        let told = if everything { "An operator stopped all agent traffic on this gateway." } else { "An operator paused this agent." };
        assert!(r["isError"] == true && text(&r) == told, "{r}");
        assert_eq!(second.held_open(), 0);
        flush(&second).await;
        let last = g.audit("kind=call").await[0].clone();
        assert_eq!(
            (&last["outcome"], &last["detail"]["stopped"]),
            (&json!("paused"), &json!(if everything { "everything" } else { "caller" })),
            "{last}"
        );
        let request = last["detail"]["approval"]["id"].as_str().unwrap().to_string();
        // The approver sees that the caller is stopped. An approval given now is not used while
        // the stop holds, and nothing runs.
        assert_eq!(shown(&g, &ann, &request).await["stopped"], if everything { "everything" } else { "caller" });
        decide(&g, &ann, &request, "approve", "").await.ok();
        assert_eq!(modern(&g, &there, &key, delete(id)).await["isError"], true);
        assert_eq!(row(&g, &request).await.0, "approved", "the approval is not used up by a stopped caller");
        assert!(has_order(&g, id) && received(&g) == 0);
        let why = json!({ "reason": "Looked into it, all clear" });
        g.api("POST", if everything { "/stop/resume" } else { "/agents/bot/resume" }, why).await.ok();
        second.refresh().await.unwrap();
    }
    // The stop page says how many calls wait for an approver.
    assert_eq!(g.api("GET", "/stop", Value::Null).await.ok()["approvals_waiting"], 0);
}

/// A held call does not outlive its key or its agent. Revoking the key ends the hold, on whatever
/// replica the call is held, and an approval that comes afterwards runs nothing. The request of an
/// agent that was removed cannot be approved at all.
#[tokio::test]
async fn a_held_call_does_not_outlive_its_key_or_its_agent() {
    let g = start().await;
    let (_, key) = inbox(&g, 60).await;
    let ann = g.operator("ann", &["approver"]).await;
    let (second, there) = g.second(&[]).await;
    let (bot, first) = key_of(&g, "test").await;

    // The key is revoked while the call is held by the other replica.
    let held = async {
        let r = modern(&g, &there, &key, delete(1001)).await;
        (r, Instant::now())
    };
    let operator = async {
        until("the call to be held open", async || second.held_open() == 1).await;
        g.api("DELETE", &format!("/credentials/{first}"), Value::Null).await.ok();
        Instant::now()
    };
    let ((r, ended), revoked) = tokio::join!(held, operator);
    assert!(
        ended.duration_since(revoked) < Duration::from_secs(2),
        "the held call ended {:?} after its key was revoked",
        ended.duration_since(revoked)
    );
    assert!(r["isError"] == true && text(&r).contains("was revoked while the call waited"), "{r}");
    assert_eq!(second.held_open(), 0);
    flush(&second).await;
    let last = g.audit("kind=call").await[0].clone();
    assert_eq!(last["outcome"], "key_revoked", "{last}");
    let request = last["detail"]["approval"]["id"].as_str().unwrap().to_string();
    // The agent has no key now. An approval is for its next key, if somebody else issues one.
    decide(&g, &ann, &request, "approve", "").await.ok();
    assert!(has_order(&g, 1001) && received(&g) == 0);

    // Revoked and then approved, one right after the other, while the call is held: it does not
    // run, whichever of the two its replica hears of first.
    for round in 0..8u64 {
        let name = format!("round {round}");
        let key = issue(&g, ADMIN, &bot, &name).await;
        second.refresh().await.unwrap();
        let id = 3000 + round;
        let held = modern(&g, &there, &key, delete(id));
        let operator = async {
            until("the call to be held open", async || second.held_open() == 1).await;
            let waiting = inbox_of(&g, &ann).await;
            let shown_as = id.to_string();
            let request = waiting["waiting"]
                .as_array()
                .unwrap()
                .iter()
                .find(|w| w["arguments"]["lines"][0]["value"] == shown_as.as_str())
                .unwrap()["id"]
                .clone();
            let (_, key_id) = key_of(&g, &name).await;
            g.api("DELETE", &format!("/credentials/{key_id}"), Value::Null).await.ok();
            decide(&g, &ann, request.as_str().unwrap(), "approve", "").await.ok();
        };
        let (r, ()) = tokio::join!(held, operator);
        assert!(r["isError"] == true && text(&r).contains("was revoked while the call waited"), "round {round}: {r}");
    }
    assert_eq!(received(&g), 0, "no call reached the API");

    // The agent is removed while its call is held.
    let (other, key) = g.consumer("leaving").await;
    let mut s = g.api("GET", "/servers/ops", Value::Null).await.ok();
    s["access"].as_array_mut().unwrap().push(json!({ "subject": format!("agent:{other}"), "max_risk": "destructive" }));
    g.api("PUT", "/servers/ops", s).await.ok();
    second.refresh().await.unwrap();
    let held = modern(&g, &there, &key, delete(1002));
    let operator = async {
        until("the call to be held open", async || second.held_open() == 1).await;
        g.api("DELETE", &format!("/agents/{other}"), Value::Null).await.ok();
    };
    let (r, ()) = tokio::join!(held, operator);
    assert!(r["isError"] == true && text(&r).contains("its agent was removed"), "{r}");
    flush(&second).await;
    let request = g.audit("kind=call").await[0]["detail"]["approval"]["id"].as_str().unwrap().to_string();
    let page = shown(&g, &ann, &request).await;
    assert_eq!(page["may_approve"], false, "{page}");
    assert!(page["why_not"].as_str().unwrap().contains("was removed or turned off"), "{page}");
    let r = decide(&g, &ann, &request, "approve", "").await;
    assert!(r.status == 409 && r.body["error"].as_str().unwrap().contains("was removed or turned off"), "{} {}", r.status, r.body);
    assert_eq!(decide(&g, &ann, &request, "refuse", "").await.status, 200, "it can still be refused");
    assert!(has_order(&g, 1002) && received(&g) == 0);
}

/// A decision made through one replica reaches a call that another replica holds open.
#[tokio::test]
async fn a_decision_reaches_a_call_held_by_another_replica() {
    let g = start().await;
    let (_, key) = inbox(&g, 30).await;
    let ann = g.operator("ann", &["approver"]).await;
    let (second, there) = g.second(&[]).await;
    for (id, yes) in [(1001, true), (1002, false)] {
        let held = async {
            let r = legacy(&g, &there, &key, delete(id)).await;
            (r, Instant::now())
        };
        let approver = async {
            until("the call to be held open", async || second.held_open() == 1).await;
            let request = inbox_of(&g, &ann).await["waiting"][0]["id"].as_str().unwrap().to_string();
            decide(&g, &ann, &request, if yes { "approve" } else { "refuse" }, "").await.ok();
            Instant::now()
        };
        let ((r, ended), decided) = tokio::join!(held, approver);
        assert!(
            ended.duration_since(decided) < Duration::from_secs(2),
            "the held call went on {:?} after the decision",
            ended.duration_since(decided)
        );
        assert_eq!((status(&r), r["isError"] == true, has_order(&g, id)), (if yes { "" } else { "refused" }, !yes, !yes), "{r}");
    }
    assert_eq!(received(&g), 1);
}

// ---------- Notices ----------

type Notices = std::sync::Arc<std::sync::Mutex<Vec<(axum::http::HeaderMap, String)>>>;

/// Somebody who is told of waiting calls. It keeps what it is sent, answers the first `failing`
/// notices with an error, and takes `slow` to answer each.
async fn receiver(failing: usize, slow: Duration) -> (String, Notices) {
    let got = Notices::default();
    let kept = got.clone();
    let hook = move |headers: axum::http::HeaderMap, body: String| async move {
        let n = {
            let mut all = kept.lock().unwrap();
            all.push((headers, body));
            all.len()
        };
        tokio::time::sleep(slow).await;
        if n <= failing { axum::http::StatusCode::INTERNAL_SERVER_ERROR } else { axum::http::StatusCode::NO_CONTENT }
    };
    (format!("{}/hook", serve(axum::Router::new().route("/hook", axum::routing::post(hook))).await), got)
}
async fn notices_counted(g: &Gateway, outcome: &str) -> bool {
    let metrics = g.http.get(format!("{}/metrics", g.url)).bearer_auth(ADMIN).send().await.unwrap().text().await.unwrap();
    metrics.contains(&format!("kronborg_approval_notices_total{{outcome=\"{outcome}\"}} 1"))
}

/// The notice says that a call waits and where to decide it. The receiver can check that it is
/// from this gateway and fresh. It has no value of any argument.
#[tokio::test]
async fn the_webhook_says_that_a_call_waits_and_none_of_its_values() {
    let (hook, got) = receiver(0, Duration::ZERO).await;
    let secret = "a-secret-of-some-length";
    let g = start_with(&["--approval-webhook-url", &hook, "--approval-webhook-secret", secret]).await;
    let (_, key) = inbox(&g, 0).await;
    let request = asked(&call(&g, &key, notify(1, "zebra-crossing-7731", "hello over there")).await);
    until("the notice to arrive", async || got.lock().unwrap().len() == 1).await;
    let (headers, body) = got.lock().unwrap()[0].clone();

    // Signed over the time and the body, with the secret that only the two of them have.
    let time = headers["x-kronborg-timestamp"].to_str().unwrap();
    assert!((chrono::Utc::now().timestamp() - time.parse::<i64>().unwrap()).abs() <= 5, "{time}");
    let signing = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, secret.as_bytes());
    let tag = aws_lc_rs::hmac::sign(&signing, format!("{time}.{body}").as_bytes());
    let hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(headers["x-kronborg-signature"], format!("sha256={hex}"));
    assert_eq!(headers["content-type"], "application/json");

    let v: Value = serde_json::from_str(&body).unwrap();
    let mut names: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "agent",
            "effect",
            "effect_text",
            "event",
            "expires_at",
            "id",
            "requested_at",
            "risk",
            "server",
            "service",
            "title",
            "tool",
            "url"
        ]
    );
    assert_eq!(
        (&v["event"], &v["id"], &v["url"]),
        (&json!("approval.requested"), &json!(request), &json!(format!("{}/#/approvals/{request}", g.url)))
    );
    assert_eq!(
        (&v["agent"], &v["server"], &v["service"], &v["tool"]),
        (&json!("consumer:bot"), &json!("ops"), &json!("Shop"), &json!("shop_notifyCustomer"))
    );
    assert_eq!((&v["risk"], &v["effect"]), (&json!("destructive"), &json!("irreversible")));
    assert_eq!(v["effect_text"], "Cannot be undone. It acts outside the API (message), and nothing takes that back.");
    assert!(!body.contains("zebra") && !body.contains("hello over there") && !body.contains("subject"), "{body}");

    // One notice for a request, however often the agent asks, and one for the next request.
    asked(&call(&g, &key, notify(1, "zebra-crossing-7731", "hello over there")).await);
    asked(&call(&g, &key, delete(1001)).await);
    until("the second notice to arrive", async || got.lock().unwrap().len() == 2).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let all = got.lock().unwrap().clone();
    assert_eq!(all.len(), 2);
    assert!(all[1].1.contains("shop_deleteOrder"), "{}", all[1].1);
    // A decision sends nothing: the notice is about a call that waits.
    decide(&g, ADMIN, &request, "refuse", "").await.ok();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(got.lock().unwrap().len(), 2);
}

/// The form for Slack is one line of text that Slack cannot read as anything else.
#[tokio::test]
async fn the_notice_for_slack_is_a_line_of_text_without_values() {
    let (hook, got) = receiver(0, Duration::ZERO).await;
    let g = start_with(&["--approval-webhook-url", &hook, "--approval-webhook-format", "slack"]).await;
    let key = inbox_for(&g, "Delete <!channel> & <https://elsewhere.example|an order>").await;
    let request = asked(&call(&g, &key, delete(1001)).await);
    until("the notice to arrive", async || got.lock().unwrap().len() == 1).await;
    let (headers, body) = got.lock().unwrap()[0].clone();
    assert!(headers.get("x-kronborg-signature").is_none(), "no secret was set, so nothing is signed");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v.as_object().unwrap().len(), 1, "{v}");
    let link = format!("<{}/#/approvals/{request}|Open the request>", g.url);
    let text = "Approval needed: *Delete &lt;!channel&gt; &amp; &lt;https://elsewhere.example|an order&gt;* (`shop_deleteOrder`) on ops, \
                asked by consumer:bot. Risk: destructive. Cannot be undone. ";
    assert_eq!(v["text"], format!("{text}{link}"));
}

/// A receiver that fails is tried again a few times. One that is down, slow or not allowed changes
/// nothing for the call: it waits for its approver as it would without any notice.
#[tokio::test]
async fn a_receiver_that_fails_changes_nothing_for_the_call() {
    // Fails twice, then takes it.
    let (hook, got) = receiver(2, Duration::ZERO).await;
    let g = start_with(&["--approval-webhook-url", &hook, "--approval-webhook-secret", "a-secret-of-some-length"]).await;
    let (_, key) = inbox(&g, 0).await;
    let start = Instant::now();
    let request = asked(&call(&g, &key, delete(1001)).await);
    assert!(start.elapsed() < Duration::from_secs(1), "the call does not wait for the receiver: {:?}", start.elapsed());
    until("the third try", async || got.lock().unwrap().len() == 3).await;
    until("the notice to count as sent", async || notices_counted(&g, "sent").await).await;
    let all = got.lock().unwrap().clone();
    assert!(all.iter().all(|(_, body)| body == &all[0].1), "the same notice each time");
    decide(&g, ADMIN, &request, "refuse", "").await.ok();

    // Takes ten seconds to answer, which is longer than the gateway gives it.
    let (hook, _) = receiver(0, Duration::from_secs(10)).await;
    let g = start_with(&["--approval-webhook-url", &hook, "--approval-webhook-format", "slack"]).await;
    let (_, key) = inbox(&g, 0).await;
    let ann = g.operator("ann", &["approver"]).await;
    let start = Instant::now();
    let request = asked(&call(&g, &key, delete(1001)).await);
    decide(&g, &ann, &request, "approve", "").await.ok();
    assert_eq!(call(&g, &key, delete(1001)).await["isError"], false);
    assert!(start.elapsed() < Duration::from_secs(2) && !has_order(&g, 1001), "{:?}", start.elapsed());

    // Nobody listens there.
    let gone = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let g = start_with(&["--approval-webhook-url", &format!("http://{gone}/hook"), "--approval-webhook-format", "slack"]).await;
    let (_, key) = inbox(&g, 0).await;
    let ann = g.operator("ann", &["approver"]).await;
    let request = asked(&call(&g, &key, delete(1001)).await);
    decide(&g, &ann, &request, "approve", "").await.ok();
    assert_eq!(call(&g, &key, delete(1001)).await["isError"], false);

    // An address that the gateway may not call, here the one of a cloud's metadata service.
    let g = start_with(&["--approval-webhook-url", "http://169.254.169.254/latest/hook", "--approval-webhook-format", "slack"]).await;
    let (_, key) = inbox(&g, 0).await;
    asked(&call(&g, &key, delete(1001)).await);
    assert!(notices_counted(&g, "refused").await, "refused at once, and not tried");
}

// ---------- Who is asked ----------

fn can_ask_its_user(mut params: Value) -> Value {
    params["_meta"] = json!({ "io.modelcontextprotocol/clientCapabilities": { "elicitation": {} } });
    params
}
async fn requests(g: &Gateway) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM approvals").fetch_one(&g.app.db.pool).await.unwrap()
}

/// Each server says who is asked: the person at the client, an approver, or the client where it
/// can ask and an approver where it cannot. A new server does the last, and one that 0.1 stored
/// keeps asking the client.
#[tokio::test]
async fn the_server_says_who_is_asked() {
    let g = start().await;
    let (svc, rev) = g.register().await;
    g.approve(&rev).await.ok();
    let (agent, key) = g.consumer("bot").await;
    let new = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }],
                      "access": [{ "subject": format!("agent:{agent}"), "max_risk": "destructive" }] });
    let made = g.api("POST", "/servers", new).await.ok();
    assert_eq!((&made["confirm_by"], &made["approval_wait_seconds"]), (&json!("client_or_inbox"), &json!(20)), "{made}");
    let set = async |change: Value| {
        let mut s = g.api("GET", "/servers/ops", Value::Null).await.ok();
        for (k, v) in change.as_object().unwrap() {
            s[k] = v.clone();
        }
        g.api("PUT", "/servers/ops", s).await
    };
    set(json!({ "approval_wait_seconds": 0 })).await.ok();

    // The client or the inbox: a client that can ask its user does, and nothing goes to the inbox.
    let r = call(&g, &key, can_ask_its_user(delete(1001))).await;
    assert_eq!(r["inputRequests"]["confirm"]["method"], "elicitation/create", "{r}");
    assert_eq!(requests(&g).await, 0);
    // A client that cannot, of either protocol version, is held for an approver.
    let asked_new = asked(&call(&g, &key, delete(1001)).await);
    assert_eq!(asked(&legacy(&g, &g.url, &key, delete(1001)).await), asked_new, "one call, one request, whichever way it came");

    // A change of something else keeps both settings.
    let mut s = g.api("GET", "/servers/ops", Value::Null).await.ok();
    for setting in ["confirm_by", "approval_wait_seconds"] {
        s.as_object_mut().unwrap().remove(setting);
    }
    s["name"] = json!("Operations");
    let kept = g.api("PUT", "/servers/ops", s).await.ok();
    assert_eq!(
        (&kept["name"], &kept["confirm_by"], &kept["approval_wait_seconds"]),
        (&json!("Operations"), &json!("client_or_inbox"), &json!(0)),
        "{kept}"
    );

    // The inbox only: also a client that could ask its user is not the one who decides.
    set(json!({ "confirm_by": "inbox" })).await.ok();
    assert_eq!(asked(&call(&g, &key, can_ask_its_user(delete(1001))).await), asked_new);

    // The client only, as in 0.1: a client that cannot ask is told so, and nothing is stored.
    set(json!({ "confirm_by": "client" })).await.ok();
    let before = requests(&g).await;
    assert_eq!(g.rpc(&key, "tools/call", delete(1002)).await.body["error"]["code"], -32021);
    let r = legacy(&g, &g.url, &key, delete(1002)).await;
    assert!(r["isError"] == true && text(&r).contains("cannot ask"), "{r}");
    assert_eq!(call(&g, &key, can_ask_its_user(delete(1002))).await["inputRequests"]["confirm"]["method"], "elicitation/create");
    assert_eq!(requests(&g).await, before);

    // A server as 0.1 stored it has neither setting, and asks the client.
    let stored: String = sqlx::query_scalar("SELECT doc FROM servers WHERE slug = 'ops'").fetch_one(&g.app.db.pool).await.unwrap();
    let mut doc: Value = serde_json::from_str(&stored).unwrap();
    for setting in ["confirm_by", "approval_wait_seconds"] {
        assert!(doc.as_object_mut().unwrap().remove(setting).is_some());
    }
    sqlx::query("UPDATE servers SET doc = $1 WHERE slug = 'ops'").bind(doc.to_string()).execute(&g.app.db.pool).await.unwrap();
    g.app.commit().await.unwrap();
    let old = g.api("GET", "/servers/ops", Value::Null).await.ok();
    assert_eq!((&old["confirm_by"], &old["approval_wait_seconds"]), (&json!("client"), &json!(20)), "{old}");
    assert_eq!(g.rpc(&key, "tools/call", delete(1002)).await.body["error"]["code"], -32021);
    // Saving it from the console as it is keeps it that way.
    let saved = g.api("PUT", "/servers/ops", old).await.ok();
    assert_eq!(saved["confirm_by"], "client");

    // What cannot be set.
    let r = set(json!({ "approval_wait_seconds": 61 })).await;
    assert!(r.status == 400 && r.body["error"].as_str().unwrap().contains("up to 60 seconds"), "{} {}", r.status, r.body);
    set(json!({ "approval_wait_seconds": 60 })).await.ok();
    assert!((400..500).contains(&set(json!({ "confirm_by": "nobody" })).await.status));
    assert!((400..500).contains(&set(json!({ "approval_wait_seconds": -1 })).await.status));

    // A caller whom an administrator exempted from confirmation is not asked, and not held.
    let mut s = g.api("GET", "/servers/ops", Value::Null).await.ok();
    (s["confirm_by"], s["access"][0]["skip_confirmation"]) = (json!("inbox"), json!(true));
    g.api("PUT", "/servers/ops", s).await.ok();
    let before = requests(&g).await;
    assert_eq!(call(&g, &key, delete(1003)).await["isError"], false);
    assert!(!has_order(&g, 1003) && requests(&g).await == before);
}

/// The two tools of search mode are a way to the same tools, and to the same inbox.
#[tokio::test]
async fn a_call_through_the_search_tools_waits_for_the_same_approval() {
    let g = start().await;
    let (_, key) = g.ready(json!({ "mode": "search", "confirm_by": "inbox", "approval_wait_seconds": 0 })).await;
    let ann = g.operator("ann", &["approver"]).await;
    let through = json!({ "name": "call_tool", "arguments": { "name": "shop_deleteOrder", "arguments": { "id": 1001 } } });
    let request = asked(&call(&g, &key, through.clone()).await);
    let page = shown(&g, &ann, &request).await;
    assert_eq!(
        (&page["tool"], &page["arguments"]["lines"][0]["name"], &page["arguments"]["lines"][0]["value"]),
        (&json!("shop_deleteOrder"), &json!("id"), &json!("1001")),
        "{page}"
    );
    decide(&g, &ann, &request, "approve", "").await.ok();
    let other = json!({ "name": "call_tool", "arguments": { "name": "shop_deleteOrder", "arguments": { "id": 1002 } } });
    assert_ne!(asked(&call(&g, &key, other).await), request);
    assert!(has_order(&g, 1001) && has_order(&g, 1002));
    assert_eq!(call(&g, &key, through).await["isError"], false);
    assert!(!has_order(&g, 1001) && has_order(&g, 1002));
}

/// The same call sent ten times at once through two replicas asks once.
#[tokio::test]
async fn the_same_call_at_once_on_two_replicas_makes_one_request() {
    let g = start().await;
    let (_, key) = inbox(&g, 0).await;
    let (second, there) = g.second(&[]).await;
    let answers = futures_util::future::join_all((0..10).map(|i| {
        let (g, key, base) = (&g, &key, if i % 2 == 0 { &g.url } else { &there });
        async move { if i % 3 == 0 { legacy(g, base, key, delete(1001)).await } else { modern(g, base, key, delete(1001)).await } }
    }))
    .await;
    let ids: std::collections::HashSet<String> = answers.iter().map(asked).collect();
    assert_eq!((ids.len(), requests(&g).await), (1, 1), "{ids:?}");
    // Either replica may have made the request, and each writes its own records.
    flush(&second).await;
    let first: Vec<Value> = g.audit("outcome=approval_requested").await;
    assert_eq!(first.len(), 1, "one of the ten made the request, and the others found it");
}

/// A stop that an operator set before the approval holds, also when both reach the replica that
/// holds the call in the same moment: the call is told that it is paused, the approval is not
/// used, and nothing runs. Several rounds, because which of the two a held call hears first is
/// chance.
#[tokio::test]
async fn a_stop_set_before_the_approval_holds_when_both_arrive_together() {
    let g = start().await;
    let (_, key) = inbox(&g, 60).await;
    let ann = g.operator("ann", &["approver"]).await;
    let (second, there) = g.second(&[]).await;
    for id in 2001..2009 {
        let held = modern(&g, &there, &key, delete(id));
        let operator = async {
            until("the call to be held open", async || second.held_open() == 1).await;
            let request = inbox_of(&g, &ann).await["waiting"][0]["id"].as_str().unwrap().to_string();
            g.api_as(&ann, "POST", "/agents/bot/pause", json!({ "reason": "It deletes orders" })).await.ok();
            assert_eq!(decide(&g, &ann, &request, "approve", "").await.status, 200);
            request
        };
        let (r, request) = tokio::join!(held, operator);
        assert!(r["isError"] == true && text(&r) == "An operator paused this agent.", "round {id}: {r}");
        assert_eq!(row(&g, &request).await.0, "approved", "round {id}: the approval is not used up");
        assert_eq!(received(&g), 0, "round {id}: nothing reached the API, and this did: {:?}", reached(&g));
        g.api("POST", "/agents/bot/resume", json!({ "reason": "The next round" })).await.ok();
        second.refresh().await.unwrap();
    }
}

// ---------- The run page reads these records ----------

/// A call of the run `run`, by a client that cannot ask its user.
async fn in_run(g: &Gateway, key: &str, run: &str, params: Value) -> Value {
    let tool = params["name"].as_str().unwrap().to_string();
    let mut params = params;
    params["_meta"] = json!({ "io.modelcontextprotocol/clientCapabilities": {}, "io.modelcontextprotocol/protocolVersion": MODERN,
                              "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "1" } });
    let headers = [("mcp-protocol-version", MODERN), ("mcp-method", "tools/call"), ("mcp-name", tool.as_str()), ("x-kronborg-run", run)];
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params });
    g.send_to(&g.url, "ops", key, &headers, body.to_string()).await.ok()["result"].clone()
}

/// Whether `value` stands anywhere in `v` by itself: as a number, or in a text with no letter or
/// digit next to it.
fn holds_value(v: &Value, value: &str) -> bool {
    match v {
        Value::Number(n) => n.to_string() == value,
        Value::String(s) => s.match_indices(value).any(|(at, _)| {
            let alone = |c: Option<char>| c.is_none_or(|c| !c.is_alphanumeric());
            alone(s[..at].chars().next_back()) && alone(s[at + value.len()..].chars().next())
        }),
        Value::Array(a) => a.iter().any(|x| holds_value(x, value)),
        Value::Object(o) => o.values().any(|x| holds_value(x, value)),
        _ => false,
    }
}

/// One run with three requests: one approved and run, one refused, one that nobody decided. The
/// run's page shows each step with the approver's name, in the order it happened, and counts
/// nothing as waiting at the end.
#[tokio::test]
async fn a_run_shows_what_was_asked_who_decided_and_what_then_ran() {
    let g = start().await;
    let (_, key) = inbox(&g, 0).await;
    let ann = g.operator("ann", &["approver"]).await;
    let run = "refunds-7";

    let first = asked(&in_run(&g, &key, run, delete(1001)).await);
    assert_eq!(asked(&in_run(&g, &key, run, delete(1001)).await), first);
    assert_eq!(decide(&g, &ann, &first, "approve", "").await.status, 200);
    assert_eq!(in_run(&g, &key, run, delete(1001)).await["isError"], false);

    let second = asked(&in_run(&g, &key, run, delete(1002)).await);
    assert_eq!(decide(&g, &ann, &second, "refuse", "Ask Rae first").await.status, 200);
    assert_eq!(in_run(&g, &key, run, delete(1002)).await["isError"], true);

    let third = asked(&in_run(&g, &key, run, delete(1003)).await);
    let_time_pass(&g, &third).await;
    kronborg::approvals::sweep(&g.app, false).await;

    flush(&g.app).await;
    let page = g.api_as(&ann, "GET", &format!("/runs/one?caller=consumer:bot&run={run}"), Value::Null).await.ok();
    let steps: Vec<String> = page["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            let what = if s["type"] == "approval" { &s["decision"] } else { &s["outcome"] };
            let by = s["by"].as_str().or(s["approval"]["by"].as_str()).map(|b| format!(" by {b}")).unwrap_or_default();
            format!("{} {}{by} {}", s["type"].as_str().unwrap(), what.as_str().unwrap(), s["approval"]["id"].as_str().unwrap())
        })
        .collect();
    let expected = [
        format!("tool approval_requested {first}"),
        format!("tool waiting_for_approval {first}"),
        format!("approval approved by operator:ann {first}"),
        format!("tool ok by operator:ann {first}"),
        format!("tool approval_requested {second}"),
        format!("approval refused by operator:ann {second}"),
        format!("tool approval_refused {second}"),
        format!("tool approval_requested {third}"),
        format!("approval expired {third}"),
    ];
    assert_eq!(steps, expected, "{page}");
    assert_eq!(page["steps"][5]["note"], "Ask Rae first", "{page}");
    // No value of any call is on the page. An id made by chance can hold the same digits, so this
    // looks for the value standing by itself: as a number, or as a word in a text.
    assert!(!holds_value(&page, "1001") && !holds_value(&page, "1002") && !holds_value(&page, "1003"), "{page}");
    assert_eq!(page["totals"]["waiting_for_approval"], 0, "nothing waits any more: {}", page["totals"]);
    let listed = g.api_as(&ann, "GET", "/runs", Value::Null).await.ok();
    assert_eq!(listed["runs"][0]["totals"]["waiting_for_approval"], 0, "{listed}");
}
