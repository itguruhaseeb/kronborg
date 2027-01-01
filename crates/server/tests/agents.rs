//! Agents and the stop button: pausing one agent, and stopping all agent traffic.
//!
//! Pausing a person who signs in is in `oauth.rs`, beside the issuer it needs.
mod common;
use common::*;
use futures_util::StreamExt;
use kronborg::demo;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const PAUSED: &str = "An operator paused this agent.";
const STOPPED: &str = "An operator stopped all agent traffic on this gateway.";
const PAUSED_CODE: i64 = -32030;
const NOT_CURRENT_CODE: i64 = -32031;
/// The time within which a stop has to hold on every replica.
const IN_TIME: Duration = Duration::from_secs(2);

async fn pause(g: &Gateway, agent: &str, reason: &str) -> Value {
    g.api("POST", &format!("/agents/{agent}/pause"), json!({ "reason": reason })).await.ok()
}
async fn resume(g: &Gateway, agent: &str) -> Value {
    g.api("POST", &format!("/agents/{agent}/resume"), json!({ "reason": "Looked into it, all clear" })).await.ok()
}
async fn stop_everything(g: &Gateway) -> Value {
    g.api("POST", "/stop", json!({ "confirm": "stop everything", "reason": "Something is wrong and we do not know what" })).await.ok()
}
/// How often the API behind the gateway was reached.
fn reached(g: &Gateway) -> u64 {
    g.demo.with(|d| d.received)
}
/// Whether the answer to a call is the refusal that a stop gives.
fn refused(result: &Value, words: &str) -> bool {
    result["isError"] == true && text(result) == words
}
/// The answer to a request that is no call, when a stop is in force: an error, and never a result.
fn assert_stopped(r: &Reply, words: &str) {
    assert_eq!(
        (r.status, r.body["error"]["code"].as_i64(), r.body["error"]["message"].as_str()),
        (403, Some(PAUSED_CODE), Some(words)),
        "{}",
        r.body
    );
    assert!(r.body.get("result").is_none(), "{}", r.body);
}
/// What a client on the current protocol says about itself with every request.
fn meta() -> Value {
    json!({ "io.modelcontextprotocol/protocolVersion": MODERN, "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "1" } })
}
/// Lets one more agent use the server "ops".
async fn admit(g: &Gateway, agent: &str) {
    let mut server = g.api("GET", "/servers/ops", Value::Null).await.ok();
    server["access"].as_array_mut().unwrap().push(json!({ "subject": format!("agent:{agent}"), "max_risk": "destructive" }));
    g.api("PUT", "/servers/ops", server).await.ok();
}
async fn get_order(g: &Gateway, base: &str, key: &str) -> Value {
    g.rpc_to(base, key, "tools/call", json!({ "name": "shop_getOrder", "arguments": { "id": 1001 } })).await.ok()["result"].clone()
}

#[tokio::test]
async fn a_paused_agent_is_refused_everything_and_told_so() {
    let g = start().await;
    let (_, key) = g.ready(json!({ "mode": "search" })).await;
    let second = g.api("POST", "/agents/bot/keys", json!({ "name": "second" })).await.ok()["token"].as_str().unwrap().to_string();
    assert_eq!(g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await["isError"], false);
    let before = reached(&g);

    let reason = "Refunds that nobody asked for";
    let p = pause(&g, "bot", reason).await;
    assert_eq!(
        (p["already"].clone(), p["pause"]["by"].clone(), p["pause"]["reason"].clone()),
        (json!(false), json!("operator:bootstrap"), json!(reason))
    );

    let mut said = String::new();
    for k in [&key, &second] {
        let r = g.call(k, "shop_getOrder", json!({ "id": 1001 })).await;
        assert!(refused(&r, PAUSED), "{r}");
        // Not an empty list: that would look like a change of access, and an agent would work on.
        let list = g.rpc(k, "tools/list", json!({})).await;
        assert_stopped(&list, PAUSED);
        let found = g.call(k, "search_tools", json!({ "query": "order" })).await;
        assert!(refused(&found, PAUSED), "{found}");
        said += &format!("{r}{}{found}", list.body);
    }
    for method in ["server/discover", "ping", "no/such/method"] {
        assert_stopped(&g.rpc(&key, method, json!({})).await, PAUSED);
    }
    // A tool that does not exist is answered the same way, so a paused agent learns nothing by asking.
    assert!(refused(&g.call(&key, "shop_noSuchTool", json!({})).await, PAUSED));
    // A client that speaks the protocol before 2026-07-28 reads errors in the body of a 200.
    let old = g.send("ops", &key, &[], json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }).to_string()).await;
    assert_eq!((old.status, old.body["error"]["message"].as_str()), (200, Some(PAUSED)), "{}", old.body);
    assert_eq!(reached(&g), before, "nothing reached the API");
    assert!(!said.contains("Refunds"), "the reason is for operators, and the agent was told it: {said}");

    // What the record holds.
    let log = g.audit("").await;
    let calls: Vec<&Value> = log.iter().filter(|r| r["kind"] == "call").collect();
    assert!(calls.iter().filter(|r| r["outcome"] == "paused").count() >= 5, "{calls:?}");
    assert!(calls.iter().all(|r| !r.to_string().contains("Refunds")), "a call's record carries the reason");
    let paused = log.iter().find(|r| r["action"] == "agent.pause").expect("a record of the pause");
    assert_eq!(
        (paused["actor"].as_str(), paused["target"].as_str(), paused["detail"]["reason"].as_str()),
        (Some("operator:bootstrap"), Some("bot"), Some(reason))
    );
    assert!(paused["at"].as_str().is_some_and(|t| !t.is_empty()));

    // What the API says about the agent.
    let a = g.api("GET", "/agents/bot", Value::Null).await.ok();
    assert_eq!(
        (a["status"].as_str(), a["paused_by"].as_str(), a["pause_reason"].as_str()),
        (Some("paused"), Some("operator:bootstrap"), Some(reason))
    );
    assert!(a["paused_at"].is_string() && a["last_seen"].is_string(), "{a}");
    assert_eq!(g.api("GET", "/consumers", Value::Null).await.ok()[0]["status"], "paused");
    let all = g.api("GET", "/pauses", Value::Null).await.ok();
    assert_eq!((all[0]["kind"].as_str(), all[0]["agent"]["slug"].as_str(), all.as_array().unwrap().len()), (Some("agent"), Some("bot"), 1));

    // Pausing again changes nothing, and leaves the first record as the only one.
    let again = pause(&g, "bot", "another reason").await;
    assert_eq!((again["already"].clone(), again["pause"]["reason"].clone()), (json!(true), json!(reason)));
    assert_eq!(g.audit("").await.iter().filter(|r| r["action"] == "agent.pause").count(), 1);

    let r = resume(&g, "bot").await;
    assert_eq!((r["already"].clone(), r["was"]["reason"].clone()), (json!(false), json!(reason)));
    assert_eq!(g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await["isError"], false);
    assert_eq!(g.tools(&second).await.len(), 2, "search mode lists its two tools again");
    let log = g.audit("").await;
    let resumed = log.iter().find(|r| r["action"] == "agent.resume").expect("a record of the resume");
    assert_eq!(
        (resumed["detail"]["paused_by"].as_str(), resumed["detail"]["pause_reason"].as_str()),
        (Some("operator:bootstrap"), Some(reason))
    );
    assert!(resumed["detail"]["reason"].as_str().is_some_and(|t| !t.is_empty()));
    assert_eq!(g.api("GET", "/agents/bot", Value::Null).await.ok()["status"], "active");
    assert_eq!(resume(&g, "bot").await["already"], true);
}

#[tokio::test]
async fn pausing_and_resuming_need_the_right_roles() {
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    let why = json!({ "reason": "Checking who may" });
    let stop = json!({ "confirm": "stop everything", "reason": "Checking who may" });
    let person = json!({ "subject": "user:alice", "reason": "Checking who may" });

    // Nobody but an approver or an administrator stops anything.
    for role in ["publisher", "reviewer", "auditor"] {
        let t = g.operator(&format!("only-{role}"), &[role]).await;
        for (path, body) in [("/agents/bot/pause", &why), ("/consumers/bot/pause", &why), ("/stop", &stop), ("/pauses", &person)] {
            let r = g.api_as(&t, "POST", path, body.clone()).await;
            assert_eq!(r.status, 403, "{role} at {path}: {}", r.body);
        }
    }
    assert_eq!(g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await["isError"], false, "nothing was stopped");
    assert_eq!(g.api("GET", "/pauses", Value::Null).await.ok(), json!([]));

    // The API names an operator's roles in one list, the new one among them, wherever it shows them.
    let made = g.api("POST", "/operators", json!({ "name": "both", "roles": ["reviewer", "approver"] })).await.ok();
    let roles = json!(["reviewer", "approver"]);
    assert_eq!(made["operator"]["holder"], json!({ "kind": "operator", "roles": roles }), "{made}");
    let listed = g.api("GET", "/operators", Value::Null).await.ok();
    assert_eq!(listed.as_array().unwrap().iter().find(|o| o["name"] == "both").unwrap()["roles"], roles);
    assert_eq!(g.api_as(made["token"].as_str().unwrap(), "GET", "/me", Value::Null).await.ok()["roles"], roles);
    let created = g.audit("").await.into_iter().find(|r| r["action"] == "operator.create" && r["target"] == "both").unwrap();
    assert_eq!(created["detail"]["holder"]["roles"], roles, "{created}");
    assert_eq!(
        g.api("POST", "/operators", json!({ "name": "nobody", "roles": ["owner"] })).await.status,
        422,
        "a role that does not exist"
    );

    // An approver stops, and does not start again.
    let approver = g.operator("on-call", &["approver"]).await;
    g.api_as(&approver, "POST", "/agents/bot/pause", why.clone()).await.ok();
    g.api_as(&approver, "POST", "/stop", stop.clone()).await.ok();
    for path in ["/agents/bot/resume", "/consumers/bot/resume", "/stop/resume"] {
        let r = g.api_as(&approver, "POST", path, why.clone()).await;
        assert_eq!(r.status, 403, "an approver at {path}: {}", r.body);
    }
    assert_eq!(g.api_as(&approver, "POST", "/pauses/resume", person.clone()).await.status, 403);
    assert!(refused(&g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await, STOPPED));
    // An approver reads what an operator without a role reads, and changes nothing else.
    assert_eq!(g.api_as(&approver, "GET", "/agents", Value::Null).await.status, 200);
    assert_eq!(g.api_as(&approver, "POST", "/agents", json!({ "slug": "x", "name": "x" })).await.status, 403);
    assert_eq!(g.api_as(&approver, "GET", "/audit", Value::Null).await.status, 403);

    // Each of them is an administrator's to lift, and each needs a reason.
    assert_eq!(g.api("POST", "/stop/resume", json!({})).await.status, 400);
    assert_eq!(g.api("POST", "/agents/bot/resume", json!({ "reason": "  " })).await.status, 400);
    g.api("POST", "/stop/resume", why.clone()).await.ok();
    assert!(refused(&g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await, PAUSED), "the agent's own stop still holds");
    resume(&g, "bot").await;
    assert_eq!(g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await["isError"], false);

    // A stop says why, and the stop on everything is not set off by one request sent in passing.
    assert_eq!(g.api("POST", "/agents/bot/pause", json!({})).await.status, 400);
    assert_eq!(g.api("POST", "/agents/bot/pause", json!({ "reason": "x".repeat(501) })).await.status, 400);
    assert_eq!(g.api("POST", "/agents/nobody/pause", why.clone()).await.status, 404);
    for body in
        [json!({ "reason": "no words" }), json!({ "confirm": "yes", "reason": "wrong words" }), json!({ "confirm": "stop everything" })]
    {
        assert_eq!(g.api("POST", "/stop", body).await.status, 400);
    }
    assert_eq!(g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await["isError"], false);
    let actions: Vec<String> = g.audit("").await.iter().filter_map(|r| r["action"].as_str().map(String::from)).collect();
    for a in ["agent.pause", "agent.resume", "gateway.stop", "gateway.resume"] {
        assert_eq!(actions.iter().filter(|x| *x == a).count(), 1, "{a} in {actions:?}");
    }
}

#[tokio::test]
async fn stopping_everything_refuses_every_caller_and_no_operator() {
    let g = start().await;
    let (svc, key) = g.ready(json!({})).await;
    let (_, other) = g.consumer("other").await;
    // A second server that anyone may read, without a key.
    let open = json!({ "slug": "open", "name": "Open", "members": [{ "service_id": svc }], "access": [{ "subject": "public", "max_risk": "read" }] });
    g.api("POST", "/servers", open).await.ok();
    let listing = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": { "_meta": meta() } }).to_string();
    let anyone = async || g.send("open", "", &[("mcp-protocol-version", MODERN), ("mcp-method", "tools/list")], listing.clone()).await;
    assert_eq!(anyone().await.status, 200);
    let before = reached(&g);

    let s = stop_everything(&g).await;
    assert_eq!((s["already"].clone(), s["pause"]["subject"].clone()), (json!(false), json!("everything")));
    assert!(refused(&g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await, STOPPED));
    assert_stopped(&g.rpc(&key, "tools/list", json!({})).await, STOPPED);
    assert_stopped(&anyone().await, STOPPED);
    // An agent without access to a server still learns nothing about it, stopped or not.
    assert_eq!(g.rpc(&other, "tools/list", json!({})).await.status, 404);
    assert_eq!(reached(&g), before);

    // Operators go on working: they are the ones who have to find out what happened.
    assert_eq!(g.api("GET", "/services", Value::Null).await.status, 200);
    let state = g.api("GET", "/stop", Value::Null).await.ok();
    assert_eq!((state["stop"]["by"].as_str(), state["current"].as_bool()), (Some("operator:bootstrap"), Some(true)), "{state}");
    assert_eq!(g.api("GET", "/overview", Value::Null).await.ok()["stop"]["subject"], "everything");
    assert_eq!(g.api("GET", "/agents/bot", Value::Null).await.ok()["status"], "active", "the agent itself was not paused");
    let metrics = g.http.get(format!("{}/metrics", g.url)).bearer_auth(ADMIN).send().await.unwrap().text().await.unwrap();
    assert!(metrics.contains("kronborg_pauses 1"), "{metrics}");
    let stopped = g.audit("").await.into_iter().find(|r| r["action"] == "gateway.stop").expect("a record of the stop");
    assert_eq!((stopped["actor"].as_str(), stopped["detail"]["at_upstream"].as_i64()), (Some("operator:bootstrap"), Some(0)));

    g.api("POST", "/stop/resume", json!({ "reason": "Found it" })).await.ok();
    assert_eq!(g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await["isError"], false);
    assert_eq!(anyone().await.status, 200);
    assert_eq!(g.api("GET", "/stop", Value::Null).await.ok()["stop"], Value::Null);
}

/// A server that asks a person before a destructive call.
fn asks() -> Value {
    json!({ "confirm_at": "destructive" })
}
fn elicits() -> Value {
    json!({ "io.modelcontextprotocol/clientCapabilities": { "elicitation": {} } })
}

#[tokio::test]
async fn a_confirmation_given_before_a_pause_is_of_no_use_while_it_holds() {
    let g = start().await;
    let (_, key) = g.ready(asks()).await;
    let asked =
        g.rpc(&key, "tools/call", json!({ "name": "shop_deleteOrder", "arguments": { "id": 1002 }, "_meta": elicits() })).await.ok();
    let state = asked["result"]["requestState"].as_str().expect("the gateway asks a person first").to_string();
    let answer = json!({ "name": "shop_deleteOrder", "arguments": { "id": 1002 }, "_meta": elicits(), "requestState": state,
                         "inputResponses": { "confirm": { "action": "accept", "content": { "confirm": true } } } });

    pause(&g, "bot", "Deletes orders").await;
    let before = reached(&g);
    let r = g.rpc(&key, "tools/call", answer.clone()).await.ok();
    assert!(refused(&r["result"], PAUSED), "{r}");
    assert_eq!(reached(&g), before);
    assert!(g.demo.with(|d| d.orders.contains_key(&1002)), "the order is still there");

    // The person's yes was not used up by the refusal. Once the agent may work again, it counts.
    resume(&g, "bot").await;
    let r = g.rpc(&key, "tools/call", answer).await.ok();
    assert_eq!(r["result"]["isError"], false, "{r}");
    assert!(!g.demo.with(|d| d.orders.contains_key(&1002)));
}

/// A service with one tool that takes as long as it is told to.
async fn slow_service(g: &Gateway) -> String {
    let spec = json!({ "openapi": "3.1.0", "info": { "title": "Slow", "version": "1" }, "paths": { "/slow": { "get": {
        "operationId": "wait", "summary": "Waits", "parameters": [{ "name": "ms", "in": "query", "schema": { "type": "integer" } }] } } } });
    let body = json!({ "slug": "slow", "name": "Slow", "spec": spec.to_string(), "base_url": g.demo_url,
                       "auth": { "type": "header", "name": "X-Api-Key" }, "secret": demo::API_KEY });
    let v = g.api("POST", "/services", body).await.ok();
    g.approve(v["revision"].as_str().unwrap()).await.ok();
    v["id"].as_str().unwrap().to_string()
}

/// Waits until the API says that this many calls are at an upstream.
async fn until_out(g: &Gateway, path: &str, field: &str, n: i64) {
    for _ in 0..100 {
        if g.api("GET", path, Value::Null).await.ok()[field] == n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("{path} never said that {n} calls are at an upstream");
}

#[tokio::test]
async fn a_call_that_a_stop_overtakes_is_counted_and_not_answered() {
    let g = Arc::new(start().await);
    let slow = slow_service(&g).await;
    let (con, key) = g.consumer("bot").await;
    let server = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": slow }], "access": [{ "subject": format!("agent:{con}"), "max_risk": "destructive" }] });
    g.api("POST", "/servers", server).await.ok();
    for (stopper, words) in [("agent", PAUSED), ("everything", STOPPED)] {
        let (g2, k2) = (g.clone(), key.clone());
        let started = Instant::now();
        let call = tokio::spawn(async move { g2.call(&k2, "slow_wait", json!({ "ms": 20_000 })).await });
        // The console shows this number beside the button: what a stop cannot take back.
        until_out(&g, "/agents/bot", "at_upstream", 1).await;
        until_out(&g, "/stop", "at_upstream", 1).await;
        let p = match stopper {
            "agent" => pause(&g, "bot", "Stuck").await,
            _ => stop_everything(&g).await,
        };
        assert_eq!(p["at_upstream"], 1, "the answer says what was out: {p}");
        let r = tokio::time::timeout(IN_TIME, call).await.expect("a stop ends a call that is held open, and does not wait for it").unwrap();
        assert!(refused(&r, words), "{r}");
        assert!(started.elapsed() < Duration::from_secs(15), "the call was cut off, and did not run out");
        until_out(&g, "/agents/bot", "at_upstream", 0).await;
        let log = g.audit("kind=call").await;
        let rec = &log[0];
        assert_eq!(
            (rec["outcome"].as_str(), rec["detail"]["sent"].as_bool(), rec["detail"]["stopped"].as_str()),
            (Some("paused"), Some(true), Some(if stopper == "agent" { "caller" } else { "everything" })),
            "{rec}"
        );
        let action = if stopper == "agent" { "agent.pause" } else { "gateway.stop" };
        let rec = g.audit("").await.into_iter().find(|r| r["action"] == action).unwrap();
        assert_eq!(rec["detail"]["at_upstream"], 1, "the record of the stop says what was out: {rec}");
        match stopper {
            "agent" => resume(&g, "bot").await,
            _ => g.api("POST", "/stop/resume", json!({ "reason": "Over" })).await.ok(),
        };
    }
}

#[tokio::test]
async fn a_stop_ends_a_stream_that_a_client_holds_open() {
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    let open = async || {
        let params = json!({ "notifications": { "toolsListChanged": true }, "_meta": meta() });
        let res = g
            .http
            .post(format!("{}/mcp/ops", g.url))
            .bearer_auth(&key)
            .header("mcp-protocol-version", MODERN)
            .header("mcp-method", "subscriptions/listen")
            .body(json!({ "jsonrpc": "2.0", "id": "a", "method": "subscriptions/listen", "params": params }).to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(res.headers()["content-type"], "text/event-stream");
        let mut stream = res.bytes_stream();
        let first = tokio::time::timeout(Duration::from_secs(5), stream.next()).await.unwrap().unwrap().unwrap();
        assert!(String::from_utf8_lossy(&first).contains("acknowledged"));
        stream
    };
    for stopper in ["agent", "everything"] {
        let mut stream = open().await;
        match stopper {
            "agent" => pause(&g, "bot", "Listening").await,
            _ => stop_everything(&g).await,
        };
        let ended = async {
            // Whatever is still on its way is read, and then the stream is over.
            while let Some(chunk) = stream.next().await {
                let said = String::from_utf8_lossy(&chunk.unwrap()).to_string();
                assert!(!said.contains("list_changed") && !said.contains("result"), "a stopped listener is told nothing more: {said}");
            }
        };
        tokio::time::timeout(IN_TIME, ended).await.expect("the stream ends within the time a stop has");
        // And none can be opened while the stop holds.
        let again = g.rpc(&key, "subscriptions/listen", json!({ "notifications": {} })).await;
        assert_stopped(&again, if stopper == "agent" { PAUSED } else { STOPPED });
        match stopper {
            "agent" => resume(&g, "bot").await,
            _ => g.api("POST", "/stop/resume", json!({ "reason": "Over" })).await.ok(),
        };
    }
}

/// One call under traffic: when it started, on which replica, and whether it reached the API.
type Met = (Instant, usize, bool);

/// Calls a tool on both replicas without a break until told to stop, and says what each call met.
async fn traffic(g: &Arc<Gateway>, replicas: &[String], keys: &[String], on: &Arc<AtomicBool>) -> Vec<tokio::task::JoinHandle<Vec<Met>>> {
    let mut workers = vec![];
    for (i, base) in replicas.iter().enumerate() {
        for key in keys {
            let (g, base, key, on) = (g.clone(), base.clone(), key.clone(), on.clone());
            workers.push(tokio::spawn(async move {
                let mut met = vec![];
                while on.load(Ordering::Relaxed) {
                    let started = Instant::now();
                    let r = get_order(&g, &base, &key).await;
                    assert!(r["isError"] == false || refused(&r, PAUSED) || refused(&r, STOPPED), "neither served nor stopped: {r}");
                    met.push((started, i, r["isError"] == false));
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
                met
            }));
        }
    }
    workers
}

/// Two replicas on one database, both under traffic the whole time. A stop that one of them takes
/// holds on both: no call that starts two seconds after the stop was acknowledged reaches the API.
///
/// Runs on SQLite and, with TEST_POSTGRES_URL, on PostgreSQL, where replicas are separate processes
/// in real use.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_holds_on_every_replica_within_two_seconds_under_traffic() {
    let g = Arc::new(start().await);
    let (_, key) = g.ready(json!({ "rate_per_minute": 0 })).await;
    let (con2, key2) = g.consumer("second").await;
    admit(&g, &con2).await;
    let (_second, url2) = g.second(&[]).await;
    let replicas = vec![g.url.clone(), url2.clone()];

    for stopper in ["agent", "everything"] {
        // Both replicas serve both agents before anything is stopped.
        for base in &replicas {
            for k in [&key, &key2] {
                for _ in 0..100 {
                    if get_order(&g, base, k).await["isError"] == false {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
                assert_eq!(get_order(&g, base, k).await["isError"], false, "{stopper}: {base} serves before the stop");
            }
        }
        let on = Arc::new(AtomicBool::new(true));
        // The agent that is paused, on both replicas. For the stop on everything, both agents.
        let stopped_keys = if stopper == "agent" { vec![key.clone()] } else { vec![key.clone(), key2.clone()] };
        let workers = traffic(&g, &replicas, &stopped_keys, &on).await;
        tokio::time::sleep(Duration::from_millis(600)).await;

        match stopper {
            "agent" => pause(&g, "bot", "Under traffic").await,
            _ => stop_everything(&g).await,
        };
        let acknowledged = Instant::now();
        tokio::time::sleep(IN_TIME).await;
        let at_the_limit = reached(&g);
        // The agent that was not paused goes on, on both replicas.
        if stopper == "agent" {
            for base in &replicas {
                assert_eq!(get_order(&g, base, &key2).await["isError"], false, "the other agent is not held up");
            }
        }
        let others = if stopper == "agent" { replicas.len() as u64 } else { 0 };
        tokio::time::sleep(Duration::from_millis(1500)).await;
        on.store(false, Ordering::Relaxed);
        let mut met: Vec<Met> = vec![];
        for w in workers {
            met.extend(w.await.unwrap());
        }
        assert_eq!(reached(&g), at_the_limit + others, "{stopper}: nothing reached the API after two seconds");

        for replica in 0..replicas.len() {
            let here = |m: &&Met| m.1 == replica;
            assert!(met.iter().filter(here).any(|m| m.0 < acknowledged && m.2), "{stopper}: replica {replica} was serving before the stop");
            assert!(
                met.iter().filter(here).filter(|m| m.0 > acknowledged + IN_TIME).count() > 10,
                "{stopper}: replica {replica} was asked after the limit"
            );
            let late: Vec<Duration> = met.iter().filter(here).filter(|m| m.2 && m.0 > acknowledged).map(|m| m.0 - acknowledged).collect();
            let last = late.iter().max().copied().unwrap_or_default();
            println!("{stopper}: replica {replica} last let a call through {last:?} after the stop was acknowledged");
            assert!(last < IN_TIME, "{stopper}: replica {replica} let a call through {last:?} after the stop");
        }
        // The replica that took the stop holds it from the moment it answers.
        assert!(
            !met.iter().any(|m| m.1 == 0 && m.2 && m.0 > acknowledged),
            "{stopper}: the replica that was asked let a call through afterwards"
        );

        // Lifting it reaches both as well.
        match stopper {
            "agent" => resume(&g, "bot").await,
            _ => g.api("POST", "/stop/resume", json!({ "reason": "Over" })).await.ok(),
        };
    }
}

/// A stop is kept in the database, so it holds across a restart, and a replica that starts while it
/// is in force never serves the agent.
#[tokio::test]
async fn a_stop_holds_across_a_restart() {
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    pause(&g, "bot", "Before the restart").await;
    let (_fresh, url) = g.second(&[]).await;
    let before = reached(&g);
    assert!(refused(&get_order(&g, &url, &key).await, PAUSED), "the first call a new process gets");
    assert_stopped(&g.rpc_to(&url, &key, "tools/list", json!({})).await, PAUSED);
    assert_eq!(reached(&g), before);
}

#[tokio::test]
async fn a_rule_for_an_agent_works_under_either_name() {
    let g = start().await;
    let (svc, rev) = g.register().await;
    g.approve(&rev).await.ok();
    let (new, new_key) = g.consumer("new-name").await;
    let (old, old_key) = g.consumer("old-name").await;
    let access =
        json!([{ "subject": format!("agent:{new}"), "max_risk": "read" }, { "subject": format!("consumer:{old}"), "max_risk": "read" }]);
    g.api("POST", "/servers", json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }], "access": access })).await.ok();
    for k in [&new_key, &old_key] {
        assert_eq!(g.call(k, "shop_getOrder", json!({ "id": 1001 })).await["isError"], false);
        assert!(!g.tools(k).await.contains(&"shop_deleteOrder".to_string()), "the rule's limit holds under either name");
    }
    assert_eq!(g.api("POST", "/servers", json!({ "slug": "x", "name": "X", "access": [{ "subject": "agent:" }] })).await.status, 400);
}

/// `/api/consumers` is the 0.1 name of `/api/agents`. Both are one resource, and a client written
/// for 0.1 works as it did.
#[tokio::test]
async fn agents_are_what_consumers_were() {
    let g = start().await;
    let made = g
        .api("POST", "/agents", json!({ "slug": "helper", "name": "Helper", "owner": "Support", "purpose": "Answers order questions" }))
        .await
        .ok();
    let id = made["id"].as_str().unwrap();
    // The answer to creating an agent shows it as the list does.
    assert_eq!(
        (made["status"].as_str(), made["keys"].clone(), made["at_upstream"].as_i64()),
        (Some("active"), json!([]), Some(0)),
        "{made}"
    );
    let by_old_name = g.api("GET", "/consumers", Value::Null).await.ok();
    assert_eq!(by_old_name, g.api("GET", "/agents", Value::Null).await.ok());
    let a = &by_old_name[0];
    assert_eq!(
        (a["id"].as_str(), a["purpose"].as_str(), a["status"].as_str(), a["last_seen"].clone(), a["at_upstream"].as_i64()),
        (Some(id), Some("Answers order questions"), Some("active"), Value::Null, Some(0))
    );
    assert_eq!(g.api("GET", &format!("/consumers/{id}"), Value::Null).await.ok(), g.api("GET", "/agents/helper", Value::Null).await.ok());

    // What 0.1 sent still works: no owner, no purpose.
    let plain = g.api("POST", "/consumers", json!({ "slug": "plain", "name": "Plain" })).await.ok();
    assert!(plain.get("purpose").is_none(), "{plain}");
    let key = g.api("POST", &format!("/consumers/{id}/keys"), json!({ "name": "k" })).await.ok();
    assert!(key["token"].as_str().unwrap().starts_with("kbk_"));

    // An agent can be sent back as it was read. What the gateway adds is not taken from the sender.
    pause(&g, "helper", "To see what a change does").await;
    let mut read = g.api("GET", "/agents/helper", Value::Null).await.ok();
    assert_eq!(read["status"], "paused");
    read["name"] = "Helper two".into();
    read["status"] = "active".into();
    read["last_seen"] = "2001-01-01T00:00:00Z".into();
    let saved = g.api("PUT", "/agents/helper", read).await.ok();
    assert_eq!((saved["name"].as_str(), saved["status"].as_str()), (Some("Helper two"), Some("paused")), "{saved}");
    let after = g.api("GET", "/agents/helper", Value::Null).await.ok();
    assert_eq!(
        (after["status"].as_str(), after["last_seen"].clone(), after["purpose"].as_str()),
        (Some("paused"), Value::Null, Some("Answers order questions")),
        "a change of the agent does not lift its stop"
    );

    // Renaming keeps the stop, and deleting the agent takes the stop with it.
    let mut renamed = after.clone();
    renamed["slug"] = "helper-2".into();
    g.api("PUT", "/agents/helper", renamed).await.ok();
    assert_eq!(g.api("GET", "/agents/helper-2", Value::Null).await.ok()["status"], "paused");
    assert_eq!(g.api("DELETE", "/consumers/helper-2", Value::Null).await.status, 204);
    assert_eq!(g.api("GET", "/pauses", Value::Null).await.ok(), json!([]));
    assert_eq!(g.api("GET", "/agents/helper-2", Value::Null).await.status, 404);
}

/// A way to the database that the test can take away, in the two ways a network fails: every
/// connection is closed and none is accepted (`Lost::Closed`), or connections stay open and nothing
/// passes through them any more (`Lost::Silent`), which is what a partition looks like from inside.
struct Wire {
    port: u16,
    state: Arc<std::sync::atomic::AtomicU8>,
    held: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

#[derive(Clone, Copy, Debug)]
enum Lost {
    Closed = 1,
    Silent = 2,
}

impl Wire {
    async fn to(target: String) -> Self {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let wire = Self { port: l.local_addr().unwrap().port(), state: Default::default(), held: Default::default() };
        let (state, held) = (wire.state.clone(), wire.held.clone());
        tokio::spawn(async move {
            loop {
                let Ok((near, _)) = l.accept().await else { return };
                if state.load(Ordering::Relaxed) == Lost::Closed as u8 {
                    continue;
                }
                let (target, state) = (target.clone(), state.clone());
                let h = tokio::spawn(async move {
                    let Ok(far) = tokio::net::TcpStream::connect(&target).await else { return };
                    let ((mut from_near, mut to_near), (mut from_far, mut to_far)) = (near.into_split(), far.into_split());
                    // One direction: what arrives is passed on, unless the wire has gone silent.
                    // Then it is held back for as long as that lasts.
                    async fn pass(
                        from: &mut tokio::net::tcp::OwnedReadHalf,
                        to: &mut tokio::net::tcp::OwnedWriteHalf,
                        state: &std::sync::atomic::AtomicU8,
                    ) {
                        let mut buf = vec![0u8; 16 * 1024];
                        loop {
                            let n = match from.read(&mut buf).await {
                                Ok(n) if n > 0 => n,
                                _ => return,
                            };
                            while state.load(Ordering::Relaxed) == Lost::Silent as u8 {
                                tokio::time::sleep(Duration::from_millis(20)).await;
                            }
                            if to.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                    tokio::select! {
                        _ = pass(&mut from_near, &mut to_far, &state) => {}
                        _ = pass(&mut from_far, &mut to_near, &state) => {}
                    }
                });
                held.lock().unwrap().push(h);
            }
        });
        wire
    }
    fn lose(&self, how: Lost) {
        self.state.store(how as u8, Ordering::Relaxed);
        if matches!(how, Lost::Closed) {
            self.held.lock().unwrap().drain(..).for_each(|h| h.abort());
        }
    }
    fn mend(&self) {
        self.state.store(0, Ordering::Relaxed);
    }
}

/// A replica that loses the database cannot hear of a stop. It serves what it knows for a while,
/// then refuses every agent and says it is not ready, and serves again once it can read.
///
/// This is the one case in which a stop takes longer than two seconds to hold everywhere, and the
/// limit on it is `KRONBORG_MAX_CONFIG_AGE`. It needs a database behind a network, so it runs with
/// TEST_POSTGRES_URL only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replica_without_the_database_stops_serving_agents_after_the_limit() {
    cut_off(Lost::Closed).await;
}

/// The same when the database does not refuse but goes silent: nothing is answered, and nothing fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replica_with_a_silent_database_stops_serving_agents_after_the_limit() {
    cut_off(Lost::Silent).await;
}

async fn cut_off(how: Lost) {
    if std::env::var("TEST_POSTGRES_URL").is_err() {
        println!("skipped: needs TEST_POSTGRES_URL");
        return;
    }
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    let (other, other_key) = g.consumer("other").await;
    admit(&g, &other).await;
    let other = other_key;
    let mut there = reqwest::Url::parse(&g.db).unwrap();
    let wire = Wire::to(format!("{}:{}", there.host_str().unwrap(), there.port().unwrap_or(5432))).await;
    there.set_host(Some("127.0.0.1")).unwrap();
    there.set_port(Some(wire.port)).unwrap();
    let limit = Duration::from_secs(3);
    let far = replica(&g.url, there.as_str(), &["--max-config-age", "3"]).await;
    let url = serve(kronborg::app::router(far.clone())).await;
    let ready = async || g.http.get(format!("{url}/readyz")).send().await.unwrap();
    let list = async |k: &str| g.rpc_to(&url, k, "tools/list", json!({})).await;
    assert_eq!((list(&key).await.status, ready().await.status().as_u16()), (200, 200));

    // The database goes away for this replica, and then an operator pauses the agent elsewhere.
    wire.lose(how);
    let cut = Instant::now();
    pause(&g, "bot", "While one replica cannot hear").await;
    assert_stopped(&g.rpc(&key, "tools/list", json!({})).await, PAUSED);
    // A short outage does not take the replica out of service: it serves what it last knew.
    assert_eq!(list(&other).await.status, 200, "within the limit the replica serves");

    tokio::time::sleep((limit + Duration::from_millis(700)).saturating_sub(cut.elapsed())).await;
    for k in [&key, &other] {
        let r = list(k).await;
        assert_eq!((r.status, r.body["error"]["code"].as_i64()), (503, Some(NOT_CURRENT_CODE)), "after the limit: {}", r.body);
        let r = g.rpc_to(&url, k, "tools/call", json!({ "name": "shop_getOrder", "arguments": { "id": 1001 } })).await;
        assert_eq!(r.status, 503, "{}", r.body);
    }
    let r = ready().await;
    assert_eq!(r.status().as_u16(), 503);
    let said: Value = r.json().await.unwrap();
    assert_eq!(
        (said["ready"].as_bool(), said["config_current"].as_bool(), said["database"].as_bool()),
        (Some(false), Some(false), Some(false)),
        "{said}"
    );
    // It still answers the questions that say whether it is alive.
    assert_eq!(g.http.get(format!("{url}/healthz")).send().await.unwrap().status().as_u16(), 200);

    // The database is back. The replica reads, hears of the stop, and serves the others again.
    wire.mend();
    let mended = Instant::now();
    while list(&other).await.status != 200 {
        assert!(mended.elapsed() < Duration::from_secs(20), "the replica serves again once it can read");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_stopped(&list(&key).await, PAUSED);
    assert_eq!(ready().await.status().as_u16(), 200);

    // The other way round: the stop has arrived, and then the database goes away. The agent stays
    // paused, and is told so for as long as the replica answers agents at all.
    wire.lose(how);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_stopped(&list(&key).await, PAUSED);
    assert_eq!(list(&other).await.status, 200);
    tokio::time::sleep(limit).await;
    assert_eq!(list(&key).await.status, 503, "and after the limit it is refused like everyone");
    wire.mend();
}

/// With the limit switched off, a replica without the database serves what it last knew for as long
/// as it runs, as 0.1 did. A stop that reached it stays in force there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_the_limit_off_a_replica_serves_on_and_keeps_the_stops_it_knows() {
    if std::env::var("TEST_POSTGRES_URL").is_err() {
        println!("skipped: needs TEST_POSTGRES_URL");
        return;
    }
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    let (other, other_key) = g.consumer("other").await;
    admit(&g, &other).await;
    let other = other_key;
    let mut there = reqwest::Url::parse(&g.db).unwrap();
    let wire = Wire::to(format!("{}:{}", there.host_str().unwrap(), there.port().unwrap_or(5432))).await;
    there.set_host(Some("127.0.0.1")).unwrap();
    there.set_port(Some(wire.port)).unwrap();
    let far = replica(&g.url, there.as_str(), &["--max-config-age", "0"]).await;
    let url = serve(kronborg::app::router(far.clone())).await;
    pause(&g, "bot", "Before the outage").await;
    let list = async |k: &str| g.rpc_to(&url, k, "tools/list", json!({})).await;
    let asked = Instant::now();
    while list(&key).await.status == 200 {
        assert!(asked.elapsed() < IN_TIME, "the stop reaches the other replica in time");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    wire.lose(Lost::Closed);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_stopped(&list(&key).await, PAUSED);
    assert_eq!(list(&other).await.status, 200);
    assert_eq!(g.http.get(format!("{url}/readyz")).send().await.unwrap().status().as_u16(), 200);
    wire.mend();
}

// ---------- What the first review of this asked for ----------

/// A caller does not run again without the log saying who let it. The record of a resume is in the
/// log before the stop goes, and if it cannot be written, the stop stays.
#[tokio::test]
async fn a_resume_is_on_record_before_it_takes_effect() {
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    pause(&g, "bot", "Refunds went to the wrong customers").await;
    flush(&g.app).await;

    // The log cannot be written.
    sqlx::query("ALTER TABLE audit RENAME TO audit_away").execute(&g.app.db.pool).await.unwrap();
    let started = Instant::now();
    let r = g.api("POST", "/agents/bot/resume", json!({ "reason": "All clear" })).await;
    assert_eq!(r.status, 503, "{}", r.body);
    assert!(r.body.to_string().contains("nothing was resumed"), "{}", r.body);
    assert!(started.elapsed() < Duration::from_secs(8), "the operator is not kept waiting: {:?}", started.elapsed());
    assert!(refused(&get_order(&g, &g.url, &key).await, PAUSED), "the agent stays paused");
    assert_eq!(g.app.db.pauses().await.unwrap().len(), 1);

    // It can be written again. What was asked and what came of it are both there, in that order,
    // and the agent is still paused.
    sqlx::query("ALTER TABLE audit_away RENAME TO audit").execute(&g.app.db.pool).await.unwrap();
    let log = g.audit("kind=admin&q=agent.resume").await;
    let said: Vec<&str> = log.iter().rev().filter(|r| r["action"] == "agent.resume").map(|r| r["outcome"].as_str().unwrap()).collect();
    assert_eq!(said, ["ok", "failed"], "{log:?}");
    assert_eq!(g.api("GET", "/agents/bot", Value::Null).await.ok()["status"], "paused");
    assert!(refused(&get_order(&g, &g.url, &key).await, PAUSED));

    // With the log in order, a resume works, and its record is there by the time it is answered.
    assert_eq!(resume(&g, "bot").await["already"], false);
    let rows = sqlx::query("SELECT COUNT(*) FROM audit WHERE action = 'agent.resume' AND outcome = 'ok'");
    let n: i64 = sqlx::Row::try_get(&rows.fetch_one(&g.app.db.pool).await.unwrap(), 0).unwrap();
    assert_eq!(n, 2, "no waiting for the writer: the record was there before the answer");
    assert_eq!(get_order(&g, &g.url, &key).await["isError"], false);
}

/// An agent that is paused because it runs wild keeps calling. Its refused calls do not fill the
/// log without end: the first ten in a minute are recorded one by one and the rest as one sum.
/// Every one of them is refused, and every one is in the metrics.
#[tokio::test]
async fn the_refused_calls_of_a_stopped_caller_are_summed_up() {
    const CALLS: u64 = 57;
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    pause(&g, "bot", "It runs wild").await;
    let before = reached(&g);
    for _ in 0..CALLS {
        assert!(refused(&get_order(&g, &g.url, &key).await, PAUSED));
    }
    assert_eq!(reached(&g), before);
    let paused = async || {
        let log = g.audit("kind=call&limit=1000").await;
        log.into_iter().filter(|r| r["outcome"] == "paused").collect::<Vec<_>>()
    };
    // The minute is over.
    g.app.record_refused(i64::MAX).await;
    let all = paused().await;
    // The calls may have fallen into two minutes, and then each minute has its first ten.
    let one_by_one: Vec<&Value> = all.iter().filter(|r| r["detail"]["sum"].is_null()).collect();
    let limit = kronborg::state::REFUSALS_RECORDED as usize;
    assert!(one_by_one.len() == limit || one_by_one.len() == 2 * limit, "{}", one_by_one.len());
    assert!(one_by_one.iter().all(|r| r["action"] == "shop_getOrder" && r["detail"]["stopped"] == "caller"));
    let sums: Vec<&Value> = all.iter().filter(|r| r["detail"]["sum"] == true).collect();
    assert!(!sums.is_empty() && sums.len() <= 2, "{sums:?}");
    for s in &sums {
        assert_eq!(
            (s["actor"].as_str(), s["target"].as_str(), s["detail"]["stopped"].as_str()),
            (Some("consumer:bot"), Some("ops/"), Some("caller")),
            "{s}"
        );
        assert!(s["detail"]["from"].is_string() && s["detail"]["to"].is_string(), "{s}");
    }
    let summed: u64 = sums.iter().map(|s| s["detail"]["calls"].as_u64().unwrap()).sum();
    assert_eq!(one_by_one.len() as u64 + summed, CALLS, "every refused call is in the log, on its own or in a sum");
    // Nothing is recorded twice.
    g.app.record_refused(i64::MAX).await;
    assert_eq!(paused().await.len(), all.len());

    let metrics = g.http.get(format!("{}/metrics", g.url)).bearer_auth(ADMIN).send().await.unwrap().text().await.unwrap();
    let counted: f64 = metrics
        .lines()
        .filter(|l| l.starts_with("kronborg_tool_calls_total") && l.contains(r#"outcome="paused""#))
        .map(|l| l.rsplit(' ').next().unwrap().parse::<f64>().unwrap())
        .sum();
    assert_eq!(counted as u64, CALLS, "the metrics count each refused call");

    // The stop on everything is summed up apart from the agent's own.
    resume(&g, "bot").await;
    stop_everything(&g).await;
    for _ in 0..15 {
        assert!(refused(&get_order(&g, &g.url, &key).await, STOPPED));
    }
    g.app.record_refused(i64::MAX).await;
    let everything: Vec<Value> = paused().await.into_iter().filter(|r| r["detail"]["stopped"] == "everything").collect();
    let in_sums: u64 = everything.iter().filter_map(|r| r["detail"]["calls"].as_u64()).sum();
    assert_eq!(everything.iter().filter(|r| r["detail"]["sum"].is_null()).count() as u64 + in_sums, 15);
}

/// The index that answers "when did this agent last call" is built after the start, so that a
/// large log does not keep a replica from serving. The question is answered without it too.
#[tokio::test]
async fn the_index_of_the_log_is_built_after_the_start() {
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    let postgres = std::env::var("TEST_POSTGRES_URL").is_ok();
    let there = async || {
        let q = if postgres {
            "SELECT CAST(COUNT(*) AS BIGINT) FROM pg_indexes WHERE indexname = 'audit_actor_at'"
        } else {
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'audit_actor_at'"
        };
        let n: i64 = sqlx::Row::try_get(&sqlx::query(q).fetch_one(&g.app.db.pool).await.unwrap(), 0).unwrap();
        n == 1
    };
    // The gateway builds it in the background once it has started. Here it is taken away again,
    // to see what a gateway does that does not have it yet.
    let waited = Instant::now();
    while !there().await {
        assert!(waited.elapsed() < Duration::from_secs(10), "the gateway builds the index by itself after the start");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    sqlx::query("DROP INDEX audit_actor_at").execute(&g.app.db.pool).await.unwrap();
    kronborg::db::Db::connect(&g.db).await.unwrap();
    assert!(!there().await, "connecting to the database does not build it, so a start does not wait for it");
    assert_eq!(get_order(&g, &g.url, &key).await["isError"], false);
    flush(&g.app).await;
    assert!(g.api("GET", "/agents/bot", Value::Null).await.ok()["last_seen"].is_string(), "answered without the index");

    g.app.db.index_audit_by_actor().await;
    assert!(there().await);
    assert!(g.api("GET", "/agents/bot", Value::Null).await.ok()["last_seen"].is_string());
    // Asking again changes nothing, and two replicas that ask at once do not get in each other's way.
    tokio::join!(g.app.db.index_audit_by_actor(), g.app.db.index_audit_by_actor());
    assert!(there().await);

    if postgres {
        // A build that was cut short leaves an index that PostgreSQL never uses. The next start repairs it.
        let valid = async || {
            let q = "SELECT indisvalid FROM pg_index WHERE indexrelid = 'audit_actor_at'::regclass";
            sqlx::Row::try_get::<bool, _>(&sqlx::query(q).fetch_one(&g.app.db.pool).await.unwrap(), 0).unwrap()
        };
        sqlx::query("UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'audit_actor_at'::regclass")
            .execute(&g.app.db.pool)
            .await
            .unwrap();
        assert!(!valid().await);
        g.app.db.index_audit_by_actor().await;
        assert!(valid().await);
    }
}
