//! Stopping one service. An operator does it when the API behind a service, or the credential the
//! gateway holds for it, is in doubt: from then on nothing goes to that API, whoever asks, while
//! every other service goes on. Each test here is one promise of that stop, and most of them try
//! to get something through to the API of a stopped service.

mod common;
use axum::extract::State;
use axum::routing::get;
use common::*;
use kronborg::demo;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

const STOPPED: &str = "An operator stopped this service.";
const PAUSED: &str = "An operator paused this agent.";
const WHY: &str = "Its API answers with other customers' orders";
/// The time within which a stop has to hold on every replica.
const IN_TIME: Duration = Duration::from_secs(2);

async fn stop(g: &Gateway, service: &str, reason: &str) -> Value {
    g.api("POST", &format!("/services/{service}/stop"), json!({ "reason": reason })).await.ok()
}
async fn start_again(g: &Gateway, service: &str) -> Value {
    g.api("POST", &format!("/services/{service}/start"), json!({ "reason": "The vendor fixed it, and we looked" })).await.ok()
}
/// Whether the answer to a call is the refusal that a stop gives.
fn refused(result: &Value, words: &str) -> bool {
    result["isError"] == true && text(result) == words
}
async fn until<F: AsyncFnMut() -> bool>(what: &str, mut f: F) {
    let start = Instant::now();
    while !f().await {
        assert!(start.elapsed() < Duration::from_secs(10), "waited 10 seconds for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Two APIs in one process, each with one operation, that count what reaches them. The first also
/// serves its definition and counts how often that is read.
#[derive(Default)]
struct Hits {
    alpha: AtomicU64,
    beta: AtomicU64,
    definition: AtomicU64,
}
impl Hits {
    fn alpha(&self) -> u64 {
        self.alpha.load(Ordering::SeqCst)
    }
    fn beta(&self) -> u64 {
        self.beta.load(Ordering::SeqCst)
    }
    fn definition(&self) -> u64 {
        self.definition.load(Ordering::SeqCst)
    }
}
fn one_operation(path: &str) -> Value {
    json!({ "openapi": "3.1.0", "info": { "title": "One", "version": "1" },
            "paths": { path: { "get": { "operationId": "read", "summary": "Reads what is there" } } } })
}
async fn apis() -> (String, Arc<Hits>) {
    let hits = Arc::new(Hits::default());
    let counted = |of: fn(&Hits) -> &AtomicU64| {
        get(move |State(h): State<Arc<Hits>>| async move {
            of(&h).fetch_add(1, Ordering::SeqCst);
            axum::Json(json!({ "ok": true }))
        })
    };
    let definition = get(|State(h): State<Arc<Hits>>| async move {
        h.definition.fetch_add(1, Ordering::SeqCst);
        axum::Json(one_operation("/alpha"))
    });
    let router = axum::Router::new()
        .route("/alpha", counted(|h| &h.alpha))
        .route("/beta", counted(|h| &h.beta))
        .route("/openapi.json", definition)
        .with_state(hits.clone());
    (serve(router).await, hits)
}
/// The services `alpha` and `beta` on one server, and two agents that may call both. Returns the
/// ids of the services, the two keys, and what reached the APIs.
async fn two_services(g: &Gateway) -> ([String; 2], [String; 2], Arc<Hits>) {
    let (url, hits) = apis().await;
    let mut ids = vec![];
    for slug in ["alpha", "beta"] {
        let new = json!({ "slug": slug, "name": slug, "spec": one_operation(&format!("/{slug}")).to_string(), "base_url": url });
        let v = g.api("POST", "/services", new).await.ok();
        g.approve(v["revision"].as_str().unwrap()).await.ok();
        ids.push(v["id"].as_str().unwrap().to_string());
    }
    let (bot, key) = g.consumer("bot").await;
    let (second, key2) = g.consumer("second").await;
    let server = json!({ "slug": "ops", "name": "Ops", "rate_per_minute": 0,
                         "members": [{ "service_id": ids[0] }, { "service_id": ids[1] }],
                         "access": [{ "subject": format!("consumer:{bot}"), "max_risk": "destructive" },
                                    { "subject": format!("consumer:{second}"), "max_risk": "destructive" }] });
    g.api("POST", "/servers", server).await.ok();
    ([ids[0].clone(), ids[1].clone()], [key, key2], hits)
}
async fn read(g: &Gateway, base: &str, key: &str, service: &str) -> Value {
    g.rpc_to(base, key, "tools/call", json!({ "name": format!("{service}_read"), "arguments": {} })).await.ok()["result"].clone()
}

/// The whole of it on one replica: the stop, what a caller is told, what the log and the API say,
/// that the other service goes on, and the way back.
#[tokio::test]
async fn a_stopped_service_refuses_every_call_and_the_others_go_on() {
    let g = start().await;
    let ([alpha, _], [key, key2], hits) = two_services(&g).await;
    assert_eq!(read(&g, &g.url, &key, "alpha").await["isError"], false);
    let listed = g.tools(&key).await;
    let page = g.api("GET", "/services/alpha", Value::Null).await.ok();
    assert!(page.get("stopped").is_none() && page["at_upstream"] == 0, "{page}");

    let s = stop(&g, "alpha", WHY).await;
    assert_eq!(
        (
            s["already"].clone(),
            s["pause"]["subject"].clone(),
            s["pause"]["by"].clone(),
            s["pause"]["reason"].clone(),
            s["at_upstream"].clone()
        ),
        (json!(false), json!(format!("service:{alpha}")), json!("operator:bootstrap"), json!(WHY), json!(0)),
        "{s}"
    );
    // Every caller is refused, with the same words, and is not told why. Nothing reaches the API.
    let before = hits.alpha();
    for k in [&key, &key2] {
        let r = read(&g, &g.url, k, "alpha").await;
        assert!(refused(&r, STOPPED), "{r}");
        assert!(!r.to_string().contains("customers"), "the reason stays with the operators: {r}");
    }
    assert_eq!(hits.alpha(), before);
    // The tools stay in the list: nothing about anybody's access changed, and nothing has to reconnect.
    assert_eq!(g.tools(&key).await, listed);
    // The other service goes on, for both callers.
    for k in [&key, &key2] {
        assert_eq!(read(&g, &g.url, k, "beta").await["isError"], false);
    }
    assert_eq!(hits.beta(), 2);

    // The log has the stop, and each refused call as what it was.
    let log = g.audit("").await;
    let rec = log.iter().find(|r| r["action"] == "service.stop").expect("a record of the stop");
    assert_eq!(
        (
            rec["actor"].as_str(),
            rec["target"].as_str(),
            rec["outcome"].as_str(),
            rec["detail"]["reason"].as_str(),
            &rec["detail"]["at_upstream"]
        ),
        (Some("operator:bootstrap"), Some("alpha"), Some("ok"), Some(WHY), &json!(0)),
        "{rec}"
    );
    let calls: Vec<&Value> = log.iter().filter(|r| r["kind"] == "call" && r["action"] == "alpha_read").collect();
    assert_eq!(
        calls
            .iter()
            .map(|r| (r["outcome"].as_str().unwrap(), r["detail"]["stopped"].as_str(), r["target"].as_str().unwrap()))
            .collect::<Vec<_>>(),
        [("service_stopped", Some("service"), "ops/alpha"), ("service_stopped", Some("service"), "ops/alpha"), ("ok", None, "ops/alpha")],
        "{calls:?}"
    );
    assert!(calls[0]["detail"].get("sent").is_none(), "{}", calls[0]);
    // A refused call's record says what would have been called: the definition in force and the
    // names of the arguments, as the record of the call that ran does. No value is in it.
    for field in ["risk", "definition", "digest", "arguments"] {
        assert_eq!(calls[0]["detail"][field], calls[2]["detail"][field], "{field}: {}", calls[0]);
    }
    assert!(calls[0]["detail"]["digest"].as_str().is_some_and(|d| d.starts_with("sha256:")), "{}", calls[0]);

    // The service's page, the list, the list of stops and the count all say it. No agent is paused.
    for page in [g.api("GET", "/services/alpha", Value::Null).await.ok(), g.api("GET", "/services", Value::Null).await.ok()[0].clone()] {
        let at = page["stopped"]["at"].as_str().unwrap_or_default();
        assert_eq!(
            (page["slug"].as_str(), page["stopped"]["by"].as_str(), page["stopped"]["reason"].as_str()),
            (Some("alpha"), Some("operator:bootstrap"), Some(WHY)),
            "{page}"
        );
        assert!(chrono::DateTime::parse_from_rfc3339(at).is_ok(), "{page}");
    }
    assert!(g.api("GET", "/services/beta", Value::Null).await.ok().get("stopped").is_none());
    let all = g.api("GET", "/pauses", Value::Null).await.ok();
    assert_eq!(all.as_array().unwrap().len(), 1, "{all}");
    assert_eq!(
        (all[0]["kind"].as_str(), all[0]["service"]["slug"].as_str(), all[0]["service"]["id"].as_str(), all[0]["reason"].as_str()),
        (Some("service"), Some("alpha"), Some(alpha.as_str()), Some(WHY)),
        "{all}"
    );
    let state = g.api("GET", "/stop", Value::Null).await.ok();
    assert_eq!((&state["services_stopped"], &state["paused"], &state["stop"]), (&json!(1), &json!(0), &Value::Null), "{state}");
    for agent in ["bot", "second"] {
        assert_eq!(g.api("GET", &format!("/agents/{agent}"), Value::Null).await.ok()["status"], "active");
    }
    let overview = g.api("GET", "/overview", Value::Null).await.ok();
    assert_eq!((&overview["services_stopped"], &overview["paused"]), (&json!(1), &json!(0)), "{overview}");
    let why: Vec<&str> = overview["stopped"].as_array().unwrap().iter().filter_map(|s| s["reason"].as_str()).collect();
    assert!(why.contains(&"service"), "the first page says why those calls did not run: {overview}");

    // Stopping twice changes nothing, and says so.
    let again = stop(&g, "alpha", "another reason").await;
    assert_eq!((again["already"].clone(), again["pause"]["reason"].clone()), (json!(true), json!(WHY)), "{again}");
    assert_eq!(g.audit("").await.iter().filter(|r| r["action"] == "service.stop").count(), 1);

    // Starting again is one step with a record, and the service is as it was.
    let started = start_again(&g, &alpha).await;
    assert_eq!((started["already"].clone(), started["was"]["reason"].clone()), (json!(false), json!(WHY)), "{started}");
    for k in [&key, &key2] {
        assert_eq!(read(&g, &g.url, k, "alpha").await["isError"], false);
    }
    assert_eq!(hits.alpha(), before + 2);
    let rec = g.audit("").await.into_iter().find(|r| r["action"] == "service.start").expect("a record of the start");
    assert_eq!(
        (rec["actor"].as_str(), rec["target"].as_str(), rec["detail"]["paused_by"].as_str(), rec["detail"]["pause_reason"].as_str()),
        (Some("operator:bootstrap"), Some("alpha"), Some("operator:bootstrap"), Some(WHY)),
        "{rec}"
    );
    assert!(rec["detail"]["reason"].as_str().is_some_and(|r| r.starts_with("The vendor fixed it")), "{rec}");
    assert!(g.api("GET", "/services/alpha", Value::Null).await.ok().get("stopped").is_none());
    assert_eq!(g.api("GET", "/pauses", Value::Null).await.ok(), json!([]));
    assert_eq!(start_again(&g, "alpha").await["already"], true, "starting what runs changes nothing");
    assert_eq!(g.audit("").await.iter().filter(|r| r["action"] == "service.start").count(), 1);
}

/// An approver or an administrator stops. Only an administrator starts again. Everybody gives a reason.
#[tokio::test]
async fn an_approver_stops_and_only_an_administrator_starts_again() {
    let g = start().await;
    let (_, [key, _], _) = two_services(&g).await;
    let why = json!({ "reason": WHY });
    for role in ["publisher", "reviewer", "auditor"] {
        let token = g.operator(role, &[role]).await;
        for path in ["/services/alpha/stop", "/services/alpha/start"] {
            assert_eq!(g.api_as(&token, "POST", path, why.clone()).await.status, 403, "{role} {path}");
        }
    }
    assert_eq!(g.api("GET", "/pauses", Value::Null).await.ok(), json!([]));
    assert_eq!(g.http.post(format!("{}/services/alpha/stop", g.api)).json(&why).send().await.unwrap().status(), 401);

    // A reason is part of it, and it has an end.
    for body in [json!({}), json!({ "reason": "  " }), json!({ "reason": "x".repeat(501) }), json!({ "reason": WHY, "force": true })] {
        assert!(matches!(g.api("POST", "/services/alpha/stop", body.clone()).await.status, 400 | 422), "{body}");
    }
    assert_eq!(g.api("POST", "/services/nothing/stop", why.clone()).await.status, 404);
    assert_eq!(g.api("POST", "/services/nothing/start", why.clone()).await.status, 404);
    assert_eq!(read(&g, &g.url, &key, "alpha").await["isError"], false, "none of that stopped anything");

    let approver = g.operator("ann", &["approver"]).await;
    let s = g.api_as(&approver, "POST", "/services/alpha/stop", why.clone()).await.ok();
    assert_eq!((s["already"].clone(), s["pause"]["by"].clone()), (json!(false), json!("operator:ann")), "{s}");
    assert!(refused(&read(&g, &g.url, &key, "alpha").await, STOPPED));
    // The one who stopped it does not start it again, and a start wants a reason too.
    assert_eq!(g.api_as(&approver, "POST", "/services/alpha/start", why.clone()).await.status, 403);
    assert_eq!(g.api("POST", "/services/alpha/start", json!({})).await.status, 400);
    assert!(refused(&read(&g, &g.url, &key, "alpha").await, STOPPED));
    let admin = g.operator("ada", &["admin"]).await;
    g.api_as(&admin, "POST", "/services/alpha/start", why).await.ok();
    assert_eq!(read(&g, &g.url, &key, "alpha").await["isError"], false);
    let log = g.audit("").await;
    let by = |action: &str| log.iter().find(|r| r["action"] == action).map(|r| r["actor"].as_str().unwrap().to_string());
    assert_eq!((by("service.stop"), by("service.start")), (Some("operator:ann".into()), Some("operator:ada".into())));
}

/// Only a caller who may call the tool is told that its service is stopped. Everybody else gets
/// the answer they got before, so a stop tells nobody what is behind a server.
#[tokio::test]
async fn a_caller_without_access_learns_nothing_from_a_stop() {
    let g = start().await;
    let (_, [key, _], hits) = two_services(&g).await;
    // An agent that may read on this server and nothing more, and a tool that is not there.
    let (reader, reader_key) = g.consumer("reader").await;
    let mut server = g.api("GET", "/servers/ops", Value::Null).await.ok();
    server["access"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "subject": format!("consumer:{reader}"), "tools": ["beta_read"], "max_risk": "destructive" }));
    g.api("PUT", "/servers/ops", server).await.ok();
    assert_eq!(g.tools(&reader_key).await, ["beta_read"], "this agent may call one tool");
    let ask = async |k: &str, tool: &str| {
        let r = g.rpc(k, "tools/call", json!({ "name": tool, "arguments": {} })).await;
        (r.status, r.body["error"].clone(), r.body["result"].clone())
    };
    let before = [ask(&reader_key, "alpha_read").await, ask(&key, "alpha_nothing").await];

    stop(&g, "alpha", WHY).await;
    let after = [ask(&reader_key, "alpha_read").await, ask(&key, "alpha_nothing").await];
    assert_eq!(before, after, "the same answer with the service stopped");
    assert!(!after.iter().any(|a| a.1.to_string().contains("stopped") || a.2.to_string().contains("stopped")), "{after:?}");
    assert!(refused(&read(&g, &g.url, &key, "alpha").await, STOPPED), "the caller who may call it is told");
    assert_eq!(hits.alpha(), 0);
    // The log knows which was which.
    let outcomes: Vec<String> =
        g.audit("kind=call").await.iter().map(|r| format!("{} {}", r["actor"].as_str().unwrap(), r["outcome"].as_str().unwrap())).collect();
    assert_eq!(
        outcomes,
        [
            "consumer:bot service_stopped",
            "consumer:bot unknown_tool",
            "consumer:reader denied",
            "consumer:bot unknown_tool",
            "consumer:reader denied"
        ]
    );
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

/// A call that is at the API when the stop comes cannot be taken back. It is cut off, its answer
/// is not passed on, and the page, the answer to the stop and its record say how many were there.
#[tokio::test]
async fn a_call_that_the_stop_overtakes_is_counted_and_not_answered() {
    let g = Arc::new(start().await);
    let slow = slow_service(&g).await;
    let (con, key) = g.consumer("bot").await;
    let server = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": slow }], "access": [{ "subject": format!("agent:{con}"), "max_risk": "destructive" }] });
    g.api("POST", "/servers", server).await.ok();
    // A second replica, which is the one the operator asks: it hears of the call from the first.
    let (_second, url2) = g.second(&[]).await;
    let (g2, k2) = (g.clone(), key.clone());
    let started = Instant::now();
    let call = tokio::spawn(async move { g2.call(&k2, "slow_wait", json!({ "ms": 20_000 })).await });
    until("the page to say that one call is at the API", async || {
        g.api("GET", "/services/slow", Value::Null).await.ok()["at_upstream"] == 1
    })
    .await;
    let there = async || {
        let r = g.http.get(format!("{url2}/api/services/slow")).bearer_auth(ADMIN).send().await.unwrap();
        r.json::<Value>().await.unwrap()["at_upstream"].clone()
    };
    until("the other replica to say so too", async || there().await == 1).await;

    let r =
        g.http.post(format!("{url2}/api/services/slow/stop")).bearer_auth(ADMIN).json(&json!({ "reason": "Stuck" })).send().await.unwrap();
    let p: Value = r.json().await.unwrap();
    assert_eq!((&p["already"], &p["at_upstream"]), (&json!(false), &json!(1)), "the answer says what was out: {p}");
    let r = tokio::time::timeout(IN_TIME, call).await.expect("a stop ends a call that is at the API, and does not wait for it").unwrap();
    assert!(refused(&r, STOPPED), "{r}");
    assert!(started.elapsed() < Duration::from_secs(15), "the call was cut off, and did not run out");
    until("the count to go back", async || g.api("GET", "/services/slow", Value::Null).await.ok()["at_upstream"] == 0).await;
    let rec = &g.audit("kind=call").await[0];
    assert_eq!(
        (rec["outcome"].as_str(), rec["detail"]["sent"].as_bool(), rec["detail"]["stopped"].as_str()),
        (Some("service_stopped"), Some(true), Some("service")),
        "{rec}"
    );
    let rec = g.audit("").await.into_iter().find(|r| r["action"] == "service.stop").unwrap();
    assert_eq!(rec["detail"]["at_upstream"], 1, "the record of the stop says what was out: {rec}");
    assert_eq!(g.api("GET", "/pauses", Value::Null).await.ok()[0]["at_upstream"], 0);
}

/// One call of the traffic: when it was sent, at which replica, whether it was served, and when
/// its answer was there.
type Met = (Instant, usize, bool, Instant);

/// Calls of one service on every replica until told to stop. Each call is either served or
/// refused with the words of the stop: nothing else.
fn traffic(
    g: &Arc<Gateway>,
    replicas: &[String],
    keys: &[String],
    service: &'static str,
    on: &Arc<AtomicBool>,
) -> Vec<tokio::task::JoinHandle<Vec<Met>>> {
    let mut workers = vec![];
    for (i, base) in replicas.iter().enumerate() {
        for key in keys {
            let (g, base, key, on) = (g.clone(), base.clone(), key.clone(), on.clone());
            workers.push(tokio::spawn(async move {
                let mut met = vec![];
                while on.load(Ordering::Relaxed) {
                    let started = Instant::now();
                    let r = read(&g, &base, &key, service).await;
                    assert!(r["isError"] == false || refused(&r, STOPPED), "neither served nor stopped: {r}");
                    met.push((started, i, r["isError"] == false, Instant::now()));
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
                met
            }));
        }
    }
    workers
}

/// Two replicas on one database, both under traffic for both services the whole time. A stop that
/// one of them takes holds on both: no call of the service that starts two seconds after the stop
/// was acknowledged reaches the API, the other service loses no call, and starting again reaches
/// both replicas as well.
///
/// Runs on SQLite and, with TEST_POSTGRES_URL, on PostgreSQL, where replicas are separate processes
/// in real use.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_holds_on_every_replica_within_two_seconds_and_the_other_service_goes_on() {
    let g = Arc::new(start().await);
    let (_, keys, hits) = two_services(&g).await;
    let (_second, url2) = g.second(&[]).await;
    let replicas = vec![g.url.clone(), url2.clone()];
    // Both replicas serve both services before anything is stopped.
    for base in &replicas {
        for service in ["alpha", "beta"] {
            until("the replica to serve", async || read(&g, base, &keys[0], service).await["isError"] == false).await;
        }
    }

    // Twice, so that a stop after a start is seen as well as the first one.
    for round in 0..2 {
        let on = Arc::new(AtomicBool::new(true));
        let stopped = traffic(&g, &replicas, &keys, "alpha", &on);
        let others = traffic(&g, &replicas, &keys, "beta", &on);
        tokio::time::sleep(Duration::from_millis(600)).await;

        stop(&g, "alpha", "Under traffic").await;
        let acknowledged = Instant::now();
        tokio::time::sleep(IN_TIME).await;
        let at_the_limit = hits.alpha();
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(hits.alpha(), at_the_limit, "round {round}: nothing reached the API of the stopped service after two seconds");

        // Started again under the same traffic, it is served on both replicas within the same time.
        // What counts as served during the stop is a call that was sent after the stop was
        // acknowledged and answered before the start was asked for. A call that is on its way
        // while the start is taken may be served by it, and says nothing about the stop.
        let asked_to_start = Instant::now();
        start_again(&g, "alpha").await;
        let back = Instant::now();
        tokio::time::sleep(IN_TIME + Duration::from_millis(500)).await;
        on.store(false, Ordering::Relaxed);
        let mut met: Vec<Met> = vec![];
        for w in stopped {
            met.extend(w.await.unwrap());
        }
        for replica in 0..replicas.len() {
            let here = |m: &&Met| m.1 == replica;
            assert!(
                met.iter().filter(here).any(|m| m.0 < acknowledged && m.2),
                "round {round}: replica {replica} was serving before the stop"
            );
            let asked_late = met.iter().filter(here).filter(|m| m.0 > acknowledged + IN_TIME && m.3 < asked_to_start).count();
            assert!(asked_late > 10, "round {round}: replica {replica} was asked after the limit: {asked_late}");
            let late: Vec<Duration> =
                met.iter().filter(here).filter(|m| m.2 && m.0 > acknowledged && m.3 < asked_to_start).map(|m| m.0 - acknowledged).collect();
            let last = late.iter().max().copied().unwrap_or_default();
            println!("round {round}: replica {replica} last let a call through {last:?} after the stop was acknowledged");
            assert!(last < IN_TIME, "round {round}: replica {replica} let a call through {last:?} after the stop");
            assert!(
                met.iter().filter(here).any(|m| m.2 && m.0 > back + IN_TIME),
                "round {round}: replica {replica} serves again two seconds after the start"
            );
            assert!(
                !met.iter().filter(here).any(|m| !m.2 && m.0 > back + IN_TIME),
                "round {round}: replica {replica} still refused two seconds after the start"
            );
        }
        // The replica that took the stop holds it from the moment it answers.
        assert!(
            !met.iter().any(|m| m.1 == 0 && m.2 && m.0 > acknowledged && m.3 < asked_to_start),
            "round {round}: the replica that was asked let a call through afterwards"
        );
        // The other service lost no call on either replica, before, during or after.
        let mut other: Vec<Met> = vec![];
        for w in others {
            other.extend(w.await.unwrap());
        }
        for replica in 0..replicas.len() {
            let here: Vec<&Met> = other.iter().filter(|m| m.1 == replica).collect();
            assert!(
                here.iter().filter(|m| m.0 > acknowledged && m.0 < back).count() > 10,
                "round {round}: replica {replica} was asked for the other service"
            );
            assert!(here.iter().all(|m| m.2), "round {round}: replica {replica} refused a call of the other service");
        }
    }
    assert!(hits.beta() > 100);
}

/// A stop is kept in the database: it holds across a restart, and a replica that starts while it
/// is in force never serves the service.
#[tokio::test]
async fn a_stop_holds_across_a_restart() {
    let g = start().await;
    let (_, [key, _], hits) = two_services(&g).await;
    stop(&g, "alpha", "Before the restart").await;
    let (_fresh, url) = g.second(&[]).await;
    assert!(refused(&read(&g, &url, &key, "alpha").await, STOPPED), "the first call a new process gets");
    assert_eq!(read(&g, &url, &key, "beta").await["isError"], false);
    assert_eq!((hits.alpha(), hits.beta()), (0, 1));
}

/// A call that waits for an approver does not run at a stopped service, whatever the approver
/// says, and the approver is told so. The approval is not used up: once the service runs again,
/// the same call runs on it.
#[tokio::test]
async fn a_call_held_for_an_approver_does_not_run_at_a_stopped_service() {
    let g = Arc::new(start().await);
    let (shop, key) = g.ready(json!({ "confirm_by": "inbox", "approval_wait_seconds": 30 })).await;
    let ann = g.operator("ann", &["approver"]).await;
    let delete = json!({ "name": "shop_deleteOrder", "arguments": { "id": 1002 } });
    let has_order = || g.demo.with(|d| d.orders.contains_key(&1002));
    let reached = || g.demo.with(|d| d.received);

    // The call is held open for the approver. The stop ends the waiting at once.
    let (g2, k2, d2) = (g.clone(), key.clone(), delete.clone());
    let held = tokio::spawn(async move { g2.rpc(&k2, "tools/call", d2).await.ok()["result"].clone() });
    let mut request = String::new();
    until("the request to show up", async || {
        request = g.api_as(&ann, "GET", "/approvals", Value::Null).await.ok()["waiting"][0]["id"].as_str().unwrap_or("").to_string();
        !request.is_empty() && g.app.held_open() == 1
    })
    .await;
    let before = reached();
    stop(&g, &shop, WHY).await;
    let r = tokio::time::timeout(IN_TIME, held).await.expect("the stop ends a call that is held open").unwrap();
    assert!(refused(&r, STOPPED), "{r}");
    let rec = &g.audit("kind=call").await[0];
    assert_eq!(
        (rec["outcome"].as_str(), rec["detail"]["stopped"].as_str(), rec["detail"].get("sent")),
        (Some("service_stopped"), Some("service"), None),
        "{rec}"
    );

    // The request still waits, and its page tells the approver that nothing will run.
    let page = g.api_as(&ann, "GET", &format!("/approvals/{request}"), Value::Null).await.ok();
    assert_eq!(
        (page["status"].as_str(), page["stopped"].as_str(), page["may_approve"].as_bool()),
        (Some("waiting"), Some("service"), Some(true)),
        "{page}"
    );
    assert_eq!(g.api_as(&ann, "POST", &format!("/approvals/{request}/approve"), json!({ "note": "" })).await.status, 200);
    // Approved, and still nothing runs: the same call is refused, and the approval is not used up.
    for _ in 0..2 {
        let r = g.rpc(&key, "tools/call", delete.clone()).await.ok()["result"].clone();
        assert!(refused(&r, STOPPED), "{r}");
    }
    assert!(has_order() && reached() == before, "nothing reached the API");
    assert_eq!(g.api_as(&ann, "GET", &format!("/approvals/{request}"), Value::Null).await.ok()["status"], "approved");

    // The service runs again, and the call runs on the approval that was given.
    start_again(&g, &shop).await;
    let r = g.rpc(&key, "tools/call", delete.clone()).await.ok()["result"].clone();
    assert_eq!(r["isError"], false, "{r}");
    assert!(!has_order() && reached() == before + 1);
    assert_eq!(g.api_as(&ann, "GET", &format!("/approvals/{request}"), Value::Null).await.ok()["status"], "used");
}

/// A yes that the person at the client gave before the stop is of no use while it holds, and is
/// not used up by the refusal.
#[tokio::test]
async fn a_confirmation_given_before_a_stop_is_of_no_use_while_it_holds() {
    let g = start().await;
    let (shop, key) = g.ready(json!({ "confirm_at": "destructive" })).await;
    let elicits = json!({ "io.modelcontextprotocol/clientCapabilities": { "elicitation": {} } });
    let asked = g.rpc(&key, "tools/call", json!({ "name": "shop_deleteOrder", "arguments": { "id": 1002 }, "_meta": elicits })).await.ok();
    let state = asked["result"]["requestState"].as_str().expect("the gateway asks a person first").to_string();
    let answer = json!({ "name": "shop_deleteOrder", "arguments": { "id": 1002 }, "_meta": elicits, "requestState": state,
                         "inputResponses": { "confirm": { "action": "accept", "content": { "confirm": true } } } });
    stop(&g, &shop, WHY).await;
    let before = g.demo.with(|d| d.received);
    let r = g.rpc(&key, "tools/call", answer.clone()).await.ok();
    assert!(refused(&r["result"], STOPPED), "{r}");
    assert_eq!(g.demo.with(|d| d.received), before);
    assert!(g.demo.with(|d| d.orders.contains_key(&1002)), "the order is still there");
    start_again(&g, &shop).await;
    let r = g.rpc(&key, "tools/call", answer).await.ok();
    assert_eq!(r["result"]["isError"], false, "{r}");
    assert!(!g.demo.with(|d| d.orders.contains_key(&1002)));
}

/// An undo is a call to the API, so a stopped service undoes nothing: the page says why and the
/// press is refused, with nothing sent and the call still open. A paused agent is another matter:
/// there the agent is in doubt, and what it did can be undone.
#[tokio::test]
async fn an_undo_is_refused_at_a_stopped_service_and_works_once_it_runs_again() {
    let g = start().await;
    let new = json!({ "slug": "shop", "name": "Shop", "spec": demo::spec(1).to_string(), "base_url": g.demo_url,
                      "auth": { "type": "header", "name": "X-Api-Key" }, "secret": demo::API_KEY });
    let v = g.api("POST", "/services", new).await.ok();
    let revision = v["revision"].as_str().unwrap();
    let accept = json!({ "overrides": { "cancelOrder": { "accept_effect": true }, "reopenOrder": { "accept_effect": true } } });
    g.api("PATCH", &format!("/revisions/{revision}"), accept).await.ok();
    g.approve(revision).await.ok();
    let (agent, key) = g.consumer("bot").await;
    let server = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": v["id"] }], "keep_for_undo": true, "confirm_at": null,
                         "access": [{ "subject": format!("consumer:{agent}"), "max_risk": "destructive" }] });
    g.api("POST", "/servers", server).await.ok();
    let dana = g.operator("dana", &["approver"]).await;
    let status = || g.demo.with(|d| d.orders[&1002]["status"].clone());
    assert_eq!(g.call(&key, "shop_cancelOrder", json!({ "id": 1002 })).await["isError"], false);
    assert_eq!(status(), "cancelled");
    let calls = g.audit("kind=call&limit=50").await;
    let id = calls
        .iter()
        .find(|r| r["action"] == "shop_cancelOrder")
        .and_then(|r| r["detail"]["undo"]["id"].as_str())
        .expect("kept for undo")
        .to_string();
    let look = async || g.api_as(&dana, "GET", &format!("/undo/{id}"), Value::Null).await.ok();
    let page = look().await;
    assert_eq!((page["state"].as_str(), page["offered"].as_bool()), (Some("open"), Some(true)), "{page}");
    let digest = page["digest"].clone();

    // The agent is paused: the undo is still offered.
    g.api("POST", "/agents/bot/pause", json!({ "reason": "It cancelled orders it should not have" })).await.ok();
    assert_eq!(look().await["offered"], true);
    g.api("POST", "/agents/bot/resume", json!({ "reason": "Looked into it" })).await.ok();

    // The service is stopped: the page says why not, and a press sends nothing.
    stop(&g, "shop", WHY).await;
    let before = g.demo.with(|d| d.received);
    let page = look().await;
    assert_eq!((page["state"].as_str(), page["offered"].as_bool()), (Some("open"), Some(false)), "{page}");
    let why_not = page["why_not"].as_str().unwrap();
    assert!(why_not.starts_with("Shop is stopped, so nothing is sent to its API") && why_not.contains("administrator"), "{why_not}");
    assert!(!why_not.contains("customers"), "the reason of the stop is not repeated there: {why_not}");
    let pressed = g.api_as(&dana, "POST", &format!("/undo/{id}/run"), json!({ "digest": digest })).await;
    assert_eq!(pressed.status, 409, "{}", pressed.body);
    assert!(pressed.body.to_string().contains("Shop is stopped"), "{}", pressed.body);
    assert_eq!((status(), g.demo.with(|d| d.received)), (json!("cancelled"), before));
    assert!(g.audit("").await.iter().all(|r| r["action"] != "undo.start"), "nothing was started");

    // It runs again, and the same press restores the order.
    start_again(&g, "shop").await;
    let page = look().await;
    assert_eq!((page["offered"].as_bool(), &page["digest"]), (Some(true), &digest), "{page}");
    let done = g.api_as(&dana, "POST", &format!("/undo/{id}/run"), json!({ "digest": digest })).await.ok();
    assert_eq!(done["outcome"], "ok", "{done}");
    assert_eq!(status(), "pending");
}

/// A stop and a waiting change of the credential do not wait for each other. With the change
/// waiting, the service is stopped at once; while it is stopped, the second person approves the
/// change, and nothing goes out; started again, the service calls with the approved credential.
#[tokio::test]
async fn a_stop_holds_while_a_credential_change_waits_and_either_is_decided_alone() {
    const NEXT: &str = "the-next-key-52c1";
    let g = start_with(&["--two-person-review"]).await;
    let token = async |name: &str, role: &str| g.operator(name, &[role]).await;
    let (pat, rae, ada, ann) =
        (token("pat", "publisher").await, token("rae", "reviewer").await, token("ada", "admin").await, token("ann", "approver").await);
    let new = json!({ "slug": "shop", "name": "Shop", "spec": demo::spec(1).to_string(), "base_url": g.demo_url });
    let v = g.api_as(&pat, "POST", "/services", new).await.ok();
    let (svc, rev) = (v["id"].as_str().unwrap().to_string(), v["revision"].as_str().unwrap().to_string());
    let credential = format!("/services/{svc}/credential");
    g.api_as(&pat, "PUT", &credential, json!({ "auth": { "type": "header", "name": "X-Api-Key" }, "secret": demo::API_KEY })).await.ok();
    let seen = g.api_as(&rae, "GET", &format!("/revisions/{rev}"), Value::Null).await.ok();
    g.api_as(&rae, "POST", &format!("/revisions/{rev}/approve"), json!({ "content_hash": seen["content_hash"] })).await.ok();
    let (con, key) = g.consumer("bot").await;
    let server = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }], "access": [{ "subject": format!("consumer:{con}"), "max_risk": "destructive" }] });
    g.api("POST", "/servers", server).await.ok();
    let order = async || g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await;
    let reached = || g.demo.with(|d| d.received);
    let sent = || {
        g.demo.with(|d| {
            d.seen
                .last()
                .map(|(_, h)| (h.get("x-api-key").is_some(), h.get("authorization").and_then(|v| v.to_str().ok()).map(String::from)))
        })
    };
    assert_eq!(order().await["isError"], false);

    // Another kind of credential waits for a second person.
    let r = g.api_as(&ada, "PUT", &credential, json!({ "auth": { "type": "bearer" }, "secret": NEXT })).await;
    assert_eq!((r.status, &r.body["waits"]), (202, &json!(true)), "{}", r.body);
    // The stop does not wait for that: an approver sets it alone and at once.
    let before = reached();
    let s = g.api_as(&ann, "POST", &format!("/services/{svc}/stop"), json!({ "reason": WHY })).await.ok();
    assert_eq!(s["already"], false, "{s}");
    assert!(refused(&order().await, STOPPED));
    let page = g.api_as(&rae, "GET", &format!("/services/{svc}"), Value::Null).await.ok();
    assert!(page["stopped"]["reason"] == WHY && page["credential_change"]["auth"]["type"] == "bearer", "the page shows both: {page}");

    // The change is approved while the service is stopped. Nothing goes out with either credential.
    let mark = page["credential_change"]["mark"].clone();
    let approved = g.api_as(&rae, "POST", &format!("/services/{svc}/approve-credential-change"), json!({ "mark": mark })).await;
    assert_eq!(approved.status, 200, "{}", approved.body);
    assert!(refused(&order().await, STOPPED));
    assert_eq!(reached(), before, "nothing reached the API while it was stopped");
    let page = g.api_as(&rae, "GET", &format!("/services/{svc}"), Value::Null).await.ok();
    assert!(page["stopped"]["reason"] == WHY && page["auth"]["type"] == "bearer" && page.get("credential_change").is_none(), "{page}");

    // Started again by an administrator, it calls with what the second person approved. The
    // sample API takes its own key only, so it says no, and that is the proof of what was sent.
    g.api_as(&ada, "POST", &format!("/services/{svc}/start"), json!({ "reason": "The new key is in" })).await.ok();
    let r = order().await;
    assert_eq!((reached(), sent()), (before + 1, Some((false, Some(format!("Bearer {NEXT}"))))), "{r}");

    // The other order: stopped first, then a change is stored and taken away again. The stop stays.
    g.api_as(&ann, "POST", &format!("/services/{svc}/stop"), json!({ "reason": WHY })).await.ok();
    let r = g.api_as(&ada, "PUT", &credential, json!({ "auth": { "type": "header", "name": "X-Api-Key" }, "secret": demo::API_KEY })).await;
    assert_eq!(r.status, 202, "a change of a stopped service waits like any other: {}", r.body);
    let mark = r.body["credential_change"]["mark"].clone();
    assert_eq!(
        g.api_as(&rae, "POST", &format!("/services/{svc}/reject-credential-change"), json!({ "mark": mark, "note": "Not now" }))
            .await
            .status,
        200
    );
    assert!(refused(&order().await, STOPPED));
    assert_eq!(reached(), before + 1);
}

/// The gateway makes no check for changes of its own at a stopped service: a check can carry the
/// stored credential to the API. A person who asks for one gets one.
#[tokio::test]
async fn the_gateway_reads_nothing_from_a_stopped_service_on_its_own() {
    let g = start().await;
    let (url, hits) = apis().await;
    let new = json!({ "slug": "alpha", "name": "Alpha", "source_url": format!("{url}/openapi.json") });
    let v = g.api("POST", "/services", new).await.ok();
    g.approve(v["revision"].as_str().unwrap()).await.ok();
    let read_at_registration = hits.definition();
    assert!(read_at_registration >= 1);
    kronborg::registry::check_all(g.app.clone()).await;
    assert_eq!(hits.definition(), read_at_registration + 1, "the scheduled check reads the definition");

    stop(&g, "alpha", WHY).await;
    kronborg::registry::check_all(g.app.clone()).await;
    kronborg::registry::check_all(g.app.clone()).await;
    assert_eq!(hits.definition(), read_at_registration + 1, "no scheduled check while the service is stopped");
    // A person's own check reads, and says what it found.
    let checked = g.api("POST", "/services/alpha/check", json!({})).await.ok();
    assert_eq!(hits.definition(), read_at_registration + 2, "{checked}");

    start_again(&g, "alpha").await;
    kronborg::registry::check_all(g.app.clone()).await;
    assert_eq!(hits.definition(), read_at_registration + 3, "the scheduled check reads again");
}

/// A service that is deleted takes its stop with it, and the record of the deletion says so.
#[tokio::test]
async fn deleting_a_stopped_service_lifts_its_stop() {
    let g = start().await;
    let ([alpha, _], [key, _], _) = two_services(&g).await;
    stop(&g, "alpha", WHY).await;
    // It is still on a server, so it cannot go yet. Taken off, its tool is gone for every caller.
    assert_eq!(g.api("DELETE", "/services/alpha", Value::Null).await.status, 409);
    let mut server = g.api("GET", "/servers/ops", Value::Null).await.ok();
    server["members"].as_array_mut().unwrap().retain(|m| m["service_id"] != alpha.as_str());
    g.api("PUT", "/servers/ops", server).await.ok();
    assert_eq!(g.tools(&key).await, ["beta_read"]);
    assert_eq!(g.api("DELETE", "/services/alpha", Value::Null).await.status, 204);
    assert_eq!(g.api("GET", "/pauses", Value::Null).await.ok(), json!([]));
    assert_eq!(g.api("GET", "/stop", Value::Null).await.ok()["services_stopped"], 0);
    let rec = g.audit("").await.into_iter().find(|r| r["action"] == "service.delete").unwrap();
    assert_eq!(rec["detail"]["was_stopped"], true, "{rec}");
    // A service that was never stopped says so too.
    let mut server = g.api("GET", "/servers/ops", Value::Null).await.ok();
    server["members"] = json!([]);
    g.api("PUT", "/servers/ops", server).await.ok();
    assert_eq!(g.api("DELETE", "/services/beta", Value::Null).await.status, 204);
    assert_eq!(g.audit("").await.into_iter().find(|r| r["action"] == "service.delete").unwrap()["detail"]["was_stopped"], false);
}

/// Nobody calls a service again without the log saying who let it. The record of the start is in
/// the log before the stop goes, and if it cannot be written, the stop stays.
#[tokio::test]
async fn a_start_is_on_record_before_it_takes_effect() {
    let g = start().await;
    let (_, [key, _], hits) = two_services(&g).await;
    stop(&g, "alpha", WHY).await;
    flush(&g.app).await;

    // The log cannot be written.
    sqlx::query("ALTER TABLE audit RENAME TO audit_away").execute(&g.app.db.pool).await.unwrap();
    let started = Instant::now();
    let r = g.api("POST", "/services/alpha/start", json!({ "reason": "All clear" })).await;
    assert_eq!(r.status, 503, "{}", r.body);
    assert!(r.body.to_string().contains("nothing was resumed"), "{}", r.body);
    assert!(started.elapsed() < Duration::from_secs(8), "the operator is not kept waiting: {:?}", started.elapsed());
    assert!(refused(&read(&g, &g.url, &key, "alpha").await, STOPPED), "the service stays stopped");
    assert_eq!(g.app.db.pauses().await.unwrap().len(), 1);

    // It can be written again. What was asked and what came of it are both there, in that order.
    sqlx::query("ALTER TABLE audit_away RENAME TO audit").execute(&g.app.db.pool).await.unwrap();
    let log = g.audit("kind=admin&q=service.start").await;
    let said: Vec<&str> = log.iter().rev().filter(|r| r["action"] == "service.start").map(|r| r["outcome"].as_str().unwrap()).collect();
    assert_eq!(said, ["ok", "failed"], "{log:?}");
    assert!(refused(&read(&g, &g.url, &key, "alpha").await, STOPPED));
    assert_eq!(hits.alpha(), 0);

    // With the log in order, the start works, and its record is there by the time it is answered.
    assert_eq!(start_again(&g, "alpha").await["already"], false);
    let rows = sqlx::query("SELECT COUNT(*) FROM audit WHERE action = 'service.start' AND outcome = 'ok'");
    let n: i64 = sqlx::Row::try_get(&rows.fetch_one(&g.app.db.pool).await.unwrap(), 0).unwrap();
    assert_eq!(n, 2, "no waiting for the writer: the record was there before the answer");
    assert_eq!(read(&g, &g.url, &key, "alpha").await["isError"], false);
}

/// An agent that keeps calling a stopped service does not fill the log: the first ten refusals of
/// a minute are recorded one by one and the rest as one sum, for that service and apart from the
/// refusals of a paused caller. Every one is refused, and every one is in the metrics.
#[tokio::test]
async fn the_refused_calls_of_a_stopped_service_are_summed_up() {
    const CALLS: u64 = 37;
    let g = start().await;
    let (_, [key, _], hits) = two_services(&g).await;
    stop(&g, "alpha", WHY).await;
    for _ in 0..CALLS {
        assert!(refused(&read(&g, &g.url, &key, "alpha").await, STOPPED));
    }
    // The same agent is paused for a while and calls the other service: those are not in this sum.
    g.api("POST", "/agents/bot/pause", json!({ "reason": "It keeps asking" })).await.ok();
    for _ in 0..12 {
        assert!(refused(&read(&g, &g.url, &key, "beta").await, PAUSED));
    }
    assert_eq!((hits.alpha(), hits.beta()), (0, 0));
    g.app.record_refused(i64::MAX).await;
    let log = g.audit("kind=call&limit=1000").await;
    let of_service: Vec<&Value> = log.iter().filter(|r| r["outcome"] == "service_stopped").collect();
    let one_by_one: Vec<&&Value> = of_service.iter().filter(|r| r["detail"]["sum"].is_null()).collect();
    let limit = kronborg::state::REFUSALS_RECORDED as usize;
    // The calls may have fallen into two minutes, and then each minute has its first ten.
    assert!(one_by_one.len() == limit || one_by_one.len() == 2 * limit, "{}", one_by_one.len());
    assert!(one_by_one.iter().all(|r| r["action"] == "alpha_read" && r["detail"]["stopped"] == "service"));
    let sums: Vec<&&Value> = of_service.iter().filter(|r| r["detail"]["sum"] == true).collect();
    assert!(!sums.is_empty() && sums.len() <= 2, "{sums:?}");
    for s in &sums {
        assert_eq!(
            (s["actor"].as_str(), s["action"].as_str(), s["target"].as_str(), s["detail"]["stopped"].as_str()),
            (Some("consumer:bot"), Some("(refused calls)"), Some("ops/alpha"), Some("service")),
            "{s}"
        );
    }
    let summed: u64 = sums.iter().map(|s| s["detail"]["calls"].as_u64().unwrap()).sum();
    assert_eq!(one_by_one.len() as u64 + summed, CALLS, "every refused call is in the log, on its own or in a sum");
    let of_caller: Vec<&Value> = log.iter().filter(|r| r["outcome"] == "paused").collect();
    let counted: u64 = of_caller.iter().map(|r| r["detail"]["calls"].as_u64().unwrap_or(1)).sum();
    assert_eq!(counted, 12, "the paused caller's refusals are counted apart: {of_caller:?}");
    assert!(of_caller.iter().filter(|r| r["detail"]["sum"] == true).all(|r| r["target"] == "ops/" && r["detail"]["stopped"] == "caller"));

    let metrics = g.http.get(format!("{}/metrics", g.url)).bearer_auth(ADMIN).send().await.unwrap().text().await.unwrap();
    let count = |outcome: &str| -> u64 {
        let label = format!(r#"outcome="{outcome}""#);
        let lines = metrics.lines().filter(|l| l.starts_with("kronborg_tool_calls_total") && l.contains(&label));
        lines.map(|l| l.rsplit(' ').next().unwrap().parse::<f64>().unwrap()).sum::<f64>() as u64
    };
    assert_eq!((count("service_stopped"), count("paused")), (CALLS, 12), "the metrics count each refused call");
}
