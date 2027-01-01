//! Taking a call back. Each test is one promise of the undo, and most try to break it: to undo
//! twice, to undo something else, to read kept values without the role, to find a value where
//! none may be.

mod common;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::post;
use common::*;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

/// Publishes a service as a reviewer who accepts what the API says about cancelling and reopening,
/// and puts it on a server that keeps arguments for undo and asks nobody before a call.
async fn publish(g: &Gateway, new: Value) -> (String, String) {
    let v = g.api("POST", "/services", new).await.ok();
    let revision = v["revision"].as_str().unwrap();
    let accept = json!({ "overrides": { "cancelOrder": { "accept_effect": true }, "reopenOrder": { "accept_effect": true } } });
    g.api("PATCH", &format!("/revisions/{revision}"), accept).await.ok();
    g.approve(revision).await.ok();
    let (agent, key) = g.consumer("bot").await;
    let server = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": v["id"] }], "keep_for_undo": true, "confirm_at": null,
                         "access": [{ "subject": format!("consumer:{agent}"), "max_risk": "destructive" }] });
    g.api("POST", "/servers", server).await.ok();
    (v["id"].as_str().unwrap().to_string(), key)
}
fn shop(g: &Gateway, spec: Value) -> Value {
    json!({ "slug": "shop", "name": "Shop", "spec": spec.to_string(), "base_url": g.demo_url,
            "auth": { "type": "header", "name": "X-Api-Key" }, "secret": kronborg::demo::API_KEY })
}
async fn keeping(g: &Gateway) -> String {
    publish(g, shop(g, kronborg::demo::spec(1))).await.1
}
fn order(g: &Gateway, id: u64) -> Value {
    g.demo.with(|d| d.orders.get(&id).cloned().unwrap_or_default())
}
/// The id under which the newest call of a tool had its arguments kept, if it had.
async fn kept(g: &Gateway, tool: &str) -> Option<String> {
    let calls = g.audit("kind=call&limit=50").await;
    calls.iter().find(|r| r["action"] == tool).and_then(|r| r["detail"]["undo"]["id"].as_str().map(String::from))
}
async fn look(g: &Gateway, token: &str, id: &str) -> Reply {
    g.api_as(token, "GET", &format!("/undo/{id}"), Value::Null).await
}
/// Presses Undo on what the page showed.
async fn press(g: &Gateway, token: &str, id: &str, more: Value) -> Reply {
    let mut body = json!({ "digest": look(g, token, id).await.body["digest"].as_str().unwrap_or_default() });
    more.as_object().into_iter().flatten().for_each(|(k, v)| body[k.as_str()] = v.clone());
    g.api_as(token, "POST", &format!("/undo/{id}/run"), body).await
}
fn sealed(g: &Gateway, id: &str) -> impl Future<Output = String> {
    let (db, id) = (g.app.db.clone(), id.to_string());
    async move { db.undoable(&id).await.unwrap().map(|r| r.sealed).unwrap_or_default() }
}

#[tokio::test]
async fn a_cancelled_order_is_restored_by_an_approver_and_only_once() {
    let g = start().await;
    let key = keeping(&g).await;
    let dana = g.operator("dana", &["approver"]).await;
    assert_eq!(order(&g, 1002)["status"], "pending");
    assert_eq!(g.call(&key, "shop_cancelOrder", json!({ "id": 1002 })).await["isError"], false);
    assert_eq!(order(&g, 1002)["status"], "cancelled");
    let id = kept(&g, "shop_cancelOrder").await.expect("the call's record names what was kept");
    assert!(!sealed(&g, &id).await.is_empty());

    let page = look(&g, &dana, &id).await.ok();
    assert_eq!((page["state"].as_str(), page["offered"].as_bool()), (Some("open"), Some(true)), "{page}");
    assert_eq!(page["undo"]["tool"], "shop_reopenOrder");
    assert!(page["undo"]["text"].as_str().unwrap().starts_with("Restores"), "{page}");
    // The approver sees exactly what will be sent.
    assert_eq!(page["sends"]["lines"].as_array().unwrap().len(), 1, "{page}");
    assert!(page["sends"]["lines"][0].to_string().contains("1002"), "{page}");
    assert_eq!(page["missing"], json!([]));

    let before = g.demo.with(|d| d.received);
    let done = press(&g, &dana, &id, json!({})).await.ok();
    assert_eq!(done["outcome"], "ok", "{done}");
    assert_eq!(order(&g, 1002)["status"], "pending");
    assert_eq!(g.demo.with(|d| d.received), before + 1);
    // Undone is undone: nothing more is sent, by anyone, and the arguments are gone.
    for token in [&dana, &ADMIN.to_string()] {
        assert_eq!(press(&g, token, &id, json!({ "again": true })).await.status, 409);
    }
    assert_eq!(g.demo.with(|d| d.received), before + 1);
    assert!(sealed(&g, &id).await.is_empty());
    let after = look(&g, &dana, &id).await.ok();
    assert_eq!((after["state"].as_str(), after["offered"].as_bool()), (Some("done"), Some(false)), "{after}");
    assert!(after["arguments"].is_null() && after["sends"].is_null());

    // Both steps are in the log under the approver's name, with names and no value.
    let log = g.audit("kind=admin&limit=50").await;
    let of = |action: &str| log.iter().find(|r| r["action"] == action).cloned().unwrap_or_default();
    let (start, end) = (of("undo.start"), of("undo.end"));
    assert_eq!(
        (start["actor"].as_str(), end["actor"].as_str(), end["outcome"].as_str()),
        (Some("operator:dana"), Some("operator:dana"), Some("ok"))
    );
    assert_eq!(end["detail"]["undo"]["id"], id.as_str());
    assert_eq!(end["detail"]["arguments"], json!(["id"]));
    // A number as a value follows a colon or stands in quotes. Digests are hex and can hold the digits by chance.
    assert!(![&start, &end].iter().any(|r| r.to_string().contains(":1002") || r.to_string().contains("\"1002\"")), "{start} {end}");
}

#[tokio::test]
async fn a_server_keeps_nothing_unless_it_is_told_to() {
    let g = start().await;
    let key = keeping(&g).await;
    // What a client sends that names no such setting, as every client of before did.
    let mut server = g.api("GET", "/servers", Value::Null).await.ok()[0].clone();
    g.api("DELETE", &format!("/servers/{}", server["id"].as_str().unwrap()), Value::Null).await.ok();
    server.as_object_mut().unwrap().remove("keep_for_undo");
    g.api("POST", "/servers", server).await.ok();
    assert_eq!(g.api("GET", "/servers", Value::Null).await.ok()[0]["keep_for_undo"], false);
    g.call(&key, "shop_cancelOrder", json!({ "id": 1002 })).await;
    assert_eq!(kept(&g, "shop_cancelOrder").await, None);
    assert!(g.app.db.undo_servers().await.unwrap().is_empty());
}

#[tokio::test]
async fn what_cannot_be_undone_is_not_kept_and_a_read_is_not_either() {
    let g = start().await;
    let key = keeping(&g).await;
    assert_eq!(g.call(&key, "shop_deleteOrder", json!({ "id": 1004 })).await["isError"], false);
    g.call(&key, "shop_getOrder", json!({ "id": 1002 })).await;
    // A call that the API refused changed nothing, so there is nothing to take back.
    assert_eq!(g.call(&key, "shop_cancelOrder", json!({ "id": 999_999 })).await["isError"], true);
    for tool in ["shop_deleteOrder", "shop_getOrder", "shop_cancelOrder"] {
        assert_eq!(kept(&g, tool).await, None, "{tool}");
    }
    assert!(g.app.db.undo_servers().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_compensation_is_called_one_and_takes_the_new_orders_number_from_the_approver() {
    let g = start().await;
    let key = keeping(&g).await;
    let made =
        g.call(&key, "shop_createOrder", json!({ "body": { "customer_id": 3, "items": [{ "sku": "PEN-01", "quantity": 1 }] } })).await;
    let new = made["structuredContent"]["id"].as_u64().expect("an order was made");
    let id = kept(&g, "shop_createOrder").await.unwrap();
    let page = look(&g, ADMIN, &id).await.ok();
    let text = page["undo"]["text"].as_str().unwrap();
    assert!(text.starts_with("Makes good, a trace remains") && !text.to_lowercase().contains("restor"), "{text}");
    assert_eq!(page["undo"]["by"], "compensate");
    // The body of one operation is not the body of another, and the answer was not kept.
    assert_eq!(page["sends"]["lines"], json!([]), "{page}");
    assert_eq!(page["missing"][0]["name"], "id");
    assert_eq!(press(&g, ADMIN, &id, json!({})).await.status, 400);
    assert_eq!(press(&g, ADMIN, &id, json!({ "typed": { "id": "not a number" } })).await.status, 400);
    let done = press(&g, ADMIN, &id, json!({ "typed": { "id": new.to_string() } })).await.ok();
    assert_eq!(done["outcome"], "ok", "{done}");
    assert_eq!(order(&g, new)["status"], "cancelled");
    let end = g.audit("kind=admin&limit=20").await.into_iter().find(|r| r["action"] == "undo.end").unwrap();
    assert_eq!(end["detail"]["typed"], json!(["id"]));
    assert!(!end.to_string().contains("PEN-01"));
}

#[tokio::test]
async fn the_request_cannot_change_the_tool_or_a_value_that_the_call_supplied() {
    let g = start().await;
    let key = keeping(&g).await;
    g.call(&key, "shop_cancelOrder", json!({ "id": 1002 })).await;
    g.call(&key, "shop_cancelOrder", json!({ "id": 1003 })).await;
    let id = kept(&g, "shop_cancelOrder").await.unwrap();
    let was = (order(&g, 1002), order(&g, 1004), order(&g, 1003));
    let before = g.demo.with(|d| d.received);
    // A value for a parameter that the call filled is refused, whatever else is right.
    assert_eq!(press(&g, ADMIN, &id, json!({ "typed": { "id": "1004" } })).await.status, 400);
    // A press on something other than what the page showed is refused.
    assert_eq!(g.api("POST", &format!("/undo/{id}/run"), json!({ "digest": "0".repeat(32) })).await.status, 409);
    assert_eq!(g.api("POST", &format!("/undo/{id}/run"), json!({})).await.status, 409);
    assert_eq!(g.demo.with(|d| d.received), before);
    assert_eq!((order(&g, 1002), order(&g, 1004), order(&g, 1003)), was);
    // Fields the gateway does not know change nothing: the undo tool and its arguments are the call's.
    let more =
        json!({ "tool": "shop_deleteOrder", "arguments": { "id": 1004 }, "sends": { "id": 1004 }, "undo": { "tool": "shop_deleteOrder" } });
    assert_eq!(press(&g, ADMIN, &id, more).await.ok()["outcome"], "ok");
    assert_eq!(order(&g, 1003)["status"], "pending");
    assert_eq!((order(&g, 1002), order(&g, 1004)), (was.0, was.1));
}

#[tokio::test]
async fn only_an_approver_reads_kept_values_or_undoes_and_gets_nothing_else_by_it() {
    let g = start().await;
    let key = keeping(&g).await;
    g.call(&key, "shop_cancelOrder", json!({ "id": 1002 })).await;
    let id = kept(&g, "shop_cancelOrder").await.unwrap();
    for role in ["publisher", "reviewer", "auditor"] {
        let token = g.operator(role, &[role]).await;
        assert_eq!(look(&g, &token, &id).await.status, 403, "{role}");
        assert_eq!(g.api_as(&token, "POST", &format!("/undo/{id}/run"), json!({})).await.status, 403, "{role}");
    }
    assert_eq!(g.api_as(&key, "GET", &format!("/undo/{id}"), Value::Null).await.status, 401);
    assert_eq!(order(&g, 1002)["status"], "cancelled");
    let dana = g.operator("dana", &["approver"]).await;
    assert_eq!(look(&g, &dana, &id).await.status, 200);
    assert_eq!(g.api_as(&dana, "GET", "/audit?limit=5", Value::Null).await.status, 403);
    assert_eq!(look(&g, &dana, "und_nothing").await.status, 404);
    // An auditor sees on the list of calls that the call can be undone, and no value of it.
    let auditor = g.operator("ann", &["auditor"]).await;
    let list = g.api_as(&auditor, "GET", "/runs/outside?caller=consumer:bot", Value::Null).await.ok();
    let step = &list["steps"][0];
    assert_eq!(
        (step["undo"]["id"].as_str(), step["undo"]["state"].as_str(), step["undo"]["may"].as_bool()),
        (Some(id.as_str()), Some("open"), Some(false)),
        "{step}"
    );
    assert!(!list.to_string().contains(":1002") && !list.to_string().contains("\"1002\""), "{list}");
    let list = g.api_as(&dana, "GET", "/runs/outside?caller=consumer:bot", Value::Null).await.ok();
    assert_eq!(list["steps"][0]["undo"]["may"], true);
}

#[tokio::test]
async fn the_arguments_are_erased_when_the_server_stops_keeping_them() {
    let g = start().await;
    let key = keeping(&g).await;
    g.call(&key, "shop_cancelOrder", json!({ "id": 1002 })).await;
    let id = kept(&g, "shop_cancelOrder").await.unwrap();
    let mut server = g.api("GET", "/servers", Value::Null).await.ok()[0].clone();
    // A client that does not know the setting sends the server back without it: it stays on.
    server.as_object_mut().unwrap().remove("keep_for_undo");
    let sid = server["id"].as_str().unwrap().to_string();
    assert_eq!(g.api("PUT", &format!("/servers/{sid}"), server.clone()).await.ok()["keep_for_undo"], true);
    assert!(!sealed(&g, &id).await.is_empty());
    server["keep_for_undo"] = false.into();
    g.api("PUT", &format!("/servers/{sid}"), server.clone()).await.ok();
    // Gone with the answer to the change, not some seconds later.
    assert!(sealed(&g, &id).await.is_empty());
    let page = look(&g, ADMIN, &id).await.ok();
    assert_eq!((page["state"].as_str(), page["offered"].as_bool()), (Some("erased"), Some(false)), "{page}");
    assert_eq!(g.api("POST", &format!("/undo/{id}/run"), json!({ "again": true })).await.status, 409);
    assert_eq!(order(&g, 1002)["status"], "cancelled");
    // Turning it on again brings nothing back, and a call made meanwhile was not kept.
    server["keep_for_undo"] = true.into();
    g.api("PUT", &format!("/servers/{sid}"), server).await.ok();
    assert_eq!(look(&g, ADMIN, &id).await.ok()["offered"], false);
}

#[tokio::test]
async fn the_arguments_are_erased_when_the_time_to_undo_is_over_also_after_the_gateway_was_down() {
    let g = start().await;
    let mut spec = kronborg::demo::spec(1);
    spec["paths"]["/orders/{id}/cancel"]["post"]["x-effect"]["undo"]["within"] = "PT1S".into();
    let (_, key) = publish(&g, shop(&g, spec)).await;
    g.call(&key, "shop_cancelOrder", json!({ "id": 1002 })).await;
    let id = kept(&g, "shop_cancelOrder").await.unwrap();
    assert_eq!(look(&g, ADMIN, &id).await.ok()["offered"], true);
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    // No sweep has run: the page and the press go by the time, not by what is still stored.
    let page = look(&g, ADMIN, &id).await.ok();
    assert_eq!((page["state"].as_str(), page["offered"].as_bool()), (Some("expired"), Some(false)), "{page}");
    assert!(page["arguments"].is_null());
    assert_eq!(g.api("POST", &format!("/undo/{id}/run"), json!({ "again": true })).await.status, 409);
    // A replica that starts later erases what ran out while none was up.
    let (late, _) = g.second(&[]).await;
    kronborg::undo::sweep(&late, false).await;
    assert!(sealed(&g, &id).await.is_empty());
    assert_eq!(order(&g, 1002)["status"], "cancelled");
}

#[tokio::test]
async fn an_undo_runs_while_the_agent_is_paused_and_while_everything_is_stopped() {
    let g = start().await;
    let key = keeping(&g).await;
    g.call(&key, "shop_cancelOrder", json!({ "id": 1002 })).await;
    g.call(&key, "shop_cancelOrder", json!({ "id": 1003 })).await;
    let calls = g.audit("kind=call&limit=10").await;
    let ids: Vec<&str> = calls.iter().filter_map(|r| r["detail"]["undo"]["id"].as_str()).collect();
    assert_eq!(ids.len(), 2);
    g.api("POST", "/agents/bot/pause", json!({ "reason": "It cancelled orders it should not have" })).await.ok();
    assert_eq!(g.call(&key, "shop_getOrder", json!({ "id": 1002 })).await["isError"], true);
    assert_eq!(press(&g, ADMIN, ids[0], json!({})).await.ok()["outcome"], "ok");
    g.api("POST", "/stop", json!({ "confirm": "stop everything", "reason": "Something is wrong and we do not know what" })).await.ok();
    assert_eq!(press(&g, ADMIN, ids[1], json!({})).await.ok()["outcome"], "ok");
    assert_eq!((order(&g, 1002)["status"].as_str(), order(&g, 1003)["status"].as_str()), (Some("pending"), Some("pending")));
}

/// An API of the test's own behind the sample definition. It counts what reaches `reopen` and
/// answers it as the test says: 200, another status, or late.
#[derive(Clone, Default)]
struct Counting(Arc<Mutex<(u64, u16, u64)>>);

impl Counting {
    fn reopened(&self) -> u64 {
        self.0.lock().unwrap().0
    }
    fn answer(&self, status: u16, after_ms: u64) {
        let mut s = self.0.lock().unwrap();
        (s.1, s.2) = (status, after_ms);
    }
}

async fn counting(g: &Gateway) -> (Counting, String) {
    let api = Counting::default();
    api.answer(200, 0);
    let cancel = |Path(id): Path<u64>| async move { axum::Json(json!({ "id": id, "status": "cancelled" })) };
    let reopen = |State(c): State<Counting>, Path(id): Path<u64>| async move {
        let (status, wait) = {
            let mut s = c.0.lock().unwrap();
            s.0 += 1;
            (s.1, s.2)
        };
        tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
        (StatusCode::from_u16(status).unwrap(), axum::Json(json!({ "id": id, "status": "pending", "said": "card 4111 1111 1111 1111" })))
            .into_response()
    };
    let router =
        axum::Router::new().route("/orders/{id}/cancel", post(cancel)).route("/orders/{id}/reopen", post(reopen)).with_state(api.clone());
    let url = serve(router).await;
    let new = json!({ "slug": "shop", "name": "Shop", "spec": kronborg::demo::spec(1).to_string(), "base_url": url,
                      "settings": { "timeout_ms": 400, "max_response_bytes": 65536, "retries": 0 } });
    let (_, key) = publish(g, new).await;
    (api, key)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ten_presses_on_two_replicas_reach_the_api_once() {
    let g = start().await;
    let (api, key) = counting(&g).await;
    let (other, other_url) = g.second(&[]).await;
    g.call(&key, "shop_cancelOrder", json!({ "id": 7 })).await;
    let id = kept(&g, "shop_cancelOrder").await.unwrap();
    let digest = look(&g, ADMIN, &id).await.ok()["digest"].clone();
    // The answer takes a while, so that every press arrives while the first is still at the API.
    api.answer(200, 250);
    let mut presses = vec![];
    for i in 0..10 {
        let base = if i % 2 == 0 { g.url.clone() } else { other_url.clone() };
        let (http, id, digest) = (g.http.clone(), id.clone(), digest.clone());
        presses.push(tokio::spawn(async move {
            let r = http
                .post(format!("{base}/api/undo/{id}/run"))
                .bearer_auth(ADMIN)
                .json(&json!({ "digest": digest, "again": true }))
                .send()
                .await
                .unwrap();
            (r.status().as_u16(), r.json::<Value>().await.unwrap_or_default())
        }));
    }
    let mut answers = vec![];
    for p in presses {
        answers.push(p.await.unwrap());
    }
    let ran: Vec<_> = answers.iter().filter(|(s, _)| *s == 200).collect();
    assert_eq!(ran.len(), 1, "{answers:?}");
    assert_eq!(ran[0].1["outcome"], "ok");
    assert!(answers.iter().all(|(s, _)| *s == 200 || *s == 409), "{answers:?}");
    assert_eq!(api.reopened(), 1);
    // One start and one end in the log, whichever replica wrote them.
    flush(&other).await;
    let log = g.audit("kind=admin&limit=100").await;
    let count = |action: &str| log.iter().filter(|r| r["action"] == action).count();
    assert_eq!((count("undo.start"), count("undo.end")), (1, 1));
}

#[tokio::test]
async fn an_undo_with_no_known_end_is_not_sent_again_until_a_person_says_they_looked() {
    let g = start().await;
    let (api, key) = counting(&g).await;
    g.call(&key, "shop_cancelOrder", json!({ "id": 7 })).await;
    let id = kept(&g, "shop_cancelOrder").await.unwrap();
    // The API answers after the gateway stopped waiting: it may have acted.
    api.answer(200, 900);
    let late = press(&g, ADMIN, &id, json!({})).await.ok();
    assert_eq!(late["outcome"], "unknown", "{late}");
    assert_eq!(late["call"]["state"], "unknown");
    assert_eq!(late["call"]["check_first"], true);
    assert_eq!(api.reopened(), 1);
    assert_eq!(press(&g, ADMIN, &id, json!({})).await.status, 409);
    assert_eq!(api.reopened(), 1);
    // A failure inside the API is no known end either.
    api.answer(500, 0);
    let broke = press(&g, ADMIN, &id, json!({ "again": true })).await.ok();
    assert_eq!((broke["outcome"].as_str(), broke["status"].as_u64()), (Some("unknown"), Some(500)), "{broke}");
    assert_eq!(press(&g, ADMIN, &id, json!({})).await.status, 409);
    // A refusal is an end: nothing happened, the API's answer is shown masked, and it may be tried again.
    api.answer(409, 0);
    let refused = press(&g, ADMIN, &id, json!({ "again": true })).await.ok();
    assert_eq!((refused["outcome"].as_str(), refused["status"].as_u64()), (Some("refused"), Some(409)), "{refused}");
    assert!(!refused["answer"].as_str().unwrap().contains("4111 1111"), "{refused}");
    assert_eq!(refused["call"]["state"], "open");
    api.answer(200, 0);
    assert_eq!(press(&g, ADMIN, &id, json!({})).await.ok()["outcome"], "ok");
    assert_eq!(api.reopened(), 4);
    let log = g.audit("kind=admin&limit=100").await;
    let ends: Vec<&str> = log.iter().rev().filter(|r| r["action"] == "undo.end").filter_map(|r| r["outcome"].as_str()).collect();
    assert_eq!(ends, ["unknown", "unknown", "refused", "ok"]);
    assert!(!log.iter().any(|r| r.to_string().contains("4111 1111")));
}

#[tokio::test]
async fn an_undo_is_offered_only_while_the_tool_and_its_undo_are_what_they_were() {
    let g = start().await;
    let (svc, key) = publish(&g, shop(&g, kronborg::demo::spec(1))).await;
    g.call(&key, "shop_cancelOrder", json!({ "id": 1002 })).await;
    let id = kept(&g, "shop_cancelOrder").await.unwrap();
    let digest = look(&g, ADMIN, &id).await.ok()["digest"].clone();
    // The server is turned off.
    let mut server = g.api("GET", "/servers", Value::Null).await.ok()[0].clone();
    let sid = server["id"].as_str().unwrap().to_string();
    server["enabled"] = false.into();
    g.api("PUT", &format!("/servers/{sid}"), server.clone()).await.ok();
    assert_eq!(look(&g, ADMIN, &id).await.ok()["offered"], false);
    assert_eq!(g.api("POST", &format!("/undo/{id}/run"), json!({ "digest": digest })).await.status, 409);
    server["enabled"] = true.into();
    g.api("PUT", &format!("/servers/{sid}"), server).await.ok();
    assert_eq!(look(&g, ADMIN, &id).await.ok()["offered"], true);
    // A new revision is published in which the tool says something else about itself.
    let mut spec = kronborg::demo::spec(1);
    spec["paths"]["/orders/{id}/cancel"]["post"]["x-effect"] = json!({ "state": "change" });
    let r = g.api("POST", &format!("/services/{svc}/revisions"), json!({ "spec": spec.to_string(), "base_url": g.demo_url })).await.ok();
    g.approve(r["revision"].as_str().unwrap()).await.ok();
    let page = look(&g, ADMIN, &id).await.ok();
    assert_eq!(page["offered"], false, "{page}");
    assert!(page["arguments"].is_null(), "{page}");
    assert_eq!(g.api("POST", &format!("/undo/{id}/run"), json!({ "digest": digest })).await.status, 409);
    assert_eq!(order(&g, 1002)["status"], "cancelled");
}

#[tokio::test]
async fn no_value_of_a_kept_argument_is_anywhere_but_sealed() {
    let g = start().await;
    let key = keeping(&g).await;
    let marker = "Zanzibar-7731";
    let body = json!({ "customer_id": 3, "items": [{ "sku": marker, "quantity": 1 }] });
    assert_eq!(g.call(&key, "shop_createOrder", json!({ "body": body })).await["isError"], false);
    let id = kept(&g, "shop_createOrder").await.unwrap();
    let row = g.app.db.undoable(&id).await.unwrap().unwrap();
    assert!(!row.doc.contains(marker) && !row.sealed.contains(marker));
    assert!(row.doc.contains("argument_names"));
    let everything = g.audit("limit=200").await;
    assert!(!everything.iter().any(|r| r.to_string().contains(marker)));
    let list = g.api("GET", "/runs/outside?caller=consumer:bot", Value::Null).await.ok();
    assert!(!list.to_string().contains(marker));
    // The approver's page is where it can be read.
    assert!(look(&g, ADMIN, &id).await.ok()["arguments"].to_string().contains(marker));
}

/// The sample API with a note that cancelling and reopening both allow, and a body on cancelling.
fn with_note() -> Value {
    let mut spec = kronborg::demo::spec(1);
    let note = json!([{ "name": "note", "in": "query", "required": false, "schema": { "type": "string" } }]);
    for op in ["cancel", "reopen"] {
        spec["paths"][format!("/orders/{{id}}/{op}")]["post"]["parameters"] = note.clone();
    }
    spec["paths"]["/orders/{id}/cancel"]["post"]["requestBody"] =
        json!({ "content": { "application/json": { "schema": { "type": "object", "properties": { "why": { "type": "string" } } } } } });
    spec
}

#[tokio::test]
async fn a_value_that_the_undo_does_not_require_goes_along_only_when_the_approver_adds_it() {
    let g = start().await;
    let (_, key) = publish(&g, shop(&g, with_note())).await;
    let secret = "Marmalade-4419";
    for id in [1002, 1003] {
        assert_eq!(g.call(&key, "shop_cancelOrder", json!({ "id": id, "note": secret })).await["isError"], false);
    }
    let calls = g.audit("kind=call&limit=10").await;
    let ids: Vec<&str> = calls.iter().filter_map(|r| r["detail"]["undo"]["id"].as_str()).collect();
    let page = look(&g, ADMIN, ids[0]).await.ok();
    assert!(!page["sends"].to_string().contains(secret), "{page}");
    assert_eq!(page["sends"]["lines"].as_array().unwrap().len(), 1);
    assert_eq!(page["available"]["lines"][0]["name"], "note", "{page}");
    // Pressed as it stands, the note stays behind.
    let seen = |g: &Gateway| g.demo.with(|d| d.seen.iter().filter(|(path, _)| path.contains(secret) && path.contains("reopen")).count());
    assert_eq!(press(&g, ADMIN, ids[0], json!({})).await.ok()["outcome"], "ok");
    assert_eq!(seen(&g), 0);
    // Nothing but what the page offers can be added, and not a second value for what is sent anyway.
    for name in ["body", "id", "nothing"] {
        assert_eq!(press(&g, ADMIN, ids[1], json!({ "add": [name] })).await.status, 400, "{name}");
    }
    assert_eq!(press(&g, ADMIN, ids[1], json!({ "add": ["note"] })).await.ok()["outcome"], "ok");
    assert_eq!(seen(&g), 1);
    let log = g.audit("kind=admin&limit=20").await;
    let ends: Vec<&Value> = log.iter().rev().filter(|r| r["action"] == "undo.end").collect();
    assert_eq!((&ends[0]["detail"]["arguments"], &ends[0]["detail"]["added"]), (&json!(["id"]), &json!([])));
    assert_eq!((&ends[1]["detail"]["arguments"], &ends[1]["detail"]["added"]), (&json!(["id", "note"]), &json!(["note"])));
    assert!(!log.iter().any(|r| r.to_string().contains(secret)));
}

#[tokio::test]
async fn a_server_keeps_up_to_its_limit_and_calls_past_it_run_without_an_undo() {
    let g = start().await;
    let (_, key) = publish(&g, shop(&g, with_note())).await;
    let mut server = g.api("GET", "/servers", Value::Null).await.ok()[0].clone();
    let sid = server["id"].as_str().unwrap().to_string();
    assert_eq!(server["undo_keep_mib"], 256);
    for wrong in [0, 257] {
        server["undo_keep_mib"] = wrong.into();
        assert_eq!(g.api("PUT", &format!("/servers/{sid}"), server.clone()).await.status, 400);
    }
    server["undo_keep_mib"] = 1.into();
    g.api("PUT", &format!("/servers/{sid}"), server).await.ok();
    // Each call's arguments are about 200 KiB, and a little more once sealed: three fit into 1 MiB.
    let why = "x".repeat(200 * 1024);
    for _ in 0..5 {
        assert_eq!(g.call(&key, "shop_cancelOrder", json!({ "id": 1002, "body": { "why": why } })).await["isError"], false);
    }
    let calls = g.audit("kind=call&limit=10").await;
    let kept: Vec<bool> = calls.iter().rev().map(|r| r["detail"]["undo"]["id"].is_string()).collect();
    assert_eq!(kept, [true, true, true, false, false]);
    let auditor = g.operator("ann", &["auditor"]).await;
    let says = g.api_as(&auditor, "GET", &format!("/servers/{sid}/kept-for-undo"), Value::Null).await.ok();
    assert_eq!(
        (says["calls"].as_i64(), says["full"].as_bool(), says["limit_bytes"].as_i64()),
        (Some(3), Some(true), Some(1024 * 1024)),
        "{says}"
    );
    assert!(says["bytes"].as_i64().unwrap() <= 1024 * 1024 && says["oldest"].is_string(), "{says}");
    assert!(!says.to_string().contains("xxxx"));
    // Room comes back when a call is undone.
    let first = calls.iter().rev().find_map(|r| r["detail"]["undo"]["id"].as_str()).unwrap();
    assert_eq!(press(&g, ADMIN, first, json!({})).await.ok()["outcome"], "ok");
    g.call(&key, "shop_cancelOrder", json!({ "id": 1002, "body": { "why": why } })).await;
    assert!(g.audit("kind=call&limit=1").await[0]["detail"]["undo"]["id"].is_string());
}
