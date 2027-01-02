//! Rules on a call's arguments.
//!
//! Each test is one promise: a rule holds what it says, whatever goes wrong with a rule makes the
//! call wait and never lets it through, rules only narrow, a set that waits decides nothing, and
//! no value of an argument is in a record.

mod common;
use common::*;
use serde_json::{Value, json};

const TOOL: &str = "shop_refundOrder";
const SENTENCE: &str = "Refunds over 100 need a person";

/// The sample API with a refund that takes an amount of any type, and a list.
fn spec(amount: bool) -> Value {
    let mut spec = kronborg::demo::spec(1);
    let has = &mut spec["paths"]["/orders/{id}/refund"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"];
    if amount {
        has["amount"] = json!({ "description": "How much to give back." });
    }
    has["lines"] = json!({ "type": "array", "items": { "type": "integer" } });
    spec
}

/// A gateway with that API on the server `ops`, where an approver is asked and no call waits for
/// its risk: what is held here, a rule holds. Returns the service and the agent's key.
async fn shop(g: &Gateway, server: Value) -> (String, String) {
    let new = json!({ "slug": "shop", "name": "Shop", "spec": spec(true).to_string(), "base_url": g.demo_url,
                      "auth": { "type": "header", "name": "X-Api-Key" }, "secret": kronborg::demo::API_KEY });
    let v = g.api("POST", "/services", new).await.ok();
    g.approve(v["revision"].as_str().unwrap()).await.ok();
    let (agent, key) = g.consumer("bot").await;
    let mut s = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": v["id"] }], "confirm_by": "inbox", "approval_wait_seconds": 0,
                        "confirm_at": null, "access": [{ "subject": format!("consumer:{agent}"), "max_risk": "destructive" }] });
    for (k, v) in server.as_object().unwrap() {
        s[k] = v.clone();
    }
    g.api("POST", "/servers", s).await.ok();
    (v["id"].as_str().unwrap().to_string(), key)
}

fn rule(id: &str, when: &str, effect: &str) -> Value {
    json!({ "id": id, "sentence": SENTENCE, "tools": [TOOL], "when": when, "effect": effect })
}
fn over_100() -> Value {
    rule("refunds-over-100", "args.body.amount > 100", "ask")
}

/// Proposes a set as the administrator. Returns its hash.
async fn propose(g: &Gateway, rules: Value) -> String {
    let v = g.api("PUT", "/servers/ops/policies", json!({ "rules": rules })).await.ok();
    v["waiting"]["hash"].as_str().unwrap().to_string()
}
/// Puts a set in effect on a gateway without two-person review, where its author may.
async fn in_effect(g: &Gateway, rules: Value) -> String {
    let hash = propose(g, rules).await;
    g.api("POST", "/servers/ops/policies/approve", json!({ "hash": hash })).await.ok();
    hash
}
async fn refund(g: &Gateway, key: &str, args: Value) -> Value {
    g.call(key, TOOL, args).await
}
fn status(r: &Value) -> &str {
    r["structuredContent"]["status"].as_str().unwrap_or("")
}
fn waits(r: &Value) -> bool {
    status(r) == "waiting_for_approval" && r["isError"] == json!(false)
}
fn received(g: &Gateway) -> u64 {
    g.demo.with(|d| d.received)
}
/// The newest record of a tool call.
async fn last_call(g: &Gateway) -> Value {
    g.audit("limit=50").await.into_iter().find(|r| r["kind"] == "call").expect("a call was recorded")
}

#[tokio::test]
async fn refunds_over_100_wait_for_a_person_who_reads_the_sentence() {
    let g = start().await;
    let (_, key) = shop(&g, json!({})).await;
    let set = in_effect(&g, json!([over_100()])).await;

    // Below the line the call runs, and nobody is asked.
    let before = received(&g);
    let r = refund(&g, &key, json!({ "id": 1002, "body": { "reason": "damaged", "amount": 99 } })).await;
    assert_eq!((r["isError"].clone(), received(&g)), (json!(false), before + 1), "{r}");
    assert!(last_call(&g).await["detail"]["policy"].is_null());

    // Above it the call waits, also where the amount is not a whole number.
    let r = refund(&g, &key, json!({ "id": 1003, "body": { "reason": "damaged", "amount": 100.5 } })).await;
    assert!(waits(&r), "{r}");
    assert_eq!(received(&g), before + 1, "nothing reached the API");
    let record = last_call(&g).await;
    assert_eq!(record["detail"]["policy"], json!({ "set": set, "rules": [{ "rule": "refunds-over-100", "outcome": "ask" }] }));

    // The approver reads why, in the words of the rule's author, beside the arguments.
    let inbox = g.api("GET", "/approvals", Value::Null).await.ok();
    let request = &inbox["waiting"][0];
    assert_eq!(request["held_because"], json!([SENTENCE]), "{inbox}");
    let id = request["id"].as_str().unwrap();
    let one = g.api("GET", &format!("/approvals/{id}"), Value::Null).await.ok();
    assert_eq!(one["held_because"], json!([SENTENCE]), "{one}");
    assert!(one.to_string().contains("100.5"), "the approver sees the amount: {one}");

    // Another person says yes, and the same call runs.
    let eve = g.operator("eve", &["approver"]).await;
    g.api_as(&eve, "POST", &format!("/approvals/{id}/approve"), json!({})).await.ok();
    let r = refund(&g, &key, json!({ "id": 1003, "body": { "reason": "damaged", "amount": 100.5 } })).await;
    assert_eq!((r["isError"].clone(), received(&g)), (json!(false), before + 2), "{r}");
}

#[tokio::test]
async fn whatever_goes_wrong_with_a_rule_makes_the_call_wait() {
    let g = start().await;
    let (_, key) = shop(&g, json!({})).await;
    let loops = "args.body.lines.all(a, args.body.lines.all(b, args.body.lines.all(c, a + b + c >= 0)))";
    in_effect(
        &g,
        json!([
            over_100(),
            rule("never-ends", &format!("has(args.body.lines) && !{loops}"), "ask"),
            rule("no-answer", "has(args.body.lines) ? 1 : false", "ask")
        ]),
    )
    .await;
    let before = received(&g);
    let lines: Vec<u32> = (0..400).collect();
    for (args, rule, why) in [
        // An amount sent as text is not compared with a number.
        (json!({ "id": 1002, "body": { "reason": "r", "amount": "250" } }), "refunds-over-100", "error"),
        // No amount at all.
        (json!({ "id": 1002, "body": { "reason": "r" } }), "refunds-over-100", "error"),
        // 64 million rounds would take minutes: the rule is stopped, and the call waits.
        (json!({ "id": 1002, "body": { "reason": "r", "amount": 1, "lines": lines } }), "never-ends", "limit"),
        // An answer that is neither yes nor no.
        (json!({ "id": 1002, "body": { "reason": "r", "amount": 1, "lines": [1] } }), "no-answer", "not_yes_or_no"),
    ] {
        let started = std::time::Instant::now();
        let r = refund(&g, &key, args.clone()).await;
        assert!(waits(&r), "{args}: {r}");
        assert!(started.elapsed() < std::time::Duration::from_secs(2), "the call was answered at once");
        let record = last_call(&g).await;
        let hit = record["detail"]["policy"]["rules"].as_array().unwrap().iter().find(|h| h["rule"] == rule).cloned();
        assert_eq!(hit, Some(json!({ "rule": rule, "outcome": "unevaluated", "why": why })), "{record}");
    }
    assert_eq!(received(&g), before, "none of them reached the API");
    // The approver reads that the rule could not be evaluated, and which one.
    let inbox = g.api("GET", "/approvals", Value::Null).await.ok();
    let because: Vec<String> = inbox["waiting"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|r| r["held_because"].as_array().unwrap().clone())
        .map(|b| b.as_str().unwrap().to_string())
        .collect();
    assert!(because.iter().any(|b| b == &format!("the rule could not be evaluated (refunds-over-100: {SENTENCE})")), "{because:?}");
    // The gateway goes on: a call that no rule holds runs.
    let r = refund(&g, &key, json!({ "id": 1002, "body": { "reason": "r", "amount": 5 } })).await;
    assert_eq!((r["isError"].clone(), received(&g)), (json!(false), before + 1), "{r}");
}

#[tokio::test]
async fn a_rule_that_refuses_stops_the_call_and_tells_the_caller_why() {
    let g = start().await;
    let (_, key) = shop(&g, json!({})).await;
    in_effect(&g, json!([over_100(), rule("no-refund-over-1000", "args.body.amount > 1000", "refuse")])).await;
    let before = received(&g);
    let r = refund(&g, &key, json!({ "id": 1002, "body": { "reason": "r", "amount": 5000 } })).await;
    assert_eq!(r["isError"], json!(true), "{r}");
    assert!(text(&r).contains(SENTENCE), "{r}");
    let record = last_call(&g).await;
    assert_eq!(record["outcome"], "policy_refused");
    assert_eq!(received(&g), before);
    // No approval is waiting: a refused call asks nobody.
    assert_eq!(g.api("GET", "/approvals", Value::Null).await.ok()["waiting"], json!([]));
    // A rule holds the form of a call that the API declares a preview like any other form.
    let r = refund(&g, &key, json!({ "id": 1002, "dry_run": true, "body": { "reason": "r", "amount": 500 } })).await;
    assert!(waits(&r), "{r}");
    let r = refund(&g, &key, json!({ "id": 1002, "dry_run": true, "body": { "reason": "r", "amount": 5000 } })).await;
    assert_eq!((r["isError"].clone(), received(&g)), (json!(true), before), "{r}");
}

/// Rules only narrow. Whatever a set says, a call that needed a person before still needs one.
#[tokio::test]
async fn no_rule_lets_a_call_through_that_was_held_before() {
    let g = start().await;
    // The server asks for everything that changes something, as servers do unless told otherwise.
    let (_, key) = shop(&g, json!({ "confirm_at": "write" })).await;
    let delete = json!({ "id": 1001 });
    let r = g.call(&key, "shop_deleteOrder", delete.clone()).await;
    assert!(waits(&r), "{r}");
    for rules in [
        json!([{ "id": "a", "sentence": "Never", "tools": ["*"], "when": "false", "effect": "ask" }]),
        json!([{ "id": "a", "sentence": "Read only", "tools": ["shop_deleteOrder"], "when": "args.id < 0", "effect": "refuse" }]),
    ] {
        in_effect(&g, rules).await;
        let r = g.call(&key, "shop_deleteOrder", delete.clone()).await;
        assert!(waits(&r), "{r}");
        assert!(g.demo.with(|d| d.orders.contains_key(&1001)));
    }
    // There is no effect that lets through, and no other word is taken for one.
    for effect in ["allow", "run", "skip"] {
        let r = g.api("PUT", "/servers/ops/policies", json!({ "rules": [rule("a", "true", effect)] })).await;
        assert_eq!(r.status, 422, "{}", r.body);
    }
}

/// An agent that an administrator exempted from confirmation is held by a rule all the same.
#[tokio::test]
async fn a_rule_holds_a_caller_that_is_exempt_from_confirmation() {
    let g = start().await;
    let (svc, _) = shop(&g, json!({ "slug": "other" })).await;
    let (agent, key) = g.consumer("trusted").await;
    let server = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }], "confirm_by": "inbox", "approval_wait_seconds": 0,
                         "access": [{ "subject": format!("consumer:{agent}"), "max_risk": "destructive", "skip_confirmation": true }] });
    g.api("POST", "/servers", server).await.ok();
    let before = received(&g);
    let r = refund(&g, &key, json!({ "id": 1003, "body": { "reason": "r", "amount": 500 } })).await;
    assert_eq!((r["isError"].clone(), received(&g)), (json!(false), before + 1), "exempt, and no rule yet: {r}");
    in_effect(&g, json!([over_100()])).await;
    let r = refund(&g, &key, json!({ "id": 1003, "body": { "reason": "r", "amount": 500 } })).await;
    assert!(waits(&r), "{r}");
    assert_eq!(received(&g), before + 1);
}

/// Where the person at the client confirms, they read the sentence too.
#[tokio::test]
async fn the_person_at_the_client_reads_the_sentence() {
    let g = start().await;
    let (_, key) = shop(&g, json!({ "confirm_by": "client" })).await;
    in_effect(&g, json!([over_100()])).await;
    let params = json!({ "name": TOOL, "arguments": { "id": 1003, "body": { "reason": "r", "amount": 500 } },
                         "_meta": { "io.modelcontextprotocol/clientCapabilities": { "elicitation": { "form": {} } } } });
    let r = g.rpc(&key, "tools/call", params).await.ok()["result"].clone();
    let message = r["inputRequests"]
        .as_object()
        .and_then(|o| o.values().next())
        .map(|q| q["params"]["message"].as_str().unwrap_or_default().to_string());
    assert!(message.as_deref().is_some_and(|m| m.contains(&format!("Held because: {SENTENCE}"))), "{r}");
}

#[tokio::test]
async fn a_waiting_set_changes_no_outcome_and_counts_what_it_would_have_done() {
    let g = start().await;
    let (_, key) = shop(&g, json!({})).await;
    let set = propose(&g, json!([over_100(), rule("none-over-1000", "args.body.amount > 1000", "refuse")])).await;
    let before = received(&g);
    for amount in [json!(99), json!(100.5), json!(5000), json!("250")] {
        let r = refund(&g, &key, json!({ "id": 1002, "body": { "reason": "r", "amount": amount } })).await;
        assert_eq!(r["isError"], json!(false), "{amount}: {r}");
        assert!(!waits(&r), "{amount}: {r}");
    }
    assert_eq!(received(&g), before + 4, "every call ran");
    // The record of a call says what the waiting set would have done, and nothing of the call.
    let record = last_call(&g).await;
    assert_eq!(record["outcome"], "ok");
    assert!(record["detail"]["policy"].is_null());
    assert_eq!(record["detail"]["policy_shadow"]["set"], set);
    assert_eq!(
        record["detail"]["policy_shadow"]["rules"][0],
        json!({ "rule": "refunds-over-100", "outcome": "unevaluated", "why": "error" })
    );
    // The reviewer sees the counts before deciding.
    let v = g.api("GET", "/servers/ops/policies", Value::Null).await.ok();
    assert_eq!(v["live"], Value::Null);
    assert_eq!(
        v["waiting"]["would"],
        json!({ "seen": 4, "rules": [{ "rule": "refunds-over-100", "ask": 2, "refuse": 0, "unevaluated": 1 },
                                      { "rule": "none-over-1000", "ask": 0, "refuse": 1, "unevaluated": 1 }] })
    );
    // Turned down, it is gone, and so are its counts.
    g.api("POST", "/servers/ops/policies/reject", json!({ "hash": set, "note": "too wide" })).await.ok();
    let v = g.api("GET", "/servers/ops/policies", Value::Null).await.ok();
    assert_eq!((v["live"].clone(), v["waiting"].clone()), (Value::Null, Value::Null));
    let again = propose(&g, json!([over_100(), rule("none-over-1000", "args.body.amount > 1000", "refuse")])).await;
    assert_eq!(again, set, "the same rules have the same hash");
    assert_eq!(g.api("GET", "/servers/ops/policies", Value::Null).await.ok()["waiting"]["would"]["seen"], 0);
}

#[tokio::test]
async fn under_two_person_review_the_author_of_a_set_cannot_approve_it() {
    let g = start_with(&["--two-person-review"]).await;
    let pat = g.operator("pat", &["publisher"]).await;
    let new = json!({ "slug": "shop", "name": "Shop", "spec": spec(true).to_string(), "base_url": g.demo_url,
                      "auth": { "type": "header", "name": "X-Api-Key" }, "secret": kronborg::demo::API_KEY });
    let v = g.api_as(&pat, "POST", "/services", new).await.ok();
    g.approve(v["revision"].as_str().unwrap()).await.ok();
    let (agent, key) = g.consumer("bot").await;
    let server = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": v["id"] }], "confirm_by": "inbox", "approval_wait_seconds": 0,
                         "confirm_at": null, "access": [{ "subject": format!("consumer:{agent}"), "max_risk": "destructive" }] });
    g.api("POST", "/servers", server).await.ok();

    // Only an administrator proposes, and nobody approves their own.
    let r = g.api_as(&pat, "PUT", "/servers/ops/policies", json!({ "rules": [over_100()] })).await;
    assert_eq!(r.status, 403, "{}", r.body);
    let first = propose(&g, json!([over_100()])).await;
    let r = g.api("POST", "/servers/ops/policies/approve", json!({ "hash": first })).await;
    assert_eq!(r.status, 403, "{}", r.body);
    let before = received(&g);
    let r = refund(&g, &key, json!({ "id": 1003, "body": { "reason": "r", "amount": 500 } })).await;
    assert_eq!((r["isError"].clone(), received(&g)), (json!(false), before + 1), "nothing is in effect yet: {r}");
    let rita = g.operator("rita", &["reviewer"]).await;
    let v = g.api_as(&rita, "POST", "/servers/ops/policies/approve", json!({ "hash": first, "note": "read" })).await.ok();
    assert_eq!((v["live"]["hash"].as_str(), v["live"]["decided_by"].as_str()), (Some(first.as_str()), Some("operator:rita")));
    assert!(waits(&refund(&g, &key, json!({ "id": 1003, "body": { "reason": "r", "amount": 500 } })).await));

    // A set that is changed after its approval is another set. It waits, and the approved one stays in effect.
    let looser = propose(&g, json!([rule("refunds-over-100", "args.body.amount > 100000", "ask")])).await;
    assert_ne!(looser, first);
    let v = g.api("GET", "/servers/ops/policies", Value::Null).await.ok();
    assert_eq!(
        (v["live"]["hash"].as_str(), v["waiting"]["hash"].as_str(), &v["waiting"]["yours"]),
        (Some(first.as_str()), Some(looser.as_str()), &json!(true))
    );
    assert!(
        waits(&refund(&g, &key, json!({ "id": 1002, "body": { "reason": "r", "amount": 500 } })).await),
        "the approved rule still holds"
    );
    // A reviewer who read one set cannot approve another by it: the author changed it meanwhile.
    let other = propose(&g, json!([rule("refunds-over-100", "args.body.amount > 100001", "ask")])).await;
    let r = g.api_as(&rita, "POST", "/servers/ops/policies/approve", json!({ "hash": looser })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(waits(&refund(&g, &key, json!({ "id": 1002, "body": { "reason": "r", "amount": 501 } })).await));
    // Taking every rule away is a change like any other, and waits for the second person too.
    let none = propose(&g, json!([])).await;
    assert_ne!(none, other);
    assert_eq!(g.api("POST", "/servers/ops/policies/approve", json!({ "hash": none })).await.status, 403);
    assert!(waits(&refund(&g, &key, json!({ "id": 1002, "body": { "reason": "r", "amount": 502 } })).await));
    g.api_as(&rita, "POST", "/servers/ops/policies/approve", json!({ "hash": none })).await.ok();
    let before = received(&g);
    let r = refund(&g, &key, json!({ "id": 1002, "body": { "reason": "r", "amount": 503 } })).await;
    assert_eq!((r["isError"].clone(), received(&g)), (json!(false), before + 1), "{r}");

    // Every step is in the audit log, with the set's hash and the rules' names.
    let actions: Vec<String> = g
        .audit("limit=200")
        .await
        .iter()
        .filter_map(|r| r["action"].as_str().filter(|a| a.starts_with("policy.")).map(String::from))
        .collect();
    assert_eq!(actions.iter().filter(|a| *a == "policy.proposed").count(), 4, "{actions:?}");
    assert_eq!(actions.iter().filter(|a| *a == "policy.approved").count(), 2, "{actions:?}");
}

#[tokio::test]
async fn a_set_that_cannot_hold_what_it_says_is_not_stored() {
    let g = start().await;
    shop(&g, json!({})).await;
    let put = async |rules: Value| g.api("PUT", "/servers/ops/policies", json!({ "rules": rules })).await;
    for (rules, says) in [
        (json!([rule("a", "args.body.amount >", "ask")]), "cannot be read"),
        (json!([rule("a", "amount > 100", "ask")]), "names amount"),
        (json!([rule("a", "args.amount > 100", "ask")]), "the argument amount"),
        (json!([rule("a", "args.body.ammount > 100", "ask")]), "the argument body.ammount"),
        (json!([rule("a", "args['body']['ammount'] > 100", "ask")]), "the argument body.ammount"),
        (json!([{ "id": "a", "sentence": SENTENCE, "tools": ["shop_refundOrders"], "when": "true", "effect": "ask" }]), "does not have"),
        (
            json!([{ "id": "a", "sentence": SENTENCE, "tools": ["*"], "when": "args.body.amount > 1", "effect": "ask" }]),
            "the argument body,",
        ),
        (json!([{ "id": "a", "sentence": "", "tools": [TOOL], "when": "true", "effect": "ask" }]), "needs a sentence"),
        (json!([{ "id": "a", "sentence": SENTENCE, "tools": [], "when": "true", "effect": "ask" }]), "names no tool"),
        (json!([{ "id": "Not A Slug", "sentence": SENTENCE, "tools": [TOOL], "when": "true", "effect": "ask" }]), "rule's id"),
        (json!([over_100(), over_100()]), "Two rules"),
        (json!([rule("a", &format!("args.body.amount > 1{}", " || args.body.amount > 1".repeat(200)), "ask")]), "at most 2000"),
    ] {
        let r = put(rules.clone()).await;
        assert_eq!(r.status, 400, "{rules}: {}", r.body);
        assert!(r.body["error"].as_str().unwrap().contains(says), "{}", r.body);
    }
    let many: Vec<Value> = (0..101).map(|i| rule(&format!("r{i}"), "args.body.amount > 100", "ask")).collect();
    assert_eq!(put(json!(many)).await.status, 400);
    assert_eq!(g.api("GET", "/servers/ops/policies", Value::Null).await.ok()["waiting"], Value::Null);
    // The file form is the same set.
    let file = format!(
        "rules:\n  - id: refunds-over-100\n    sentence: {SENTENCE}\n    tools: [{TOOL}]\n    when: args.body.amount > 100\n    effect: ask\n"
    );
    let v = g.api("PUT", "/servers/ops/policies", json!({ "file": file })).await.ok();
    assert_eq!(v["waiting"]["hash"].as_str().unwrap(), kronborg::policies::hash(&[serde_json::from_value(over_100()).unwrap()]));
    assert!(v["waiting"]["file"].as_str().unwrap().contains("when: args.body.amount > 100"), "{v}");
}

/// A new revision takes the argument away that a rule names. The reviewer of the revision is shown
/// the rule, and once the revision is live the tool's calls wait until the rules are changed.
#[tokio::test]
async fn a_rule_about_an_argument_that_is_gone_makes_its_calls_wait() {
    let g = start().await;
    let (svc, key) = shop(&g, json!({})).await;
    in_effect(&g, json!([over_100()])).await;
    let r = g.api("POST", &format!("/services/{svc}/revisions"), json!({ "spec": spec(false).to_string() })).await.ok();
    let revision = r["revision"].as_str().unwrap().to_string();
    let shown = g.api("GET", &format!("/revisions/{revision}"), Value::Null).await.ok();
    assert_eq!(
        shown["rules"],
        json!([{ "server": "ops", "state": "in effect", "rule": "refunds-over-100", "sentence": SENTENCE, "effect": "ask",
                 "tool": TOOL, "removed": false, "gone": ["body.amount"] }])
    );
    g.approve(&revision).await.ok();
    let before = received(&g);
    let r = refund(&g, &key, json!({ "id": 1002, "body": { "reason": "r" } })).await;
    assert!(waits(&r), "{r}");
    assert_eq!(received(&g), before);
    let record = last_call(&g).await;
    assert_eq!(
        record["detail"]["policy"]["rules"],
        json!([{ "rule": "refunds-over-100", "outcome": "unevaluated", "why": "argument_gone" }])
    );
    let v = g.api("GET", "/servers/ops/policies", Value::Null).await.ok();
    assert!(v["live"]["rules"][0]["notes"][0].as_str().unwrap().contains("no longer has the argument body.amount"), "{v}");
    // The same set cannot be proposed again, and a set without the rule lets the calls run.
    in_effect(&g, json!([])).await;
    let r = refund(&g, &key, json!({ "id": 1002, "body": { "reason": "r" } })).await;
    assert_eq!((r["isError"].clone(), received(&g)), (json!(false), before + 1), "{r}");
}

/// No value of an argument is in any record that a rule caused, or in what the metrics say.
#[tokio::test]
async fn no_value_of_an_argument_is_recorded() {
    let g = start().await;
    let (_, key) = shop(&g, json!({})).await;
    in_effect(&g, json!([over_100(), rule("by-reason", "args.body.reason.contains('zebra')", "refuse")])).await;
    propose(&g, json!([rule("later", "args.body.amount > 5", "ask")])).await;
    for args in [
        json!({ "id": 1002, "body": { "reason": "quagga-7731", "amount": 48151.62 } }),
        json!({ "id": 1002, "body": { "reason": "quagga-7731", "amount": "48151.62" } }),
        json!({ "id": 1002, "body": { "reason": "zebra quagga-7731", "amount": 6 } }),
    ] {
        refund(&g, &key, args).await;
    }
    let records = g.audit("limit=200").await;
    assert!(records.iter().any(|r| r["outcome"] == "policy_refused"));
    let all = serde_json::to_string(&records).unwrap();
    for value in ["quagga", "7731", "48151", "zebra"] {
        // The condition of a rule is nobody's argument, and is not in a record either.
        assert!(!all.contains(value), "{value} is in a record");
    }
    let metrics = g.app.metrics.render();
    assert!(metrics.contains("kronborg_policy_outcomes_total{outcome=\"ask\"} 1"), "{metrics}");
    assert!(metrics.contains("kronborg_policy_outcomes_total{outcome=\"refuse\"} 1"));
    assert!(metrics.contains("kronborg_policy_outcomes_total{outcome=\"unevaluated\"} 1"));
    assert!(!metrics.contains("quagga") && !metrics.contains("48151"));
}

/// A set approved through one replica holds calls at the other, and what a waiting set would have
/// done is counted across both.
#[tokio::test]
async fn both_replicas_hold_what_was_approved_and_count_together() {
    let g = start().await;
    let (_, key) = shop(&g, json!({})).await;
    let (other, url) = g.second(&[]).await;
    let set = propose(&g, json!([over_100()])).await;
    other.refresh().await.unwrap();
    for base in [&g.url, &url] {
        let r = g
            .rpc_to(
                base,
                &key,
                "tools/call",
                json!({ "name": TOOL, "arguments": { "id": 1002, "body": { "reason": "r", "amount": 500 } } }),
            )
            .await
            .ok();
        assert_eq!(r["result"]["isError"], json!(false), "{r}");
    }
    kronborg::policies::flush(&other).await;
    let v = g.api("GET", "/servers/ops/policies", Value::Null).await.ok();
    assert_eq!(
        v["waiting"]["would"],
        json!({ "seen": 2, "rules": [{ "rule": "refunds-over-100", "ask": 2, "refuse": 0, "unevaluated": 0 }] })
    );
    g.api("POST", "/servers/ops/policies/approve", json!({ "hash": set })).await.ok();
    other.refresh().await.unwrap();
    for base in [&g.url, &url] {
        let r = g
            .rpc_to(
                base,
                &key,
                "tools/call",
                json!({ "name": TOOL, "arguments": { "id": 1002, "body": { "reason": "r", "amount": 500 } } }),
            )
            .await
            .ok();
        assert!(waits(&r["result"]), "{r}");
    }
    // The approval's record keeps what the set would have done, as numbers.
    let approved = g.audit("limit=50").await.into_iter().find(|r| r["action"] == "policy.approved").unwrap();
    assert_eq!(approved["detail"]["would"]["seen"], 2);
}

/// A rule that comes into effect while a call is held open for its approver refuses that call:
/// a person's yes does not outweigh a rule that refuses.
#[tokio::test]
async fn a_held_call_is_refused_by_a_rule_that_came_meanwhile() {
    let g = start().await;
    let (_, key) = shop(&g, json!({ "approval_wait_seconds": 20 })).await;
    in_effect(&g, json!([over_100()])).await;
    let eve = g.operator("eve", &["approver"]).await;
    let before = received(&g);
    let held = refund(&g, &key, json!({ "id": 1003, "body": { "reason": "r", "amount": 500 } }));
    let approver = async {
        let mut request = String::new();
        let started = std::time::Instant::now();
        while request.is_empty() {
            assert!(started.elapsed() < std::time::Duration::from_secs(10), "the request did not show up");
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            request = g.api("GET", "/approvals", Value::Null).await.ok()["waiting"][0]["id"].as_str().unwrap_or("").to_string();
        }
        in_effect(&g, json!([over_100(), rule("none-over-300", "args.body.amount > 300", "refuse")])).await;
        g.api_as(&eve, "POST", &format!("/approvals/{request}/approve"), json!({})).await.ok();
    };
    let (r, ()) = tokio::join!(held, approver);
    assert_eq!((r["isError"].clone(), received(&g)), (json!(true), before), "{r}");
    assert!(text(&r).contains("A rule of this server refuses this call"), "{r}");
    let record = last_call(&g).await;
    assert_eq!(
        (record["outcome"].as_str(), record["detail"]["policy"]["rules"][1]["outcome"].as_str()),
        (Some("policy_refused"), Some("refuse")),
        "{record}"
    );
}

/// Rules are a server's own. The same tool on another server is not held by them.
#[tokio::test]
async fn the_rules_of_one_server_hold_nothing_on_another() {
    let g = start().await;
    let (svc, key) = shop(&g, json!({})).await;
    let bot = g.api("GET", "/consumers", Value::Null).await.ok()[0]["id"].as_str().unwrap().to_string();
    let free = json!({ "slug": "free", "name": "Free", "members": [{ "service_id": svc }], "confirm_by": "inbox", "approval_wait_seconds": 0,
                       "confirm_at": null, "access": [{ "subject": format!("consumer:{bot}"), "max_risk": "destructive" }] });
    g.api("POST", "/servers", free).await.ok();
    in_effect(&g, json!([over_100()])).await;
    let params = json!({ "name": TOOL, "arguments": { "id": 1003, "body": { "reason": "r", "amount": 500 } },
                         "_meta": { "io.modelcontextprotocol/protocolVersion": MODERN, "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "1" },
                                    "io.modelcontextprotocol/clientCapabilities": {} } });
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params }).to_string();
    let headers = [("mcp-protocol-version", MODERN), ("mcp-method", "tools/call"), ("mcp-name", TOOL)];
    let before = received(&g);
    let r = g.send("free", &key, &headers, body.clone()).await.ok()["result"].clone();
    assert_eq!((r["isError"].clone(), received(&g)), (json!(false), before + 1), "{r}");
    let r = g.send("ops", &key, &headers, body).await.ok()["result"].clone();
    assert!(waits(&r), "{r}");
    assert_eq!(g.api("GET", "/servers/free/policies", Value::Null).await.ok()["live"], Value::Null);
}

/// A reviewer accepted the API's claim that a form of the call only previews, so that form is not
/// confirmed for its risk. A rule holds it all the same: the claim is the API's.
#[tokio::test]
async fn a_rule_holds_the_preview_form_of_a_call_too() {
    let g = start().await;
    let new = json!({ "slug": "shop", "name": "Shop", "spec": spec(true).to_string(), "base_url": g.demo_url,
                      "auth": { "type": "header", "name": "X-Api-Key" }, "secret": kronborg::demo::API_KEY });
    let v = g.api("POST", "/services", new).await.ok();
    let revision = v["revision"].as_str().unwrap();
    g.api(
        "PATCH",
        &format!("/revisions/{revision}"),
        json!({ "overrides": { "refundOrder": { "accept_effect": true, "accept_preview": true } } }),
    )
    .await
    .ok();
    g.approve(revision).await.ok();
    let (agent, key) = g.consumer("bot").await;
    let server = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": v["id"] }], "confirm_by": "inbox", "approval_wait_seconds": 0,
                         "access": [{ "subject": format!("consumer:{agent}"), "max_risk": "destructive" }] });
    g.api("POST", "/servers", server).await.ok();
    let preview = json!({ "id": 1003, "dry_run": true, "body": { "reason": "r", "amount": 500 } });
    let r = refund(&g, &key, preview.clone()).await;
    assert_eq!(r["isError"], json!(false), "{r}");
    assert!(!waits(&r), "a preview is not confirmed for its risk: {r}");
    assert_eq!(last_call(&g).await["detail"]["preview"], true);
    in_effect(&g, json!([over_100()])).await;
    let r = refund(&g, &key, preview).await;
    assert!(waits(&r), "{r}");
}

/// Names without the service in front are other names, and a rule names a tool by its name. A rule
/// whose tool is called otherwise would hold nothing, and nobody would have decided that.
#[tokio::test]
async fn a_server_change_that_renames_tools_is_refused_while_a_rule_names_them() {
    let g = start().await;
    let (_, key) = shop(&g, json!({})).await;
    in_effect(&g, json!([over_100()])).await;
    let server = async || g.api("GET", "/servers", Value::Null).await.ok()[0].clone();
    let plain = async || {
        let mut s = server().await;
        s["prefix_names"] = json!(false);
        g.api("PUT", "/servers/ops", s).await
    };
    let over = json!({ "id": 1003, "body": { "reason": "r", "amount": 500 } });

    // The set in effect names the tool: the change is refused with the rule and the name, and nothing changed.
    let r = plain().await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("refunds-over-100 (shop_refundOrder)"), "{}", r.body);
    assert!(g.tools(&key).await.contains(&TOOL.to_string()));
    assert!(waits(&refund(&g, &key, over.clone()).await));
    // A change that renames nothing is made as before.
    let mut named = server().await;
    named["name"] = json!("Operations");
    g.api("PUT", "/servers/ops", named).await.ok();

    // A set that names no tool by its name is in effect, and the old rule waits: still refused, for the set that waits.
    let any = json!({ "id": "every-refund", "sentence": SENTENCE, "tools": ["*"], "effect": "ask",
                      "when": "tool == 'shop_refundOrder' || tool == 'refundOrder'" });
    in_effect(&g, json!([any])).await;
    let waiting = propose(&g, json!([over_100()])).await;
    let r = plain().await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("refunds-over-100 (shop_refundOrder)"), "{}", r.body);

    // After the set was changed the change works, and the rule that names no tool holds the renamed one.
    g.api("POST", "/servers/ops/policies/reject", json!({ "hash": waiting })).await.ok();
    plain().await.ok();
    let tools = g.tools(&key).await;
    assert!(tools.contains(&"refundOrder".to_string()) && !tools.contains(&TOOL.to_string()), "{tools:?}");
    let before = received(&g);
    let r = g.call(&key, "refundOrder", over).await;
    assert!(waits(&r) && received(&g) == before, "{r}");
}
