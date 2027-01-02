//! The gateway's setup as files: what `kronborg export` writes and what `kronborg plan` says.

mod common;

use common::{ADMIN, start};
use kronborg::demo;
use kronborg::files::{self, Plan, Setup, When};
use serde_json::{Value, json};
use std::path::Path;

fn allow() -> files::Allow {
    files::Allow::default()
}

fn read(dir: &Path, name: &str) -> String {
    std::fs::read_to_string(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn edit(dir: &Path, name: &str, from: &str, to: &str) {
    let text = read(dir, name);
    assert!(text.contains(from), "{name} has no `{from}`:\n{text}");
    std::fs::write(dir.join(name), text.replacen(from, to, 1)).unwrap();
}

/// The lines of a plan as `object field: widening when`, for reading in a test.
fn lines(p: &Plan) -> Vec<String> {
    // The note that a named secret is not sent is on every plan of a service with one. It has its own test.
    p.lines
        .iter()
        .filter(|l| !(l.field == "secret" && l.when == When::Note))
        .map(|l| format!("{} {} {}{}{:?}", l.action, l.object, l.field, if l.widening { " WIDENS " } else { " " }, l.when))
        .collect()
}

#[tokio::test]
async fn an_export_holds_the_setup_and_no_secret_and_a_plan_of_it_has_nothing_to_do() {
    let g = start().await;
    let (_, key) = g.ready(json!({ "rate_per_minute": 30, "redact": ["personal"] })).await;
    let at = files::Gateway::new(&g.url, ADMIN);
    let dir = tempfile::tempdir().unwrap();
    let written = files::export(&at, dir.path()).await.unwrap();
    assert_eq!(written, ["agents/bot.yaml", "servers/ops.yaml", "services/shop.yaml"]);

    // Nothing that opens a door is in a file: the API's key, the agent's key, the operator's token.
    let all: String = written.iter().map(|f| read(dir.path(), f)).collect();
    for secret in [demo::API_KEY, key.as_str(), ADMIN] {
        assert!(!all.contains(secret), "a secret is in the files:\n{all}");
    }
    // What is there: the service by where its definition is read and how calls sign in, with a
    // reference in place of the secret; the server with its service and its agent by slug.
    let service = read(dir.path(), "services/shop.yaml");
    for part in [
        "slug: shop",
        &format!("url: {}/openapi.json", g.demo_url),
        "type: header",
        "name: X-Api-Key",
        "secret: env:SHOP_SECRET",
        "reviewed: ",
    ] {
        assert!(service.contains(part), "no `{part}` in:\n{service}");
    }
    let server = read(dir.path(), "servers/ops.yaml");
    for part in ["service: shop", "subject: agent:bot", "max_risk: destructive", "rate_per_minute: 30", "- personal"] {
        assert!(server.contains(part), "no `{part}` in:\n{server}");
    }
    assert!(!server.contains("svc_") && !server.contains("con_"), "an id of this gateway is in a file:\n{server}");

    // The same setup gives the same bytes, and what is read back is what was written.
    let again = tempfile::tempdir().unwrap();
    files::export(&at, again.path()).await.unwrap();
    for f in &written {
        assert_eq!(read(dir.path(), f), read(again.path(), f), "{f}");
    }
    assert_eq!(Setup::read(dir.path()).unwrap(), at.setup().await.unwrap());

    // So a plan of the export has nothing to do, and says so.
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!((lines(&plan), plan.exit_code()), (vec![], 0));
    assert!(plan.text().starts_with("Nothing to do"));
    // Neither command changed anything or left a record of a change.
    // Reading the log leaves a record of the test harness itself, which is not counted.
    let actions =
        |r: Vec<Value>| r.iter().filter_map(|r| r["action"].as_str().map(String::from)).filter(|a| a != "test.flush").collect::<Vec<_>>();
    let before = actions(g.audit("limit=1000").await);
    files::export(&at, again.path()).await.unwrap();
    files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!(actions(g.audit("limit=1000").await), before);
}

#[tokio::test]
async fn a_plan_says_what_the_files_would_change_when_and_whether_it_lets_more_through() {
    let g = start().await;
    g.ready(json!({ "access": [{ "subject": "authenticated", "max_risk": "read", "tools": ["shop_get_*"] }], "confirm_at": "write", "confirm_by": "inbox", "rate_per_minute": 30, "redact": ["personal"] }))
        .await;
    let at = files::Gateway::new(&g.url, ADMIN);
    let dir = tempfile::tempdir().unwrap();
    files::export(&at, dir.path()).await.unwrap();

    // Changes that let nothing more through: a name, a tighter rule, a lower limit.
    edit(dir.path(), "servers/ops.yaml", "name: Ops", "name: Operations");
    edit(dir.path(), "servers/ops.yaml", "rate_per_minute: 30", "rate_per_minute: 10");
    edit(dir.path(), "agents/bot.yaml", "daily_quota: 0", "daily_quota: 500");
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!(
        lines(&plan),
        ["change agents/bot daily_quota AtOnce", "change servers/ops name AtOnce", "change servers/ops rate_per_minute AtOnce"],
        "{}",
        plan.text()
    );
    assert_eq!(plan.exit_code(), 2);

    // Changes that let more through, each marked: a higher risk, more tools, asking later, a higher
    // limit, less masked, a new subject, an agent's limit lifted.
    edit(dir.path(), "servers/ops.yaml", "max_risk: read", "max_risk: write");
    edit(dir.path(), "servers/ops.yaml", "- shop_get_*", "- shop_*");
    edit(dir.path(), "servers/ops.yaml", "confirm_at: write", "confirm_at: destructive");
    edit(dir.path(), "servers/ops.yaml", "confirm_by: inbox", "confirm_by: client_or_inbox");
    edit(dir.path(), "servers/ops.yaml", "rate_per_minute: 10", "rate_per_minute: 0");
    edit(dir.path(), "servers/ops.yaml", "redact:\n- personal", "redact: []");
    edit(dir.path(), "servers/ops.yaml", "access:\n", "access:\n- subject: group:everyone\n  max_risk: read\n");
    edit(dir.path(), "agents/bot.yaml", "daily_quota: 500", "daily_quota: 0");
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    let wide: Vec<String> = lines(&plan).into_iter().filter(|l| l.contains("WIDENS")).collect();
    assert_eq!(
        wide,
        [
            "change servers/ops access WIDENS AtOnce",
            "change servers/ops access WIDENS AtOnce",
            "change servers/ops access WIDENS AtOnce",
            "change servers/ops confirm_at WIDENS AtOnce",
            "change servers/ops confirm_by WIDENS AtOnce",
            "change servers/ops redact WIDENS AtOnce",
            "change servers/ops rate_per_minute WIDENS AtOnce",
        ],
        "{}",
        plan.text()
    );
    assert_eq!(plan.exit_code(), 3);
    assert!(plan.text().contains("WIDENS") && plan.text().contains("group:everyone may call, up to read"), "{}", plan.text());
    let machine = files::machine(&plan);
    assert_eq!(
        (&machine["exit_code"], &machine["widening"], machine["lines"].as_array().map(Vec::len)),
        (&json!(3), &json!(7), Some(plan.lines.len()))
    );
    // The agent's limit is back where the gateway has it: no line.
    assert!(!lines(&plan).iter().any(|l| l.contains("agents/bot")), "{:?}", lines(&plan));

    // A definition from another address is a revision for a reviewer, never in effect by the files alone.
    edit(dir.path(), "services/shop.yaml", "/openapi.json", "/openapi.json?v=2");
    // A new agent, and a server and a service that the files no longer have: listed, and they stay.
    std::fs::write(dir.path().join("agents/night.yaml"), "slug: night\nname: Night shift\n").unwrap();
    std::fs::remove_file(dir.path().join("servers/ops.yaml")).unwrap();
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!(
        lines(&plan),
        ["change services/shop definition.url Waits", "add agents/night  AtOnce", "remove servers/ops  Note"],
        "{}",
        plan.text()
    );
    assert_eq!(plan.exit_code(), 2);
    // Only what the gateway has and the files do not: nothing to do, and the line is still there to read.
    let only = tempfile::tempdir().unwrap();
    let plan = files::plan_for(&at, only.path(), allow()).await.unwrap();
    assert_eq!((plan.exit_code(), plan.lines.len(), plan.lines.iter().all(|l| l.when == When::Note)), (0, 3, true));

    // Nothing above changed the gateway.
    assert_eq!(g.api("GET", "/servers", Value::Null).await.ok()[0]["name"], "Ops");
    assert_eq!(g.api("GET", "/agents", Value::Null).await.ok().as_array().map(Vec::len), Some(1));
}

#[tokio::test]
async fn a_file_that_cannot_be_read_whole_stops_the_plan_and_names_the_file() {
    let g = start().await;
    g.ready(json!({})).await;
    let at = files::Gateway::new(&g.url, ADMIN);
    let dir = tempfile::tempdir().unwrap();
    files::export(&at, dir.path()).await.unwrap();
    let good = read(dir.path(), "servers/ops.yaml");
    for (what, text) in [
        ("a field this version does not know", good.replacen("name: Ops", "name: Ops\nmax_risk_for_all: destructive", 1)),
        ("a risk that does not exist", good.replacen("max_risk: destructive", "max_risk: everything", 1)),
        ("a slug other than the file's name", good.replacen("slug: ops", "slug: other", 1)),
        ("text that is not YAML", "slug: [ops".to_string()),
    ] {
        std::fs::write(dir.path().join("servers/ops.yaml"), text).unwrap();
        let e = files::plan_for(&at, dir.path(), allow()).await.expect_err(what).to_string();
        assert!(e.contains("servers/ops.yaml"), "{what}: {e}");
    }
    // A token that may not read the setup gets the gateway's refusal, not a plan.
    std::fs::write(dir.path().join("servers/ops.yaml"), good).unwrap();
    let e = files::plan_for(&files::Gateway::new(&g.url, "kbo_not-a-token"), dir.path(), allow()).await.expect_err("no token").to_string();
    assert!(e.contains("401"), "{e}");
}

/// The records of changes, newest first, as `action apply-digest-or-dash`.
async fn changes(g: &common::Gateway) -> Vec<String> {
    g.audit("limit=1000")
        .await
        .iter()
        .filter(|r| r["kind"] == "admin" && r["action"] != "test.flush")
        .map(|r| format!("{} {}", r["action"].as_str().unwrap(), r["detail"]["apply"].as_str().unwrap_or("-")))
        .collect()
}

#[tokio::test]
async fn apply_makes_the_changes_of_the_plan_and_every_record_names_the_run() {
    let g = start().await;
    g.ready(json!({ "access": [{ "subject": "authenticated", "max_risk": "read" }], "rate_per_minute": 30 })).await;
    let mut at = files::Gateway::new(&g.url, ADMIN);
    let dir = tempfile::tempdir().unwrap();
    files::export(&at, dir.path()).await.unwrap();

    // Nothing to do is nothing done, and no record.
    let before = changes(&g).await;
    let did = files::apply(&mut at, dir.path(), allow(), None).await.unwrap();
    assert_eq!((did.done.len(), &did.refused, changes(&g).await == before), (0, &None, true));

    // A name, a lower limit, a new agent that the server's rule names by its slug.
    edit(dir.path(), "servers/ops.yaml", "name: Ops", "name: Operations");
    edit(dir.path(), "servers/ops.yaml", "rate_per_minute: 30", "rate_per_minute: 10");
    edit(dir.path(), "servers/ops.yaml", "access:\n", "access:\n- subject: agent:bot\n  max_risk: read\n");
    std::fs::write(dir.path().join("agents/night.yaml"), "slug: night\nname: Night shift\nowner: Support\n").unwrap();
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    // A rule for one more subject lets more through, so nothing at all is done without the word for it.
    assert_eq!(plan.exit_code(), 3);
    let did = files::apply(&mut at, dir.path(), allow(), None).await.unwrap();
    assert!(
        did.done.is_empty() && did.refused.as_deref().is_some_and(|w| w.contains("--allow-widening") && w.contains("agent:bot may call")),
        "{did:?}"
    );
    assert_eq!(changes(&g).await, before, "a refused run changes nothing");
    assert_eq!(g.api("GET", "/servers", Value::Null).await.ok()[0]["name"], "Ops");

    let did = files::apply(&mut at, dir.path(), files::Allow { widening: true, ..allow() }, None).await.unwrap();
    assert_eq!(did.done, ["agents/night: added, without a key", "servers/ops: changed"], "{did:?}");
    let server = g.api("GET", "/servers", Value::Null).await.ok()[0].clone();
    assert_eq!((&server["name"], &server["rate_per_minute"]), (&json!("Operations"), &json!(10)));
    // The rule names the agent as the gateway knows it, by its id.
    let bot =
        g.api("GET", "/agents", Value::Null).await.ok().as_array().unwrap().iter().find(|a| a["slug"] == "bot").unwrap()["id"].clone();
    assert!(server["access"].as_array().unwrap().iter().any(|r| r["subject"] == format!("agent:{}", bot.as_str().unwrap())), "{server}");
    // The new agent has no key: the files cannot hold one and apply does not make one.
    assert_eq!(
        g.api("GET", "/agents", Value::Null).await.ok().as_array().unwrap().iter().find(|a| a["slug"] == "night").unwrap()["keys"],
        json!([])
    );

    // Each change is the record it would be by hand, and names the run by the digest of the files.
    let after = changes(&g).await;
    assert_eq!(did.run.len(), 64);
    assert_eq!(after[..2], [format!("server.update {}", did.run), format!("consumer.create {}", did.run)], "{after:?}");
    assert_eq!(after[2..], before[..]);
    // The same change by hand names no run, and a header that is not a digest names none either.
    g.api("PUT", "/consumers/night", json!({ "slug": "night", "name": "Night shift", "owner": "Support" })).await.ok();
    let odd = g
        .http
        .put(format!("{}/api/consumers/night", g.url))
        .bearer_auth(ADMIN)
        .header("x-kronborg-apply", "Ada's own words")
        .json(&json!({ "slug": "night", "name": "Night shift", "owner": "Support" }));
    assert_eq!(odd.send().await.unwrap().status(), 200);
    assert_eq!(changes(&g).await[..2], ["consumer.update -", "consumer.update -"]);

    // What was applied is what the gateway has: the plan is empty now.
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!((lines(&plan), plan.exit_code()), (vec![], 0), "{}", plan.text());
}

#[tokio::test]
async fn apply_never_approves_and_never_sends_a_secret_it_was_not_given() {
    let g = start().await;
    g.ready(json!({})).await;
    let mut at = files::Gateway::new(&g.url, ADMIN);
    let dir = tempfile::tempdir().unwrap();
    files::export(&at, dir.path()).await.unwrap();

    // A second service, from the first one's file. Its secret is named, not written.
    let books = read(dir.path(), "services/shop.yaml").replace("slug: shop", "slug: books").replace("name: Shop", "name: Books");
    let reviewed = books.lines().find(|l| l.trim_start().starts_with("reviewed:")).unwrap().to_string();
    let books = books.replace(&format!("{reviewed}\n"), "");
    std::fs::write(dir.path().join("services/books.yaml"), books.replace("env:SHOP_SECRET", "env:KRONBORG_TEST_NO_SUCH_VARIABLE")).unwrap();
    // The secret cannot be read where the command runs: the run stops before its first change.
    let before = changes(&g).await;
    let e = files::apply(&mut at, dir.path(), allow(), None).await.expect_err("no secret").to_string();
    assert!(e.contains("services/books") && e.contains("KRONBORG_TEST_NO_SUCH_VARIABLE"), "{e}");
    assert_eq!(changes(&g).await, before);

    // Named from a variable that is set here. Its value is sent to the gateway and is in no output.
    std::fs::write(dir.path().join("services/books.yaml"), books.replace("env:SHOP_SECRET", "env:CARGO_MANIFEST_DIR")).unwrap();
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!(lines(&plan), ["add services/books  Waits"]);
    let did = files::apply(&mut at, dir.path(), allow(), None).await.unwrap();
    assert_eq!(did.done, ["services/books: added. Its first revision waits for a reviewer"]);
    assert!(!format!("{did:?}{}", plan.text()).contains(env!("CARGO_MANIFEST_DIR")));
    // It waits: apply approved nothing, and the author of the revision is whoever applied.
    let all = g.api("GET", "/services", Value::Null).await.ok();
    let service = all.as_array().unwrap().iter().find(|s| s["slug"] == "books").unwrap().clone();
    assert!(service["live"].is_null() && service["pending"]["number"] == 1, "{service}");
    assert!(!changes(&g).await.iter().any(|c| c.starts_with("revision.approve") && c.ends_with(&did.run)));
    let created = g.audit("limit=1000").await.into_iter().find(|r| r["action"] == "service.create" && r["target"] == "books").unwrap();
    assert_eq!((&created["actor"], &created["detail"]["apply"]), (&json!("operator:bootstrap"), &json!(did.run)));

    // Asked again, nothing is sent a second time: what waits is not stacked.
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!((lines(&plan), plan.exit_code()), (vec![], 0), "{}", plan.text());
    let did = files::apply(&mut at, dir.path(), allow(), None).await.unwrap();
    assert!(did.done.is_empty(), "{did:?}");

    // Another address for a live service is a revision for a reviewer, once. While it waits, the
    // plan says so and a second run sends no second revision.
    edit(dir.path(), "services/shop.yaml", &format!("base_url: {}", g.demo_url), &format!("base_url: {}/v2", g.demo_url));
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!(lines(&plan), ["change services/shop base_url Waits"]);
    let did = files::apply(&mut at, dir.path(), allow(), None).await.unwrap();
    assert_eq!(did.done, ["services/shop: a revision with the new address waits for a reviewer"]);
    let shop = |all: Value| all.as_array().unwrap().iter().find(|s| s["slug"] == "shop").unwrap().clone();
    let waiting = shop(g.api("GET", "/services", Value::Null).await.ok());
    assert_eq!((&waiting["live"]["base_url"], &waiting["pending"]["number"]), (&json!(g.demo_url), &json!(2)), "{waiting}");
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!((lines(&plan), plan.exit_code()), (vec!["change services/shop base_url Note".to_string()], 4), "{}", plan.text());
    assert!(plan.text().contains("Revision 2 already waits for a reviewer"), "{}", plan.text());
    let did = files::apply(&mut at, dir.path(), allow(), None).await.unwrap();
    assert!(did.done.is_empty(), "{did:?}");
    assert_eq!(shop(g.api("GET", "/services", Value::Null).await.ok())["pending"]["number"], 2);
}

#[tokio::test]
async fn apply_removes_only_when_told_twice_and_applies_only_the_plan_that_was_shown() {
    let g = start().await;
    g.ready(json!({})).await;
    g.consumer("night").await;
    let mut at = files::Gateway::new(&g.url, ADMIN);
    let dir = tempfile::tempdir().unwrap();
    files::export(&at, dir.path()).await.unwrap();
    std::fs::remove_file(dir.path().join("agents/night.yaml")).unwrap();

    // Without --prune it is listed and stays.
    let did = files::apply(&mut at, dir.path(), allow(), None).await.unwrap();
    assert_eq!((did.done.len(), did.refused), (0, None));
    // With --prune alone an agent is not removed: it needs the second word.
    let plan = files::plan_for(&at, dir.path(), files::Allow { prune: true, ..allow() }).await.unwrap();
    assert_eq!(lines(&plan), ["remove agents/night  AtOnce"]);
    let did = files::apply(&mut at, dir.path(), files::Allow { prune: true, ..allow() }, None).await.unwrap();
    assert!(did.refused.as_deref().is_some_and(|w| w.contains("--allow-remove") && w.contains("agents/night")), "{did:?}");
    assert_eq!(g.api("GET", "/agents", Value::Null).await.ok().as_array().map(Vec::len), Some(2));

    // A saved plan is applied only to the gateway and the files it was made from.
    let saved = files::machine(&plan);
    let both = files::Allow { prune: true, remove: true, ..allow() };
    g.api("PUT", "/consumers/bot", json!({ "slug": "bot", "name": "Bot, renamed by hand" })).await.ok();
    let did = files::apply(&mut at, dir.path(), both, Some(&saved)).await.unwrap();
    assert!(did.refused.as_deref().is_some_and(|w| w.contains("gateway has changed")), "{did:?}");
    g.api("PUT", "/consumers/bot", json!({ "slug": "bot", "name": "bot" })).await.ok();
    edit(dir.path(), "servers/ops.yaml", "name: Ops", "name: Operations");
    let did = files::apply(&mut at, dir.path(), both, Some(&saved)).await.unwrap();
    assert!(did.refused.as_deref().is_some_and(|w| w.contains("files are not the ones")), "{did:?}");
    edit(dir.path(), "servers/ops.yaml", "name: Operations", "name: Ops");
    assert_eq!(g.api("GET", "/agents", Value::Null).await.ok().as_array().map(Vec::len), Some(2), "nothing was removed so far");

    // Unchanged on both sides, it is applied, and the removal is recorded with the run.
    let did = files::apply(&mut at, dir.path(), both, Some(&saved)).await.unwrap();
    assert_eq!(did.done, ["agents/night: removed"], "{did:?}");
    assert_eq!(changes(&g).await[0], format!("consumer.delete {}", did.run));
    assert_eq!(files::plan_for(&at, dir.path(), files::Allow { prune: true, ..allow() }).await.unwrap().exit_code(), 0);
}

#[tokio::test]
async fn what_one_gateway_has_is_applied_to_an_empty_one_and_the_plan_says_what_is_left_out() {
    let (a, b) = (start().await, start().await);
    a.ready(json!({ "rate_per_minute": 30 })).await;
    let dir = tempfile::tempdir().unwrap();
    files::export(&files::Gateway::new(&a.url, ADMIN), dir.path()).await.unwrap();
    // The export proposes a name for the secret. Here it is read from a variable that is set.
    edit(dir.path(), "services/shop.yaml", "env:SHOP_SECRET", "env:CARGO_MANIFEST_DIR");

    let mut at = files::Gateway::new(&b.url, ADMIN);
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    // A server that somebody may call is a new way in, and the plan marks it.
    assert_eq!(lines(&plan), ["add services/shop  Waits", "add agents/bot  AtOnce", "add servers/ops  WIDENS AtOnce"], "{}", plan.text());
    assert!(plan.text().contains("Its secret is read from env:CARGO_MANIFEST_DIR and stored"), "{}", plan.text());
    let did = files::apply(&mut at, dir.path(), files::Allow { widening: true, ..allow() }, None).await.unwrap();
    assert_eq!(did.done.len(), 3, "{did:?}");

    // The second gateway has the setup. What the files cannot carry is left out, and the plan says it:
    // the tools were reviewed at the first gateway and wait for a reviewer at this one, the agent has no key.
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!((lines(&plan), plan.exit_code()), (vec!["change services/shop definition.reviewed Note".to_string()], 0), "{}", plan.text());
    let services = b.api("GET", "/services", Value::Null).await.ok();
    assert!(services[0]["live"].is_null() && services[0]["pending"]["number"] == 1, "{services}");
    let server = b.api("GET", "/servers", Value::Null).await.ok()[0].clone();
    assert_eq!((&server["rate_per_minute"], &server["members"][0]["service_id"]), (&json!(30), &services[0]["id"]));
    assert_eq!(b.api("GET", "/agents", Value::Null).await.ok()[0]["keys"], json!([]));
    // Exported again from the second gateway, the files are the same but for what was reviewed there.
    let again = tempfile::tempdir().unwrap();
    files::export(&at, again.path()).await.unwrap();
    for f in ["servers/ops.yaml", "agents/bot.yaml"] {
        assert_eq!(read(dir.path(), f), read(again.path(), f), "{f}");
    }
}

#[tokio::test]
async fn apply_is_held_to_the_role_of_its_token_and_to_two_person_review() {
    let g = common::start_with(&["--two-person-review"]).await;
    // Under two-person review one person registers the API and another approves it.
    let sam = g.operator("sam", &["publisher"]).await;
    let shop = json!({ "slug": "shop", "name": "Shop", "source_url": format!("{}/openapi.json", g.demo_url),
        "auth": { "type": "header", "name": "X-Api-Key" }, "secret": demo::API_KEY });
    let v = g.api_as(&sam, "POST", "/services", shop).await.ok();
    g.approve(v["revision"].as_str().unwrap()).await.ok();
    g.api("POST", "/servers", json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": v["id"] }], "access": [] })).await.ok();
    let dir = tempfile::tempdir().unwrap();
    files::export(&files::Gateway::new(&g.url, ADMIN), dir.path()).await.unwrap();

    // A publisher may change a service and may not change a server: exactly as by hand.
    let publisher = g.operator("pia", &["publisher"]).await;
    let mut at = files::Gateway::new(&g.url, &publisher);
    edit(dir.path(), "services/shop.yaml", "name: Shop", "name: Shop, renamed");
    edit(dir.path(), "servers/ops.yaml", "name: Ops", "name: Operations");
    let e = format!("{:#}", files::apply(&mut at, dir.path(), allow(), None).await.expect_err("no role for servers"));
    assert!(e.contains("403") && e.contains("servers/ops") && e.contains("services/shop: changed"), "{e}");
    assert_eq!(g.api("GET", "/servers", Value::Null).await.ok()[0]["name"], "Ops");
    assert_eq!(g.api("GET", "/services", Value::Null).await.ok()[0]["name"], "Shop, renamed");
    edit(dir.path(), "servers/ops.yaml", "name: Operations", "name: Ops");

    // Another way to sign in at a live service waits, and a secret is stored again only when asked.
    let before = changes(&g).await;
    let did = files::apply(&mut at, dir.path(), allow(), None).await.unwrap();
    assert!(did.done.is_empty() && changes(&g).await == before, "{did:?}");
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert!(plan.text().contains("env:SHOP_SECRET is not read and nothing is sent"), "{}", plan.text());
    edit(dir.path(), "services/shop.yaml", "env:SHOP_SECRET", "env:CARGO_MANIFEST_DIR");
    let asked = files::Allow { set_secrets: true, ..allow() };
    // Under two-person review the credential of a live service is not a publisher's to replace.
    // The plan says so before, and the gateway refuses it exactly as by hand. The value is in neither.
    let plan = files::plan_for(&at, dir.path(), asked).await.unwrap();
    assert_eq!(lines(&plan), ["change services/shop secret AtOnce"], "{}", plan.text());
    assert!(plan.text().contains("needs the admin role, which this token does not have"), "{}", plan.text());
    let e = format!("{:#}", files::apply(&mut at, dir.path(), asked, None).await.expect_err("not a publisher's"));
    assert!(e.contains("403") && e.contains("needs the admin role") && !e.contains(env!("CARGO_MANIFEST_DIR")), "{e}");
    // An administrator's run stores it, and the record has the run and no value.
    let mut admin = files::Gateway::new(&g.url, ADMIN);
    let plan = files::plan_for(&admin, dir.path(), asked).await.unwrap();
    assert!(!plan.text().contains("admin role") && !plan.text().contains(env!("CARGO_MANIFEST_DIR")), "{}", plan.text());
    let did = files::apply(&mut admin, dir.path(), asked, None).await.unwrap();
    assert_eq!(did.done, ["services/shop: how calls sign in was stored"]);
    let stored = g.audit("limit=1000").await.into_iter().find(|r| r["action"] == "service.credential" && r["outcome"] == "ok").unwrap();
    assert_eq!(stored["detail"]["apply"], json!(did.run), "{stored}");
    assert!(!json!(g.audit("limit=1000").await).to_string().contains(env!("CARGO_MANIFEST_DIR")));

    // Another way to send the credential is another setting under tools that are in use: it waits for a
    // second person even when an administrator applies it, the plan says so before, and the service
    // keeps what it had. While it waits, the plan notes it and apply sends nothing more.
    edit(dir.path(), "services/shop.yaml", "name: X-Api-Key", "name: X-Key");
    let plan = files::plan_for(&admin, dir.path(), allow()).await.unwrap();
    assert_eq!(lines(&plan), ["change services/shop auth Waits", "change services/shop secret Waits"], "{}", plan.text());
    let did = files::apply(&mut admin, dir.path(), allow(), None).await.unwrap();
    assert_eq!(did.done, ["services/shop: how calls sign in was stored and waits for a second person"]);
    assert_eq!(g.api("GET", "/services", Value::Null).await.ok()[0]["auth"]["name"], "X-Api-Key");
    let plan = files::plan_for(&admin, dir.path(), allow()).await.unwrap();
    assert_eq!((lines(&plan), plan.exit_code()), (vec!["change services/shop auth Note".to_string()], 4), "{}", plan.text());
    assert!(files::apply(&mut admin, dir.path(), allow(), None).await.unwrap().done.is_empty());
    edit(dir.path(), "services/shop.yaml", "name: X-Key", "name: X-Api-Key");

    // The same definition at another address: read at once, and nothing waits because nothing differs.
    edit(dir.path(), "services/shop.yaml", "env:CARGO_MANIFEST_DIR", "env:SHOP_SECRET");
    edit(dir.path(), "services/shop.yaml", "/openapi.json", "/openapi.json?again=1");
    let did = files::apply(&mut at, dir.path(), allow(), None).await.unwrap();
    assert_eq!(did.done[1], "services/shop: the definition was read from its new address and holds what was reviewed", "{did:?}");
    // Another address for the calls is a revision. It waits, and whoever applied it cannot approve it.
    edit(dir.path(), "services/shop.yaml", &format!("base_url: {}", g.demo_url), &format!("base_url: {}/v2", g.demo_url));
    let did = files::apply(&mut at, dir.path(), allow(), None).await.unwrap();
    assert_eq!(did.done, ["services/shop: a revision with the new address waits for a reviewer"], "{did:?}");
    let service = g.api("GET", "/services", Value::Null).await.ok()[0].clone();
    let pending = service["pending"]["id"].as_str().unwrap_or_else(|| panic!("nothing waits: {service}"));
    let r = g.api("GET", &format!("/revisions/{pending}"), Value::Null).await.ok();
    let own = g.api_as(&publisher, "POST", &format!("/revisions/{pending}/approve"), json!({ "content_hash": r["content_hash"] })).await;
    assert_eq!(own.status, 403, "{}", own.body);
    assert!(!changes(&g).await.iter().any(|c| c.starts_with("revision.approve") && !c.ends_with('-')));
}

#[tokio::test]
async fn a_definition_beside_the_files_is_the_source_and_a_change_of_it_becomes_a_revision() {
    let g = start().await;
    let mut at = files::Gateway::new(&g.url, ADMIN);
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("services")).unwrap();
    let document = g.http.get(format!("{}/openapi.json", g.demo_url)).send().await.unwrap().text().await.unwrap();
    std::fs::write(dir.path().join("services/books.definition"), &document).unwrap();
    let file = format!("slug: books\nname: Books\nkind: http\ndefinition:\n  file: books.definition\nbase_url: {}\n", g.demo_url);
    std::fs::write(dir.path().join("services/books.yaml"), &file).unwrap();

    // Added with the document that lies beside its file.
    let did = files::apply(&mut at, dir.path(), allow(), None).await.unwrap();
    assert_eq!(did.done, ["services/books: added. Its first revision waits for a reviewer"]);
    let books = || async { g.api("GET", "/services", Value::Null).await.ok()[0].clone() };
    let first = books().await;
    assert!(first["pending"]["number"] == 1 && first["source_url"] == "", "{first}");
    assert_eq!(files::plan_for(&at, dir.path(), allow()).await.unwrap().lines, vec![], "what waits holds exactly the document");
    g.approve(first["pending"]["id"].as_str().unwrap()).await.ok();
    assert_eq!(files::plan_for(&at, dir.path(), allow()).await.unwrap().lines, vec![]);

    // The export names the file and what was reviewed of it, and cannot write the document: the gateway does not keep it.
    let out = tempfile::tempdir().unwrap();
    files::export(&at, out.path()).await.unwrap();
    let exported = read(out.path(), "services/books.yaml");
    assert!(exported.contains("file: books.definition") && exported.contains("reviewed: "), "{exported}");
    assert!(!out.path().join("services/books.definition").exists());
    let plan = files::plan_for(&at, out.path(), allow()).await.unwrap();
    assert_eq!((lines(&plan), plan.exit_code()), (vec!["change services/books definition.file Note".to_string()], 0), "{}", plan.text());

    // The document changes: the plan compares what it holds, and apply sends it as a revision that waits.
    let changed = document.replacen("\"summary\":", "\"summary\": \"Changed in the repository\", \"x-was\":", 1);
    assert_ne!(changed, document);
    std::fs::write(dir.path().join("services/books.definition"), &changed).unwrap();
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!(lines(&plan), ["change services/books definition.file Waits"], "{}", plan.text());
    let did = files::apply(&mut at, dir.path(), allow(), None).await.unwrap();
    assert_eq!(did.done, ["services/books: a revision with the definition beside the files waits for a reviewer"]);
    let second = books().await;
    assert_eq!((&second["live"]["number"], &second["pending"]["number"]), (&json!(1), &json!(2)), "{second}");
    assert_eq!(files::plan_for(&at, dir.path(), allow()).await.unwrap().lines, vec![]);

    // A name that leads out of the directory is not followed, and a document that cannot be used stops the plan.
    std::fs::write(dir.path().join("services/books.yaml"), file.replace("file: books.definition", "file: ../../books.definition")).unwrap();
    let e = files::plan_for(&at, dir.path(), allow()).await.expect_err("a path").to_string();
    assert!(e.contains("not a path"), "{e}");
    std::fs::write(dir.path().join("services/books.yaml"), &file).unwrap();
    std::fs::write(dir.path().join("services/books.definition"), "not a definition").unwrap();
    let e = files::plan_for(&at, dir.path(), allow()).await.expect_err("no definition").to_string();
    assert!(e.contains("books.definition") && e.contains("cannot be used"), "{e}");
}

/// A gateway with an agent, a model provider with a credential, a route and a budget.
async fn with_models(g: &common::Gateway) -> String {
    let (agent, _) = g.consumer("bot").await;
    let provider = json!({ "slug": "oa", "name": "Models here", "format": "openai", "base_url": format!("http://{}/v1", common::NOWHERE),
        "models": ["small", "large"], "prices": { "small": { "input": 0.5, "output": 1.5 } }, "secret": "sk-a-credential-that-stays-here" });
    g.api("POST", "/model-providers", provider).await.ok();
    let route = json!({ "slug": "llm", "name": "Models", "providers": ["oa"],
        "access": [{ "subject": format!("agent:{agent}"), "models": ["small"] }] });
    g.api("POST", "/model-routes", route).await.ok();
    g.second_person_approves_route("llm").await;
    g.api("PUT", "/agents/bot/budget", json!({ "daily_tokens": 100_000, "daily_cost": 2.5 })).await.ok();
    agent
}

#[tokio::test]
async fn model_providers_routes_and_budgets_are_in_the_files_and_a_wider_one_is_marked() {
    let g = start().await;
    let agent = with_models(&g).await;
    let mut at = files::Gateway::new(&g.url, ADMIN);
    let dir = tempfile::tempdir().unwrap();
    let written = files::export(&at, dir.path()).await.unwrap();
    assert_eq!(written, ["agents/bot.yaml", "model-providers/oa.yaml", "model-routes/llm.yaml"]);
    let all: String = written.iter().map(|f| read(dir.path(), f)).collect();
    // The credential is a reference, and the route names its provider and its agent by slug.
    assert!(!all.contains("sk-a-credential") && !all.contains(&agent) && !all.contains("mpr_"), "{all}");
    for part in ["secret: env:OA_SECRET", "subject: agent:bot", "- oa", "daily_tokens: 100000", "daily_cost: 2.5", "input: 0.5"] {
        assert!(all.contains(part), "no `{part}` in:\n{all}");
    }
    assert_eq!(Setup::read(dir.path()).unwrap(), at.setup().await.unwrap());
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!((lines(&plan), plan.exit_code()), (vec![], 0), "{}", plan.text());
    // The credential's line says that it is not read, and why.
    assert!(plan.text().contains("env:OA_SECRET is not read and nothing is sent"), "{}", plan.text());

    // Less is not marked: a lower budget, a model taken away, a subject with fewer models.
    edit(dir.path(), "agents/bot.yaml", "daily_tokens: 100000", "daily_tokens: 500");
    edit(dir.path(), "model-providers/oa.yaml", "- large\n", "");
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!(
        (lines(&plan), plan.exit_code()),
        (vec!["change agents/bot model_budget.daily_tokens AtOnce".to_string(), "change model-providers/oa models AtOnce".to_string()], 2),
        "{}",
        plan.text()
    );
    // More is: a higher budget or none, a model more, a subject more, more models for a subject, a route turned on.
    edit(dir.path(), "agents/bot.yaml", "daily_tokens: 500", "daily_tokens: 0");
    edit(dir.path(), "agents/bot.yaml", "daily_cost: 2.5", "daily_cost: 3");
    edit(dir.path(), "model-providers/oa.yaml", "- small\n", "- small\n- huge\n");
    edit(dir.path(), "model-routes/llm.yaml", "  models:\n  - small\n", "- subject: authenticated\n  models:\n  - small\n");
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!(
        lines(&plan),
        [
            "change agents/bot model_budget.daily_tokens WIDENS AtOnce",
            "change agents/bot model_budget.daily_cost WIDENS AtOnce",
            "change model-providers/oa models WIDENS AtOnce",
            "change model-routes/llm access WIDENS AtOnce",
            "change model-routes/llm access WIDENS AtOnce",
        ],
        "{}",
        plan.text()
    );
    assert_eq!(plan.exit_code(), 3);
    assert!(plan.text().contains("these models may be used from now on: huge"), "{}", plan.text());
    // A route that is turned on is a way in again; one that is turned off is not.
    g.api(
        "PUT",
        "/model-routes/llm",
        json!({ "slug": "llm", "name": "Models", "enabled": false, "providers": ["oa"],
        "access": [{ "subject": format!("agent:{agent}"), "models": ["small"] }] }),
    )
    .await
    .ok();
    let on = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert!(lines(&on).contains(&"change model-routes/llm enabled WIDENS AtOnce".to_string()), "{}", on.text());
    edit(dir.path(), "model-routes/llm.yaml", "enabled: true", "enabled: false");
    g.api(
        "PUT",
        "/model-routes/llm",
        json!({ "slug": "llm", "name": "Models", "enabled": true, "providers": ["oa"],
        "access": [{ "subject": format!("agent:{agent}"), "models": ["small"] }] }),
    )
    .await
    .ok();
    let off = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert!(lines(&off).contains(&"change model-routes/llm enabled AtOnce".to_string()), "{}", off.text());
    edit(dir.path(), "model-routes/llm.yaml", "enabled: false", "enabled: true");

    // Apply refuses them without the flag and names them, and nothing is changed.
    let before = at.setup().await.unwrap();
    let did = files::apply(&mut at, dir.path(), allow(), None).await.unwrap();
    let why = did.refused.expect("refused");
    assert!(why.contains("--allow-widening") && why.contains("model-routes/llm access") && why.contains("agents/bot"), "{why}");
    assert_eq!(at.setup().await.unwrap(), before);
    // With it they are made, each with a record that names the run, and the credential is not touched.
    let stored = g.api("GET", "/model-providers/oa", Value::Null).await.ok()["credential"]["at"].clone();
    let did = files::apply(&mut at, dir.path(), files::Allow { widening: true, ..allow() }, None).await.unwrap();
    assert_eq!(did.refused, None);
    let run = did.run.clone();
    let mine: Vec<String> = changes(&g).await.into_iter().filter(|c| c.ends_with(&run)).collect();
    let mut kinds: Vec<&str> = mine.iter().map(|c| c.split(' ').next().unwrap()).collect();
    kinds.sort();
    assert_eq!(kinds, ["agent.budget", "model_provider.update", "model_route.update"], "{mine:?}");
    let provider = g.api("GET", "/model-providers/oa", Value::Null).await.ok();
    assert_eq!((&provider["credential"]["at"], &provider["models"]), (&stored, &json!(["small", "huge"])));
    let route = g.api("GET", "/model-routes/llm", Value::Null).await.ok();
    assert_eq!(
        route["access"],
        json!([{ "subject": format!("agent:{agent}"), "models": [] }, { "subject": "authenticated", "models": ["small"] }])
    );
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!((lines(&plan), plan.exit_code()), (vec![], 0), "{}", plan.text());
}

#[tokio::test]
async fn models_go_to_an_empty_gateway_with_a_credential_read_where_the_command_runs() {
    let (a, b) = (start().await, start().await);
    with_models(&a).await;
    let dir = tempfile::tempdir().unwrap();
    files::export(&files::Gateway::new(&a.url, ADMIN), dir.path()).await.unwrap();

    // A credential that is named and not there stops the run before the first change.
    let mut at = files::Gateway::new(&b.url, ADMIN);
    let e = files::apply(&mut at, dir.path(), files::Allow { widening: true, ..allow() }, None).await.expect_err("no variable");
    assert!(format!("{e:#}").contains("OA_SECRET"), "{e:#}");
    assert_eq!(changes(&b).await, Vec::<String>::new());

    edit(dir.path(), "model-providers/oa.yaml", "env:OA_SECRET", "env:CARGO_MANIFEST_DIR");
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!(
        lines(&plan),
        ["add agents/bot  AtOnce", "add model-providers/oa  AtOnce", "add model-routes/llm  WIDENS AtOnce"],
        "{}",
        plan.text()
    );
    assert!(plan.text().contains("Its credential is read from env:CARGO_MANIFEST_DIR and stored"), "{}", plan.text());
    let did = files::apply(&mut at, dir.path(), files::Allow { widening: true, ..allow() }, None).await.unwrap();
    assert_eq!(did.refused, None);

    // The second gateway has all of it under its own ids, with the credential stored and the budget set.
    let provider = b.api("GET", "/model-providers/oa", Value::Null).await.ok();
    assert_eq!((&provider["credential"]["stored"], &provider["credential"]["usable"]), (&json!(true), &json!(true)));
    let agent = b.api("GET", "/agents", Value::Null).await.ok()[0]["id"].clone();
    let route = b.api("GET", "/model-routes/llm", Value::Null).await.ok();
    assert_eq!(
        (&route["providers"][0], &route["access"][0]["subject"]),
        (&provider["id"], &json!(format!("agent:{}", agent.as_str().unwrap())))
    );
    assert_eq!(b.api("GET", "/agents/bot/budget", Value::Null).await.ok()["budget"], json!({ "daily_tokens": 100_000, "daily_cost": 2.5 }));
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!((lines(&plan), plan.exit_code()), (vec![], 0), "{}", plan.text());
    // No value of the credential is in what the run said or in a record.
    let secret = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let records = serde_json::to_string(&b.audit("limit=1000").await).unwrap();
    assert!(!records.contains(&secret) && !format!("{did:?}").contains(&secret));

    // Another host: the stored credential is for the old one, so the plan says that it is sent again, and it is.
    edit(dir.path(), "model-providers/oa.yaml", "127.0.0.1:1/v1", "localhost:1/v1");
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!(
        lines(&plan),
        ["change model-providers/oa base_url WIDENS AtOnce", "change model-providers/oa secret AtOnce"],
        "{}",
        plan.text()
    );
    assert!(plan.text().contains("is not sent to the new one") && plan.text().contains("stored again for the host"), "{}", plan.text());
    // Prompts would go elsewhere: refused without the flag, with the provider as it was.
    let did = files::apply(&mut at, dir.path(), allow(), None).await.unwrap();
    assert!(did.refused.expect("refused").contains("model-providers/oa base_url"));
    assert_eq!(b.api("GET", "/model-providers/oa", Value::Null).await.ok()["base_url"], json!(format!("http://{}/v1", common::NOWHERE)));
    files::apply(&mut at, dir.path(), files::Allow { widening: true, ..allow() }, None).await.unwrap();
    let provider = b.api("GET", "/model-providers/oa", Value::Null).await.ok();
    assert_eq!((&provider["credential"]["usable"], &provider["credential"]["host"]), (&json!(true), &json!("http://localhost:1")));

    // What the files no longer have goes only when told twice, the route before the provider it uses.
    std::fs::remove_file(dir.path().join("model-routes/llm.yaml")).unwrap();
    std::fs::remove_file(dir.path().join("model-providers/oa.yaml")).unwrap();
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!(lines(&plan), ["remove model-routes/llm  Note", "remove model-providers/oa  Note"]);
    let did = files::apply(&mut at, dir.path(), files::Allow { prune: true, ..allow() }, None).await.unwrap();
    assert!(did.refused.expect("refused").contains("--allow-remove"));
    let did = files::apply(&mut at, dir.path(), files::Allow { prune: true, remove: true, ..allow() }, None).await.unwrap();
    assert_eq!(did.refused, None);
    assert_eq!(b.api("GET", "/model-providers", Value::Null).await.ok(), json!([]));
    assert_eq!(b.api("GET", "/model-routes", Value::Null).await.ok(), json!([]));
}

#[tokio::test]
async fn a_token_without_the_admin_role_is_told_by_the_plan_and_refused_by_the_gateway() {
    let g = start().await;
    with_models(&g).await;
    let dir = tempfile::tempdir().unwrap();
    files::export(&files::Gateway::new(&g.url, ADMIN), dir.path()).await.unwrap();
    edit(dir.path(), "model-providers/oa.yaml", "- small\n", "- small\n- huge\n");
    let reviewer = g.operator("rita", &["reviewer"]).await;
    let mut at = files::Gateway::new(&g.url, &reviewer);
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert!(plan.text().contains("needs the admin role, which this token does not have"), "{}", plan.text());
    let e = files::apply(&mut at, dir.path(), files::Allow { widening: true, ..allow() }, None).await.expect_err("refused");
    assert!(format!("{e:#}").contains("403"), "{e:#}");
    assert_eq!(g.api("GET", "/model-providers/oa", Value::Null).await.ok()["models"], json!(["small", "large"]));
}

#[tokio::test]
async fn under_two_person_review_a_providers_new_address_is_applied_as_a_change_that_waits() {
    let g = common::start_with(&["--two-person-review"]).await;
    with_models(&g).await;
    let mut at = files::Gateway::new(&g.url, ADMIN);
    let dir = tempfile::tempdir().unwrap();
    files::export(&at, dir.path()).await.unwrap();
    edit(dir.path(), "model-providers/oa.yaml", "127.0.0.1:1/v1", "localhost:1/v1");
    edit(dir.path(), "model-providers/oa.yaml", "env:OA_SECRET", "env:CARGO_MANIFEST_DIR");
    edit(dir.path(), "model-providers/oa.yaml", "name: Models here", "name: Models there");

    // The plan says before that both wait, and marks the address.
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!(
        lines(&plan),
        [
            "change model-providers/oa name AtOnce",
            "change model-providers/oa base_url WIDENS Waits",
            "change model-providers/oa secret Waits"
        ],
        "{}",
        plan.text()
    );
    let did = files::apply(&mut at, dir.path(), files::Allow { widening: true, ..allow() }, None).await.unwrap();
    assert_eq!(
        did.done,
        [
            "model-providers/oa: changed. Where its prompts go waits for a second person",
            "model-providers/oa: its credential waits for a second person, to be stored"
        ]
    );
    // The name is in effect; prompts go where they went, and one change waits with the new credential in it.
    let p = g.api("GET", "/model-providers/oa", Value::Null).await.ok();
    assert_eq!(
        (&p["name"], &p["base_url"], &p["credential_change"]["credential"]),
        (&json!("Models there"), &json!(format!("http://{}/v1", common::NOWHERE)), &json!("new")),
        "{p}"
    );
    let mark = p["credential_change"]["mark"].clone();

    // While it waits, the plan notes it and a second run sends nothing, so the change and its credential stay as stored.
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!((lines(&plan), plan.exit_code()), (vec!["change model-providers/oa base_url Note".to_string()], 4), "{}", plan.text());
    assert!(plan.text().contains("already waits for a second person"), "{}", plan.text());
    assert!(files::apply(&mut at, dir.path(), allow(), None).await.unwrap().done.is_empty());
    assert_eq!(g.api("GET", "/model-providers/oa", Value::Null).await.ok()["credential_change"]["mark"], mark);

    // Apply never approves. Once a second person has, the gateway has what the files say.
    let second = g.operator("rita", &["reviewer"]).await;
    g.api_as(&second, "POST", "/model-providers/oa/approve-credential-change", json!({ "mark": mark })).await.ok();
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!((lines(&plan), plan.exit_code()), (vec![], 0), "{}", plan.text());
    assert!(!json!(g.audit("limit=1000").await).to_string().contains(env!("CARGO_MANIFEST_DIR")));
}

/// Rules on arguments are in the files, and the files never put one in effect: apply proposes a set
/// that waits at the gateway, and only a person there approves it.
#[tokio::test]
async fn rules_on_arguments_are_in_the_files_and_apply_proposes_them_and_never_approves() {
    let g = start().await;
    let (_, key) = g.ready(json!({ "confirm_by": "inbox", "approval_wait_seconds": 0, "confirm_at": null })).await;
    let mut at = files::Gateway::new(&g.url, ADMIN);
    let dir = tempfile::tempdir().unwrap();
    let written = files::export(&at, dir.path()).await.unwrap();
    assert!(!written.iter().any(|f| f.starts_with("rules/")), "{written:?}");
    let policies = async || g.api("GET", "/servers/ops/policies", Value::Null).await.ok();
    let refund = async || g.call(&key, "shop_refundOrder", json!({ "id": 1003, "body": { "reason": "r" } })).await;
    let held = |r: &Value| r["structuredContent"]["status"] == "waiting_for_approval";
    let rules = |p: &Plan| p.lines.iter().filter(|l| l.object.starts_with("rules/")).map(|l| (l.when, l.text.clone())).collect::<Vec<_>>();

    // A changed rules file: the plan says that it waits for a person, and it is no widening.
    let file = "server: ops\nrules:\n- id: every-refund\n  sentence: A person looks at every refund\n  tools: [shop_refundOrder]\n  when: 'true'\n  effect: ask\n";
    std::fs::write(dir.path().join("rules/ops.yaml"), file).unwrap();
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!(lines(&plan), ["change rules/ops  Waits"]);
    assert!(plan.exit_code() == 2 && plan.text().contains("waits for a person"), "{}", plan.text());

    // Apply leaves a set that waits, by the token's holder, and nothing in effect: the call goes through.
    let did = files::apply(&mut at, dir.path(), allow(), None).await.unwrap();
    assert_eq!(did.done, ["rules/ops: proposed, waits for a person"], "{did:?}");
    let p = policies().await;
    assert!(p["live"].is_null() && p["waiting"]["rules"][0]["id"] == "every-refund", "{p}");
    let r = refund().await;
    assert!(!held(&r) && r["isError"] == json!(false), "{r}");
    let proposed = g.audit("limit=20").await.into_iter().find(|r| r["action"] == "policy.proposed").expect("the proposal is recorded");
    assert_eq!(proposed["detail"]["apply"], json!(did.run), "{proposed}");
    assert!(!g.audit("limit=50").await.iter().any(|r| r["action"] == "policy.approved"));

    // What already waits is said and not sent again.
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert!(plan.exit_code() == 4 && matches!(rules(&plan).as_slice(), [(When::Note, t)] if t.contains("already wait")), "{}", plan.text());
    let did = files::apply(&mut at, dir.path(), allow(), None).await.unwrap();
    assert!(did.done.is_empty() && did.refused.is_none(), "{did:?}");

    // A person approves it at the gateway. Then it holds, the plan has nothing to say, and an export gives the rules.
    g.api("POST", "/servers/ops/policies/approve", json!({ "hash": p["waiting"]["hash"] })).await.ok();
    assert!(held(&refund().await));
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert!(plan.lines.iter().all(|l| l.when == When::Note) && rules(&plan).is_empty(), "{}", plan.text());
    let other = tempfile::tempdir().unwrap();
    files::export(&at, other.path()).await.unwrap();
    let exported = read(other.path(), "rules/ops.yaml");
    assert!(exported.contains("server: ops") && exported.contains("id: every-refund") && exported.contains("effect: ask"), "{exported}");
    assert_eq!(files::plan_for(&at, other.path(), allow()).await.unwrap().exit_code(), 0);

    // Without the file the rules stay. With --prune a set without rules is proposed, and the rules hold until a person approves it.
    std::fs::remove_file(dir.path().join("rules/ops.yaml")).unwrap();
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert!(plan.exit_code() == 0 && matches!(rules(&plan).as_slice(), [(When::Note, t)] if t.contains("They stay")), "{}", plan.text());
    let prune = files::Allow { prune: true, ..allow() };
    // What would hold less is said in words: a person decides on it, and has to see it.
    let loose = file.replace("every-refund", "some-refunds").replace("'true'", "args.body.reason == 'x'");
    std::fs::write(dir.path().join("rules/ops.yaml"), &loose).unwrap();
    let text = files::plan_for(&at, dir.path(), allow()).await.unwrap().text();
    assert!(text.contains("every-refund is taken away; some-refunds is new") && text.contains("waits for a person"), "{text}");
    // The closing line, where a reader stops, counts it apart, and so does the form for a pipeline.
    assert!(
        text.ends_with(
            "1 change: 0 let more through at once, 1 waits for a person after apply, 1 of them with rules on arguments that would or may hold less.\n"
        ),
        "{text}"
    );
    let machine = files::machine(&files::plan_for(&at, dir.path(), allow()).await.unwrap());
    assert_eq!(
        (
            &machine["widening"],
            &machine["holds_less"],
            machine["lines"].as_array().unwrap().iter().find(|l| l["object"] == "rules/ops").map(|l| &l["holds_less"])
        ),
        (&json!(0), &json!(1), Some(&json!(true))),
        "{machine}"
    );
    std::fs::write(dir.path().join("rules/ops.yaml"), "server: ops\nrules: []\n").unwrap();
    let text = files::plan_for(&at, dir.path(), allow()).await.unwrap().text();
    assert!(text.contains("no rules in place of 1 rule: every-refund is taken away"), "{text}");
    std::fs::remove_file(dir.path().join("rules/ops.yaml")).unwrap();
    let did = files::apply(&mut at, dir.path(), prune, None).await.unwrap();
    assert_eq!(did.done, ["rules/ops: proposed, waits for a person"], "{did:?}");
    let p = policies().await;
    assert!(p["live"]["rules"][0]["id"] == "every-refund" && p["waiting"]["rules"] == json!([]), "{p}");
    assert!(held(&refund().await));
    assert_eq!(files::plan_for(&at, dir.path(), prune).await.unwrap().exit_code(), 4);

    // Rules for a server that nobody has stop the run before its first change.
    std::fs::write(dir.path().join("rules/nowhere.yaml"), file.replace("server: ops", "server: nowhere")).unwrap();
    let before = changes(&g).await;
    let e = files::apply(&mut at, dir.path(), prune, None).await.expect_err("no such server").to_string();
    assert!(e.contains("rules/nowhere"), "{e}");
    assert_eq!(changes(&g).await, before);
}
/// What lets more through without looking like it: a lower price under a budget in money, more
/// output reserved, no keeping for undo, other names for every tool. Each is marked and needs the word.
#[tokio::test]
async fn what_takes_a_safeguard_away_is_marked_and_refused_without_the_word() {
    let g = start().await;
    let (svc, rev) = g.register().await;
    g.approve(&rev).await.ok();
    g.api("POST", "/servers", json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }], "keep_for_undo": true }))
        .await
        .ok();
    with_models(&g).await;
    let mut at = files::Gateway::new(&g.url, ADMIN);
    let dir = tempfile::tempdir().unwrap();
    files::export(&at, dir.path()).await.unwrap();
    let exported = Setup::read(dir.path()).unwrap();
    type Edit = fn(&mut Setup);
    let edits: [(&str, Edit); 5] = [
        // Tokens read from the provider's cache cost what input costs until they have a price of their own.
        ("change model-providers/oa prices WIDENS AtOnce", |s| {
            s.providers.get_mut("oa").unwrap().prices.get_mut("small").unwrap().cached_input = Some(0.1)
        }),
        ("change model-providers/oa prices WIDENS AtOnce", |s| {
            s.providers.get_mut("oa").unwrap().prices.get_mut("small").unwrap().output = 1.0
        }),
        ("change model-routes/llm default_max_output WIDENS AtOnce", |s| s.routes.get_mut("llm").unwrap().default_max_output += 1),
        ("change servers/ops prefix_names WIDENS AtOnce", |s| s.servers.get_mut("ops").unwrap().prefix_names = false),
        ("change servers/ops keep_for_undo WIDENS AtOnce", |s| s.servers.get_mut("ops").unwrap().keep_for_undo = false),
    ];
    let before = changes(&g).await;
    for (line, edit) in edits {
        let mut one = exported.clone();
        edit(&mut one);
        one.write(dir.path()).unwrap();
        let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
        assert_eq!((lines(&plan), plan.exit_code()), (vec![line.to_string()], 3), "{}", plan.text());
        let did = files::apply(&mut at, dir.path(), allow(), None).await.unwrap();
        assert!(did.done.is_empty() && did.refused.as_deref().is_some_and(|w| w.contains("--allow-widening")), "{line}: {did:?}");
        if line.contains("keep_for_undo") {
            assert!(plan.text().contains("takes a safeguard away"), "{}", plan.text());
        }
    }
    assert_eq!(changes(&g).await, before, "nothing was changed");
    // The other way is not marked: a higher price, less output reserved, keeping for undo turned on.
    let mut less = exported.clone();
    less.providers.get_mut("oa").unwrap().prices.get_mut("small").unwrap().output = 9.0;
    less.routes.get_mut("llm").unwrap().default_max_output -= 1;
    less.write(dir.path()).unwrap();
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!(plan.exit_code(), 2, "{}", plan.text());

    // A new service whose definition is not beside the files: the plan says that apply stops at it.
    let mut new = exported.clone();
    let mut extra = new.services["shop"].clone();
    (extra.slug, extra.definition) =
        ("extra".into(), files::Definition { url: String::new(), file: "extra.definition".into(), reviewed: String::new() });
    extra.secret = "env:CARGO_MANIFEST_DIR".into();
    new.services.insert("extra".into(), extra);
    new.write(dir.path()).unwrap();
    let text = files::plan_for(&at, dir.path(), allow()).await.unwrap().text();
    assert!(text.contains("The definition extra.definition is not beside the files, and apply stops at that"), "{text}");
    let e = files::apply(&mut at, dir.path(), allow(), None).await.expect_err("no definition").to_string();
    assert!(e.contains("extra.definition"), "{e}");
    assert_eq!(changes(&g).await, before);
}

/// With two-person review, apply does not send a route's prompts elsewhere alone: one more provider
/// in a route waits at the gateway, and the plan has its own exit code while it does.
#[tokio::test]
async fn under_two_person_review_one_more_provider_for_a_route_is_applied_as_a_change_that_waits() {
    let g = common::start_with(&["--two-person-review"]).await;
    with_models(&g).await;
    let mut at = files::Gateway::new(&g.url, ADMIN);
    let dir = tempfile::tempdir().unwrap();
    files::export(&at, dir.path()).await.unwrap();
    let mut setup = Setup::read(dir.path()).unwrap();
    let mut other = setup.providers["oa"].clone();
    (other.slug, other.base_url, other.secret) = ("elsewhere".into(), "http://localhost:1/v1".into(), "env:CARGO_MANIFEST_DIR".into());
    setup.providers.insert("elsewhere".into(), other);
    // What the route has until the decision is said as it will be: taking a provider out is in effect at once.
    let had = setup.routes["llm"].providers.clone();
    for (wanted, until) in [
        ([had.clone(), vec!["elsewhere".to_string()]].concat(), "until then the route sends where it does now".to_string()),
        (
            vec!["elsewhere".to_string(), had[0].clone()],
            match had.len() {
                1 => "until then the route sends where it does now".to_string(),
                _ => format!("until then the route sends only to {}", had[0]),
            },
        ),
    ] {
        let beside = tempfile::tempdir().unwrap();
        setup.routes.get_mut("llm").unwrap().providers = wanted;
        setup.write(beside.path()).unwrap();
        let text = files::plan_for(&at, beside.path(), allow()).await.unwrap().text();
        assert!(text.contains(&until), "{text}");
    }
    setup.routes.get_mut("llm").unwrap().providers = vec!["elsewhere".into()];
    setup.write(dir.path()).unwrap();

    // The plan says that the provider waits, marks it, and counts it apart in the line a reader stops at.
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!(
        lines(&plan),
        ["add model-providers/elsewhere  AtOnce", "change model-routes/llm providers WIDENS Waits"],
        "{}",
        plan.text()
    );
    assert!(
        plan.text().contains("elsewhere waits for a second person, and until then the route has no provider and answers no prompt"),
        "{}",
        plan.text()
    );
    assert!(plan.text().ends_with("2 changes: 0 let more through at once, 1 waits for a person after apply.\n"), "{}", plan.text());
    assert!(files::apply(&mut at, dir.path(), allow(), None).await.unwrap().refused.is_some());

    let did = files::apply(&mut at, dir.path(), files::Allow { widening: true, ..allow() }, None).await.unwrap();
    assert!(
        did.done
            .iter()
            .any(|d| d
                == "model-routes/llm: changed. Its providers wait for a second person, and until then it has none and answers no prompt"),
        "{did:?}"
    );
    // The route sends to no address it did not send to before, and nothing was approved.
    let route = g.api("GET", "/model-routes/llm", Value::Null).await.ok();
    assert_eq!(
        (route["provider_list"].as_array().map(Vec::len), &route["providers_change"]["providers"][0]["slug"]),
        (Some(0), &json!("elsewhere")),
        "{route}"
    );
    // The one approval on record is the second person's at the start, for the provider the route had.
    assert_eq!(g.audit("limit=100").await.iter().filter(|r| r["action"] == "model_route.providers.approved").count(), 1);

    // While it waits: nothing to send, the files and what is in effect differ, and the exit code says so.
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert_eq!((lines(&plan), plan.exit_code()), (vec!["change model-routes/llm providers Note".to_string()], 4), "{}", plan.text());
    assert!(plan.text().contains("1 already waits for a person at the gateway."), "{}", plan.text());
    let machine = files::machine(&plan);
    assert_eq!((&machine["exit_code"], &machine["already_waiting"], &machine["changes"]), (&json!(4), &json!(1), &json!(0)), "{machine}");
    let mark = route["providers_change"]["mark"].clone();
    assert!(files::apply(&mut at, dir.path(), allow(), None).await.unwrap().done.is_empty());
    assert_eq!(
        g.api("GET", "/model-routes/llm", Value::Null).await.ok()["providers_change"]["mark"],
        mark,
        "the same change, still by its first author"
    );

    // A second person decides. Then the gateway has what the files say.
    let second = g.operator("rita", &["reviewer"]).await;
    g.api_as(&second, "POST", "/model-routes/llm/approve-providers", json!({ "mark": mark })).await.ok();
    assert_eq!(files::plan_for(&at, dir.path(), allow()).await.unwrap().exit_code(), 0);

    // A new route under two-person review is added without its providers, and the plan says so before.
    let mut more = Setup::read(dir.path()).unwrap();
    let mut new = more.routes["llm"].clone();
    new.slug = "second".into();
    more.routes.insert("second".into(), new);
    more.write(dir.path()).unwrap();
    let plan = files::plan_for(&at, dir.path(), allow()).await.unwrap();
    assert!(plan.text().contains("the route is added without providers, and they wait for a second person"), "{}", plan.text());
    files::apply(&mut at, dir.path(), files::Allow { widening: true, ..allow() }, None).await.unwrap();
    let route = g.api("GET", "/model-routes/second", Value::Null).await.ok();
    assert!(route["provider_list"].as_array().unwrap().is_empty() && route["providers_change"]["mark"].is_string(), "{route}");
    assert_eq!(files::plan_for(&at, dir.path(), allow()).await.unwrap().exit_code(), 4);
}
