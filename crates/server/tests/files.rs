//! The gateway's setup as files: what `kronborg export` writes and what `kronborg plan` says.

mod common;

use common::{ADMIN, start};
use kronborg::demo;
use kronborg::files::{self, Plan, Setup, When};
use serde_json::{Value, json};
use std::path::Path;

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
    p.lines
        .iter()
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
    let plan = files::plan_for(&at, dir.path(), false).await.unwrap();
    assert_eq!((lines(&plan), plan.exit_code()), (vec![], 0));
    assert!(plan.text().starts_with("Nothing to do"));
    // Neither command changed anything or left a record of a change.
    // Reading the log leaves a record of the test harness itself, which is not counted.
    let actions =
        |r: Vec<Value>| r.iter().filter_map(|r| r["action"].as_str().map(String::from)).filter(|a| a != "test.flush").collect::<Vec<_>>();
    let before = actions(g.audit("limit=1000").await);
    files::export(&at, again.path()).await.unwrap();
    files::plan_for(&at, dir.path(), false).await.unwrap();
    assert_eq!(actions(g.audit("limit=1000").await), before);
}

#[tokio::test]
async fn a_plan_says_what_the_files_would_change_when_and_whether_it_lets_more_through() {
    let g = start().await;
    g.ready(json!({ "access": [{ "subject": "authenticated", "max_risk": "read", "tools": ["shop_get_*"] }], "confirm_at": "write", "rate_per_minute": 30, "redact": ["personal"] }))
        .await;
    let at = files::Gateway::new(&g.url, ADMIN);
    let dir = tempfile::tempdir().unwrap();
    files::export(&at, dir.path()).await.unwrap();

    // Changes that let nothing more through: a name, a tighter rule, a lower limit.
    edit(dir.path(), "servers/ops.yaml", "name: Ops", "name: Operations");
    edit(dir.path(), "servers/ops.yaml", "rate_per_minute: 30", "rate_per_minute: 10");
    edit(dir.path(), "agents/bot.yaml", "daily_quota: 0", "daily_quota: 500");
    let plan = files::plan_for(&at, dir.path(), false).await.unwrap();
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
    edit(dir.path(), "servers/ops.yaml", "rate_per_minute: 10", "rate_per_minute: 0");
    edit(dir.path(), "servers/ops.yaml", "redact:\n- personal", "redact: []");
    edit(dir.path(), "servers/ops.yaml", "access:\n", "access:\n- subject: group:everyone\n  max_risk: read\n");
    edit(dir.path(), "agents/bot.yaml", "daily_quota: 500", "daily_quota: 0");
    let plan = files::plan_for(&at, dir.path(), false).await.unwrap();
    let wide: Vec<String> = lines(&plan).into_iter().filter(|l| l.contains("WIDENS")).collect();
    assert_eq!(
        wide,
        [
            "change servers/ops access WIDENS AtOnce",
            "change servers/ops access WIDENS AtOnce",
            "change servers/ops access WIDENS AtOnce",
            "change servers/ops confirm_at WIDENS AtOnce",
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
        (&json!(3), &json!(6), Some(plan.lines.len()))
    );
    // The agent's limit is back where the gateway has it: no line.
    assert!(!lines(&plan).iter().any(|l| l.contains("agents/bot")), "{:?}", lines(&plan));

    // A definition from another address is a revision for a reviewer, never in effect by the files alone.
    edit(dir.path(), "services/shop.yaml", "/openapi.json", "/openapi.json?v=2");
    // A new agent, and a server and a service that the files no longer have: listed, and they stay.
    std::fs::write(dir.path().join("agents/night.yaml"), "slug: night\nname: Night shift\n").unwrap();
    std::fs::remove_file(dir.path().join("servers/ops.yaml")).unwrap();
    let plan = files::plan_for(&at, dir.path(), false).await.unwrap();
    assert_eq!(
        lines(&plan),
        ["change services/shop definition.url Waits", "add agents/night  AtOnce", "remove servers/ops  Note"],
        "{}",
        plan.text()
    );
    assert_eq!(plan.exit_code(), 2);
    // Only what the gateway has and the files do not: nothing to do, and the line is still there to read.
    let only = tempfile::tempdir().unwrap();
    let plan = files::plan_for(&at, only.path(), false).await.unwrap();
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
        let e = files::plan_for(&at, dir.path(), false).await.expect_err(what).to_string();
        assert!(e.contains("servers/ops.yaml"), "{what}: {e}");
    }
    // A token that may not read the setup gets the gateway's refusal, not a plan.
    std::fs::write(dir.path().join("servers/ops.yaml"), good).unwrap();
    let e = files::plan_for(&files::Gateway::new(&g.url, "kbo_not-a-token"), dir.path(), false).await.expect_err("no token").to_string();
    assert!(e.contains("401"), "{e}");
}

fn allow() -> files::Allow {
    files::Allow::default()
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
    let plan = files::plan_for(&at, dir.path(), false).await.unwrap();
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
    let plan = files::plan_for(&at, dir.path(), false).await.unwrap();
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
    let plan = files::plan_for(&at, dir.path(), false).await.unwrap();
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
    let plan = files::plan_for(&at, dir.path(), false).await.unwrap();
    assert_eq!((lines(&plan), plan.exit_code()), (vec![], 0), "{}", plan.text());
    let did = files::apply(&mut at, dir.path(), allow(), None).await.unwrap();
    assert!(did.done.is_empty(), "{did:?}");

    // Another address for a live service is a revision for a reviewer, once. While it waits, the
    // plan says so and a second run sends no second revision.
    edit(dir.path(), "services/shop.yaml", &format!("base_url: {}", g.demo_url), &format!("base_url: {}/v2", g.demo_url));
    let plan = files::plan_for(&at, dir.path(), false).await.unwrap();
    assert_eq!(lines(&plan), ["change services/shop base_url Waits"]);
    let did = files::apply(&mut at, dir.path(), allow(), None).await.unwrap();
    assert_eq!(did.done, ["services/shop: a revision with the new address waits for a reviewer"]);
    let shop = |all: Value| all.as_array().unwrap().iter().find(|s| s["slug"] == "shop").unwrap().clone();
    let waiting = shop(g.api("GET", "/services", Value::Null).await.ok());
    assert_eq!((&waiting["live"]["base_url"], &waiting["pending"]["number"]), (&json!(g.demo_url), &json!(2)), "{waiting}");
    let plan = files::plan_for(&at, dir.path(), false).await.unwrap();
    assert_eq!((lines(&plan), plan.exit_code()), (vec!["change services/shop base_url Note".to_string()], 0), "{}", plan.text());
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
    let plan = files::plan_for(&at, dir.path(), true).await.unwrap();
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
    assert_eq!(files::plan_for(&at, dir.path(), true).await.unwrap().exit_code(), 0);
}
