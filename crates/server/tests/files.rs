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
    let plan = files::plan_for(&at, dir.path()).await.unwrap();
    assert_eq!((lines(&plan), plan.exit_code()), (vec![], 0));
    assert!(plan.text().starts_with("Nothing to do"));
    // Neither command changed anything or left a record of a change.
    // Reading the log leaves a record of the test harness itself, which is not counted.
    let actions =
        |r: Vec<Value>| r.iter().filter_map(|r| r["action"].as_str().map(String::from)).filter(|a| a != "test.flush").collect::<Vec<_>>();
    let before = actions(g.audit("limit=1000").await);
    files::export(&at, again.path()).await.unwrap();
    files::plan_for(&at, dir.path()).await.unwrap();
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
    let plan = files::plan_for(&at, dir.path()).await.unwrap();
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
    let plan = files::plan_for(&at, dir.path()).await.unwrap();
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
    let plan = files::plan_for(&at, dir.path()).await.unwrap();
    assert_eq!(
        lines(&plan),
        ["change services/shop definition.url Waits", "add agents/night  AtOnce", "remove servers/ops  Note"],
        "{}",
        plan.text()
    );
    assert_eq!(plan.exit_code(), 2);
    // Only what the gateway has and the files do not: nothing to do, and the line is still there to read.
    let only = tempfile::tempdir().unwrap();
    let plan = files::plan_for(&at, only.path()).await.unwrap();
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
        let e = files::plan_for(&at, dir.path()).await.expect_err(what).to_string();
        assert!(e.contains("servers/ops.yaml"), "{what}: {e}");
    }
    // A token that may not read the setup gets the gateway's refusal, not a plan.
    std::fs::write(dir.path().join("servers/ops.yaml"), good).unwrap();
    let e = files::plan_for(&files::Gateway::new(&g.url, "kbo_not-a-token"), dir.path()).await.expect_err("no token").to_string();
    assert!(e.contains("401"), "{e}");
}
