//! `kronborg doctor`: each thing it is there to find, and that it prints no secret and changes nothing.

mod common;

use axum::routing::get;
use clap::Parser;
use kronborg::doctor::{self, Finding, Options, Report, Status};
use serde_json::json;

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    options: Options,
}

const KEY: &str = "1111111111111111111111111111111111111111111111111111111111111111";

/// The doctor with these settings, and a data folder of its own so that it never meets another test's.
async fn doctor(args: &[&str]) -> Report {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let mut all = vec!["doctor", "--data-dir", data.to_str().unwrap()];
    all.extend(args);
    doctor::run(&Cli::parse_from(all).options).await
}

fn problems<'a>(r: &'a Report, check: &str) -> Vec<&'a Finding> {
    r.findings.iter().filter(|f| f.check == check && f.status == Status::Problem).collect()
}

fn the<'a>(r: &'a Report, check: &str, status: Status) -> &'a Finding {
    let found: Vec<_> = r.findings.iter().filter(|f| f.check == check && f.status == status).collect();
    assert_eq!(found.len(), 1, "one {check} finding that is {status:?} in {}", r.text());
    found[0]
}

/// An issuer that publishes one key, at an address of its own.
async fn issuer(named_as_itself: bool) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let named = if named_as_itself { url.clone() } else { "https://somebody-else.example".to_string() };
    let meta = json!({ "issuer": named, "jwks_uri": format!("{url}/keys") });
    let keys = json!({ "keys": [{ "kty": "oct", "kid": "one", "k": "c2VjcmV0" }] });
    let router = axum::Router::new()
        .route("/.well-known/openid-configuration", get(move || async move { axum::Json(meta) }))
        .route("/keys", get(move || async move { axum::Json(keys) }));
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    url
}

/// An address on this machine where nothing listens.
async fn closed() -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    format!("http://{}", l.local_addr().unwrap())
}

#[tokio::test]
async fn a_gateway_that_works_has_nothing_wrong() {
    let g = common::start().await;
    g.register().await;
    common::flush(&g.app).await;
    let idp = issuer(true).await;
    let r = doctor(&[
        "--database-url",
        &g.db,
        "--master-key",
        KEY,
        "--public-url",
        "https://kronborg.example.com",
        "--egress-allow",
        "127.0.0.0/8",
        "--oidc-issuers",
        &idp,
        "--service",
        &g.demo_url,
    ])
    .await;
    assert!(r.healthy(), "{}", r.text());
    assert!(r.findings.iter().all(|f| f.status == Status::Ok), "{}", r.text());
    let text = r.text();
    for expected in [
        "Settings: they can be read",
        "Public URL: https://kronborg.example.com/",
        "Master key: 32 bytes, from KRONBORG_MASTER_KEY",
        "answers and holds a gateway's data",
        "Master key: it is the key this database's audit log was written with",
        "answers through the network rules, with HTTP",
        "answers, and publishes 1 signing keys",
        "Nothing found",
    ] {
        assert!(text.contains(expected), "{expected} in {text}");
    }
}

#[tokio::test]
async fn a_master_key_of_the_wrong_length_is_found() {
    for (key, bytes) in [("abcd", "3 bytes"), ("00112233445566778899aabbccddeeff", "24 bytes"), (&"11".repeat(33), "the master key is")] {
        let r = doctor(&["--master-key", key]).await;
        let f = the(&r, "Master key", Status::Problem);
        assert!(f.message.contains(bytes) && f.message.contains("32") || f.message.contains("neither hex nor base64"), "{}", f.message);
        assert!(f.fix.contains("32 bytes") && f.fix.contains("openssl rand -base64 32"), "{}", f.fix);
        assert!(!r.text().contains(key), "the key is not printed: {}", r.text());
    }
    // With PostgreSQL there has to be one, and the doctor says so without needing the database.
    let r = doctor(&["--database-url", "postgres://kronborg@127.0.0.1:1/kronborg"]).await;
    assert!(the(&r, "Master key", Status::Problem).message.contains("KRONBORG_MASTER_KEY is not set"));
    // With SQLite the gateway makes one, which is no fault.
    let r = doctor(&[]).await;
    assert!(the(&r, "Master key", Status::Note).message.contains("none yet"));
    assert!(r.healthy(), "{}", r.text());
}

#[tokio::test]
async fn a_key_that_is_not_the_databases_is_found() {
    let g = common::start().await;
    common::flush(&g.app).await;
    let other = "22".repeat(32);
    let r = doctor(&["--database-url", &g.db, "--master-key", &other]).await;
    let wrong = problems(&r, "Master key");
    assert_eq!(wrong.len(), 1, "{}", r.text());
    assert!(wrong[0].message.contains("not the key this database was written with"), "{}", wrong[0].message);
    assert!(wrong[0].fix.contains("KRONBORG_MASTER_KEY"));
}

#[tokio::test]
async fn a_blocked_private_address_is_found_with_the_line_that_allows_it() {
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = asked.clone();
    let there = common::serve(axum::Router::new().fallback(move || {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        async { "here" }
    }))
    .await;
    // As a number, and as a name that stands for one: the second is refused only when the name is looked up.
    let by_name = there.replace("127.0.0.1", "localhost");
    let r = doctor(&["--egress-allow", "10.0.0.0/8", "--service", &there, "--service", &by_name]).await;
    let found = problems(&r, "Service");
    assert_eq!(found.len(), 2, "{}", r.text());
    for f in &found {
        assert!(f.message.contains("private or reserved address"), "{}", f.message);
        assert!(
            f.fix.contains("KRONBORG_EGRESS_ALLOW=10.0.0.0/8,") && (f.fix.contains("127.0.0.1/32") || f.fix.contains("::1/128")),
            "{}",
            f.fix
        );
    }
    assert!(found[1].message.starts_with("localhost stands for "), "{}", found[1].message);
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0, "a blocked address is never asked");

    // Cloud metadata is never allowed, and the doctor does not suggest a line that would not help.
    let r = doctor(&["--egress-allow", "0.0.0.0/0", "--service", "http://169.254.169.254/latest/meta-data"]).await;
    let f = the(&r, "Service", Status::Problem);
    assert!(f.message.contains("never calls") && !f.fix.contains("KRONBORG_EGRESS_ALLOW"), "{} {}", f.message, f.fix);

    // An issuer at a blocked address is found the same way.
    let idp = issuer(true).await;
    let r = doctor(&["--oidc-issuers", &idp]).await;
    let f = the(&r, "OIDC issuer", Status::Problem);
    assert!(
        f.message.contains("private or reserved address") && f.fix.contains("KRONBORG_EGRESS_ALLOW=127.0.0.1/32"),
        "{} {}",
        f.message,
        f.fix
    );
}

#[tokio::test]
async fn a_service_that_does_not_answer_is_found() {
    let nothing = closed().await;
    let r = doctor(&["--egress-allow", "127.0.0.0/8", "--service", &nothing, "--service", "ftp://files.example.com/x"]).await;
    let found = problems(&r, "Service");
    assert_eq!(found.len(), 2, "{}", r.text());
    assert!(found[0].message.starts_with("no answer") && found[0].message.contains("refused"), "{}", found[0].message);
    assert!(found[0].fix.contains("Check the address and the port"), "{}", found[0].fix);
    assert!(found[1].message.contains("not an absolute http or https URL"), "{}", found[1].message);

    // An address that is refused as written is not quoted back with what it carries, in any place.
    for with_secret in [
        "http://user:URLSECRET@127.0.0.1:9/books?api_key=QUERYSECRET",
        "ftp://files.example.com/x?token=QUERYSECRET&u=URLSECRET",
        "user:URLSECRET@host/books?api_key=QUERY%53ECRET",
        &format!("{nothing}/books?api_key=QUERYSECRET#URLSECRET-not-sent"),
    ] {
        let r = doctor(&[
            "--egress-allow",
            "127.0.0.0/8",
            "--service",
            with_secret,
            "--oidc-issuers",
            "https://login:URLSECRET@127.0.0.1:9/realm",
        ])
        .await;
        let all = format!("{}{}", r.text(), serde_json::to_string(&r).unwrap());
        assert_eq!(problems(&r, "Service").len(), 1, "{all}");
        assert!(!all.contains("URLSECRET") && !all.contains("QUERYSECRET") && !all.contains("QUERY%53ECRET"), "{with_secret}: {all}");
    }

    // One that answers with a refusal of its own is reached, which is what was asked.
    let app = axum::Router::new()
        .route("/", get(|| async { axum::http::StatusCode::UNAUTHORIZED }))
        .route("/moved", get(|| async { (axum::http::StatusCode::FOUND, [("location", "https://elsewhere.example/api?token=abc")]) }));
    let there = common::serve(app).await;
    let r = doctor(&["--egress-allow", "127.0.0.0/8", "--service", &there, "--service", &format!("{there}/moved")]).await;
    assert!(r.healthy(), "{}", r.text());
    assert!(the(&r, "Service", Status::Ok).message.contains("HTTP 401, which is expected here"));
    let moved = the(&r, "Service", Status::Note);
    assert!(moved.message.contains("points to https://elsewhere.example/api.") && !moved.message.contains("token"), "{}", moved.message);
}

#[tokio::test]
async fn an_issuer_that_cannot_be_used_is_found() {
    let gone = closed().await;
    let r = doctor(&["--egress-allow", "127.0.0.0/8", "--oidc-issuers", &format!("{gone}/realms/main")]).await;
    let f = the(&r, "OIDC issuer", Status::Problem);
    assert!(f.subject.ends_with("/realms/main"), "{}", f.subject);
    assert!(f.message.contains("discovery document cannot be read") && f.message.contains("no answer"), "{}", f.message);
    assert!(!f.fix.is_empty());

    // One that is reached and names another issuer: no token of its would ever be accepted.
    let other = issuer(false).await;
    let r = doctor(&["--egress-allow", "127.0.0.0/8", "--oidc-issuers", &other]).await;
    let f = the(&r, "OIDC issuer", Status::Problem);
    assert!(
        f.message.contains("different issuer") && f.fix.contains("exactly as its discovery document names it"),
        "{} {}",
        f.message,
        f.fix
    );

    // Two issuers, one good: each is reported for itself.
    let good = issuer(true).await;
    let r = doctor(&["--egress-allow", "127.0.0.0/8", "--oidc-issuers", &format!("{good},{gone}")]).await;
    assert_eq!(
        (problems(&r, "OIDC issuer").len(), the(&r, "OIDC issuer", Status::Ok).subject.as_str()),
        (1, good.as_str()),
        "{}",
        r.text()
    );
    assert!(r.findings.iter().any(|f| f.check == "Settings" && f.status == Status::Note && f.message.contains("more than one issuer")));
}

#[tokio::test]
async fn a_public_url_without_https_is_found_unless_it_is_local() {
    for bad in ["http://kronborg.example.com", "http://10.1.2.3:8080", "http://gateway:8080/"] {
        let r = doctor(&["--public-url", bad]).await;
        let f = the(&r, "Public URL", Status::Problem);
        assert!(f.message.contains("is not https") && f.fix.contains("https://"), "{}", f.message);
    }
    for local in ["http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080"] {
        let r = doctor(&["--public-url", local]).await;
        assert!(the(&r, "Public URL", Status::Note).message.contains("from this machine only"));
        assert!(r.healthy(), "{}", r.text());
    }
    let r = doctor(&["--public-url", "https://kronborg.example.com/"]).await;
    the(&r, "Public URL", Status::Ok);
    for broken in ["kronborg.example.com", "ftp://kronborg.example.com", "https://user:pw@kronborg.example.com"] {
        let r = doctor(&["--public-url", broken]).await;
        the(&r, "Public URL", Status::Problem);
        assert!(!r.text().contains(":pw@"), "{}", r.text());
    }
}

#[tokio::test]
async fn settings_that_do_not_fit_are_found() {
    let r = doctor(&["--oidc-issuers", "https://a.example", "--oidc-operator-issuer", "https://b.example", "--egress-allow", ""]).await;
    assert!(problems(&r, "Settings")[0].message.contains("is not among KRONBORG_OIDC_ISSUERS"), "{}", r.text());
    let r = doctor(&["--bootstrap-token", "letmein-please", "--listen", "8080"]).await;
    let found = problems(&r, "Settings");
    assert_eq!(found.len(), 2, "{}", r.text());
    assert!(found[0].message.contains("KRONBORG_BOOTSTRAP_TOKEN") && !r.text().contains("letmein-please"), "{}", r.text());
    assert!(found[1].message.contains("KRONBORG_LISTEN"));
    let r = doctor(&["--database-url", "mysql://root@db/kronborg"]).await;
    assert!(the(&r, "Database", Status::Problem).message.contains("neither sqlite: nor postgres:"));
}

#[tokio::test]
async fn a_database_that_cannot_be_opened_is_found_and_its_password_is_not_printed() {
    let gone = closed().await.replace("http://", "");
    let url = format!("postgres://kronborg:p%40ss-w0rd-Zq@{gone}/kronborg?sslmode=disable");
    let r = doctor(&["--database-url", &url, "--master-key", KEY]).await;
    let f = the(&r, "Database", Status::Problem);
    assert!(f.message.starts_with(&format!("PostgreSQL at postgres://{gone}/kronborg cannot be opened")), "{}", f.message);
    assert!(f.fix.contains("KRONBORG_DATABASE_URL"));
    let all = format!("{}{}", r.text(), serde_json::to_string(&r).unwrap());
    for secret in ["p%40ss-w0rd-Zq", "p@ss-w0rd-Zq", KEY] {
        assert!(!all.contains(secret), "{secret} in {all}");
    }

    // A file that is no database.
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("kronborg.db");
    std::fs::write(&file, "this is a text file").unwrap();
    let r = doctor(&["--database-url", &format!("sqlite://{}", file.display())]).await;
    assert!(the(&r, "Database", Status::Problem).message.contains("cannot be opened"), "{}", r.text());
}

#[tokio::test]
async fn the_doctor_changes_nothing() {
    // No folder, no key and no database are made where there were none.
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let r = doctor::run(&Cli::parse_from(["doctor", "--data-dir", data.to_str().unwrap()]).options).await;
    assert!(r.healthy(), "{}", r.text());
    assert!(the(&r, "Database", Status::Note).message.contains("none yet"));
    assert!(!data.exists() && std::fs::read_dir(dir.path()).unwrap().next().is_none(), "nothing was created");

    // A database from an earlier start is read and left as it was, and no record is added.
    let g = common::start().await;
    common::flush(&g.app).await;
    let heads = || async { g.app.db.audit_heads().await.unwrap() };
    let before = heads().await;
    let r = doctor(&["--database-url", &g.db, "--master-key", KEY]).await;
    assert!(r.healthy(), "{}", r.text());
    assert_eq!(heads().await, before, "no record was added");
}

#[tokio::test]
async fn the_command_exits_with_1_on_a_problem_and_prints_no_secret() {
    let dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join("master.key");
    std::fs::write(&key_file, "c2hvcnQta2V5LW5vdC0zMi1ieXRlcw==").unwrap();
    let run = |args: &[&str], env: &[(&str, &str)]| {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_kronborg"));
        c.arg("doctor").args(args).env_clear().envs(env.iter().copied()).env("KRONBORG_DATA_DIR", dir.path());
        let out = c.output().unwrap();
        (out.status.code(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
    };

    // The settings come from the environment, as they do for `serve`. The key in the file is too short.
    let (code, text) = run(
        &["--service", "http://127.0.0.1:9/orders?api_key=Zx81-query-secret"],
        &[("KRONBORG_PUBLIC_URL", "http://kronborg.example.com"), ("KRONBORG_BOOTSTRAP_TOKEN", "kbo_0123456789abcdef0123456789abcdef-tok")],
    );
    assert_eq!(code, Some(1), "{text}");
    for expected in
        ["PROBLEM  Public URL", "PROBLEM  Master key", "PROBLEM  Service http://127.0.0.1:9/orders:", "To fix:", "3 problems found."]
    {
        assert!(text.contains(expected), "{expected} in {text}");
    }
    for secret in ["c2hvcnQta2V5LW5vdC0zMi1ieXRlcw", "Zx81-query-secret", "kbo_0123456789abcdef0123456789abcdef-tok"] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }

    // As JSON, for a script.
    let (code, text) = run(&["--json", "--master-key", KEY], &[]);
    assert_eq!(code, Some(0), "{text}");
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["problems"], 0);
    assert!(v["findings"].as_array().unwrap().iter().any(|f| f["check"] == "Master key" && f["status"] == "ok"), "{text}");
    assert!(!text.contains(KEY));

    // A setting that cannot be read at all is refused by name before any check runs.
    let (code, text) = run(&[], &[("KRONBORG_EGRESS_ALLOW", "ten-dot-nothing")]);
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("ten-dot-nothing is not a network like 10.0.0.0/8"), "{text}");
}
