use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand};
use kronborg::{app, config::Config, demo};
use kronborg_compiler::Severity;
use serde_json::{Value, json};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "kronborg",
    version,
    about = "Kronborg: the gateway between AI agents and your organization's APIs. Nothing passes undeclared."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// A gateway and a directory of files, for `export` and `plan`.
#[derive(Args)]
struct Files {
    /// The directory of files.
    dir: PathBuf,
    /// The gateway's address.
    #[arg(long, env = "KRONBORG_URL")]
    url: String,
    /// An operator token. Nothing is done that its roles do not allow.
    #[arg(long, env = "KRONBORG_TOKEN", hide_env_values = true)]
    token: String,
}

#[derive(Subcommand)]
enum Evidence {
    /// Check a pack without a gateway: the signature, every file, and the numbering of the records.
    /// Exits 1 when something does not hold, and says what.
    Verify {
        /// The pack's directory.
        dir: PathBuf,
        /// The gateway's evidence key as a PEM file, from another way than the pack. Without it the
        /// pack's own copy is used, which shows only that the files fit each other.
        #[arg(long)]
        key: Option<PathBuf>,
        /// The pack before this one: checks that this one names it and that no record lies between them.
        #[arg(long)]
        previous: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum Command {
    /// Run the gateway.
    Serve(Box<Config>),
    /// Show the tools an API definition would become, without a gateway. Exits 1 on high-severity findings.
    Lint {
        file: PathBuf,
        /// Print the full catalog as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Compute the Tool Definition Digest of every tool in a `tools/list` answer from any MCP server.
    /// Exits 1 when a published digest is wrong or the tools differ from the lock file.
    Digest {
        /// A `tools/list` answer, its `result`, or a plain list of tools, as JSON. `-` reads standard input.
        file: PathBuf,
        /// Compare with a lock file that `--write-lock` wrote earlier.
        #[arg(long)]
        lock: Option<PathBuf>,
        /// Write the tool names and digests to this file.
        #[arg(long)]
        write_lock: Option<PathBuf>,
    },
    /// Submit a definition to a gateway for review. Meant for CI.
    Push(Push),
    /// Run a sample order API to register with a gateway. Its key is `demo-key`.
    DemoApi {
        #[arg(long, default_value = "127.0.0.1:9100")]
        listen: String,
        /// Print the API's OpenAPI definition and exit.
        #[arg(long)]
        print_definition: bool,
    },
    /// Write a gateway's setup into a directory of files: services, servers and agents. No secret, key,
    /// approval or record is ever in them. Changes nothing at the gateway.
    Export(Files),
    /// Say what the files in a directory would change at a gateway, and change nothing.
    /// Exits 0 when there is nothing to do, 2 for changes, 3 when a change lets more through, 4 when nothing is
    /// to send while what the files say waits for a person at the gateway, 1 on an error.
    Plan {
        #[command(flatten)]
        files: Files,
        /// Print the plan as JSON, for a pipeline.
        #[arg(long)]
        json: bool,
        /// Plan to remove what the gateway has and the files do not.
        #[arg(long)]
        prune: bool,
        /// Plan to store every secret the files name again.
        #[arg(long)]
        set_secrets: bool,
        /// Save the plan to this file, for `kronborg apply --plan`.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Make the changes that `kronborg plan` shows, through the gateway's API. Never approves anything:
    /// a definition becomes a revision that waits for a reviewer. Exits 0 when done, 3 when refused
    /// because a change lets more through or removes and that was not allowed, 1 on an error.
    Apply {
        #[command(flatten)]
        files: Files,
        /// Allow changes that let more through: a wider rule, less asking, a higher limit.
        #[arg(long)]
        allow_widening: bool,
        /// Remove what the gateway has and the files do not.
        #[arg(long)]
        prune: bool,
        /// With --prune: also remove servers, agents, and services with a live revision.
        #[arg(long)]
        allow_remove: bool,
        /// Store every secret the files name again, also where nothing else changed.
        #[arg(long)]
        set_secrets: bool,
        /// Apply only if the files and the gateway are as they were when this plan was saved.
        #[arg(long)]
        plan: Option<PathBuf>,
    },
    /// Evidence packs: a period of the audit log and the settings at export, as signed files.
    #[command(subcommand)]
    Evidence(Evidence),
    /// Look at the settings a gateway would start with, and say what to change. Takes the settings of `serve`.
    /// Changes nothing and prints no secret. Exits 1 when it finds a problem.
    Doctor(Box<kronborg::doctor::Options>),
    /// Check that a local gateway answers. Used as the container health check.
    Healthcheck {
        #[arg(long, env = "KRONBORG_LISTEN", default_value = "127.0.0.1:8080")]
        listen: String,
    },
}

#[derive(Args)]
struct Push {
    file: PathBuf,
    /// The service's identifier. It is created if it does not exist.
    #[arg(long)]
    service: String,
    #[arg(long, env = "KRONBORG_URL")]
    url: String,
    /// An operator token with the publisher role.
    #[arg(long, env = "KRONBORG_TOKEN", hide_env_values = true)]
    token: String,
    #[arg(long, default_value = "")]
    base_url: String,
    #[arg(long, default_value = "")]
    note: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Serve(cfg) => serve(*cfg).await,
        Command::Lint { file, json } => lint(&file, json),
        Command::Digest { file, lock, write_lock } => digest(&file, lock.as_ref(), write_lock.as_ref()),
        Command::Push(p) => push(p).await,
        Command::Export(f) => {
            let written = kronborg::files::export(&kronborg::files::Gateway::new(&f.url, &f.token), &f.dir).await?;
            println!("Wrote {} files to {}.", written.len(), f.dir.display());
            Ok(())
        }
        Command::Plan { files: f, json, prune, set_secrets, out } => {
            let allow = kronborg::files::Allow { prune, set_secrets, ..Default::default() };
            let plan = kronborg::files::plan_for(&kronborg::files::Gateway::new(&f.url, &f.token), &f.dir, allow).await?;
            let machine = serde_json::to_string_pretty(&kronborg::files::machine(&plan))?;
            if let Some(out) = out {
                std::fs::write(&out, &machine).with_context(|| format!("cannot write {}", out.display()))?;
            }
            if json {
                println!("{machine}");
            } else {
                print!("{}", plan.text());
            }
            std::process::exit(plan.exit_code());
        }
        Command::Apply { files: f, allow_widening, prune, allow_remove, set_secrets, plan } => {
            let saved: Option<serde_json::Value> = match plan {
                Some(p) => {
                    Some(serde_json::from_str(&std::fs::read_to_string(&p).with_context(|| format!("cannot read {}", p.display()))?)?)
                }
                None => None,
            };
            let allow = kronborg::files::Allow { widening: allow_widening, prune, remove: allow_remove, set_secrets };
            let mut at = kronborg::files::Gateway::new(&f.url, &f.token);
            let did = kronborg::files::apply(&mut at, &f.dir, allow, saved.as_ref()).await?;
            if let Some(why) = &did.refused {
                eprintln!("Nothing was changed. {why}");
                std::process::exit(3);
            }
            for line in &did.done {
                println!("{line}");
            }
            println!("{} done. The audit log names this run as {}.", did.done.len(), did.run);
            Ok(())
        }
        Command::Evidence(Evidence::Verify { dir, key, previous, json }) => {
            let found = kronborg::evidence::check(&dir, key.as_deref(), previous.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&found)?);
            } else {
                print!("{}", found.text());
            }
            if !found.problems.is_empty() {
                std::process::exit(1);
            }
            Ok(())
        }
        Command::Doctor(o) => {
            let report = kronborg::doctor::run(&o).await;
            if o.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", report.text());
            }
            if !report.healthy() {
                std::process::exit(1);
            }
            Ok(())
        }
        Command::DemoApi { print_definition: true, .. } => {
            println!("{}", serde_json::to_string_pretty(&demo::spec(1))?);
            Ok(())
        }
        Command::DemoApi { listen, .. } => {
            let listener = tokio::net::TcpListener::bind(&listen).await?;
            println!("Sample API on http://{listen}, definition at /openapi.json, header X-Api-Key: {}", demo::API_KEY);
            // The mock model provider is served beside the sample API: /mock/openai and /mock/anthropic.
            let mock = kronborg::mock_models::Mock::default();
            // A pause between the pieces of a streamed answer, so that a person or a script can see it arrive.
            mock.with(|d| d.delay_ms = std::env::var("KRONBORG_MOCK_DELAY_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(20));
            let mock = kronborg::mock_models::router(mock);
            axum::serve(listener, demo::router(demo::Demo::default()).merge(mock)).with_graceful_shutdown(signal()).await?;
            Ok(())
        }
        Command::Healthcheck { listen } => {
            let port = listen.rsplit(':').next().unwrap_or("8080");
            let r = reqwest::Client::builder().no_proxy().build()?.get(format!("http://127.0.0.1:{port}/readyz")).send().await?;
            if !r.status().is_success() {
                bail!("not ready: HTTP {}", r.status());
            }
            Ok(())
        }
    }
}

async fn serve(cfg: Config) -> anyhow::Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,sqlx=warn,hyper=warn".into());
    let log = tracing_subscriber::fmt().with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout())).with_env_filter(filter);
    if cfg.log_json {
        log.json().flatten_event(true).init()
    } else {
        log.init()
    }

    let listener = tokio::net::TcpListener::bind(&cfg.listen).await.with_context(|| format!("cannot listen on {}", cfg.listen))?;
    let (app, audit_writer) = app::build(cfg).await?;
    tracing::info!(listen = %listener.local_addr()?, public_url = %app.config.public_url(), version = env!("CARGO_PKG_VERSION"), "ready");
    let stop = app.shutdown.clone();
    let router = app::router(app.clone());
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            signal().await;
            tracing::info!("shutting down");
            stop.cancel();
        })
        .await?;
    // The writer ends once every sender is gone, which flushes the audit log.
    drop(app);
    if tokio::time::timeout(std::time::Duration::from_secs(10), audit_writer).await.is_err() {
        tracing::error!("gave up waiting for the audit log to flush");
    }
    Ok(())
}

async fn signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("can listen for SIGTERM");
        tokio::select! { _ = ctrl_c => {}, _ = term.recv() => {} }
    }
    #[cfg(not(unix))]
    let _ = ctrl_c.await;
}

fn lint(file: &PathBuf, as_json: bool) -> anyhow::Result<()> {
    let text = std::fs::read_to_string(file).with_context(|| format!("cannot read {}", file.display()))?;
    let c = kronborg_compiler::compile(&text)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&c)?);
    } else {
        println!("{} {}: {} tools, about {} tokens", c.title, c.version, c.tools.len(), c.tools.iter().map(|t| t.est_tokens).sum::<u32>());
        println!("{:<11} {:<13} {:>7} {:>6}  NAME", "RISK", "EFFECT", "QUALITY", "TOKENS");
        for t in &c.tools {
            // An asterisk marks a declaration that asks for less caution than the gateway applies:
            // a lower risk, or a preview, which is one form of the call that would go unconfirmed.
            let effect = match (&t.effect, t.effect_in_force()) {
                (Some(e), Some(_)) if e.preview.is_none() => e.class().as_str().to_string(),
                (Some(e), _) => format!("{}*", e.class().as_str()),
                (None, _) => "-".into(),
            };
            println!("{:<11} {:<13} {:>7} {:>6}  {}", t.risk.as_str(), effect, t.quality, t.est_tokens, t.name);
            for f in t.findings.iter().filter(|f| f.severity > Severity::Info) {
                println!("{:>40} {:?}: {}", "", f.severity, f.message);
            }
        }
        for f in &c.findings {
            println!("{:?}: {}", f.severity, f.message);
        }
    }
    if c.tools.iter().flat_map(|t| &t.findings).any(|f| f.severity == Severity::High) {
        std::process::exit(1);
    }
    Ok(())
}

/// The version of the Tool Definition Digest specification that lock files follow.
const DIGEST_VERSION: &str = "0.1";

fn digest(file: &PathBuf, lock: Option<&PathBuf>, write_lock: Option<&PathBuf>) -> anyhow::Result<()> {
    use kronborg_compiler::digest;
    use std::collections::BTreeMap;
    let text = if file.as_os_str() == "-" {
        std::io::read_to_string(std::io::stdin())?
    } else {
        std::fs::read_to_string(file).with_context(|| format!("cannot read {}", file.display()))?
    };
    // A server may answer as an event stream. The answer is then the last `data:` line.
    let body =
        text.lines().rev().find_map(|l| l.strip_prefix("data:")).filter(|_| !text.trim_start().starts_with(['{', '['])).unwrap_or(&text);
    let v = kronborg_compiler::jcs::parse_strict(body).map_err(|e| anyhow::anyhow!("the input has no digest: {e}"))?;
    let tools = [v.pointer("/result/tools"), v.get("tools"), Some(&v)]
        .into_iter()
        .flatten()
        .find_map(Value::as_array)
        .context("found no list of tools: expected a tools/list answer, its result, or a list")?;

    let mut now = BTreeMap::new();
    let mut problems = 0;
    println!("{:<71}  {:<9}  NAME", "DIGEST", "PUBLISHED");
    for t in tools {
        let name = t["name"].as_str().context("a tool has no name")?;
        let d = digest::of(t);
        let published = match digest::verify(t) {
            Some(true) => "matches",
            Some(false) => {
                problems += 1;
                "DIFFERS"
            }
            None => "-",
        };
        println!("{d}  {published:<9}  {name}");
        if now.insert(name.to_string(), d).is_some() {
            bail!("two tools are named {name}");
        }
    }
    if let Some(path) = lock {
        let text = std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
        let old: Value = serde_json::from_str(&text).with_context(|| format!("{} is not JSON", path.display()))?;
        if old["digestVersion"] != DIGEST_VERSION {
            bail!("{} is not a lock file of version {DIGEST_VERSION}", path.display());
        }
        let old: BTreeMap<String, String> = serde_json::from_value(old["tools"].clone()).context("the lock file has no tools")?;
        let mut differences = 0;
        for (name, d) in &now {
            let what = match old.get(name) {
                None => "new",
                Some(o) if o != d => "changed",
                Some(_) => continue,
            };
            differences += 1;
            println!("{what:<8} {name}");
        }
        for name in old.keys().filter(|n| !now.contains_key(*n)) {
            differences += 1;
            println!("{:<8} {name}", "removed");
        }
        if differences == 0 {
            println!("All {} tools match {}.", now.len(), path.display());
        }
        problems += differences;
    }
    if let Some(path) = write_lock {
        let out = json!({ "digestVersion": DIGEST_VERSION, "tools": now });
        std::fs::write(path, format!("{}\n", serde_json::to_string_pretty(&out)?))
            .with_context(|| format!("cannot write {}", path.display()))?;
    }
    if problems > 0 {
        std::process::exit(1);
    }
    Ok(())
}

async fn push(p: Push) -> anyhow::Result<()> {
    let spec = std::fs::read_to_string(&p.file).with_context(|| format!("cannot read {}", p.file.display()))?;
    let api = format!("{}/api/services", p.url.trim_end_matches('/'));
    let http = reqwest::Client::new();
    let exists = http.get(format!("{api}/{}", p.service)).bearer_auth(&p.token).send().await?.status();
    let (url, body) = if exists == 404 {
        (api, json!({ "slug": p.service, "name": p.service, "spec": spec, "base_url": p.base_url }))
    } else {
        (format!("{api}/{}/revisions", p.service), json!({ "spec": spec, "base_url": p.base_url, "note": p.note }))
    };
    let res = http.post(url).bearer_auth(&p.token).json(&body).send().await?;
    let status = res.status();
    let v: Value = res.json().await.unwrap_or_default();
    if !status.is_success() {
        bail!("the gateway answered HTTP {status}: {}", v["error"].as_str().unwrap_or("no details"));
    }
    if v["unchanged"] == true {
        println!("No change.");
    } else {
        println!("Revision {} is waiting for review.", v["revision"].as_str().unwrap_or_default());
        let d = &v["diff"];
        for (k, label) in [("added", "added"), ("removed", "removed")] {
            for n in d[k].as_array().into_iter().flatten() {
                println!("  {label}: {}", n.as_str().unwrap_or_default());
            }
        }
        for c in d["changed"].as_array().into_iter().flatten() {
            println!(
                "  changed: {} ({})",
                c["name"].as_str().unwrap_or_default(),
                c["fields"].as_array().into_iter().flatten().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")
            );
        }
    }
    Ok(())
}
