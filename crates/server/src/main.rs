use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};
use std::path::PathBuf;
use toolgantry::{app, config::Config, demo};
use toolgantry_compiler::Severity;

#[derive(Parser)]
#[command(name = "toolgantry", version, about = "Self-hosted MCP gateway")]
struct Cli {
    #[command(subcommand)]
    command: Command,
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
    /// Submit a definition to a gateway for review. Meant for CI.
    Push(Push),
    /// Run a sample order API to register with a gateway. Its key is `demo-key`.
    DemoApi {
        #[arg(long, default_value = "127.0.0.1:9100")]
        listen: String,
    },
    /// Check that a local gateway answers. Used as the container health check.
    Healthcheck {
        #[arg(long, env = "TOOLGANTRY_LISTEN", default_value = "127.0.0.1:8080")]
        listen: String,
    },
}

#[derive(Args)]
struct Push {
    file: PathBuf,
    /// The service's identifier. It is created if it does not exist.
    #[arg(long)]
    service: String,
    #[arg(long, env = "TOOLGANTRY_URL")]
    url: String,
    /// An operator token with the publisher role.
    #[arg(long, env = "TOOLGANTRY_TOKEN", hide_env_values = true)]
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
        Command::Push(p) => push(p).await,
        Command::DemoApi { listen } => {
            let listener = tokio::net::TcpListener::bind(&listen).await?;
            println!("Sample API on http://{listen}, definition at /openapi.json, header X-Api-Key: {}", demo::API_KEY);
            axum::serve(listener, demo::router(demo::Demo::default())).with_graceful_shutdown(signal()).await?;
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
    let c = toolgantry_compiler::compile(&text)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&c)?);
    } else {
        println!("{} {}: {} tools, about {} tokens", c.title, c.version, c.tools.len(), c.tools.iter().map(|t| t.est_tokens).sum::<u32>());
        println!("{:<11} {:>7} {:>6}  NAME", "RISK", "QUALITY", "TOKENS");
        for t in &c.tools {
            println!("{:<11} {:>7} {:>6}  {}", t.risk.as_str(), t.quality, t.est_tokens, t.name);
            for f in t.findings.iter().filter(|f| f.severity > Severity::Info) {
                println!("{:>27} {:?}: {}", "", f.severity, f.message);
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
