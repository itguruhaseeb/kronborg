//! Measures what the gateway adds to a call: the same upstream request made directly, then through
//! the gateway. Expects a gateway and sample API filled by `scripts/demo.py`.
//!
//!     cargo run --release --example load -- <agent key> [seconds per step]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const API: &str = "http://127.0.0.1:9100/orders/1003";
const MCP: &str = "http://127.0.0.1:8080/mcp/support";
const BODY: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"orders_getOrder","arguments":{"id":1003},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#;

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let key = Arc::new(args.next().expect("agent key"));
    let seconds = args.next().and_then(|s| s.parse().ok()).unwrap_or(5);
    let http = reqwest::Client::builder().no_proxy().pool_max_idle_per_host(512).build().unwrap();
    println!("| Clients | Path | Calls/s | p50 | p95 | p99 | Failed |\n|---:|---|---:|---:|---:|---:|---:|");
    for clients in [1, 16, 64, 256] {
        for direct in [true, false] {
            let failed = Arc::new(AtomicU64::new(0));
            let begin = Instant::now();
            let end = begin + Duration::from_secs(seconds);
            let tasks: Vec<_> = (0..clients)
                .map(|_| {
                    let (http, key, failed) = (http.clone(), key.clone(), failed.clone());
                    tokio::spawn(async move {
                        let mut took = vec![];
                        while Instant::now() < end {
                            let r = if direct {
                                http.get(API).header("x-api-key", "demo-key")
                            } else {
                                http.post(MCP)
                                    .bearer_auth(&*key)
                                    .header("content-type", "application/json")
                                    .header("accept", "application/json, text/event-stream")
                                    .header("mcp-protocol-version", "2026-07-28")
                                    .header("mcp-method", "tools/call")
                                    .header("mcp-name", "orders_getOrder")
                                    .body(BODY)
                            };
                            let t = Instant::now();
                            let good = match r.send().await {
                                Ok(r) if r.status().is_success() => {
                                    r.text().await.is_ok_and(|t| t.contains("1003") && !t.contains(r#""isError":true"#))
                                }
                                _ => false,
                            };
                            took.push(t.elapsed());
                            if !good {
                                failed.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        took
                    })
                })
                .collect();
            let mut all = vec![];
            for t in tasks {
                all.extend(t.await.unwrap());
            }
            let rate = all.len() as f64 / begin.elapsed().as_secs_f64();
            all.sort();
            let p = |q: f64| all[((all.len() - 1) as f64 * q) as usize].as_secs_f64() * 1_000.0;
            println!(
                "| {clients} | {} | {rate:.0} | {:.2} ms | {:.2} ms | {:.2} ms | {} |",
                if direct { "direct" } else { "gateway" },
                p(0.5),
                p(0.95),
                p(0.99),
                failed.load(Ordering::Relaxed)
            );
        }
    }
}
