//! Measures what the gateway adds to the time until the first byte of a streamed model answer: the
//! same request sent straight to the mock provider and through a model route, in turns.
//!
//!     cargo run --release --example model_ttfb -- <provider chat URL> <route base URL> <agent key> [requests]
//!
//! For example, with `kronborg demo-api` started with KRONBORG_MOCK_DELAY_MS=0 on port 9100 and a route `llm`:
//!
//!     ... -- http://127.0.0.1:9100/mock/openai/v1/chat/completions http://127.0.0.1:8080/models/llm kbk_...

use std::time::{Duration, Instant};

const BODY: &str = r#"{"model":"mock-small","stream":true,"messages":[{"role":"user","content":"Say hello"}]}"#;

async fn first_byte(http: &reqwest::Client, url: &str, key: &str) -> Duration {
    let begin = Instant::now();
    let mut r = http
        .post(url)
        .bearer_auth(key)
        .header("content-type", "application/json")
        .body(BODY)
        .send()
        .await
        .expect("the request is answered");
    assert!(r.status().is_success(), "{url} answered {}", r.status());
    r.chunk().await.expect("the answer has a body").expect("the answer is not empty");
    let took = begin.elapsed();
    // The rest is read, so that the connection is used again and every request is settled before the next.
    while r.chunk().await.expect("the answer ends").is_some() {}
    took
}

fn at(sorted: &[Duration], part: f64) -> f64 {
    sorted[((sorted.len() - 1) as f64 * part).round() as usize].as_secs_f64() * 1000.0
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let (direct, route, key) =
        (args.next().expect("provider chat URL"), args.next().expect("route base URL"), args.next().expect("agent key"));
    let n: usize = args.next().and_then(|s| s.parse().ok()).unwrap_or(2000);
    let through = format!("{route}/v1/chat/completions");
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    for _ in 0..50 {
        first_byte(&http, &direct, "mock-provider-key").await;
        first_byte(&http, &through, &key).await;
    }
    let (mut a, mut b) = (Vec::with_capacity(n), Vec::with_capacity(n));
    for _ in 0..n {
        a.push(first_byte(&http, &direct, "mock-provider-key").await);
        b.push(first_byte(&http, &through, &key).await);
    }
    a.sort();
    b.sort();
    println!("| Path | Requests | p50 | p95 | p99 |\n|---|---:|---:|---:|---:|");
    println!("| Direct | {n} | {:.2} ms | {:.2} ms | {:.2} ms |", at(&a, 0.5), at(&a, 0.95), at(&a, 0.99));
    println!("| Gateway | {n} | {:.2} ms | {:.2} ms | {:.2} ms |", at(&b, 0.5), at(&b, 0.95), at(&b, 0.99));
    println!("\nAdded at the median: {:.2} ms", at(&b, 0.5) - at(&a, 0.5));
}
