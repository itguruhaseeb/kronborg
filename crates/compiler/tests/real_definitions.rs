//! Compiles every definition in a directory: `SPEC_DIR=/tmp/specs cargo test --release --test real_definitions -- --nocapture`.
//! scripts/fetch-definitions.sh downloads the set used in docs/benchmarks.md.

use toolgantry_compiler::{Risk, compile};

#[test]
fn compiles_published_definitions() {
    let Ok(dir) = std::env::var("SPEC_DIR") else { return };
    let mut files: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).collect();
    files.sort();
    println!("| Definition | Size | Time | Tools | Read / write / destructive | Tokens to list all |\n|---|---:|---:|---:|---|---:|");
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        let start = std::time::Instant::now();
        let c = compile(&text).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        let took = start.elapsed();
        let mut names = std::collections::HashSet::new();
        for t in &c.tools {
            assert!(names.insert(&t.name), "{} appears twice", t.name);
            assert!(t.name.len() <= 64);
            jsonschema::validator_for(&t.input_schema).unwrap_or_else(|e| panic!("{} {}: {e}", f.display(), t.name));
        }
        let by = |r: Risk| c.tools.iter().filter(|t| t.risk == r).count();
        println!(
            "| {} | {:.1} MB | {:.2} s | {} | {} / {} / {} | {} |",
            f.file_stem().unwrap().to_string_lossy(),
            text.len() as f64 / 1e6,
            took.as_secs_f64(),
            c.tools.len(),
            by(Risk::Read),
            by(Risk::Write),
            by(Risk::Destructive),
            c.tools.iter().map(|t| u64::from(t.est_tokens)).sum::<u64>()
        );
    }
}
