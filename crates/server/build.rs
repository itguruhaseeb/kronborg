//! Lets `cargo build` work before the console has been built.

use std::path::Path;

fn main() {
    let dist = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../console/dist");
    println!("cargo:rerun-if-changed={}", dist.display());
    println!("cargo:rerun-if-changed=migrations");
    if !dist.join("index.html").exists() {
        let page = "<!doctype html><title>Toolgantry</title><p>The console has not been built. \
                    Run <code>npm ci &amp;&amp; npm run build</code> in <code>console/</code>, then build again.";
        let _ = std::fs::create_dir_all(&dist);
        let _ = std::fs::write(dist.join("index.html"), page);
    }
}
