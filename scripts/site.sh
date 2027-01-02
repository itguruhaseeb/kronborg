#!/usr/bin/env bash
# Builds the page that checks an API definition in a browser.
#   scripts/site.sh [directory]     the default directory is target/site
# Needs the WebAssembly target once: rustup target add wasm32-unknown-unknown
# To look at it: python3 -m http.server --directory target/site 8000
set -euo pipefail
cd "$(dirname "$0")/.."
out="${1:-target/site}"

cargo build -p kronborg-playground --target wasm32-unknown-unknown --profile wasm --locked

mkdir -p "$out/fonts"
cp site/index.html site/style.css site/app.js site/declare.js site/worker.js "$out/"
cp target/wasm32-unknown-unknown/wasm/kronborg_playground.wasm "$out/kronborg.wasm"
cp examples/orders/openapi.json "$out/sample.json"
cp docs/brand/mark.svg "$out/logo.svg"
cp docs/brand/social-preview.png "$out/social-preview.png"
cp console/src/fonts/fraunces-latin-600.woff2 console/src/fonts/OFL.txt "$out/fonts/"
# The page with the screen recording. It uses the style and the mark of the page above it.
mkdir -p "$out/demo"
cp site/demo/index.html site/demo/kronborg-0.2.1.mp4 site/demo/kronborg-0.2.1.jpg "$out/demo/"
echo "The page is in $out ($(du -sh "$out" | cut -f1))."
