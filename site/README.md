# The page that checks an API definition in a browser

A static page. You paste an OpenAPI definition, or drop a file, or give an address, and it shows which operations change something without saying whether that can be undone. It runs the gateway's own compiler, built as WebAssembly, in the browser. The definition is not uploaded.

| File | What it is |
|---|---|
| `index.html`, `style.css` | The page |
| `app.js` | Input, the result, the list of operations. Everything a definition contains is shown as text, never as HTML |
| `worker.js` | Runs the check off the main thread, so a large definition does not freeze the page |
| `declare.js` | The declaration the page offers for an operation that states nothing |
| [`../crates/playground`](../crates/playground) | The compiler's check as WebAssembly: one function that takes the text and returns a report |

## Build and look at it

```bash
rustup target add wasm32-unknown-unknown     # once
make site                                    # builds target/site and checks it
python3 -m http.server --directory target/site 8000
```

Then open <http://localhost:8000>. `make site` runs `scripts/site_check.mjs`, which loads the page's own worker in Node and checks its answers for the sample API, for the sample with nothing declared, for the declarations the page offers, and for text that is not a definition.

## What it counts

An operation counts as changing something when its method is POST, PUT, PATCH or DELETE, unless it declares that it changes nothing. Whether it can be undone is read from its [`x-effect`](../standards/operation-effects.md) declaration and from nowhere else. Sentences in descriptions and other extensions are not read, because a program cannot rely on them.

Measured on 25 December 2026 with Chromium on a small cloud machine: Cloudflare's API description (31 MB, 4,127 operations read) is checked in 5 to 7 seconds.

## Publishing

The workflow [`site.yml`](../.github/workflows/site.yml) builds and checks the page on every change to it or to the compiler. It publishes to GitHub Pages when Pages is switched on with GitHub Actions as its source (Settings, Pages).

A link can carry the address of a definition: `?url=https://…` loads and checks it when the page opens. The server at that address has to allow other pages to read the file, as `raw.githubusercontent.com` does. `?sample=declared` and `?sample=bare` open the two samples.

## Privacy

The page loads its own files and nothing else. It sets no cookies and loads no analytics. It contacts another server only when asked to load an address, and then only that address, without cookies and without saying which page asked.
