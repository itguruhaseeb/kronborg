# The page that checks an API definition in a browser

![The page checking the sample API: with nothing declared, six of ten operations say nothing about undoing; with declarations, none](../docs/images/can-it-be-undone.gif)

**Live at <https://itguruhaseeb.github.io/kronborg/>.**

A static page. You paste an OpenAPI definition, or drop a file, or give an address, and it shows which operations change something without saying whether that can be undone. It runs the gateway's own compiler, built as WebAssembly, in the browser. The definition is not uploaded.

| File | What it is |
|---|---|
| `index.html`, `style.css` | The page |
| `app.js` | Input, the result, the list of operations. Everything a definition contains is shown as text, never as HTML |
| `worker.js` | Runs the check off the main thread, so a large definition does not freeze the page |
| `declare.js` | The declaration the page offers for an operation that states nothing |
| `demo/` | The page with the screen recording of the current version, at <https://itguruhaseeb.github.io/kronborg/demo/>: `index.html`, the film and its first picture. It runs no script |
| [`../crates/playground`](../crates/playground) | The compiler's check as WebAssembly: one function that takes the text and returns a report |

## Build and look at it

```bash
rustup target add wasm32-unknown-unknown     # once
make site                                    # builds target/site and checks it
python3 -m http.server --directory target/site 8000
```

Then open <http://localhost:8000>. `make site` runs `scripts/site_check.mjs`, which loads the page's own worker in Node and checks its answers for the sample API, for the sample with nothing declared, for the declarations the page offers, and for text that is not a definition.

## What it counts

An operation counts as changing something when its method is POST, PUT, PATCH or DELETE, unless it declares that it changes nothing. The page then puts each operation in one of six groups:

| Group | When |
|---|---|
| Not stated | It changes something, declares nothing, and its text says nothing about undoing it |
| Said in words only | It declares nothing, but its summary or description speaks of undoing, restoring or permanence. The page quotes the sentence |
| Cannot be undone, can be compensated, can be restored | Its [`x-effect`](../standards/operation-effects.md) declaration says so |
| Changes nothing | It reads, or declares that it changes nothing |

For DELETE the words are the vocabulary of the [study](../research/can-it-be-undone/README.md), unchanged. Run over the study's 13,255 delete operations, the page marks the same 265 as the study's script. In the study, 195 of those 265 really spoke of recovery, so about one match in four is a false one, such as the name "recovery group". For other methods the same words are often what the operation is called ("Restore a backup"), so only statements such as "cannot be undone" or "can be restored" count. Unusual wording is missed, and other extensions are not read.

Measured on 25 December 2026 with Chromium on a small cloud machine: Cloudflare's API description (31 MB, 4,127 operations read) is checked in 5 to 7 seconds. It has 2,066 operations in the first group and 37 in the second.

## Publishing

The workflow [`site.yml`](../.github/workflows/site.yml) builds and checks the page on every change to it or to the compiler. It publishes to GitHub Pages, at <https://itguruhaseeb.github.io/kronborg/>, on every push to `main` that changes one of them. In a fork it publishes only when Pages is switched on with GitHub Actions as its source (Settings, Pages), and otherwise just builds and checks.

A link can carry the address of a definition: `?url=https://…` loads and checks it when the page opens. The server at that address has to allow other pages to read the file, as `raw.githubusercontent.com` does. `?sample=declared` and `?sample=bare` open the two samples.

## Privacy

The page loads its own files and nothing else. It sets no cookies and loads no analytics. It contacts another server only when asked to load an address, and then only that address, without cookies and without saying which page asked.
