// Checks the built page without a browser: loads the page's own worker script, hands it definitions
// and compares what comes back. Then looks at the page with the screen recording and its files.
//   node scripts/site_check.mjs [directory]     the default directory is target/site
import { readFile } from "node:fs/promises";
import { fileURLToPath, pathToFileURL } from "node:url";
import path from "node:path";
import vm from "node:vm";

const root = path.resolve(fileURLToPath(new URL("..", import.meta.url)));
const site = path.resolve(process.argv[2] || path.join(root, "target/site"));
const { starter, likelyState } = await import(pathToFileURL(path.join(site, "declare.js")).href);

/** Runs worker.js as the browser would, with files in place of the network. */
async function check(text) {
  const code = await readFile(path.join(site, "worker.js"), "utf8");
  return new Promise((resolve, reject) => {
    const self = { location: { href: pathToFileURL(path.join(site, "worker.js")).href }, postMessage: resolve };
    const fetch = async (url) => new Response(await readFile(fileURLToPath(url)), { headers: { "content-type": "application/wasm" } });
    vm.runInNewContext(code, { self, fetch, WebAssembly, TextEncoder, TextDecoder, URL, Uint8Array, Number, BigInt, String, JSON });
    self.onmessage({ data: text }).catch(reject);
  });
}

let failed = 0;
function expect(what, got, want) {
  const same = JSON.stringify(got) === JSON.stringify(want);
  if (!same) failed += 1;
  console.log(`${same ? "ok  " : "FAIL"} ${what}${same ? "" : `: got ${JSON.stringify(got)}, expected ${JSON.stringify(want)}`}`);
}
const counts = (r) => Object.fromEntries(["unknown", "words", "no", "partly", "yes", "nothing"].map((k) => [k, r.counts[`recovery_${k}`] || 0]));

const sample = await readFile(path.join(site, "sample.json"), "utf8");
let { report, failure } = await check(sample);
expect("the worker answers", failure, undefined);
expect("the sample is read", [report.ok, report.title, report.operations], [true, "Northwind Orders", 10]);
expect("the sample states every effect", counts(report), { unknown: 0, words: 0, no: 3, partly: 1, yes: 2, nothing: 4 });

const bare = JSON.parse(sample);
for (const item of Object.values(bare.paths)) for (const op of Object.values(item)) if (op && typeof op === "object") delete op["x-effect"];
({ report } = await check(JSON.stringify(bare)));
expect("the sample with nothing declared", counts(report), { unknown: 6, words: 1, no: 0, partly: 0, yes: 0, nothing: 3 });
const inWords = report.tools.find((t) => t.recovery === "words");
expect("what it says in words is quoted", [inWords?.name, inWords?.mention], ["deleteOrder", "This cannot be undone."]);

// The declaration the page offers has to be one the compiler accepts, as written and with "undo" removed.
const yaml = (method, declaration) => `openapi: 3.0.3
info: { title: Things, version: "1" }
paths:
  /things/{id}:
    parameters:
      - { name: id, in: path, required: true, schema: { type: string } }
    ${method.toLowerCase()}:
      operationId: actOnThing
      summary: Act on a thing
${declaration.replace(/^/gm, "      ")}
      responses: { "200": { description: OK } }
    get:
      operationId: nameOfThatOperation
      summary: Stands in for the operation that takes it back
      responses: { "200": { description: OK } }
`;
for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
  const full = starter(method);
  ({ report } = await check(yaml(method, full)));
  const tool = report.tools?.find((t) => t.name === "actOnThing");
  expect(`${method}: the offered declaration is accepted`, [report.ok, tool?.recovery, tool?.findings.length], [true, "yes", 0]);
  const without = full.split("\n").slice(0, 2).join("\n");
  ({ report } = await check(yaml(method, without)));
  expect(`${method}: without "undo" it reads as final`, report.tools?.find((t) => t.name === "actOnThing")?.recovery, "no");
  expect(`${method}: the state offered`, likelyState(method), { POST: "add", PUT: "change", PATCH: "change", DELETE: "remove" }[method]);
}
expect("a POST that cancels is offered a change, not an addition", [likelyState("POST", "destructive"), likelyState("DELETE", "destructive")], ["change", "remove"]);
({ report } = await check(yaml("POST", starter("POST", "destructive"))));
expect("that declaration is accepted too", [report.ok, report.tools?.find((t) => t.name === "actOnThing")?.recovery], [true, "yes"]);

for (const [what, text] of [["nothing", ""], ["plain words", "hello there"], ["half a document", '{"openapi": "3.1.0", "paths": {'], ["an unknown version", '{"openapi":"9.9"}']]) {
  ({ report, failure } = await check(text));
  expect(`${what} is refused with a reason`, [failure, report?.ok, typeof report?.error], [undefined, false, "string"]);
}

// The page with the screen recording: what it names is there, a phone can begin to play it before it
// has all of it, and the page runs no script.
const demo = await readFile(path.join(site, "demo/index.html"), "utf8");
const named = [...demo.matchAll(/(?:src|poster|href)="([^":]+\.(?:mp4|jpg))"/g)].map((m) => m[1]);
expect("the demo page names one film and its first picture", [...new Set(named)].sort(), ["kronborg-0.2.1.jpg", "kronborg-0.2.1.mp4"]);
const film = await readFile(path.join(site, "demo/kronborg-0.2.1.mp4"));
const picture = await readFile(path.join(site, "demo/kronborg-0.2.1.jpg"));
expect("the film is an MP4 of at most 5 MB", [film.subarray(4, 8).toString("latin1"), film.length <= 5_000_000], ["ftyp", true]);
expect("its index comes before its pictures, so it plays while it loads", film.indexOf("moov") > 0 && film.indexOf("moov") < film.indexOf("mdat"), true);
expect("the first picture is a JPEG of at most 300 KB", [picture[0], picture[1], picture.length <= 300_000], [0xff, 0xd8, true]);
expect("the film is asked for only when somebody plays it", /<video[^>]*\bcontrols\b[^>]*\bplaysinline\b[^>]*preload="none"/.test(demo), true);
expect("the demo page runs no script and loads nothing from elsewhere", [/<script/i.test(demo), /media-src 'self'/.test(demo), /(?:src|poster)="https?:/.test(demo)], [false, true, false]);
const first = await readFile(path.join(site, "index.html"), "utf8");
expect("the first page leads to the demo", first.includes('href="demo/"'), true);

if (failed) {
  console.error(`${failed} ${failed === 1 ? "check" : "checks"} failed.`);
  process.exit(1);
}
console.log("The page's checker works.");
