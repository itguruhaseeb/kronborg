// The page around the check. Everything a definition contains is shown with textContent, never as HTML.

import { starter } from "./declare.js";

const REPO = "https://github.com/itguruhaseeb/kronborg";
const SPEC = `${REPO}/blob/main/standards/operation-effects.md`;
const MAX_BYTES = 40 * 1024 * 1024;
const SHOW_IN_BOX = 300 * 1024;
const PAGE = 200;

// From what an agent should worry about most to what it need not worry about.
const KINDS = [
  { key: "unknown", name: "Not stated", hint: "Changes something and says nothing about undoing it" },
  { key: "words", name: "Said in words only", hint: "The text speaks of undoing or permanence. A program cannot rely on that" },
  { key: "no", name: "Cannot be undone", hint: "Declared: nothing takes it back" },
  { key: "partly", name: "Can be compensated", hint: "Declared: can be made good, a trace remains" },
  { key: "yes", name: "Can be restored", hint: "Declared: another operation puts it back" },
  { key: "nothing", name: "Changes nothing", hint: "Reads, or declared to change nothing" },
];
const KIND = Object.fromEntries(KINDS.map((k) => [k.key, k]));
const RISK = {
  read: "It reads.",
  write: "It changes data.",
  destructive: "It removes or replaces data.",
};

const number = new Intl.NumberFormat("en");
const $ = (id) => document.getElementById(id);

/** Builds an element. Text always goes in as text. */
function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attrs)) {
    if (value == null || value === false) continue;
    if (name === "class") node.className = value;
    else if (name === "text") node.textContent = value;
    else node.setAttribute(name, value === true ? "" : value);
  }
  node.append(...children.filter((c) => c != null));
  return node;
}

const state = {
  text: "", // what the next check reads
  origin: { kind: "paste" }, // where it came from: paste, file, sample or address
  report: null,
  filter: "all",
  query: "",
  shown: PAGE,
  worker: null,
};

// ---------------------------------------------------------------- input

function size(bytes) {
  return bytes < 1024 * 1024 ? `${Math.max(1, Math.round(bytes / 1024))} KB` : `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

/** Takes a definition from a file, a sample or an address. Large ones are kept out of the text box. */
function take(text, origin) {
  state.text = text;
  state.origin = origin;
  const box = $("source");
  const loaded = $("loaded");
  if (text.length <= SHOW_IN_BOX) {
    box.value = text;
    loaded.hidden = true;
  } else {
    box.value = "";
    loaded.textContent = `Loaded ${origin.label} (${size(text.length)}). It is too large to show in the box.`;
    loaded.hidden = false;
  }
}

function status(kind, message) {
  const node = $("status");
  node.className = kind;
  node.textContent = message;
  node.hidden = !message;
}

function busy(on) {
  for (const id of ["check", "pick", "load"]) $(id).disabled = on;
  for (const b of document.querySelectorAll("[data-sample]")) b.disabled = on;
}

async function readFile(file) {
  if (file.size > MAX_BYTES) return status("error", `${file.name} is ${size(file.size)}. The largest definition this page checks is 40 MB.`);
  take(await file.text(), { kind: "file", label: file.name });
  await run();
}

async function loadSample(which) {
  status("busy", "Loading the sample.");
  let text;
  try {
    const response = await fetch("sample.json");
    if (!response.ok) throw new Error(String(response.status));
    text = await response.text();
  } catch {
    return status("error", "The sample could not be loaded.");
  }
  if (which === "bare") {
    const doc = JSON.parse(text);
    for (const item of Object.values(doc.paths)) for (const op of Object.values(item)) if (op && typeof op === "object") delete op["x-effect"];
    text = JSON.stringify(doc, null, 2);
  }
  take(text, { kind: "sample", label: which === "bare" ? "the sample with nothing declared" : "the sample" });
  await run();
}

/** GitHub's page for a file is not the file. Its raw address is. */
function rawAddress(address) {
  const m = /^https:\/\/github\.com\/([^/]+)\/([^/]+)\/blob\/(.+)$/.exec(address);
  return m ? `https://raw.githubusercontent.com/${m[1]}/${m[2]}/${m[3]}` : address;
}

async function loadAddress(given) {
  let address;
  try {
    address = new URL(rawAddress(given.trim()));
  } catch {
    return status("error", "That is not a web address.");
  }
  if (address.protocol !== "https:") return status("error", "The address has to start with https://.");
  status("busy", `Loading ${address.host}.`);
  busy(true);
  let text;
  try {
    const response = await fetch(address, { credentials: "omit", referrerPolicy: "no-referrer", redirect: "follow" });
    if (!response.ok) throw new Error(`The server answered ${response.status}.`);
    const length = Number(response.headers.get("content-length") || 0);
    if (length > MAX_BYTES) throw new Error("The file is larger than 40 MB.");
    text = await response.text();
    if (text.length > MAX_BYTES) throw new Error("The file is larger than 40 MB.");
  } catch (error) {
    busy(false);
    const why = error instanceof TypeError ? "The server did not answer, or it does not allow other pages to read the file. Download the file and choose it here instead." : error.message;
    return status("error", `${address.host}: ${why}`);
  }
  $("url").value = address.href;
  take(text, { kind: "address", label: address.pathname.split("/").pop() || address.host, address: address.href });
  await run();
}

// ---------------------------------------------------------------- the check

function check(text) {
  state.worker?.terminate();
  return new Promise((resolve, reject) => {
    // A new worker each time: memory that a large definition needed is given back when it ends.
    const worker = new Worker("worker.js");
    state.worker = worker;
    const done = (fn, value) => {
      worker.terminate();
      if (state.worker === worker) state.worker = null;
      fn(value);
    };
    worker.onmessage = (event) => (event.data.report ? done(resolve, event.data.report) : done(reject, new Error(event.data.failure)));
    worker.onerror = (event) => done(reject, new Error(event.message || "The checker did not start."));
    worker.postMessage(text);
  });
}

async function run() {
  const text = state.text;
  if (!text.trim()) return status("error", "Paste a definition first, choose a file, or try the sample.");
  if (text.length > MAX_BYTES) return status("error", "The largest definition this page checks is 40 MB.");
  busy(true);
  status("busy", text.length > 2 * 1024 * 1024 ? `Checking ${size(text.length)}. A definition this large can take a while.` : "Checking.");
  let report;
  try {
    report = await check(text);
  } catch (error) {
    busy(false);
    const crashed = /unreachable|memory|out of bounds/i.test(error.message);
    return status("error", crashed ? "The checker stopped on this definition. It may be too large for this browser." : error.message);
  }
  busy(false);
  if (!report.ok) {
    $("result").hidden = true;
    return status("error", sentence(report.error));
  }
  status("", "");
  Object.assign(state, { report, filter: "all", query: "", shown: PAGE });
  const address = state.origin.kind === "address" ? state.origin.address : null;
  const here = new URL(location.href);
  here.search = address ? `?url=${encodeURIComponent(address)}` : "";
  history.replaceState(null, "", here);
  render();
  $("result").scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
}

function sentence(message) {
  const text = String(message || "The definition could not be read.").trim();
  return text.charAt(0).toUpperCase() + text.slice(1) + (/[.!?]$/.test(text) ? "" : ".");
}

// ---------------------------------------------------------------- the result

const count = (key) => state.report.counts[`recovery_${key}`] || 0;

function headline() {
  const { operations } = state.report;
  const [unknown, words] = [count("unknown"), count("words")];
  const changing = operations - count("nothing");
  const of = `of ${number.format(operations)} ${operations === 1 ? "operation" : "operations"}`;
  const first = unknown === 1 ? `${of} changes something and says nothing about whether that can be undone.` : `${of} change something and say nothing about whether that can be undone.`;
  if (changing === 0) return `${first} None of them changes anything.`;
  if (unknown === 0) {
    const all = changing === 1 ? "The one that changes something says it" : `All ${number.format(changing)} that change something say it`;
    if (words === 0) return `${first} ${all} in a form a program can read.`;
    return `${first} ${all}, ${words === changing ? (changing === 1 ? "but" : "but all") : `${number.format(words)} of them`} only in words.`;
  }
  if (words > 0) return `${first} ${number.format(words)} more ${words === 1 ? "says" : "say"} it only in words.`;
  return first;
}

function summaryText() {
  const r = state.report;
  const name = [r.title, r.version].filter(Boolean).join(" ") || "This API definition";
  const page = `${location.origin}${location.pathname}`;
  const link = state.origin.kind === "address" ? `${page}?url=${encodeURIComponent(state.origin.address)}` : page;
  return `${name}: ${number.format(count("unknown"))} ${headline()} Checked in the browser with Kronborg: ${link}`;
}

async function copy(text, button) {
  const before = button.textContent;
  try {
    await navigator.clipboard.writeText(text);
    button.textContent = "Copied";
  } catch {
    button.textContent = "Copying is blocked here";
  }
  setTimeout(() => (button.textContent = before), 1800);
}

function share(part) {
  const total = state.report.operations;
  return total ? `${((100 * part) / total).toFixed(part && part / total < 0.1 ? 1 : 0)}%` : "0%";
}

function renderSummary() {
  const r = state.report;
  const name = [r.title, r.version].filter(Boolean).join(" ") || "This definition";
  const from = { file: state.origin.label, sample: `Kronborg's sample API, ${state.origin.label}`, address: state.origin.address }[state.origin.kind];

  const bar = el("div", { class: "bar", role: "img", "aria-label": KINDS.map((k) => `${k.name}: ${number.format(count(k.key))}`).join(", ") });
  for (const k of KINDS) {
    const n = count(k.key);
    if (!n) continue;
    const part = el("i", { class: `k-${k.key}`, "data-kind": k.key });
    part.style.flexGrow = String(n);
    part.style.flexBasis = "0";
    bar.append(part);
  }

  const parts = el("ul", { class: "parts", "aria-label": "Show operations by what the definition says" });
  const choice = (key, name, hint, n, swatch) => {
    const button = el(
      "button",
      { type: "button", "data-filter": key, "aria-pressed": String(state.filter === key), disabled: n === 0 },
      swatch ? el("span", { class: `swatch k-${key}`, "aria-hidden": "true" }) : el("span"),
      el("span", { text: name }),
      el("span", { class: "n", text: number.format(n) }),
      el("small", { text: key === "all" ? hint : `${share(n)}. ${hint}` }),
    );
    return el("li", {}, button);
  };
  for (const k of KINDS) parts.append(choice(k.key, k.name, k.hint, count(k.key), true));
  parts.append(choice("all", "All operations", "Every operation in the definition", r.operations, false));

  const copyText = el("button", { type: "button", text: "Copy the result as text" });
  copyText.addEventListener("click", () => copy(summaryText(), copyText));
  const actions = el("div", { class: "actions" }, copyText);
  if (state.origin.kind === "address") {
    const copyLink = el("button", { type: "button", text: "Copy a link to this result" });
    copyLink.addEventListener("click", () => copy(location.href, copyLink));
    actions.append(copyLink);
  }

  const how = el(
    "details",
    { class: "how" },
    el("summary", { text: "How this is counted" }),
    el("p", {
      text: "An operation counts as changing something when its method is POST, PUT, PATCH or DELETE, unless it declares that it changes nothing. Whether it can be undone is read from its x-effect declaration, which a program can rely on. Where there is none, the page looks in the summary and description for words about undoing, restoring or permanence and reports the operation as saying it in words only. For DELETE it uses the vocabulary of the study linked below, in which about three of four matches really spoke of recovery. For other methods it counts only statements such as \"cannot be undone\". Unusual wording is missed, and other extensions are not read.",
    }),
  );

  const section = el(
    "section",
    { class: "panel pad summary", "aria-labelledby": "result-h" },
    el("header", {}, el("h2", { id: "result-h", text: name }), from ? el("small", { text: from }) : null),
    el("div", { class: "hero" }, el("b", { text: number.format(count("unknown")) }), el("p", { text: headline() })),
    bar,
    parts,
    how,
    actions,
  );

  const skipped = r.findings.filter((f) => f.code === "skipped");
  const other = r.findings.filter((f) => f.code !== "skipped");
  if (skipped.length || other.length) {
    const list = el("ul");
    for (const f of [...other, ...skipped].slice(0, 100)) list.append(el("li", { text: f.message }));
    if (skipped.length + other.length > 100) list.append(el("li", { text: `And ${number.format(skipped.length + other.length - 100)} more.` }));
    const label = skipped.length
      ? `${number.format(skipped.length)} ${skipped.length === 1 ? "operation was" : "operations were"} left out, because the definition does not describe ${skipped.length === 1 ? "it" : "them"} fully`
      : `${number.format(other.length)} ${other.length === 1 ? "note" : "notes"} about the definition as a whole`;
    section.append(el("details", { class: "skipped" }, el("summary", { text: label }), list));
  }
  return section;
}

function renderTool(tool) {
  const kind = KIND[tool.recovery];
  const summary = el(
    "summary",
    {},
    el("span", { class: "method", text: tool.method }),
    el("span", { class: "where" }, el("span", { class: "mono", text: tool.path }), el("small", { text: tool.title && tool.title !== tool.name ? `${tool.name}: ${tool.title}` : tool.name })),
    el("span", { class: "state" }, el("span", { class: `swatch k-${kind.key}`, "aria-hidden": "true" }), el("span", { text: kind.name })),
  );
  const facts = el("dl");
  const row = (term, text) => facts.append(el("dt", { text: term }), el("dd", { text }));
  const says = tool.effect
    ? sentence(tool.effect.summary)
    : { nothing: "Nothing, and nothing is needed: the method only reads.", words: "Nothing a program can read." }[tool.recovery] || "Nothing about what the call does or whether it can be undone.";
  row("The definition says", says);
  if (tool.mention) row("Its text says", `“${tool.mention}”`);
  row("Going by the method", RISK[tool.risk] || tool.risk);
  if (tool.effect && !tool.effect.inForce) row("Note", "This declaration asks for less care than the method implies. A gateway would wait for a reviewer before relying on it.");
  const more = el("div", { class: "more" }, facts);
  if (tool.findings.length) {
    const list = el("ul");
    for (const f of tool.findings) list.append(el("li", { text: f.message }));
    more.append(list);
  }
  if (tool.recovery === "unknown" || tool.recovery === "words") {
    const text = starter(tool.method, tool.risk);
    const button = el("button", { type: "button", text: "Copy" });
    button.addEventListener("click", () => copy(text, button));
    more.append(
      el("div", { class: "actions" }, el("span", { text: tool.recovery === "words" ? "To say it in a form a program can read, add this to the operation and adjust it:" : "To state it, add this to the operation and adjust it:" }), button),
      el("pre", {}, el("code", { text })),
      el("p", { class: "note" }, el("a", { href: SPEC, text: "What each member means" })),
    );
  }
  return el("li", {}, el("details", {}, summary, more));
}

function matching() {
  const q = state.query.trim().toLowerCase();
  return state.report.tools.filter(
    (t) => (state.filter === "all" || t.recovery === state.filter) && (!q || `${t.method} ${t.path} ${t.name} ${t.title || ""}`.toLowerCase().includes(q)),
  );
}

function renderList(section) {
  const found = matching();
  const list = section.querySelector(".ops");
  list.replaceChildren(...found.slice(0, state.shown).map(renderTool));
  section.querySelector(".count").textContent =
    found.length === state.report.operations ? `${number.format(found.length)} operations` : `${number.format(found.length)} of ${number.format(state.report.operations)} operations`;
  section.querySelector(".empty").hidden = found.length > 0;
  const rest = section.querySelector(".rest");
  rest.hidden = found.length <= state.shown;
  if (!rest.hidden) rest.querySelector("span").textContent = `Showing the first ${number.format(state.shown)}.`;
}

function renderTools() {
  const search = el("input", { id: "find", type: "search", placeholder: "Path, method or name", autocomplete: "off" });
  const more = el("button", { type: "button", text: `Show ${PAGE} more` });
  const section = el(
    "section",
    { class: "panel tools", "aria-label": "Operations" },
    el("header", {}, el("div", { class: "field" }, el("label", { for: "find", text: "Find an operation" }), search), el("p", { class: "count", "aria-live": "polite" })),
    el("ul", { class: "ops" }),
    el("p", { class: "empty", text: "No operation matches.", hidden: true }),
    el("div", { class: "rest", hidden: true }, el("span"), more),
  );
  search.addEventListener("input", () => {
    state.query = search.value;
    state.shown = PAGE;
    renderList(section);
  });
  more.addEventListener("click", () => {
    state.shown += PAGE;
    renderList(section);
  });
  renderList(section);
  return section;
}

function render() {
  const result = $("result");
  const tools = renderTools();
  const summary = renderSummary();
  summary.addEventListener("click", (event) => {
    const button = event.target.closest("[data-filter]");
    if (!button) return;
    state.filter = state.filter === button.dataset.filter ? "all" : button.dataset.filter;
    state.shown = PAGE;
    for (const b of summary.querySelectorAll("[data-filter]")) b.setAttribute("aria-pressed", String(b.dataset.filter === state.filter));
    renderList(tools);
  });
  tip(summary.querySelector(".bar"));
  result.replaceChildren(summary, tools);
  result.hidden = false;
}

/** Names the part of the bar under the pointer. The list under the bar carries the same numbers. */
function tip(bar) {
  const box = $("tip");
  const hide = () => {
    box.hidden = true;
    bar.querySelector(".lit")?.classList.remove("lit");
  };
  bar.addEventListener("pointermove", (event) => {
    const part = event.target.closest("[data-kind]");
    if (!part) return hide();
    const kind = KIND[part.dataset.kind];
    const n = count(kind.key);
    box.replaceChildren(el("b", { text: `${number.format(n)} (${share(n)})` }), el("br"), el("span", { text: kind.name }));
    box.hidden = false;
    const width = box.offsetWidth;
    box.style.left = `${Math.max(8, Math.min(event.clientX - width / 2, innerWidth - width - 8))}px`;
    box.style.top = `${Math.max(8, event.clientY - box.offsetHeight - 14)}px`;
  });
  bar.addEventListener("pointerleave", hide);
}

// ---------------------------------------------------------------- wiring

$("form").addEventListener("submit", (event) => {
  event.preventDefault();
  const typed = $("source").value;
  // What is in the box is what gets checked. A large file is kept out of the box, so an empty box then means the file.
  const large = !$("loaded").hidden && !typed.trim();
  if (!large && typed !== state.text) {
    state.text = typed;
    state.origin = { kind: "paste" };
    $("loaded").hidden = true;
  }
  run();
});
$("pick").addEventListener("click", () => $("file").click());
$("file").addEventListener("change", (event) => {
  const [file] = event.target.files;
  if (file) readFile(file);
  event.target.value = "";
});
for (const button of document.querySelectorAll("[data-sample]")) button.addEventListener("click", () => loadSample(button.dataset.sample));
$("load").addEventListener("click", () => loadAddress($("url").value));
$("url").addEventListener("keydown", (event) => {
  if (event.key !== "Enter") return;
  event.preventDefault();
  loadAddress($("url").value);
});

const box = $("source");
for (const name of ["dragenter", "dragover"]) {
  box.addEventListener(name, (event) => {
    if (![...event.dataTransfer.types].includes("Files")) return;
    event.preventDefault();
    box.classList.add("over");
  });
}
for (const name of ["dragleave", "drop"]) box.addEventListener(name, () => box.classList.remove("over"));
box.addEventListener("drop", (event) => {
  const [file] = event.dataTransfer.files;
  if (!file) return;
  event.preventDefault();
  readFile(file);
});

const asked = new URLSearchParams(location.search);
if (asked.get("url")) loadAddress(asked.get("url"));
else if (asked.get("sample")) loadSample(asked.get("sample") === "bare" ? "bare" : "declared");
