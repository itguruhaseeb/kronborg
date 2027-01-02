// Walks through the console on a phone, on a phone with larger text, on a desktop, and in the sizes
// between them (a tablet held upright, a window on a small laptop), each of those also with larger
// text, and on the desktop by keyboard alone.
// Usage: node scripts/console_check.mjs <operator token> [gateway URL]
// It expects a gateway filled by scripts/demo.py. `scripts/local.sh console` starts one and runs this.
//
// First, by the API: no server of the sample data needs attention. Then it adds what the sample data
// does not have and a real gateway will: long names. An agent with a name of 97 characters, a server
// with one of 73, runs named in 60 characters and one named by a trace id. Then, on every page, at
// every size: no script errors, no warning about the sample data, and the page is not wider than the
// screen. On the way it stops a service and starts it again, pauses an agent from the Overview in at
// most three clicks, stops all agent traffic and resumes both, so that those pages are looked at as
// well and nothing is left stopped. The Overview opens with its four answers, the menu of a phone opens and closes, and the addresses that
// pages had before the menu was grouped still lead to them. A bar that holds a decision is on the
// screen without scrolling. Nothing has to be scrolled sideways to be read, a table included, no cell
// holds more than it shows, and no name is broken in the middle of a word. On the desktop, the Tab
// key reaches every control, each shows where the focus is, and nothing can be clicked that the
// keyboard cannot reach.
import { createRequire } from "node:module";

const { chromium, devices } = createRequire(import.meta.url)("playwright");
const [token, url = "http://127.0.0.1:8080"] = process.argv.slice(2);
if (!token) {
  console.error("Usage: node scripts/console_check.mjs <operator token> [gateway URL]");
  process.exit(2);
}

const CONTROLS = "a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), summary";
const problems = [];
let views = 0;

/** What is wrong with the page as it is shown now, in words. `stopped` says that the walk has paused or stopped something, so the page says so in red. */
async function look(page, where, kind, stopped = false) {
  const keyboard = kind === "desktop";
  views += 1;
  const found = await page.evaluate(({ controls, phone, stopped }) => {
    const out = [];
    // A part that scrolls sideways keeps the page narrow and hides what is in it all the same. On a
    // phone nothing may; in a wider window a long line of a record may, and a table still may not.
    for (const e of document.querySelectorAll("main *, nav *, dialog *, .banner *")) {
      const how = getComputedStyle(e).overflowX;
      if ((how === "auto" || how === "scroll") && e.scrollWidth > e.clientWidth + 1 && (phone || e.querySelector("table"))) {
        const inside = e.querySelector("table") ? "a table" : `<${e.tagName.toLowerCase()} class="${e.className}">`;
        out.push(`${inside} has to be scrolled sideways (${e.scrollWidth}px in ${e.clientWidth}px): ${(e.textContent ?? "").trim().slice(0, 40)}`);
      }
    }
    if (phone) {
      // A name set in the fixed-width type that takes two lines in a box that is narrower than
      // half the screen was given too little room: it is broken in the middle of a word.
      for (const e of document.querySelectorAll("main .mono")) {
        // A field is not a name, and it is as high as its padding makes it.
        if (e.matches("input, textarea, select") || !(e.textContent ?? "").trim()) continue;
        const r = e.getBoundingClientRect();
        const lines = Math.round(r.height / parseFloat(getComputedStyle(e).lineHeight));
        if (lines > 1 && r.width < screen.width / 2 && !/\s/.test((e.textContent ?? "").trim())) {
          out.push(`the name ${(e.textContent ?? "").trim().slice(0, 40)} is broken over ${lines} lines in ${Math.round(r.width)}px`);
        }
      }
    }
    if (!phone) {
      // In a wider window a table has room, and a name in it that is broken in the middle of a word was
      // given too little of it. An address is long and may break where it has to.
      const broken = new Set();
      for (const cell of document.querySelectorAll("main :is(td, th)")) {
        const walker = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT);
        for (let n = walker.nextNode(); n; n = walker.nextNode()) {
          if (n.parentElement.closest("pre") || n.data.includes("://")) continue;
          for (const m of n.data.matchAll(/[^\s\-/]+/g)) {
            // An id or a digest is no word, and the console lets it break where it has to (ui.tsx).
            if (m[0].length > 40 || /[0-9a-f]{16}/i.test(m[0])) continue;
            const r = document.createRange();
            r.setStart(n, m.index);
            r.setEnd(n, m.index + m[0].length);
            const lines = new Set([...r.getClientRects()].filter((b) => b.width > 0).map((b) => Math.round(b.top)));
            if (lines.size > 1) broken.add(m[0]);
          }
        }
      }
      if (broken.size) out.push(`in a table, broken in the middle of a word: ${[...broken].slice(0, 4).join(", ")}`);
    }
    // A cell whose content runs over its edge: the page stays as wide as the screen, and the text lies on its neighbour.
    for (const cell of document.querySelectorAll("main :is(td, th):not([colspan])")) {
      if (cell.getClientRects().length > 0 && cell.scrollWidth > cell.clientWidth + 1 && getComputedStyle(cell).fontSize !== "0px") {
        out.push(`a cell of a table holds more than it shows (${cell.scrollWidth}px in ${cell.clientWidth}px): ${(cell.textContent ?? "").trim().slice(0, 40)}`);
        break;
      }
    }
    // A phone's browser widens its window to fit a page that is too wide, so the screen is the measure.
    const width = Math.min(innerWidth, screen.width);
    const wide = document.documentElement.scrollWidth - width;
    if (wide > 0) {
      const inner = (e) => ![...e.children].some((c) => c.getBoundingClientRect().right > width + 1);
      // What sits in a part that scrolls sideways by itself does not widen the page.
      const scrolls = (e) => {
        for (let a = e.parentElement; a && a !== document.body; a = a.parentElement) if (getComputedStyle(a).overflowX !== "visible") return true;
        return false;
      };
      const widest = [...document.querySelectorAll("main *, nav *")].filter((e) => e.getBoundingClientRect().right > width + 1 && !scrolls(e) && inner(e));
      const what = widest.slice(0, 3).map((e) => `<${e.tagName.toLowerCase()} class="${e.className}"> ${(e.textContent ?? "").trim().slice(0, 30)}`);
      out.push(`the page is ${wide}px wider than the screen${what.length ? `, for example at ${what.join(" and ")}` : ""}`);
    }
    const shown = (e) => e.getClientRects().length > 0 && getComputedStyle(e).visibility !== "hidden";
    // The sample data is in order, so a first visitor must not meet a warning about it.
    for (const e of stopped ? [] : document.querySelectorAll("main .notice.bad, main .notice.hold, main .badge.bad")) {
      const says = (e.textContent ?? "").trim();
      if (shown(e) && (e.matches(".notice") || /attention/.test(says))) out.push(`the sample data is marked as faulty: ${says.slice(0, 80)}`);
    }
    for (const bar of document.querySelectorAll(".decide")) {
      const r = bar.getBoundingClientRect();
      const height = Math.min(innerHeight, window.visualViewport ? visualViewport.height : innerHeight);
      if (shown(bar) && (r.bottom > height + 1 || r.top < 0)) out.push(`the bar with the decision is off the screen (${Math.round(r.top)} to ${Math.round(r.bottom)} of ${Math.round(height)}px)`);
    }
    // Something that reacts to a click and is no control: a keyboard cannot reach it.
    for (const e of document.querySelectorAll("main *, nav *")) {
      if (!shown(e) || e.closest(controls) || e.closest("label")) continue;
      if (getComputedStyle(e).cursor === "pointer" && getComputedStyle(e.parentElement).cursor !== "pointer") {
        out.push(`<${e.tagName.toLowerCase()} class="${e.className}"> reacts to a click and is not a control`);
      }
    }
    return out;
  }, { controls: CONTROLS, phone: kind === "phone", stopped });
  for (const f of found) problems.push(`${where}: ${f}`);
  if (!keyboard) return;

  // Tab from the top of the document, and see where the focus goes.
  const wanted = await page.evaluate((controls) => {
    const shown = (e) => e.getClientRects().length > 0 && getComputedStyle(e).visibility !== "hidden";
    const scope = document.querySelector("dialog[open], .modal") ?? document.body;
    const all = [...scope.querySelectorAll(controls)].filter((e) => shown(e) && e.tabIndex >= 0);
    all.forEach((e, i) => e.setAttribute("data-check", String(i)));
    // Start at the top of the page, wherever the last click was.
    const top = scope === document.body ? document.body : scope;
    const had = top.getAttribute("tabindex");
    top.setAttribute("tabindex", "-1");
    top.focus();
    if (had === null) top.removeAttribute("tabindex");
    else top.setAttribute("tabindex", had);
    return all.map((e) => `<${e.tagName.toLowerCase()}> ${(e.getAttribute("aria-label") ?? e.textContent ?? "").trim().slice(0, 40)}`);
  }, CONTROLS);
  // Other things take the focus on the way, such as a table that scrolls sideways, so this goes on
  // until every control had it, and a while longer before it gives up.
  const reached = new Set();
  const unmarked = new Set();
  for (let i = 0; i < wanted.length * 2 + 40 && reached.size < wanted.length; i += 1) {
    await page.keyboard.press("Tab");
    const at = await page.evaluate(() => {
      const e = document.activeElement;
      if (!e || e === document.body) return null;
      const s = getComputedStyle(e);
      // A radio button or a checkbox may show the focus on its label.
      const l = e.closest("label") ? getComputedStyle(e.closest("label")) : null;
      const ring = (x) => (x.outlineStyle !== "none" && parseFloat(x.outlineWidth) > 0) || x.boxShadow !== "none";
      return { id: e.getAttribute("data-check"), marked: ring(s) || (l !== null && ring(l)) };
    });
    if (!at || at.id === null) continue;
    reached.add(Number(at.id));
    if (!at.marked) unmarked.add(Number(at.id));
  }
  wanted.forEach((name, i) => {
    if (!reached.has(i)) problems.push(`${where}: the Tab key does not reach ${name}`);
    else if (unmarked.has(i)) problems.push(`${where}: nothing shows that the focus is on ${name}`);
  });
  await page.evaluate(() => document.querySelectorAll("[data-check]").forEach((e) => e.removeAttribute("data-check")));
}

// What the console marks comes from here, so this says it without a browser as well.
const servers = await (await fetch(`${url}/api/servers`, { headers: { authorization: `Bearer ${token}` } })).json();
if (!Array.isArray(servers) || servers.length === 0) problems.push("the sample data has no MCP server, or the token is not an operator's");
else {
  for (const s of servers) {
    const faults = [...s.clashes.map((c) => `two tools named ${c.name}`), ...s.unmatched.map((u) => `${u.subject}: ${u.reason}`)];
    if (faults.length) problems.push(`the sample server "${s.name}" needs attention: ${faults.join("; ")}`);
  }
}
/** What is paused or stopped on the gateway, in words. The sample data has nothing, and the walk leaves nothing. */
const stops = async () => (await (await fetch(`${url}/api/pauses`, { headers: { authorization: `Bearer ${token}` } })).json()).map((p) => p.subject);
if ((await stops()).length) problems.push(`the sample data has something paused or stopped before the walk: ${(await stops()).join(", ")}`);

// Long names. The sample data has short ones, and a table that fits them says nothing about a real
// gateway. All of this is allowed input. The server answers a call that waits at once, so that this
// takes seconds.
const long = { agent: "Quarterly-reconciliation-and-chargeback-dispute-assistant-for-the-European-finance-operations-team", server: "finance-operations-reconciliation-eu-01", run: "reconciliation-run-for-invoice-batch-2027-01-00-with-a-long-name", trace: "4bf92f3577b34da6a3ce929d0e0e4736" };
{
  const api = async (method, path, body) => {
    const r = await fetch(`${url}/api${path}`, { method, headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
    if (!r.ok) throw new Error(`${method} ${path}: ${r.status} ${(await r.text()).slice(0, 200)}`);
    return r.json();
  };
  try {
    const agent = await api("POST", "/agents", { slug: "quarterly-reconciliation-dispute-assist", name: long.agent, owner: "Finance operations, shared services centre Kraków and Hyderabad" });
    long.id = agent.id;
    long.slug = agent.slug;
    const key = (await api("POST", `/agents/${agent.id}/keys`, { name: "console-check" })).token;
    const service = (await api("GET", "/services")).find((x) => x.slug === "orders");
    await api("POST", "/servers", { slug: long.server, name: "Finance operations tools for reconciliation, disputes and chargebacks (EU)", members: [{ service_id: service.id }], access: [{ subject: `agent:${agent.id}`, max_risk: "destructive" }], keep_for_undo: true, approval_wait_seconds: 0 });
    // The server is served once the replica has read it.
    await new Promise((r) => setTimeout(r, 1500));
    const call = (name, args, run) => fetch(`${url}/mcp/${long.server}`, {
      method: "POST",
      signal: AbortSignal.timeout(20000),
      headers: { authorization: `Bearer ${key}`, "content-type": "application/json", accept: "application/json, text/event-stream", "mcp-protocol-version": "2025-06-18", "x-kronborg-run": run },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
    }).then((r) => r.status);
    const answers = new Set();
    for (let i = 0; i < 45; i += 1) {
      const run = i % 9 === 8 ? long.trace : long.run.replace("-00-", `-0${i % 9}-`);
      answers.add(await call("orders_getOrder", { id: 1001 + (i % 4) }, run));
      if (i % 5 === 0) answers.add(await call("orders_cancelOrder", { id: 1002 }, run)).add(await call("orders_deleteOrder", { id: 99999 }, run));
      if (i % 7 === 0) answers.add(await call("orders_getOrder", { id: "x" }, run));
    }
    if ([...answers].join() !== "200") problems.push(`the calls that make the long names were answered with ${[...answers].join(", ")}`);
  } catch (e) {
    problems.push(`the long names could not be made: ${e.message}`);
  }
}

const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL });
const phone = { ...devices["iPhone 13"], defaultBrowserType: undefined };
const sizes = [
  ["phone", phone, "phone", 1],
  // The same phone with all text a fifth larger. A phone's own typeface can be wider than this
  // machine's, and a reader can ask for larger text. Neither may cut anything off.
  ["phone with larger text", phone, "phone", 1.2],
  ["desktop", { viewport: { width: 1440, height: 900 } }, "desktop", 1],
  // Between the two a page has the menu at its side and less room than a table of many columns
  // wants: a tablet held upright, and a window on a small laptop. Looked at, not walked by keyboard.
  ["tablet", { viewport: { width: 820, height: 1180 } }, "between", 1],
  ["laptop window", { viewport: { width: 1180, height: 760 } }, "between", 1],
  // Larger text needs more room at the same width, so a table changes its form earlier. A limit set in
  // pixels of the window got this wrong once.
  ["tablet with larger text", { viewport: { width: 820, height: 1180 } }, "between", 1.2],
  ["laptop window with larger text", { viewport: { width: 1180, height: 760 } }, "between", 1.2],
  ["desktop with larger text", { viewport: { width: 1440, height: 900 } }, "between", 1.2],
];
// CHECK_FONT="DejaVu Sans" shows the console in another typeface, to see it as another machine does. The
// typeface of names and addresses goes with it: CHECK_MONO, or the one of the same family.
const font = process.env.CHECK_FONT ?? "";
const mono = process.env.CHECK_MONO ?? (font ? `${font} Mono` : "");
for (const [size, options, kind, larger] of sizes) {
  const context = await browser.newContext(options);
  const page = await context.newPage();
  await page.addInitScript(({ larger, font, mono }) => {
    const css = [
      larger === 1 ? "" : `:root { font-size: ${15 * larger}px !important; }`,
      font ? `:root, button, input, select, textarea { font-family: "${font}", sans-serif !important; }` : "",
      mono ? `:root { --mono: "${mono}", monospace !important; }` : "",
    ].join("\n");
    const add = () => {
      const style = document.createElement("style");
      style.textContent = css;
      document.head.append(style);
    };
    if (css.trim()) document.head ? add() : document.addEventListener("DOMContentLoaded", add);
  }, { larger, font, mono });
  page.on("console", (m) => m.type() === "error" && !m.text().includes("401") && problems.push(`${size}: script error: ${m.text()}`));
  page.on("pageerror", (e) => problems.push(`${size}: script error: ${e}`));
  // A page is looked at once it has what it shows, and not while it still asks for it. Going from
  // one page of the console to the next loads no new document, so the browser's own "the network
  // is idle" is true at once and says nothing. This counts the requests that are still open.
  let asking = 0;
  page.on("request", () => (asking += 1));
  for (const over of ["requestfinished", "requestfailed"]) page.on(over, () => (asking -= 1));
  const settled = async (where) => {
    for (let quiet = 0, waited = 0; quiet < 300; waited += 50) {
      await page.waitForTimeout(50);
      quiet = asking === 0 ? quiet + 50 : 0;
      if (waited > 15000) {
        problems.push(`${size}, ${where}: the page is still loading after 15 seconds`);
        break;
      }
    }
  };
  // Every page of the console that has data shows a table of it. The sample data fills each one.
  const open = async (path, shows = "main table") => {
    await page.goto(`${url}/#/${path}`);
    await page.waitForSelector("main h1");
    await settled(path);
    if ((await page.locator(shows).count()) === 0) problems.push(`${size}, ${path}: the page was opened and never showed its content (${shows})`);
  };
  const seen = async (name, stopped = false) => {
    await settled(name);
    await look(page, `${size}, ${name}`, kind, stopped);
  };
  /** Fills the fields of the open dialog in their order and sends it. The fields are filled without a click: the count of clicks is kept apart. */
  const answer = async (...values) => {
    for (const [i, v] of values.entries()) await page.locator("dialog[open] input").nth(i).fill(v);
    await page.click("dialog[open] button[type=submit]");
    await page.waitForSelector("dialog[open]", { state: "detached" });
  };

  /** The number beside Approvals that can be seen: in the top line of a phone, in the menu of a desktop. */
  const counted = async () => ((await page.locator("nav .count").evaluateAll((all) => all.find((e) => e.getClientRects().length > 0)?.textContent)) ?? "none shown");
  /** The address that the page has now, as the console writes it. */
  const at = () => page.evaluate(() => location.hash.replace(/^#\/?/, ""));

  // Signing in, with the keyboard alone.
  await page.goto(url);
  await page.waitForSelector("input");
  await seen("sign-in");
  for (let i = 0; i < 3 && !(await page.evaluate(() => document.activeElement?.tagName === "INPUT")); i += 1) await page.keyboard.press("Tab");
  await page.keyboard.type(token);
  await page.keyboard.press("Enter");
  await page.waitForSelector("nav");
  await page.waitForLoadState("networkidle");
  await seen("overview");
  // The Overview answers four questions before anything else, and the sample data gives each an answer.
  const answers = await page.locator("main .answers section h2").allTextContents();
  if (answers.join(", ") !== "Waiting for a person, Active agents, Stopped by the gateway, Cost today") {
    problems.push(`${size}: the Overview does not open with its four answers, it has: ${answers.join(", ") || "none"}`);
  }
  if ((await page.locator("main .answers section .note").count()) !== 1) problems.push(`${size}: an answer of the Overview is empty with the sample data, or the day of the cost is not said`);
  if (!(await page.textContent("main .answers section:last-child .figure")).includes("$")) problems.push(`${size}: the Overview does not say in money what today cost, and the sample's models have prices`);
  if (kind === "phone") {
    // A phone folds the menu under one button, and what waits for approval stays in the top line.
    if (await page.locator("#menu").isVisible()) problems.push(`${size}: the menu is open before it is asked for`);
    if (!(await page.locator("nav .waits").isVisible())) problems.push(`${size}: the top line does not say that calls wait for approval`);
    await page.click("nav button.menu");
    await page.waitForSelector("#menu.open");
    await seen("the menu");
    const groups = await page.locator("#menu .group").allTextContents();
    if (groups.join(", ") !== "Tools, Models, Activity, Settings") problems.push(`${size}: the menu does not have its four groups, it has: ${groups.join(", ")}`);
    await page.click("#menu a[href='#/servers']");
    await page.waitForSelector("main h1:text-is('MCP servers')");
    if (await page.locator("#menu").isVisible()) problems.push(`${size}: the menu stays open over the page that was chosen in it`);
    await open("");
  } else if (await page.locator("nav button.menu").isVisible()) problems.push(`${size}: the button that opens the menu of a phone is shown on a desktop`);
  // An auditor gets from a reason to the records behind it.
  await page.click("main .answers a[href^='#/audit/outcome:']");
  await page.waitForSelector("main .filter");
  await settled("audit log, one reason");
  if ((await page.locator("main table tbody tr").count()) === 0) problems.push(`${size}: the audit log shows no record for a reason that the Overview counts`);
  await seen("audit log, what was stopped for one reason");
  await open("");
  await page.click("text=Show table");
  await page.waitForSelector("figure table");
  await seen("the chart as a table");

  await open("services");
  await seen("services");
  await page.click("text=Register a service");
  await page.waitForSelector("form input");
  await seen("register a service");
  await page.keyboard.press("Escape");
  await open("services");
  await page.click("main td a");
  await page.waitForSelector(".tiles");
  await seen("a service");

  // One service is stopped and started again: the dialog, the page of a stopped service, the list and
  // the first page. The step is undone, so that the next size starts from the same data.
  await page.click("main button:has-text('Stop this service')");
  await page.waitForSelector("dialog[open]");
  await settled("stop a service");
  if ((await page.locator("dialog[open] [data-at-upstream]:not([data-at-upstream=''])").count()) !== 1) {
    problems.push(`${size}: the dialog that stops a service does not say how many calls are at its API`);
  }
  if (!(await page.evaluate(() => document.activeElement?.matches("dialog[open] input") ?? false))) {
    problems.push(`${size}: the dialog that stops a service does not open with the focus in the reason`);
  }
  await seen("stop a service");
  await answer("The console check stops it for a moment");
  await page.waitForSelector("main [data-stopped]");
  if (!(await page.textContent("main [data-stopped]")).includes("The console check stops it for a moment")) problems.push(`${size}: the page of a stopped service does not give the reason`);
  if ((await page.locator("main button:has-text('Stop this service')").count()) !== 0) problems.push(`${size}: a stopped service still offers to be stopped`);
  await seen("a service, stopped", true);
  await open("services");
  if ((await page.locator("main table .badge:has-text('stopped')").count()) !== 1) problems.push(`${size}, services: the list does not mark the one stopped service`);
  await seen("services, one stopped", true);
  await open("");
  if ((await page.locator("main a[href='#/services']:has-text('1 service is stopped')").count()) !== 1) problems.push(`${size}, overview: the first page does not say that a service is stopped`);
  await seen("overview, a service stopped", true);
  await open("services");
  await page.click("main td a");
  await page.waitForSelector("main [data-stopped]");
  await page.click("main [data-stopped] button:has-text('Start again')");
  await page.waitForSelector("dialog[open]");
  await seen("start a service again", true);
  await answer("The console check is over");
  await page.waitForSelector("main [data-stopped]", { state: "detached" });
  await page.waitForSelector("main button:has-text('Stop this service')");
  if ((await stops()).length) problems.push(`${size}: starting the service again left something stopped: ${(await stops()).join(", ")}`);

  await open("reviews");
  await seen("reviews");
  await page.click("main td a");
  await page.waitForSelector("table.tools");
  await page.waitForLoadState("networkidle");
  await seen("a revision to review");
  await page.click("table.tools button:has-text('getOrder')");
  await page.waitForTimeout(200);
  await seen("a tool of a revision");

  await open("servers");
  await seen("servers");
  await open("servers/support");
  await seen("a server");

  // Approvals: what waits, the whole of one call with a covered value, and a refusal. A decision cannot be
  // undone, so the phone, the phone with larger text and the desktop each refuse one request of the
  // six that wait (four of the sample, two of the agent with the long name), and the others stay for
  // the sizes that only look and for the agent's page.
  await open("approvals", "main article.request");
  const waits = await page.locator("main article.request").count();
  if ((await counted()) !== String(waits)) problems.push(`${size}: the count beside Approvals is not the ${waits} calls that wait`);
  await seen("approvals");
  if (kind === "between") {
    // These sizes look and do not decide: the sizes before them have each refused one request.
    await page.click("main article.request h2 a");
    await page.waitForFunction(() => location.hash.startsWith("#/approvals/apr_"));
    await seen("one request");
  } else {
    await page.click("main article.request:has(.covered) h2 a");
    await page.waitForSelector("main article.request .covered");
    await seen("one request");
    await page.click("main article.request button:has-text('Approve')");
    await page.waitForSelector(".ask [data-covered]");
    await seen("approve a call that has a covered value");
    await page.click(".ask [data-covered] button");
    await page.waitForSelector(".ask [data-covered]", { state: "detached" });
    if ((await page.locator("main article.request .covered").count()) !== 0) problems.push(`${size}: the value stays covered after Show`);
    await seen("approve a call, every value shown");
    await page.click(".ask button:has-text('Cancel')");
    await open("approvals", "main article.request");
    await page.click("main article.request button:has-text('Refuse')");
    await page.waitForSelector(".ask input");
    if (!(await page.evaluate(() => document.activeElement?.matches(".ask input") ?? false))) problems.push(`${size}: the note of a refusal does not have the focus, so refusing takes a click more`);
    await page.locator(".ask input").fill("The console check refuses one call");
    await seen("refuse a call");
    await page.click(".ask button[type=submit]");
    await page.waitForSelector("main .panel table");
    await settled("approvals, one refused");
    if ((await page.locator("main article.request").count()) !== waits - 1) problems.push(`${size}: the refused call still waits`);
    if ((await counted()) !== String(waits - 1)) problems.push(`${size}: the count beside Approvals does not follow a decision`);
    await seen("approvals, one refused");
    await page.click("main .panel table td a");
    await page.waitForSelector("main article.request .badge:has-text('refused')");
    if (!(await page.textContent("main article.request")).includes("The console check refuses one call")) problems.push(`${size}: a refused request does not show the approver's note`);
    await seen("a refused request");
  }

  // Agents, and the controls that stop them. Every step is undone, so that the next size starts from the same data.
  await open("");
  await page.click("main .panel:has(h2:text-is('Agents')) button:has-text('Pause')");
  await page.waitForSelector("dialog[open]");
  // From the Overview, pausing an agent takes at most three clicks: this one, and the one that sends
  // the dialog. That holds only if the reason can be typed without a click of its own.
  if (!(await page.evaluate(() => document.activeElement?.matches("dialog[open] input") ?? false))) {
    problems.push(`${size}: the dialog that pauses an agent does not open with the focus in the reason, so pausing from the Overview takes a click more`);
  }
  await seen("pause an agent");
  await answer("The console check pauses it for a moment");
  await page.waitForSelector("main .badge:has-text('paused')");
  await seen("overview, an agent paused");
  // The page was called Consumers at first, and a link to it still leads to the agents.
  await open("consumers", "main .panel table");
  if ((await page.textContent("main h1")) !== "Agents" || (await at()) !== "agents") problems.push(`${size}: the old address #/consumers does not lead to #/agents`);
  await open("agents", "main .panel table");
  if ((await page.locator("main .notice:has-text('Paused by')").count()) !== 1) problems.push(`${size}, agents: the page does not say who paused the agent and why`);
  await seen("agents, one paused", true);

  await page.click("main button:has-text('Stop all agents')");
  await page.waitForSelector("dialog[open]");
  await settled("stop everything");
  if ((await page.locator("dialog[open] [data-at-upstream]:not([data-at-upstream=''])").count()) !== 1) {
    problems.push(`${size}: the dialog that stops everything does not say how many calls are at upstream APIs`);
  }
  await page.locator("dialog[open] input").nth(0).fill("The console check stops everything for a moment");
  if (!(await page.locator("dialog[open] button[type=submit]").isDisabled())) problems.push(`${size}: everything can be stopped without typing the words that confirm it`);
  await seen("stop everything", true);
  await answer("The console check stops everything for a moment", "stop everything");
  await page.waitForSelector(".banner");
  await seen("agents, all stopped", true);
  // The banner is on every page while the stop is on.
  await open("services");
  if ((await page.locator(".banner").count()) !== 1) problems.push(`${size}, services: no banner says that all agent traffic is stopped`);
  await seen("services, all stopped");
  await page.click(".banner button");
  await page.waitForSelector("dialog[open]");
  await seen("resume everything");
  await answer("The console check is over");
  await page.waitForSelector(".banner", { state: "detached" });

  await open("agents", "main .panel table");
  await page.click("main button:has-text('Resume')");
  await page.waitForSelector("dialog[open]");
  await seen("resume an agent", true);
  await answer("The console check is over");
  await page.waitForSelector("main .badge:has-text('paused')", { state: "detached" });
  await seen("agents");
  await page.click("text=Add an agent");
  await page.waitForSelector("dialog[open]");
  await seen("add an agent");
  await page.keyboard.press("Escape");
  const left = await stops();
  if (left.length) problems.push(`${size}: the walk left something paused or stopped: ${left.join(", ")}`);

  // One agent: what it may do, what it did, and what of it waits for a person.
  await open("agents", "main .panel table");
  await page.click("main .panel h2 a:text-is('Support copilot')");
  await page.waitForSelector("main .panel:has(h2:text-is('Waiting for approval')) a[href^='#/approvals/']");
  await seen("an agent");

  // Models. Both pages were one page at #/models, and that address still leads to the routes.
  await open("models/routes");
  await seen("model routes");
  await open("models/providers");
  await seen("model providers");
  await open("models");
  if ((await page.textContent("main h1")) !== "Model routes" || (await at()) !== "models/routes") problems.push(`${size}: the old address #/models does not lead to #/models/routes`);

  // Runs: the pieces of work of the sample data, and one of them step by step.
  await open("runs");
  await seen("runs");
  await page.click("main td a:text-is('ticket-4812')");
  await page.waitForSelector("main h1:has-text('ticket-4812')");
  await settled("a run");
  if ((await page.locator("main a[href^='#/approvals/']").count()) === 0) problems.push(`${size}: the run that ends in a call that waits does not link to the request`);
  await seen("a run");

  // The long names: where they are listed among the others, and on the pages of their own.
  if (long.id) {
    await open(`agents/${long.id}`);
    await seen("an agent with a long name");
    await open(`servers/${long.server}`);
    await seen("a server with a long name");
    await open(`runs/consumer%3A${long.slug}/run/${long.run}`);
    await seen("a run with a long name");
    await open(`runs/consumer%3A${long.slug}/run/${long.trace}`);
    await seen("a run named by a trace id");
  }

  await open("operators");
  await seen("operators");
  // The sample gateway sends no notices, and the page says what to set so that it does.
  await open("notifications", "main .empty a[href='#/approvals']");
  await seen("notifications");
  await open("sign-in", "main .empty a[href$='docs/sign-in.md']");
  await seen("sign-in");
  await open("audit");
  await seen("audit log");
  await page.click("main td button");
  await page.waitForTimeout(200);
  await seen("an audit record");
  await context.close();
}
await browser.close();

for (const p of [...new Set(problems)]) console.error(`FAIL ${p}`);
console.log(problems.length ? `\n${new Set(problems).size} problems in ${views} page views` : `${views} page views on a phone, a tablet, a laptop window and a desktop, each also with larger text, with long names among the data: nothing is cut off, and the keyboard reaches everything`);
process.exit(problems.length ? 1 : 0);
