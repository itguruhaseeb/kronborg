// Walks through the console on a phone, on a phone with larger text and on a desktop, and by keyboard alone.
// Usage: node scripts/console_check.mjs <operator token> [gateway URL]
// It expects a gateway filled by scripts/demo.py. `scripts/local.sh console` starts one and runs this.
//
// First, by the API: no server of the sample data needs attention. Then, on every page, at every
// size: no script errors, no warning about the sample data, and the page is not wider than the
// screen. A bar that holds a decision is on the screen without scrolling. On the phone, nothing has
// to be scrolled sideways to be read, a table included, and no name is broken in the middle of a
// word while there is room for it. On the desktop, the Tab key reaches every control, each shows
// where the focus is, and nothing can be clicked that the keyboard cannot reach.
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

/** What is wrong with the page as it is shown now, in words. */
async function look(page, where, keyboard) {
  views += 1;
  const found = await page.evaluate(({ controls, phone }) => {
    const out = [];
    if (phone) {
      // A part that scrolls sideways keeps the page narrow and hides what is in it all the same.
      for (const e of document.querySelectorAll("main *, nav *, dialog *")) {
        const how = getComputedStyle(e).overflowX;
        if ((how === "auto" || how === "scroll") && e.scrollWidth > e.clientWidth + 1) {
          const inside = e.querySelector("table") ? "a table" : `<${e.tagName.toLowerCase()} class="${e.className}">`;
          out.push(`${inside} has to be scrolled sideways (${e.scrollWidth}px in ${e.clientWidth}px): ${(e.textContent ?? "").trim().slice(0, 40)}`);
        }
      }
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
    for (const e of document.querySelectorAll("main .notice.bad, main .badge.bad")) {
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
  }, { controls: CONTROLS, phone: !keyboard });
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

const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL });
const phone = { ...devices["iPhone 13"], defaultBrowserType: undefined };
const sizes = [
  ["phone", phone, false, 1],
  // The same phone with all text a fifth larger. A phone's own typeface can be wider than this
  // machine's, and a reader can ask for larger text. Neither may cut anything off.
  ["phone with larger text", phone, false, 1.2],
  ["desktop", { viewport: { width: 1440, height: 900 } }, true, 1],
];
// CHECK_FONT="DejaVu Sans" shows the console in another typeface, to see it as another machine does.
const font = process.env.CHECK_FONT ?? "";
for (const [size, options, keyboard, larger] of sizes) {
  const context = await browser.newContext(options);
  const page = await context.newPage();
  await page.addInitScript(({ larger, font }) => {
    const css = [
      larger === 1 ? "" : `:root { font-size: ${15 * larger}px !important; }`,
      font ? `:root, button, input, select, textarea { font-family: "${font}", sans-serif !important; }` : "",
    ].join("\n");
    const add = () => {
      const style = document.createElement("style");
      style.textContent = css;
      document.head.append(style);
    };
    if (css.trim()) document.head ? add() : document.addEventListener("DOMContentLoaded", add);
  }, { larger, font });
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
  const seen = async (name) => {
    await settled(name);
    await look(page, `${size}, ${name}`, keyboard);
  };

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
  await open("consumers");
  await seen("consumers");
  await open("operators");
  await seen("operators");
  await open("audit");
  await seen("audit log");
  await page.click("main td button");
  await page.waitForTimeout(200);
  await seen("an audit record");
  await context.close();
}
await browser.close();

for (const p of [...new Set(problems)]) console.error(`FAIL ${p}`);
console.log(problems.length ? `\n${new Set(problems).size} problems in ${views} page views` : `${views} page views on a phone, a phone with larger text and a desktop: nothing is cut off, and the keyboard reaches everything`);
process.exit(problems.length ? 1 : 0);
