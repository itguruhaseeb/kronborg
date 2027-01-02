// Takes the pictures in docs/images from a gateway filled by scripts/demo.py. On the way it plays the demo's
// story, so that the pictures show it: the sample agent asks for a refund, a person approves it on a phone,
// an operator pauses the agent, and a service is stopped. Everything it stops is resumed at the end.
//
//   scripts/local.sh shots      starts a gateway with sample data, takes the pictures, stops both
//   node scripts/screenshots.mjs <operator token> [gateway URL] [output directory] [agent key]
//
// Without an agent key the story is left out, and so are its pictures.
import { createRequire } from "node:module";
import { mkdirSync } from "node:fs";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const { chromium } = createRequire(import.meta.url)("playwright");
const [token, url = "http://127.0.0.1:8080", out = "docs/images", key = ""] = process.argv.slice(2);
mkdirSync(out, { recursive: true });
const RUN = "refund-1004";
const WIDE = { width: 1180, height: 800 };
const PHONE = { width: 390, height: 844 };

const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL });
const problems = [];
const api = async (path) => (await fetch(`${url}/api${path}`, { headers: { authorization: `Bearer ${token}` } })).json();
const send = async (path, body, as = token) => {
  const r = await fetch(`${url}/api${path}`, { method: "POST", headers: { authorization: `Bearer ${as}`, "content-type": "application/json" }, body: JSON.stringify(body) });
  if (!r.ok) throw new Error(`POST ${path} answered ${r.status}: ${await r.text()}`);
  return r.json();
};
const until = async (what, seconds, why) => {
  for (const end = Date.now() + seconds * 1000; Date.now() < end; await new Promise((r) => setTimeout(r, 200))) {
    const found = await what();
    if (found) return found;
  }
  throw new Error(why);
};

/** A signed-in page of one size and colour scheme, with what the pictures need. */
async function visitor(size, scheme, scale, as = token) {
  const context = await browser.newContext({ viewport: size, colorScheme: scheme, deviceScaleFactor: scale, isMobile: size === PHONE, hasTouch: size === PHONE });
  const page = await context.newPage();
  let asking = 0;
  page.on("request", () => asking++);
  page.on("requestfinished", () => asking--);
  page.on("requestfailed", () => asking--);
  page.on("console", (m) => m.type() === "error" && !m.text().includes("401") && problems.push(m.text()));
  page.on("pageerror", (e) => problems.push(String(e)));
  // Going from page to page changes only the part of the address after #, so the browser's own idea of a
  // loaded page says nothing. The page is ready when no request has been open for a while.
  const settled = async () => {
    for (let quiet = 0, waited = 0; quiet < 300 && waited < 15000; waited += 50) {
      await page.waitForTimeout(50);
      quiet = asking === 0 ? quiet + 50 : 0;
    }
  };
  /** `whole` takes the page to its end. `upTo` cuts the picture below the element it names. */
  const shot = async (name, whole = false, upTo = "") => {
    await settled();
    await page.mouse.move(0, 0);
    if (whole) {
      // A window as tall as the page keeps the sticky bars where a person would see them.
      await page.setViewportSize(size);
      const height = await page.evaluate(() => Math.max(document.querySelector("main").scrollHeight, document.body.scrollHeight));
      await page.setViewportSize({ width: size.width, height: Math.max(size.height, height) });
      await page.waitForTimeout(150);
    }
    const wide = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
    if (wide > 0) problems.push(`${name}: the page is ${wide}px wider than the window`);
    const end = upTo ? Math.ceil(await page.locator(upTo).evaluate((e) => e.getBoundingClientRect().bottom + scrollY)) + 24 : 0;
    await page.screenshot({ path: `${out}/${name}${scheme === "dark" ? "-dark" : ""}.png`, ...(end ? { clip: { x: 0, y: 0, width: size.width, height: end } } : {}) });
    if (whole) await page.setViewportSize(size);
  };
  const open = async (path, shows = "main h1") => {
    // Going to the address a page already has loads nothing, and the page would show what it read the
    // last time. Loading it again would sign out, because the console keeps the token in memory only.
    // So such a page is left for another one first.
    if ((page.url().split("#/")[1] ?? "") === path) {
      await page.goto(`${url}/#/notifications`);
      await page.waitForSelector("main h1:has-text('Notifications')");
    }
    await page.goto(`${url}/#/${path}`);
    await page.waitForSelector(shows);
    await settled();
  };
  const answer = async (...values) => {
    for (const [i, v] of values.entries()) await page.locator("dialog[open] input").nth(i).fill(v);
    await page.click("dialog[open] button[type=submit]");
    await page.waitForSelector("dialog[open]", { state: "detached" });
  };
  await page.goto(url);
  await page.fill("input", as);
  await page.click("button[type=submit]");
  await page.waitForSelector("nav");
  await settled();
  return { page, shot, open, answer, settled };
}

const desk = await visitor(WIDE, "light", 1.5);
const { page, shot, open, answer } = desk;

// The story. The agent is the script a visitor runs after `make demo`, with the sample's agent key.
let agent;
let said = "";
if (key) {
  agent = spawn("python3", [fileURLToPath(new URL("demo_agent.py", import.meta.url)), "--url", url, "--key", key, "--run", RUN], { stdio: ["ignore", "pipe", "pipe"] });
  agent.stdout.on("data", (d) => (said += d));
  agent.stderr.on("data", (d) => (said += d));
  const ended = new Promise((done) => agent.on("exit", done));
  const mine = (r) => r.tool === "orders_refundOrder" && r.arguments.lines.some((l) => l.name === "id" && l.value === "1004");
  const request = await until(async () => (await api("/approvals")).waiting.find(mine), 60, `the agent's refund never stood under Approvals:\n${said}`);

  // What waits for a person, first on the Overview, then in the inbox, then on a phone, where it is decided.
  await open("", "main .answers");
  await shot("overview", true);
  await open("approvals", "article.request");
  await shot("approvals");
  // The one who decides is a person with a name and the approver role, and not whoever set the gateway up.
  const dana = (await send("/operators", { name: "dana", roles: ["approver"] })).token;
  const phone = await visitor(PHONE, "light", 2, dana);
  await phone.open(`approvals/${request.id}`, "article.request button:has-text('Approve')");
  await phone.shot("approval-phone", true, "article.request");
  await phone.page.click("article.request button:has-text('Approve')");
  await phone.page.waitForSelector(".ask");
  await phone.page.click(".ask button:has-text('Approve')");
  await phone.page.waitForSelector("article.request .badge:has-text('approved')");
  await phone.page.context().close();

  // The agent finishes its job and goes on checking orders, until an operator pauses it.
  await until(() => said.includes("check 2"), 90, `the agent did not finish its job after the approval:\n${said}`);
  await open("agents", "main .panel table");
  await page.click("main a:has-text('Support copilot')");
  await page.waitForSelector("main h1:has-text('Support copilot')");
  await shot("agent", true);
  // The same person pauses the agent. The dialog is the console's, so she does it from her own page.
  const desk2 = await visitor(WIDE, "light", 1, dana);
  await desk2.open("agents", "main .panel table");
  await desk2.page.click("main a:has-text('Support copilot')");
  await desk2.page.waitForSelector("main h1:has-text('Support copilot')");
  await desk2.page.click("main button:has-text('Pause')");
  await desk2.page.waitForSelector("dialog[open]");
  await desk2.answer("Its refunds are being checked");
  await desk2.page.waitForSelector("main .badge:has-text('paused')");
  await desk2.page.context().close();
  await Promise.race([ended, new Promise((_, no) => setTimeout(() => no(new Error(`the agent went on after it was paused:\n${said}`)), 20000))]);
  await open(`runs/${encodeURIComponent("consumer:support-copilot")}/run/${RUN}`, "main table");
  await page.waitForSelector("main td:has-text('Agent paused')");
  await shot("run", true);
} else {
  await open("", "main .answers");
  await shot("overview", true);
  await open("agents", "main .panel table");
  await page.click("main .panel:has(h2:has-text('Support copilot')) button:has-text('Pause'), main tr:has-text('Support copilot') button:has-text('Pause')");
  await page.waitForSelector("dialog[open]");
  await answer("Its refunds are being checked");
}

// One agent paused and all agent traffic stopped, then both resumed, so that the sample data is left as it was.
await open("agents", "main .panel table");
await page.waitForSelector("main .notice:has-text('Paused by')");
await page.click("main button:has-text('Stop all agents')");
await page.waitForSelector("dialog[open]");
await page.locator("dialog[open] input").nth(0).fill("A key may have leaked. Stopped while we check");
await page.locator("dialog[open] input").nth(1).fill("stop everything");
await shot("stop");
await answer("A key may have leaked. Stopped while we check", "stop everything");
await page.waitForSelector(".banner");
await shot("agents");
await page.click(".banner button");
await page.waitForSelector("dialog[open]");
await answer("The key was rotated");
await page.waitForSelector(".banner", { state: "detached" });
await page.click("main button:has-text('Resume')");
await page.waitForSelector("dialog[open]");
await answer("The refunds were right");
await page.waitForSelector("main .badge:has-text('paused')", { state: "detached" });

// One service stopped, as its own page shows it, and started again.
await open("services", "main table");
await page.click("main td a:has-text('Northwind Orders')");
await page.click("main button:has-text('Stop this service')");
await page.waitForSelector("dialog[open]");
await answer("The vendor reported a break-in. Stopped until the key is replaced");
await page.waitForSelector("main [data-stopped]");
await shot("service-stopped", false, "main [data-stopped]");
await page.click("main [data-stopped] button:has-text('Start again')");
await page.waitForSelector("dialog[open]");
await answer("The key was replaced at the vendor");
await page.waitForSelector("main [data-stopped]", { state: "detached" });

// What a reviewer sees when an API changed and hides instructions for the model.
const review = async (v) => {
  await v.open("reviews", "main td a");
  await v.page.click("main td a");
  await v.page.waitForSelector("table.tools");
  await v.page.click("table.tools button:has-text('getOrder')");
  await v.shot("review", true);
};
await review(desk);
// A declaration that asks for less caution than the gateway applies, waiting for the reviewer.
await page.click("table.tools button:has-text('deleteOrder')");
await page.waitForSelector(".effect.claim");
await page.locator(".effect.claim").evaluate((e) => e.scrollIntoView({ block: "center" }));
await shot("effect");
await open("services", "main table");
await page.click("text=Register a service");
await shot("register");
await open("servers/support");
await page.selectOption("select[aria-label='View as']", { label: "Nightly reports" });
await page.waitForSelector("text=hidden");
await shot("server", true);
await open("models/routes", "main table");
await shot("models", true);
await open("audit", "main table");
await page.click("text=Verify the chains");
await page.waitForSelector(".notice");
await page.click("main td button");
await shot("audit");
await page.context().close();

const dark = await visitor(WIDE, "dark", 1.5);
await review(dark);
await dark.page.context().close();

await browser.close();
if (agent && agent.exitCode === null) agent.kill();
const left = (await api("/pauses")).map((p) => p.subject);
if (left.length) problems.push(`left paused or stopped: ${left.join(", ")}`);
for (const p of problems) console.error(p);
process.exit(problems.length ? 1 : 0);
