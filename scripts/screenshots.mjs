// Takes the screenshots in docs/images from a gateway filled by scripts/demo.py.
// Usage: node scripts/screenshots.mjs <operator token> [gateway URL] [output directory]
import { createRequire } from "node:module";
import { mkdirSync } from "node:fs";

const { chromium } = createRequire(import.meta.url)("playwright");
const [token, url = "http://127.0.0.1:8080", out = "docs/images"] = process.argv.slice(2);
mkdirSync(out, { recursive: true });

const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL });
const problems = [];
for (const scheme of ["light", "dark"]) {
  const context = await browser.newContext({ viewport: { width: 1360, height: 900 }, colorScheme: scheme, deviceScaleFactor: 1.5 });
  const page = await context.newPage();
  page.on("console", (m) => m.type() === "error" && !m.text().includes("401") && problems.push(m.text()));
  page.on("pageerror", (e) => problems.push(String(e)));
  const shot = async (name, whole = false) => {
    await page.mouse.move(0, 0);
    if (whole) {
      // A window as tall as the page keeps the sticky bars where a person would see them.
      await page.setViewportSize({ width: 1360, height: 900 });
      const height = await page.evaluate(() => document.querySelector("main").scrollHeight);
      await page.setViewportSize({ width: 1360, height: Math.max(900, height) });
      await page.waitForTimeout(150);
    }
    await page.screenshot({ path: `${out}/${name}${scheme === "dark" ? "-dark" : ""}.png` });
    if (whole) await page.setViewportSize({ width: 1360, height: 900 });
  };
  const open = async (path) => {
    await page.goto(`${url}/#/${path}`);
    await page.waitForSelector("main h1");
    await page.waitForLoadState("networkidle");
  };
  await page.goto(url);
  await page.fill("input", token);
  if (scheme === "light") await shot("sign-in");
  await page.click("button[type=submit]");
  await page.waitForSelector("nav");
  await page.waitForLoadState("networkidle");
  await shot("overview", true);
  await open("reviews");
  await page.click("main td a");
  await page.waitForSelector("table.tools");
  await page.click("table.tools button:has-text('getOrder')");
  await shot("review", true);
  if (scheme === "dark") continue;
  // A declaration that asks for less caution than the gateway applies, waiting for the reviewer.
  await page.click("table.tools button:has-text('cancelOrder')");
  await page.waitForSelector(".effect.claim");
  await page.locator(".effect.claim").evaluate((e) => e.scrollIntoView({ block: "center" }));
  await shot("effect");
  await open("services");
  await shot("services");
  await page.click("main td a");
  await page.waitForSelector(".tiles");
  await shot("service", true);
  await open("services");
  await page.click("text=Register a service");
  await shot("register");
  await open("servers/support");
  await page.selectOption("select[aria-label='View as']", { label: "Nightly reports" });
  await page.waitForSelector("text=hidden");
  await shot("server", true);
  // One agent paused and all agent traffic stopped, then both resumed, so that the sample data is left as it was.
  const answer = async (...values) => {
    for (const [i, v] of values.entries()) await page.locator("dialog[open] input").nth(i).fill(v);
    await page.click("dialog[open] button[type=submit]");
    await page.waitForSelector("dialog[open]", { state: "detached" });
  };
  await open("agents");
  await page.click("main .panel:has(h2:has-text('Nightly reports')) button:has-text('Pause')");
  await page.waitForSelector("dialog[open]");
  await answer("It read the orders of the wrong region last night");
  await page.waitForSelector("main .notice");
  await page.click("main button:has-text('Stop all agents')");
  await page.waitForSelector("dialog[open]");
  await page.locator("dialog[open] input").nth(0).fill("A key may have leaked. Stopped while we check");
  await page.locator("dialog[open] input").nth(1).fill("stop everything");
  await page.waitForTimeout(150);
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
  await answer("Fixed in its configuration");
  await page.waitForSelector("main .notice", { state: "detached" });
  await open("operators");
  await shot("operators");
  await open("audit");
  await page.click("text=Verify the chains");
  await page.waitForSelector(".notice");
  await page.click("main td button");
  await shot("audit");
  await page.setViewportSize({ width: 390, height: 844 });
  await open("");
  await page.waitForSelector(".tiles");
  const wide = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
  if (wide > 0) problems.push(`the page is ${wide}px too wide on a phone`);
  await shot("phone");
}
await browser.close();
for (const p of problems) console.error(p);
process.exit(problems.length ? 1 : 0);
