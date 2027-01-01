#!/usr/bin/env node
// Draws the pictures of the brand from their HTML sources in docs/brand, with the browser that
// Playwright brings:
//
//   node scripts/brand.mjs [output directory]
//
// hero.html becomes hero.png, the banner at the top of the README, and social-preview.html becomes
// social-preview.png, the picture for link cards. The text is set in the machine's interface typeface,
// so draw them where Inter and JetBrains Mono are installed.
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";
import path from "node:path";

const { chromium } = createRequire(import.meta.url)("playwright");
const brand = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "docs", "brand");
const out = process.argv[2] ?? brand;
const pictures = [
  { page: "hero.html", file: "hero.png", width: 1200, height: 390, scale: 2 },
  { page: "social-preview.html", file: "social-preview.png", width: 1280, height: 640, scale: 1 },
];

const browser = await chromium.launch();
for (const p of pictures) {
  const page = await (await browser.newContext({ viewport: { width: p.width, height: p.height }, deviceScaleFactor: p.scale })).newPage();
  await page.goto(pathToFileURL(path.join(brand, p.page)).href);
  await page.evaluate(() => document.fonts.ready);
  // A picture with text that runs out of its box is not one to publish.
  const over = await page.evaluate(() => [...document.querySelectorAll("td, p, h1, header")].filter((e) => e.scrollWidth > e.clientWidth + 1).map((e) => e.textContent.trim().slice(0, 40)));
  if (over.length) {
    console.error(`${p.page}: text does not fit: ${over.join(" | ")}`);
    process.exitCode = 1;
  }
  const below = await page.evaluate(() => Math.max(...[...document.querySelectorAll(".say, .register")].map((e) => e.getBoundingClientRect().bottom)));
  if (below > p.height - 20) {
    console.error(`${p.page}: its parts end at ${Math.round(below)} of ${p.height} pixels, which leaves no edge`);
    process.exitCode = 1;
  }
  await page.screenshot({ path: path.join(out, p.file) });
  console.log(`${p.file}: ${p.width * p.scale} by ${p.height * p.scale}`);
}
await browser.close();
