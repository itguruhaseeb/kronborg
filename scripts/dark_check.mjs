// Measures, on every page of the console, the contrast of every text against what is behind it, in the
// light and in the dark colours, and takes a picture of each page in both for a person to look at.
//
//   scripts/local.sh dark       starts a gateway with sample data, runs this, stops both
//   node scripts/dark_check.mjs <operator token> [gateway URL] [directory for the pictures]
//
// It expects a gateway filled by scripts/demo.py. Where the gateway trusts an issuer (scripts/local.sh
// names one for this check) it adds one service of its own, whose callers are seen as themselves by
// token exchange, so that the notes of that setting are on a page to be measured: the sample data has
// no such service, because a first visitor has no identity provider. Beyond that it only opens pages
// and dialogs, and closes each dialog without sending it.
//
// What it measures. Each piece of text that can be seen is taken with the colour it is drawn in and the
// colours of everything behind it, laid over one another down to the page. The contrast of the two is
// worked out as WCAG 2 does. Text must reach 4.5 to 1. Large text (from 24 px, or from 18.66 px in bold)
// must reach 3 to 1, and so must the outline of a field or a button that has no fill of its own, which
// is all that says where it is.
//
// What it leaves out, and says so at the end: text on a picture or a gradient, which has no single
// colour behind it; text of a control that is switched off; and what is only there for a screen reader.
//
// The pictures: one sheet for each width, 390 and 1440 px, with every page in light and in dark side by
// side. Numbers do not see a colour that is right by contrast and wrong by meaning. A person does.
import { createRequire } from "node:module";
import { mkdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const { chromium } = createRequire(import.meta.url)("playwright");
const [token, url = "http://127.0.0.1:8080", out = "dark-check"] = process.argv.slice(2);
if (!token) {
  console.error("Usage: node scripts/dark_check.mjs <operator token> [gateway URL] [directory for the pictures]");
  process.exit(2);
}
mkdirSync(out, { recursive: true });

const SCHEMES = ["light", "dark"];
const WIDTHS = [390, 1440];
const api = async (path) => (await fetch(`${url}/api${path}`, { headers: { authorization: `Bearer ${token}` } })).json();
const send = async (method, path, body) => {
  const r = await fetch(`${url}/api${path}`, { method, headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: JSON.stringify(body) });
  return [r.status, await r.json().catch(() => ({}))];
};
// Buttons that open a dialog begin with one of these words, or end with "…", which says that more is asked
// before anything happens. Others may act at the first press, so they are left alone.
const OPENS = /^(add|new|set the|replace the|edit|change|register|pause|stop all|api key|daily budget)\b|^(set|replace)$|…$/i;

/** A service of the check's own that uses token exchange, with a token address that is not encrypted,
 *  which the review page says in red. Gives the pages to open, or none where it cannot be made. */
async function own() {
  const spec = {
    openapi: "3.0.3",
    info: { title: "Orders, per person", version: "1.0.0" },
    servers: [{ url: "http://127.0.0.1:9/" }],
    paths: { "/whoami": { get: { operationId: "whoami", summary: "Who am I", description: "Returns the person the API sees behind this call." } } },
  };
  // Two services: one whose token address is another machine, and one whose token address is another name for the
  // machine of the API itself, so that the warning about that is measured on the review and on the service's page.
  const two = [
    ["dark-check", "Orders, per person", "http://127.0.0.2:9/token", "a service with token exchange"],
    ["dark-check-shared", "Orders, one entry point", "http://localhost:9/token", "a service whose token address leads to the API's own machine"],
  ];
  const pages = [];
  for (const [slug, name, token_url, what] of two) {
    let [status, service] = await send("POST", "/services", { slug, name, owner: "Commerce team", spec: JSON.stringify(spec) });
    if (status === 409) service = (await api("/services")).find((x) => x.slug === slug) ?? {};
    if (!service.id) return { pages, why: `the service ${slug} could not be made (${status})` };
    const identity = { mode: "token_exchange", token_url, client_id: "kronborg-gateway", audience: "orders-api", scope: "orders" };
    const [put, said] = await send("PUT", `/services/${service.id}/credential`, { identity, secret: "only-for-this-check" });
    if (put >= 300) return { pages, why: `token exchange could not be set on ${slug} (${put}: ${said.error ?? ""})` };
    const now = (await api(`/services/${service.id}`)) ?? {};
    const revision = now.revision ?? service.revision;
    if (slug === "dark-check-shared" && !now.tokens_sent_to?.same_machine)
      return { pages, why: "the gateway did not find that localhost and 127.0.0.1 are one machine, so the warning about it is not measured" };
    pages.push([what, `services/${service.id}`], ...(revision ? [[`the review of ${what}`, `revisions/${revision}`]] : []));
  }
  return { pages };
}

/** The pages that the menu names. */
const menu = (page) => page.evaluate(() => [...new Set([...document.querySelectorAll("nav a[href^='#/']")].map((a) => a.getAttribute("href").slice(2)))]);
/** The first page that a list leads to: a server from the list of servers, a run from the runs, a request from the
 *  approvals. A list may lead to pages under another name, as Reviews leads to revisions: then the first line's link. */
const firstOf = (page, path) =>
  page.evaluate((path) => {
    const links = [...document.querySelectorAll("main a[href^='#/']")];
    const link = links.find((a) => a.getAttribute("href").startsWith(`#/${path}/`)) ?? links.find((a) => a.closest("table") && a.getAttribute("href").split("/").length > 2);
    return link ? link.getAttribute("href").slice(2) : null;
  }, path);

/** Everything on the page, as it is shown now, whose contrast is below what it needs. Runs in the page. */
function measure() {
  const canvas = Object.assign(document.createElement("canvas"), { width: 1, height: 1 });
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  const known = new Map();
  /** Any colour that CSS can write, as red, green, blue (0 to 255) and alpha (0 to 1). The browser does the reading. */
  const rgba = (colour) => {
    if (known.has(colour)) return known.get(colour);
    ctx.clearRect(0, 0, 1, 1);
    ctx.fillStyle = "#000";
    ctx.fillStyle = colour;
    ctx.fillRect(0, 0, 1, 1);
    const [r, g, b, a] = ctx.getImageData(0, 0, 1, 1).data;
    // The canvas keeps colours multiplied by their alpha only inside; what it gives back is not.
    const got = [r, g, b, a / 255];
    known.set(colour, got);
    return got;
  };
  const over = (top, under) => {
    const a = top[3];
    return [0, 1, 2].map((i) => top[i] * a + under[i] * (1 - a)).concat(1);
  };
  const luminance = ([r, g, b]) => {
    const part = (v) => ((v /= 255) <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
    return 0.2126 * part(r) + 0.7152 * part(g) + 0.0722 * part(b);
  };
  const contrast = (a, b) => {
    const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
    return (hi + 0.05) / (lo + 0.05);
  };
  const hex = (c) => `#${c.slice(0, 3).map((v) => Math.round(v).toString(16).padStart(2, "0")).join("")}`;
  const canvasColour = rgba(getComputedStyle(document.documentElement).backgroundColor)[3] > 0 ? rgba(getComputedStyle(document.documentElement).backgroundColor) : [255, 255, 255, 1];

  /** What is behind an element, and all the opacities between it and the page. `unknown` where a picture or a gradient is behind it. */
  const behind = (e) => {
    const layers = [];
    let opacity = 1;
    let unknown = false;
    for (let at = e; at && at.nodeType === 1; at = at.parentElement ?? at.getRootNode().host) {
      const s = getComputedStyle(at);
      if (s.backgroundImage !== "none") unknown = true;
      layers.push([rgba(s.backgroundColor), Number(s.opacity)]);
      opacity *= Number(s.opacity);
    }
    let colour = canvasColour;
    for (const [c, o] of layers.reverse()) colour = over([c[0], c[1], c[2], c[3] * o], colour);
    return { colour, opacity, unknown };
  };
  const shown = (e) => {
    const s = getComputedStyle(e);
    if (s.visibility !== "visible" || s.display === "none") return false;
    const r = e.getBoundingClientRect();
    // What is one pixel large, or cut to nothing, is there for a screen reader.
    if (r.width <= 1 || r.height <= 1 || s.clipPath === "inset(50%)" || s.clip === "rect(0px, 0px, 0px, 0px)") return false;
    return e.getClientRects().length > 0;
  };
  const name = (e) => {
    const part = (x) => `${x.tagName.toLowerCase()}${x.id ? `#${x.id}` : ""}${[...x.classList].map((c) => `.${c}`).join("")}`;
    const up = e.parentElement && e.parentElement !== document.body ? `${part(e.parentElement)} > ` : "";
    return up + part(e);
  };

  const faults = [];
  const skipped = { "on a picture or a gradient": 0, "of a control that is switched off": 0 };
  let measured = 0;
  const seen = new Set();
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    const text = n.data.trim();
    const e = n.parentElement;
    if (!text || !e || seen.has(e) || e.closest("script, style, noscript, [hidden], [data-secret]")) continue;
    seen.add(e);
    if (!shown(e) || [...(function* (x) { for (let a = x; a; a = a.parentElement) yield a; })(e)].some((a) => Number(getComputedStyle(a).opacity) === 0)) continue;
    if (e.closest(":disabled, [aria-disabled='true']")) {
      skipped["of a control that is switched off"] += 1;
      continue;
    }
    const s = getComputedStyle(e);
    const back = behind(e);
    if (back.unknown) {
      skipped["on a picture or a gradient"] += 1;
      continue;
    }
    // Text inside a drawing is filled, not coloured.
    const drawn = e.closest("svg") ? rgba(s.fill) : rgba(s.color);
    const ink = over([drawn[0], drawn[1], drawn[2], drawn[3] * back.opacity], back.colour);
    const size = parseFloat(s.fontSize);
    const large = size >= 24 || (size >= 18.66 && Number(s.fontWeight) >= 700);
    const need = large ? 3 : 4.5;
    const ratio = contrast(ink, back.colour);
    measured += 1;
    if (ratio + 0.005 < need) faults.push({ what: "text", text: text.slice(0, 50), ink: hex(ink), on: hex(back.colour), ratio: Math.round(ratio * 100) / 100, need, where: name(e) });
  }
  // What a field says while it is empty is text too.
  for (const e of document.querySelectorAll("input[placeholder], textarea[placeholder]")) {
    if (!shown(e) || e.matches(":disabled") || e.value) continue;
    const back = behind(e);
    if (back.unknown) continue;
    const s = getComputedStyle(e, "::placeholder");
    const drawn = rgba(s.color);
    const ink = over([drawn[0], drawn[1], drawn[2], drawn[3] * back.opacity * Number(s.opacity || 1)], back.colour);
    const ratio = contrast(ink, back.colour);
    measured += 1;
    if (ratio + 0.005 < 4.5) faults.push({ what: "text of an empty field", text: e.getAttribute("placeholder").slice(0, 50), ink: hex(ink), on: hex(back.colour), ratio: Math.round(ratio * 100) / 100, need: 4.5, where: name(e) });
  }
  // A field or a button without a fill of its own is found by its outline alone.
  for (const e of document.querySelectorAll("input, select, textarea, button")) {
    if (!shown(e) || e.matches(":disabled") || e.matches("[type=checkbox], [type=radio], [type=range], [type=color], [type=file]")) continue;
    const s = getComputedStyle(e);
    const back = behind(e.parentElement ?? e);
    const own = behind(e);
    if (back.unknown || own.unknown || parseFloat(s.borderTopWidth) === 0 || s.borderTopStyle === "none") continue;
    // With a fill that stands out from what is around it, the fill says where the control is.
    if (contrast(own.colour, back.colour) >= 3) continue;
    const line = rgba(s.borderTopColor);
    // A button without a line around it is a piece of text that can be pressed, and is measured as text above.
    if (line[3] === 0) continue;
    const edge = over([line[0], line[1], line[2], line[3] * own.opacity], back.colour);
    const ratio = contrast(edge, back.colour);
    measured += 1;
    if (ratio + 0.005 < 3) {
      const label = (e.getAttribute("aria-label") ?? e.getAttribute("placeholder") ?? e.textContent ?? "").trim().slice(0, 50);
      faults.push({ what: "outline", text: label || e.tagName.toLowerCase(), ink: hex(edge), on: hex(back.colour), ratio: Math.round(ratio * 100) / 100, need: 3, where: name(e) });
    }
  }
  return { faults, skipped, measured };
}

const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL });
const found = [];
const skipped = {};
const problems = [];
const pictures = [];
let measured = 0;
let views = 0;
let dialogs = 0;
const unopened = new Set();
let unfolded = 0;
let mine = { pages: [], why: "the check stopped before" };
try {
  let list = null;
  mine = await own();
  for (const width of WIDTHS) {
    for (const scheme of SCHEMES) {
      const phone = width < 700;
      const context = await browser.newContext({ viewport: { width, height: phone ? 844 : 900 }, colorScheme: scheme, isMobile: phone, hasTouch: phone });
      const page = await context.newPage();
      page.on("pageerror", (e) => problems.push(`${scheme}, ${width} px: script error: ${e}`));
      let asking = 0;
      page.on("request", () => (asking += 1));
      for (const over of ["requestfinished", "requestfailed"]) page.on(over, () => (asking -= 1));
      // Going from one page of the console to the next loads no new document, so the open requests are counted.
      const settled = async () => {
        for (let quiet = 0, waited = 0; quiet < 300 && waited < 15000; waited += 50) {
          await page.waitForTimeout(50);
          quiet = asking === 0 ? quiet + 50 : 0;
        }
      };
      const look = async (where) => {
        await settled();
        views += 1;
        const got = await page.evaluate(measure);
        measured += got.measured;
        for (const [why, n] of Object.entries(got.skipped)) skipped[why] = (skipped[why] ?? 0) + n;
        for (const f of got.faults) found.push({ ...f, scheme, width, page: where });
        const file = `${where.replace(/[^a-z0-9]+/gi, "-").replace(/^-|-$/g, "") || "overview"}-${width}-${scheme}.png`;
        await page.screenshot({ path: `${out}/${file}`, fullPage: true });
        pictures.push({ where, width, scheme, file });
      };

      // Every dialog that the page offers, opened, measured and closed again without sending it.
      const dialogsOf = async (where) => {
        const names = await page.evaluate(() =>
          [...document.querySelectorAll("main button")]
            .filter((b) => !b.disabled && b.type !== "submit" && !b.closest("dialog, form") && b.getClientRects().length)
            .map((b) => [(b.getAttribute("aria-label") || b.textContent || "").trim().replace(/\s+/g, " "), !!b.closest("table")]),
        );
        const seen = new Set();
        for (const [name, row] of names) {
          if (!OPENS.test(name)) {
            // A line of a table that unfolds is named by what it holds: it is not a button to report.
            if (name && !row) unopened.add(name.replace(/[“"].*$/, "").trim().slice(0, 40));
            continue;
          }
          if (seen.has(name)) continue;
          seen.add(name);
          const button = page.locator("main button:not([type=submit])").filter({ hasText: name }).first();
          if ((await button.count()) === 0) continue;
          await button.click();
          await page.waitForTimeout(150);
          if ((await page.locator("dialog[open]").count()) === 0) {
            // No dialog: the press unfolded a question on the page itself, which is text to measure as well.
            unfolded += 1;
            await look(`${where}, after "${name}"`);
          }
          if ((await page.locator("dialog[open]").count()) > 0) {
            dialogs += 1;
            await look(`${where}, the dialog of "${name}"`);
            await page.keyboard.press("Escape");
            await page.waitForTimeout(100);
          }
          // A press that opened no dialog may have unfolded a question on the page: the page is loaded again either way.
          await page.reload();
          await page.waitForSelector("main h1");
          await settled();
        }
      };

      await page.goto(url);
      await page.waitForSelector("input");
      await look("sign-in");
      await page.fill("input[type=password]", token);
      await page.click("button[type=submit]");
      await page.waitForSelector("main h1");
      list ??= await menu(page);
      const inside = [];
      for (const path of list) {
        await page.goto(`${url}/#/${path}`);
        await page.waitForSelector("main h1");
        await look(path || "overview");
        const one = path && (await firstOf(page, path));
        if (one) inside.push([`one of ${path}`, one]);
        await dialogsOf(path || "overview");
      }
      for (const [where, path] of [...inside, ...mine.pages]) {
        await page.goto(`${url}/#/${path}`);
        await page.waitForSelector("main h1");
        await look(where);
        await dialogsOf(where);
      }
      // A record of the audit log, opened.
      await page.goto(`${url}/#/audit`);
      await page.waitForSelector("main table tbody tr");
      await settled();
      await page.locator("main table tbody tr").first().click();
      await look("audit, a record opened");
      // On a phone the menu unfolds over the page.
      if (phone) {
        await page.getByRole("button", { name: "Menu" }).click();
        await look("the menu of a phone");
      }
      // A dialog lies over a darkened page: the first button of the Operators page opens one.
      await page.goto(`${url}/#/operators`);
      await page.waitForSelector("main h1");
      await settled();
      const opener = page.locator("main header button, main .page-head button, main h1 ~ button, main button.primary").first();
      if ((await opener.count()) > 0) {
        await opener.click();
        if ((await page.locator("dialog[open]").count()) > 0) await look("a dialog");
      }
      await context.close();
    }
  }

  // The sheets: every page in light and in dark, side by side, one sheet for each width.
  for (const width of WIDTHS) {
    const rows = [...new Set(pictures.map((p) => p.where))]
      .map((where) => {
        const cells = SCHEMES.map((scheme) => {
          const p = pictures.find((x) => x.where === where && x.width === width && x.scheme === scheme);
          return p ? `<figure><img src="${pathToFileURL(resolve(out, p.file))}"><figcaption>${scheme}</figcaption></figure>` : "<figure></figure>";
        }).join("");
        return `<section><h2>${where}</h2><div>${cells}</div></section>`;
      })
      .join("");
    const shown = width < 700 ? 300 : 700;
    const html = `<!doctype html><meta charset="utf-8"><style>
      body { margin: 24px; font: 14px system-ui, sans-serif; background: #777; color: #fff; }
      h1 { font-size: 18px; } h2 { font-size: 14px; margin: 18px 0 6px; }
      div { display: flex; gap: 12px; align-items: flex-start; } figure { margin: 0; width: ${shown}px; }
      img { width: 100%; display: block; border: 1px solid #000; } figcaption { font-size: 12px; margin-top: 2px; }
    </style><h1>Kronborg console at ${width} px, light and dark</h1>${rows}`;
    writeFileSync(`${out}/sheet-${width}.html`, html);
    const sheet = await browser.newPage({ viewport: { width: shown * 2 + 60, height: 800 } });
    await sheet.goto(pathToFileURL(resolve(out, `sheet-${width}.html`)).href);
    await sheet.screenshot({ path: `${out}/sheet-${width}.png`, fullPage: true });
    await sheet.close();
  }
} catch (e) {
  problems.push(`the walk stopped: ${e.message.split("\n")[0]}`);
} finally {
  await browser.close();
}

// One line for each pair of colours that falls short, with where it was seen first and how often.
const pairs = new Map();
for (const f of found) {
  const k = `${f.scheme} ${f.what} ${f.ink} ${f.on} ${f.need}`;
  const p = pairs.get(k) ?? { ...f, times: 0, pages: new Set() };
  p.times += 1;
  p.pages.add(f.page);
  pairs.set(k, p);
}
const lines = [...pairs.values()].sort((a, b) => a.scheme.localeCompare(b.scheme) || a.ratio - b.ratio);
writeFileSync(`${out}/faults.json`, JSON.stringify(found, null, 2));
for (const p of lines) {
  const where = [...p.pages].slice(0, 4).join(", ") + (p.pages.size > 4 ? ` and ${p.pages.size - 4} more` : "");
  console.log(`FAIL ${p.scheme}: ${p.what} ${p.ink} on ${p.on} is ${p.ratio} to 1, needs ${p.need}. "${p.text}" in ${p.where}. Seen ${p.times} times, on: ${where}`);
}
for (const p of problems) console.log(`FAIL ${p}`);
const left = Object.entries(skipped).filter(([, n]) => n > 0).map(([why, n]) => `${n} ${why}`).join(", ");
console.log(`\n${views} page views in light and dark at ${WIDTHS.join(" and ")} px, ${measured} texts and outlines measured${left ? `; left out: ${left}` : ""}.`);
console.log(`Of these, ${dialogs} are dialogs and ${unfolded} are pages with a question unfolded on them. ${mine.pages.length ? "A service with token exchange and its review are among the pages." : "No service with token exchange was measured."}${mine.why ? ` Left out: ${mine.why}.` : mine.pages.length ? " So are a service whose token address leads to the API's own machine and its review, with the warning about that." : ""}`);
if (unopened.size) console.log(`Buttons not pressed, because they may act at once: ${[...unopened].sort().join(", ")}.`);
console.log(`Pictures and the two sheets are in ${out}/ (sheet-390.png, sheet-1440.png).`);
if (lines.length || problems.length) {
  console.log(`${lines.length} pairs of colours fall short${problems.length ? `, and ${problems.length} other problems` : ""}. Every place is in ${out}/faults.json.`);
  process.exit(1);
}
console.log("Every text and outline has the contrast it needs, in both.");
