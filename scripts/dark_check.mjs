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
// and dialogs, and closes each dialog without sending it. One button is pressed for real, last of all,
// after every picture is taken: the approval of its own service whose token address leads to the API's
// machine. What the page sends with that approval cannot be seen on a picture.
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

import { measure } from "./contrast.mjs";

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
    if (slug === "dark-check-shared" && !now.tokens_sent_to?.same_machine) {
      // That is what the gateway is there to find, so it is a fault and not something to leave out quietly.
      problems.push("the gateway did not find that localhost and 127.0.0.1 are one machine: the warning about a token address was neither measured nor approved");
      return { pages, why: "the warning about a token address that leads to the API's machine" };
    }
    pages.push([what, `services/${service.id}`], ...(revision ? [[`the review of ${what}`, `revisions/${revision}`]] : []));
    if (slug === "dark-check-shared" && revision) toApprove = { slug, revision };
  }
  return { pages };
}

// The service of the check's own that carries the warning, where it could be made, and what came of approving it.
let toApprove = null;
let approval = "";

/** Approves that service in the page, as a reviewer would, and looks for what the audit log then holds. The gateway
 *  takes the approval only from a page that says the warning was shown on it. A console that draws the warning and
 *  does not say so would leave every reviewer with a refusal. Gives what to say of it, or a fault in `problems`. */
async function approveWarned(browser) {
  const shownIn = async () => (await api("/audit?limit=1000")).find((r) => r.action === "revision.approve" && r.target === toApprove.slug)?.detail?.credential?.token_address_same_machine;
  if ((await api(`/revisions/${toApprove.revision}`)).status !== "pending") {
    // A second run against the same gateway: the first one approved it.
    if ((await shownIn())?.warning_shown === true) return "The approval of the service with the warning was given by an earlier run, and its record says that the warning was shown.";
    return void problems.push("the service with the warning is not waiting for a review, and no record of its approval says that the warning was shown");
  }
  const context = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  try {
    const page = await context.newPage();
    await page.goto(url);
    await page.fill("input[type=password]", token);
    await page.click("button[type=submit]");
    await page.waitForSelector("main h1");
    await page.goto(`${url}/#/revisions/${toApprove.revision}`);
    await page.waitForSelector("main h1");
    // What the record will say was shown has to be on the page: the warning, and the line beside the button that points to it.
    const drawn = async (words) => (await page.locator("main p.notice.bad, main small").filter({ hasText: words }).first().isVisible().catch(() => false));
    await page.getByRole("button", { name: "Approve and publish" }).waitFor({ timeout: 15000 });
    if (!(await drawn("leads to the same machine as the API"))) return void problems.push("the review of the service whose token address leads to the API's machine does not show the warning about it");
    if (!(await drawn("Read the warning under Credential"))) return void problems.push("beside the button that approves, nothing points to the warning about the token address");
    const answered = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith(`/revisions/${toApprove.revision}/approve`), { timeout: 15000 });
    await page.getByRole("button", { name: "Approve and publish" }).click();
    const answer = await answered;
    if (!answer.ok()) return void problems.push(`the approval of the service with the warning, pressed in the page, was refused (${answer.status()}: ${(await answer.json().catch(() => ({}))).error ?? ""})`);
    // The console goes on to the service's page, which keeps saying it for as long as it is true.
    await page.waitForFunction(() => location.hash.startsWith("#/services/"), null, { timeout: 15000 });
    await page.locator("main p.notice.bad").filter({ hasText: "leads to the same machine as this service's API" }).first().waitFor({ timeout: 15000 }).catch(() => problems.push("the page of the approved service does not show the warning about its token address"));
    const shown = await shownIn();
    if (shown?.warning_shown !== true) return void problems.push(`the approval of the service with the warning has no record that the warning was shown (${JSON.stringify(shown ?? null)})`);
    return `The approval of the service with the warning was pressed in the page at 390 px, with the warning on it: the gateway took it, and its record names ${shown.at} and says that the warning was shown.`;
  } finally {
    await context.close();
  }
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
// The check's own pages as they were really opened: one entry for each page, scheme and width.
const opened = new Set();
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
        // A page that is wider than its screen is a fault in either scheme. A phone's browser then shrinks all of it.
        // Measured against the width that was asked for: a phone answers a page that is too wide by showing more,
        // so its own window width grows with the page and says nothing.
        const over = (await page.evaluate(() => document.documentElement.scrollWidth)) - width;
        if (over > 0) problems.push(`${scheme}, ${width} px: ${where} is ${over} px wider than the screen`);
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
        if (mine.pages.some((m) => m[0] === where)) opened.add(`${where} ${scheme} ${width}`);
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
  if (toApprove && opened.size === mine.pages.length * SCHEMES.length * WIDTHS.length) approval = (await approveWarned(browser)) ?? "";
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
// Said only of what was opened: a walk that stopped early has not seen these pages in every scheme and width.
const due = mine.pages.length * SCHEMES.length * WIDTHS.length;
const warned = mine.pages.some(([what]) => what.includes("own machine"));
const said = !mine.pages.length
  ? `No service with token exchange was measured: ${mine.why}.`
  : opened.size !== due
    ? `The services with token exchange and their reviews were opened ${opened.size} of ${due} times: the walk stopped before the rest.`
    : warned
      ? "A service with token exchange and its review are among the pages, and so are a service whose token address leads to the API's own machine and its review, with the warning about that."
      : `A service with token exchange and its review are among the pages. Left out: ${mine.why ?? "the service with the warning about the token address"}.`;
console.log(`Of these, ${dialogs} are dialogs and ${unfolded} are pages with a question unfolded on them. ${said}`);
if (approval) console.log(approval);
if (unopened.size) console.log(`Buttons not pressed, because they may act at once: ${[...unopened].sort().join(", ")}.`);
console.log(`Pictures and the two sheets are in ${out}/ (sheet-390.png, sheet-1440.png).`);
if (lines.length || problems.length) {
  console.log(`${lines.length} pairs of colours fall short${problems.length ? `, and ${problems.length} other problems` : ""}. Every place is in ${out}/faults.json.`);
  process.exit(1);
}
console.log("Every text and outline has the contrast it needs, in both.");
