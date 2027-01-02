// Each person signs in at an upstream MCP server with their own account, in a browser, against an MCP
// server and an identity provider that Kronborg did not write.
// Usage: node scripts/vendor_check.mjs <gateway URL> <Keycloak URL> <administrator's token> <MCP server URL> <calls file> [gateway log]
// It expects Keycloak with examples/keycloak/realm.json (the company) and examples/keycloak/desk-realm.json
// (the MCP server's own accounts), examples/vendor-mcp/reference_server.py at the MCP address, and an empty
// gateway with two-person review that signs people in at the company's realm. `scripts/vendor_check.sh`
// starts all of it and runs this.
//
// What it does: an administrator registers the server in the console, where the gateway shows the sign-in
// addresses that it read from the server, and connects one account to list the tools with. A second person
// approves them. Two people then connect their own accounts, and the server sees each call come from the
// caller's account and never from the reading account, also in parallel and after its tokens ran out. An
// agent's key is nobody there. Another sign-in setting, stored by one administrator, waits for a second person.
// At the end the server is started again with another sign-in server, as a vendor that moves its sign-in:
// nobody new is signed in until a reviewer has decided. For that, MCP_PYTHON, MCP_PID and MCP_LOG name the
// Python that runs the server, the file with its process id, and its log.
import { execFileSync, spawn } from "node:child_process";
import { openSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";

const { chromium } = createRequire(import.meta.url)("playwright");
const [url, keycloak, token, mcp, callsFile, log] = process.argv.slice(2);
if (!callsFile) {
  console.error("Usage: node scripts/vendor_check.mjs <gateway URL> <Keycloak URL> <administrator's token> <MCP server URL> <calls file> [gateway log]");
  process.exit(2);
}
const company = `${keycloak}/realms/acme`;
const desk = `${keycloak}/realms/desk`;
const oidc = `${desk}/protocol/openid-connect`;
// The client of examples/keycloak/desk-realm.json. The secret is in that file, for this example only.
const CLIENT = ["kronborg", "only-for-this-example-desk"];
let passed = 0;
const failed = [];
function check(what, ok, detail = "") {
  if (ok) passed += 1;
  else failed.push(`${what}${detail ? `: ${detail}` : ""}`);
  console.log(`${ok ? "ok  " : "FAIL"} ${what}${!ok && detail ? `: ${detail}` : ""}`);
}

async function api(method, path, { bearer = token, body } = {}) {
  const headers = { Authorization: `Bearer ${bearer}` };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const r = await fetch(`${url}/api${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await r.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {}
  return { status: r.status, json, text };
}
async function must(method, path, body) {
  const r = await api(method, path, { body });
  if (r.status >= 400) throw new Error(`${method} ${path}: ${r.status} ${r.text}`);
  return r.json;
}
async function form(address, fields) {
  const r = await fetch(address, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(fields) });
  return { status: r.status, json: await r.json().catch(() => null) };
}
const audit = async () => (await api("GET", "/audit?limit=1000")).json ?? [];
// What a replica of an older version does when it rewrites a service, for example when an
// administrator stores a credential through it during a way back: it writes what it knows, and
// drops the setting for each caller's own identity, which it does not know.
const OLDER_VERSION = `
import json, sqlite3, sys
db = sqlite3.connect(sys.argv[1], timeout=10)
(doc,) = db.execute("select doc from services where id = ?", (sys.argv[2],)).fetchone()
doc = json.loads(doc)
doc.pop("identity", None)
doc["auth"] = json.loads(sys.argv[3])
db.execute("update services set doc = ? where id = ?", (json.dumps(doc), sys.argv[2]))
db.execute("update meta set value = value + 1 where name = 'epoch'")
db.commit()
`;
const anOlderVersionWrites = (serviceId, auth) => execFileSync("python3", ["-c", OLDER_VERSION, process.env.GATEWAY_DB, serviceId, JSON.stringify(auth)]);
const records = async (action) => (await audit()).filter((r) => r.action === action);
/** What the MCP server wrote down: one line per tool call, with the account it saw. */
const seenByTheServer = () =>
  readFileSync(callsFile, "utf8")
    .split("\n")
    .filter(Boolean)
    .map((l) => JSON.parse(l));

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
/** Stops the MCP server and starts it again with another sign-in server, as a vendor does that moves its sign-in. */
async function serverWith(issuer) {
  const { MCP_PYTHON: python, MCP_PID: pidFile, MCP_LOG: out } = process.env;
  if (!python || !pidFile || !out) throw new Error("MCP_PYTHON, MCP_PID and MCP_LOG are not set: scripts/vendor_check.sh sets them.");
  process.kill(Number(readFileSync(pidFile, "utf8")));
  for (let i = 0; i < 100; i++) {
    if (!(await fetch(mcp, { method: "POST" }).catch(() => null))) break;
    await sleep(100);
  }
  const to = openSync(out, "a");
  const args = ["examples/vendor-mcp/reference_server.py", "--issuer", issuer, "--port", new URL(mcp).port, "--calls", callsFile];
  const child = spawn(python, args, { detached: true, stdio: ["ignore", to, to], env: { ...process.env, NO_PROXY: "127.0.0.1,localhost", no_proxy: "127.0.0.1,localhost" } });
  child.unref();
  writeFileSync(pidFile, String(child.pid));
  for (let i = 0; i < 150; i++) {
    const r = await fetch(mcp, { method: "POST" }).catch(() => null);
    if (r?.status === 401) return;
    await sleep(100);
  }
  throw new Error("The MCP server did not start again.");
}

/** A tool call as an MCP client of 2026-07-28 sends it. */
async function call(bearer, name, args = {}) {
  const version = "2026-07-28";
  const meta = { "io.modelcontextprotocol/protocolVersion": version, "io.modelcontextprotocol/clientCapabilities": {} };
  const headers = { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: `Bearer ${bearer}`, "MCP-Protocol-Version": version, "Mcp-Method": "tools/call", "Mcp-Name": name };
  const params = { name, arguments: args, _meta: meta };
  const r = await fetch(`${url}/mcp/ops`, { method: "POST", headers, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params }) });
  const json = await r.json().catch(() => null);
  return json?.result ?? { isError: true, problem: `${r.status} ${JSON.stringify(json)}` };
}
/** A person's own token from the company's sign-in, as their MCP client would hold it. */
async function own(user) {
  const r = await form(`${company}/protocol/openid-connect/token`, { grant_type: "password", client_id: "kronborg-cli", username: user, password: `${user}-password`, scope: "openid mcp:tools" });
  if (r.status !== 200) throw new Error(`Keycloak did not sign ${user} in: ${r.status} ${JSON.stringify(r.json)}`);
  return r.json.access_token;
}

/** Fills in Keycloak's form where the page is one of Keycloak's, for the realm at `realm`. */
async function atKeycloak(page, realm, user) {
  await page.waitForURL((u) => u.href.startsWith(realm) || u.href.startsWith(url));
  if (!page.url().startsWith(realm)) return false;
  await page.fill("#username", user);
  await page.fill("#password", `${user}-password`);
  await page.click("#kc-login");
  await page.waitForURL((u) => u.href.startsWith(url));
  return true;
}
/** Waits for Keycloak's form of the realm at `realm`, which a script of the page leads to, and fills it in. */
async function signInAt(page, realm, user) {
  await page.waitForURL((u) => u.href.startsWith(realm));
  await page.fill("#username", user);
  await page.fill("#password", `${user}-password`);
  await page.click("#kc-login");
  await page.waitForURL((u) => u.href.startsWith(url));
  return true;
}
const shot = async (page, name) => process.env.SHOTS && page.screenshot({ path: `${process.env.SHOTS}/${name}.png`, fullPage: true });
const fits = (page) => page.evaluate(() => document.documentElement.scrollWidth <= innerWidth && [...document.querySelectorAll("dialog[open]")].every((d) => d.scrollWidth <= d.clientWidth));
/**
 * The page as it is now, at a phone's width: does it fit, and a dialog that is open too? With
 * `larger`, in the text size of a reader who asked for larger text, a third more than the
 * console's own; CHECK_FONT names another typeface for that, as in the console check. The width
 * and the text it had are put back.
 */
const fitsAPhone = async (page, name, larger = false) => {
  const before = page.viewportSize();
  await page.setViewportSize({ width: 390, height: 844 });
  const font = process.env.CHECK_FONT ?? "";
  const css = `:root { font-size: 20px !important; }` + (font ? ` :root, button, input, select, textarea { font-family: "${font}", sans-serif !important; }` : "");
  const style = larger ? await page.addStyleTag({ content: css }) : null;
  await page.waitForTimeout(300);
  const ok = await fits(page);
  if (name) await shot(page, `${name}-phone${larger ? "-larger-text" : ""}`);
  if (style) await style.evaluate((e) => e.remove());
  await page.setViewportSize(before);
  await page.waitForTimeout(300);
  return ok;
};
/** An account name as long as an e-mail address at a vendor can be. No space and no hyphen in it, so nothing breaks it by itself. */
const longName = `${"readingaccountofthesupportorganisation.".repeat(2)}team@desk.example`;
/**
 * Looks at a page as it is when the account at the server has that long name: the answer at
 * `about` is changed on its way to the page by `rename`, and put back afterwards.
 */
const withALongAccountName = async (page, about, rename, shown, look) => {
  const renamed = async (route) => {
    if (route.request().method() !== "GET") return route.continue();
    const answer = await route.fetch();
    const body = await answer.json().catch(() => null);
    if (!body) return route.fulfill({ response: answer });
    rename(body);
    return route.fulfill({ response: answer, json: body });
  };
  await page.route(about, renamed);
  await page.reload();
  await page.getByText(longName).first().waitFor();
  const ok = await look();
  await page.unroute(about, renamed);
  await page.reload();
  await shown().waitFor();
  return ok;
};
/** The answer about one service, and in it the reading account and a sign-in for it that waits. */
const aboutAService = "**/api/services/*";
const readingAccountRenamed = (service) => {
  const account = service.reading_account;
  if (account?.waits) account.waits.account_name = longName;
  if (account?.connected) account.account_name = longName;
};
/** A changing request as the console of this page sends it, with the person's session. */
const asThePage = (page, method, path, body) =>
  page.evaluate(
    async ([method, path, body]) => {
      const me = await (await fetch("/api/me")).json();
      const r = await fetch(`/api${path}`, { method, headers: { "Content-Type": "application/json", "X-Kronborg-Console": me.console }, body: JSON.stringify(body) });
      return { status: r.status, json: await r.json().catch(() => null) };
    },
    [method, path, body],
  );
const panel = (page, title) => page.locator("section.panel", { has: page.getByRole("heading", { name: title, exact: true }) });
const tokenLike = /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/;

const browser = await chromium.launch();
try {
  const errors = [];
  // ---- Dana is an administrator. She registers the MCP server in the console.
  const adminContext = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const admin = await adminContext.newPage();
  admin.on("pageerror", (e) => errors.push(String(e)));
  await admin.goto(`${url}/#/services`);
  await admin.getByRole("link", { name: "Sign in with your company account" }).click();
  await atKeycloak(admin, company, "dana");
  await admin.getByRole("button", { name: "Register a service" }).first().click();
  await admin.getByRole("tab", { name: "Existing MCP server" }).click();
  await admin.getByLabel("Name", { exact: true }).fill("Desk");
  await admin.getByLabel("MCP endpoint").fill(mcp);
  await admin.getByRole("button", { name: "Register", exact: true }).click();

  // The server answers only to somebody who signed in. The gateway read where, and shows it before anything is stored.
  const step = admin.getByRole("dialog", { name: "This server asks each person to sign in" });
  await step.waitFor();
  const shown = await step.innerText();
  check("the gateway read where people sign in from the server and shows it", shown.includes(`${oidc}/auth`) && shown.includes(`${oidc}/token`) && shown.includes(`${oidc}/revoke`) && shown.includes(desk), shown.slice(0, 400));
  check("it shows the scope the server asks for, and where it read all this", shown.includes("desk.tools") && shown.includes("/.well-known/oauth-protected-resource/mcp"), shown.slice(0, 600));
  check("it shows the redirect address to register for the gateway's client", shown.includes(`${url}/api/connections/callback/desk`));
  check("nothing is registered yet", (await must("GET", "/services")).length === 0);
  await shot(admin, "1-sign-in-addresses");
  check("on a phone the step is not wider than the screen, with its addresses", await fitsAPhone(admin, "1-sign-in-addresses"));
  await step.getByRole("textbox", { name: /^Client ID/ }).fill(CLIENT[0]);
  await step.getByRole("textbox", { name: /^Client secret/ }).fill(CLIENT[1]);
  await step.getByRole("button", { name: "Register", exact: true }).click();
  await admin.getByRole("heading", { name: "Reading account", exact: true }).waitFor();
  const service = (await must("GET", "/services"))[0];
  check("the server is registered, with the addresses that were shown and nothing read yet", service.slug === "desk" && service.identity?.authorization_url === `${oidc}/auth` && service.identity.resource === mcp && !service.live && !service.pending, JSON.stringify(service).slice(0, 400));
  check("the page says what the next step is", (await admin.locator("main").innerText()).includes("none of its tools has been read yet"));
  const reading = panel(admin, "Reading account");
  check("before a reviewer looked, the page names the address she is sent to", (await reading.innerText()).includes(`${oidc}/auth`) && (await reading.innerText()).includes("No reviewer has looked at this address yet"));
  await shot(admin, "2-registered");
  check("on a phone the service's page is not wider than the screen", await fitsAPhone(admin, "2-registered"));

  // ---- She connects the one account that the tools are listed with. Her browser is signed in at the
  // server as herself already, as an administrator's often is: she has an account of her own there.
  const elsewhere = await adminContext.newPage();
  await elsewhere.goto(`${desk}/account/`);
  await elsewhere.fill("#username", "dana.desk");
  await elsewhere.fill("#password", "dana.desk-password");
  await elsewhere.click("#kc-login");
  await elsewhere.waitForURL((u) => u.href.startsWith(`${desk}/account`));
  await elsewhere.close();
  await reading.getByRole("button", { name: "Connect the reading account" }).click();
  // The server has her sign in all the same, because the gateway asked it to.
  await admin.waitForURL((u) => u.href.startsWith(desk));
  await admin.locator("#password").waitFor();
  const signedInAs = await admin.locator("#kc-attempted-username").inputValue().catch(() => "");
  check("the server has her sign in though this browser is signed in there", signedInAs === "dana.desk", signedInAs);
  // She types her own password without looking. What comes back is her own account, and the page asks.
  await admin.fill("#password", "dana.desk-password");
  await admin.click("#kc-login");
  await admin.waitForURL((u) => u.href.startsWith(url));
  const question = admin.getByRole("status").filter({ hasText: "Is this the reading account?" });
  await question.waitFor();
  const herOwn = await question.innerText();
  check("back at the console she is shown the account she signed in to, and asked whether it is the one", herOwn.includes("You signed in as dana.desk") && herOwn.includes("Nothing has been read with it yet"), herOwn.slice(0, 300));
  check("the address no longer carries the result", !admin.url().includes("reading="), admin.url());
  const unconfirmed = await must("GET", `/services/${service.id}`);
  check("nothing is read with an account that nobody confirmed", unconfirmed.reading_account?.connected === false && unconfirmed.reading_account.waits?.account_name === "dana.desk" && !unconfirmed.pending && (await records("service.read")).length === 0, JSON.stringify(unconfirmed.reading_account));
  await shot(admin, "3-is-this-the-reading-account");
  check("on a phone the question is not wider than the screen", await fitsAPhone(admin, "3-is-this-the-reading-account"));
  check("with larger text it is not wider either", await fitsAPhone(admin, "3-is-this-the-reading-account", true));
  check(
    "nor where the account's name is as long as an e-mail address can be",
    await withALongAccountName(admin, aboutAService, readingAccountRenamed, () => question, () => fitsAPhone(admin, "3-is-this-the-reading-account-long-name", true)),
  );
  // She says no, connects again, and this time signs in as the account that is meant.
  await question.getByRole("button", { name: "No, not this account" }).click();
  await admin.getByText("That account was not taken").waitFor();
  const turned = await records("reading_account.rejected");
  check("the account she turned down is on record, and nothing waits or was read", turned.length === 1 && turned[0].detail.reason.includes("not the reading account") && !(await must("GET", `/services/${service.id}`)).reading_account.waits && (await records("service.read")).length === 0, JSON.stringify(turned));
  await reading.getByRole("button", { name: "Connect the reading account" }).click();
  await admin.waitForURL((u) => u.href.startsWith(desk));
  await admin.locator("#reset-login").click();
  check("the server's own sign-in takes another account once she starts over there", await signInAt(admin, desk, "reader.desk"));
  await question.waitFor();
  const theReader = await question.innerText();
  check("now she is shown the reading account's name", theReader.includes("You signed in as reader.desk"), theReader.slice(0, 200));
  await question.getByRole("button", { name: "Yes, read the tools with this account" }).click();
  const told = admin.locator("main p.notice").filter({ hasText: "The reading account is connected" });
  await told.waitFor();
  const said = `${await told.innerText()} ${await reading.innerText()}`;
  check("once she said yes, the page says what was read, and with which account", said.includes("waiting for review") && said.includes("reader.desk"), said.slice(0, 400));
  const page1 = await must("GET", `/services/${service.id}`);
  check("the tools that account lists wait for review", page1.reading_account?.connected === true && page1.pending?.number === 1 && !page1.live, JSON.stringify(page1.reading_account));
  check("reading them is on record, with the account and no token", (await records("service.read")).length === 1 && !tokenLike.test(JSON.stringify(await audit())));
  await shot(admin, "3-reading-account");
  check("on a phone the page is not wider than the screen", await fitsAPhone(admin, "3-reading-account"));
  check(
    "nor with larger text and a long account name",
    await withALongAccountName(
      admin,
      aboutAService,
      readingAccountRenamed,
      () => panel(admin, "Reading account").getByText("Connected as"),
      () => fitsAPhone(admin, "3-reading-account-long-name", true),
    ),
  );

  // ---- The review. Whoever stored the setting or connected the reading account is not the one to approve.
  const revision = await must("GET", `/revisions/${page1.pending.id}`);
  const names = revision.catalog.tools.map((t) => t.name).sort();
  check("the review lists the server's three tools", JSON.stringify(names) === JSON.stringify(["close_ticket", "list_tickets", "whoami"]), names.join(", "));
  await admin.goto(`${url}/#/revisions/${page1.pending.id}`);
  await admin.getByRole("heading", { name: "Credential", exact: true }).waitFor();
  const review = await admin.locator("main").innerText();
  check("the review page says that the server sees each caller, and where people sign in", review.includes("The server sees each caller as themselves") && review.includes(`${oidc}/auth`) && review.includes("which no call ever goes out with"), review.slice(0, 300));
  await shot(admin, "4-review");
  check("on a phone the review page is not wider than the screen", await fitsAPhone(admin, "4-review"));
  const own_yes = await asThePage(admin, "POST", `/revisions/${page1.pending.id}/approve`, { content_hash: revision.content_hash });
  check("with two-person review she cannot approve it herself", own_yes.status === 403, JSON.stringify(own_yes));
  await must("POST", `/revisions/${page1.pending.id}/approve`, { content_hash: revision.content_hash });
  const agent = await must("POST", "/consumers", { slug: "bot", name: "Bot" });
  const key = (await must("POST", `/consumers/${agent.id}/keys`, { name: "check" })).token;
  const may = { max_risk: "destructive", skip_confirmation: true };
  await must("POST", "/servers", { slug: "ops", name: "Ops", members: [{ service_id: service.id }], confirm_by: "client", access: [{ subject: "authenticated", ...may }, { subject: `agent:${agent.id}`, ...may }] });

  // ---- Erin has no role in the console. She calls a tool with her own token.
  const first = await call(await own("erin"), "desk_whoami");
  const where = first.structuredContent?.url ?? "";
  check("a call by a person who has not connected says where to connect", first.isError === false && first.structuredContent?.status === "connection_needed" && where.startsWith(`${url}/#/connections?service=desk&for=`), JSON.stringify(first).slice(0, 300));
  check("no tool ran at the server: not with the reading account either", seenByTheServer().length === 0, JSON.stringify(seenByTheServer()));

  // ---- She follows the address on her phone and signs in at the server with her own account.
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  const page = await context.newPage();
  page.on("pageerror", (e) => errors.push(String(e)));
  await page.goto(where);
  await page.getByRole("link", { name: "Sign in with your company account" }).click();
  await atKeycloak(page, company, "erin");
  await page.getByRole("button", { name: "Connect your account" }).click();
  check("the server's own sign-in asks her who she is there", await signInAt(page, desk, "erin.desk"));
  await page.getByRole("button", { name: "Disconnect" }).waitFor();
  check("she comes back connected, and the page says as which account", (await page.locator("main").innerText()).includes("Connected as erin.desk"));
  check("on a phone the page is not wider than the screen", await fits(page));
  await shot(page, "5-connected-phone");
  check(
    "nor with larger text and an account name as long as an e-mail address",
    await withALongAccountName(
      page,
      "**/api/connections/mine*",
      (mine) => mine.services.forEach((s) => s.connected && (s.account_name = longName)),
      () => page.getByRole("button", { name: "Disconnect" }),
      () => fitsAPhone(page, "5-connected-long-name", true),
    ),
  );

  // ---- Dana connects her own account in the browser in which she set up the reading account. That browser is
  // signed in at the server as the reading account: she has that account's own page open there. (Keycloak keeps
  // no browser session from the sign-in for the gateway above, so the walk makes one the way a person does.)
  const asReader = await adminContext.newPage();
  await asReader.goto(`${desk}/account`);
  await asReader.locator("#username").waitFor();
  await asReader.fill("#username", "reader.desk");
  await asReader.fill("#password", "reader.desk-password");
  await asReader.click("#kc-login");
  await asReader.waitForURL((u) => u.href.startsWith(`${desk}/account`));
  await asReader.close();
  // The server's sign-in knows the browser as the reading account, and gives that account without asking her anything.
  // First for the agent: an account that she connects for it in this browser is the reading account.
  await admin.goto(`${url}/#/agents/bot`);
  const forAgent = panel(admin, "Accounts at APIs");
  await forAgent.getByRole("button", { name: "Connect", exact: true }).click();
  const agentMirror = forAgent.getByRole("status").filter({ hasText: "so nothing was connected" });
  await agentMirror.waitFor();
  const agentSays = await agentMirror.innerText();
  check("the agent's page says that the server signed her in as the reading account, and what the agent's calls would run as", agentSays.includes("Desk signed you in as this service's reading account") && agentSays.includes("this agent's calls to Desk would run as the reading account") && (await agentMirror.getByRole("button", { name: "Use the reading account for this agent" }).count()) === 1, agentSays.slice(0, 400));
  const forBot = (await records("connection.reading_account"))[0];
  const nobodyYet = await call(key, "desk_whoami");
  check("nothing is connected for the agent, and that is on record", forBot?.detail.owner === "consumer:bot" && forBot.outcome === "confirmation_needed" && nobodyYet.isError === true && JSON.stringify(nobodyYet).includes("no account is connected for this agent"), JSON.stringify(forBot).slice(0, 300));
  await shot(admin, "5-this-is-the-reading-account-agent");
  check("on a phone the agent's page is not wider than the screen", await fitsAPhone(admin, "5-this-is-the-reading-account-agent"));
  check("with larger text it is not wider either", await fitsAPhone(admin, "5-this-is-the-reading-account-agent", true));
  // Then for herself.
  await admin.goto(`${url}/#/connections?service=desk`);
  await admin.getByRole("button", { name: "Connect your account" }).click();
  const mirror = admin.getByRole("status").filter({ hasText: "so nothing was connected" });
  await mirror.waitFor();
  const mirrorSays = await mirror.innerText();
  check("the page says that the server signed her in as the reading account, and that nothing was connected", mirrorSays.includes("Desk signed you in as this service's reading account") && mirrorSays.includes("would run as the reading account and not as you"), mirrorSays.slice(0, 400));
  check("the address no longer carries the result", !admin.url().includes("result="), admin.url());
  const unasked = await call(await own("dana"), "desk_whoami");
  check("her call does not run as the reading account: it says that no account of hers is connected", unasked.structuredContent?.status === "connection_needed" && !seenByTheServer().some((c) => c.account === "reader.desk"), JSON.stringify(unasked).slice(0, 300));
  const herOwnSignIns = async () => (await records("connection.reading_account")).filter((r) => r.detail.owner !== "consumer:bot");
  const heldBack = await herOwnSignIns();
  check("that is on record, and no connection was made", heldBack.length === 1 && heldBack[0].outcome === "confirmation_needed" && heldBack[0].detail.confirmed_as_reading_account === true && !(await must("GET", "/connections")).connections.some((c) => c.id === heldBack[0].detail.sign_in), JSON.stringify(heldBack).slice(0, 400));
  const leftThere = (await records("connection.revoke"))[0];
  check("what the server gave was not taken back there, because that could end the reading account's sign-in", leftThere?.outcome === "kept" && leftThere.detail.connection === heldBack[0].detail.sign_in, JSON.stringify(leftThere).slice(0, 300));
  await shot(admin, "5-this-is-the-reading-account");
  check("on a phone the notice is not wider than the screen", await fitsAPhone(admin, "5-this-is-the-reading-account"));
  check("with larger text it is not wider either", await fitsAPhone(admin, "5-this-is-the-reading-account", true));
  // She says that she means that account. Now it is connected for her calls, and the record says that she said so.
  await mirror.getByRole("button", { name: "Use the reading account for my calls" }).click();
  await admin.getByRole("button", { name: "Disconnect" }).waitFor();
  const saidSo = (await records("connection.create"))[0];
  check("once she said so it is connected, and the record says that she said so", (await admin.locator("main").innerText()).includes("Connected as reader.desk") && saidSo.detail.same_as_reading_account === true && saidSo.detail.confirmed === true, JSON.stringify(saidSo).slice(0, 300));
  // It is not the account that she wants her calls to run as. "Connect again" gives it once more, and the page asks once more.
  await panel(admin, "Desk").getByRole("button", { name: "Connect again" }).click();
  await mirror.waitFor();
  check("connecting again in that window asks again, and what she had stays", (await panel(admin, "Desk").innerText()).includes("Connected as reader.desk") && (await herOwnSignIns()).length === 2);
  await mirror.getByRole("button", { name: "Sign in as another account" }).click();
  await admin.waitForURL((u) => u.href.startsWith(desk));
  await admin.locator("#reset-login").click();
  await signInAt(admin, desk, "dana.desk");
  await admin.getByText("Connected as dana.desk").waitFor();
  const swapped = (await records("connection.revoke"))[0];
  check("asked for another account, the server's sign-in has her sign in, and she is connected as herself", (await records("connection.create"))[0].detail.same_as_reading_account === undefined && swapped.outcome === "kept", JSON.stringify(swapped).slice(0, 300));
  const stillReads = await must("POST", `/services/${service.id}/check`, {});
  check("the reading account still reads after all of it", stillReads.result === "unchanged", JSON.stringify(stillReads).slice(0, 300));

  // ---- Her phone shows the connection that she made in the other window.
  const danaContext = await browser.newContext({ viewport: { width: 390, height: 844 } });
  const hers = await danaContext.newPage();
  hers.on("pageerror", (e) => errors.push(String(e)));
  await hers.goto(`${url}/#/connections?service=desk`);
  await hers.getByRole("link", { name: "Sign in with your company account" }).click();
  await atKeycloak(hers, company, "dana");
  await hers.getByRole("button", { name: "Disconnect" }).waitFor();
  check("her phone shows the account that she connected in the other window", (await hers.locator("main").innerText()).includes("Connected as dana.desk"));

  // ---- Two people, two identities at the server.
  const [erin, dana] = [await own("erin"), await own("dana")];
  const asErin = await call(erin, "desk_whoami");
  const asDana = await call(dana, "desk_whoami");
  check("the server sees Erin's call come from Erin's account", asErin.structuredContent?.account === "erin.desk", JSON.stringify(asErin).slice(0, 300));
  check("and Dana's from Dana's, though she also connected the reading account", asDana.structuredContent?.account === "dana.desk", JSON.stringify(asDana).slice(0, 300));
  const both = await Promise.all(Array.from({ length: 24 }, (_, i) => call(i % 2 ? erin : dana, "desk_whoami").then((r) => [i % 2 ? "erin.desk" : "dana.desk", r.structuredContent?.account])));
  check("24 calls at the same time: each answer is for the caller's own account", both.every(([expected, got]) => expected === got), JSON.stringify(both.filter(([a, b]) => a !== b)));
  const closed = await call(erin, "desk_close_ticket", { ticket: "T-1" });
  check("Erin closes one of her tickets", closed.structuredContent?.closed === "T-1" && closed.structuredContent.open === 1, JSON.stringify(closed).slice(0, 300));
  const danas = await call(dana, "desk_list_tickets");
  check("Dana's tickets are untouched", danas.structuredContent?.account === "dana.desk" && danas.structuredContent.tickets?.length === 2, JSON.stringify(danas).slice(0, 300));
  const gone = await call(erin, "desk_close_ticket", { ticket: "T-1" });
  check("what the server refuses is said as the server said it", gone.isError === true && JSON.stringify(gone).includes("has no open ticket T-1"), JSON.stringify(gone).slice(0, 300));
  const record = (await audit()).find((r) => r.kind === "call" && r.outcome === "ok" && r.action === "desk_close_ticket");
  check("the record names the mode, the person, and who the server saw", record?.detail?.identity?.mode === "user_connection" && record.detail.identity.issuer === company && !!record.detail.identity.upstream_subject, JSON.stringify(record?.detail?.identity));

  // ---- An agent's key has no person. It is nobody at the server.
  const byKey = await call(key, "desk_whoami");
  check("a call with an agent's key is refused, and not made with anybody's account", byKey.isError === true && JSON.stringify(byKey).includes("no account is connected for this agent"), JSON.stringify(byKey).slice(0, 300));

  // ---- The server's tokens last 30 seconds. After that the gateway has renewed them, and nobody was asked.
  await new Promise((r) => setTimeout(r, 34_000));
  const later = await call(await own("erin"), "desk_whoami");
  check("after the server's token ran out her call still works: the gateway renewed it", later.structuredContent?.account === "erin.desk", JSON.stringify(later).slice(0, 300));
  check("and Dana's too", (await call(await own("dana"), "desk_whoami")).structuredContent?.account === "dana.desk");
  const accounts = [...new Set(seenByTheServer().map((c) => c.account))].sort();
  check("through all of it the server saw calls from the two people only, and none from the reading account", JSON.stringify(accounts) === JSON.stringify(["dana.desk", "erin.desk"]), accounts.join(", "));

  // ---- Another sign-in setting under tools that are in use waits for a second person.
  await admin.goto(`${url}/#/services/${service.id}`);
  await panel(admin, "Credential").getByRole("button", { name: "Replace" }).click();
  const dialog = admin.getByRole("dialog", { name: "Replace the credential" });
  await dialog.waitFor();
  check("the dialog says that a change waits for a second person", (await dialog.innerText()).includes("waits for a second person"));
  await dialog.getByRole("textbox", { name: /^Client ID/ }).fill("another-client");
  await dialog.getByRole("textbox", { name: /^Client secret/ }).fill("another-secret-for-this-check");
  await dialog.getByRole("button", { name: "Save credential" }).click();
  const waits = admin.getByText("Another sign-in setting for this service waits for a second person.");
  await waits.waitFor();
  const notice = await admin.locator("main .notice.hold").first().innerText();
  check("the page shows what the service holds and what it would hold", notice.includes("another-client") && notice.includes("Held here") && notice.includes("Would be") && notice.includes("You stored it") && !notice.includes("another-secret"), notice.slice(0, 500));
  check("and tells her that somebody else has to approve it", notice.includes("Somebody else has to approve it"));
  await shot(admin, "6-waits-for-a-second-person");
  check("on a phone the page is not wider than the screen", await fitsAPhone(admin, "6-waits-for-a-second-person"));
  check("with larger text it is not wider either", await fitsAPhone(admin, "6-waits-for-a-second-person", true));
  const page2 = await must("GET", `/services/${service.id}`);
  check("nothing of it is in effect", page2.identity.client_id === CLIENT[0] && page2.credential_change?.identity?.client_id === "another-client", JSON.stringify(page2.credential_change));
  const her_yes = await asThePage(admin, "POST", `/services/${service.id}/approve-credential-change`, { mark: page2.credential_change.mark });
  check("she cannot approve her own change", her_yes.status === 403, JSON.stringify(her_yes));
  check("who is connected goes on meanwhile", (await call(await own("erin"), "desk_whoami")).structuredContent?.account === "erin.desk");
  await panel(hers, "Desk").getByRole("button", { name: "Disconnect" }).click();
  await panel(hers, "Desk").getByRole("button", { name: "Disconnect" }).click();
  await hers.getByRole("button", { name: "Connect your account" }).click();
  await hers.getByRole("alert").first().waitFor();
  check("nobody new is signed in until it is decided", (await hers.getByRole("alert").first().innerText()).includes("a second person has to approve"), await hers.getByRole("alert").first().innerText());
  await must("POST", `/services/${service.id}/reject-credential-change`, { mark: page2.credential_change.mark, note: "Nobody registered that client." });
  await admin.reload();
  await admin.getByRole("heading", { name: "Reading account", exact: true }).waitFor();
  check("turned down by a second person, the page no longer shows it", (await waits.count()) === 0 && !(await must("GET", `/services/${service.id}`)).credential_change);
  await hers.getByRole("button", { name: "Connect your account" }).click();
  // Handing her tokens back ended her session at the server's sign-in, so it asks her again.
  const asked = hers.locator("#username");
  const back = hers.getByRole("button", { name: "Disconnect" });
  await asked.or(back).first().waitFor();
  if (await asked.isVisible()) {
    await asked.fill("dana.desk");
    await hers.fill("#password", "dana.desk-password");
    await hers.click("#kc-login");
  }
  await back.waitFor();
  check("and people are signed in again where the service holds", (await call(await own("dana"), "desk_whoami")).structuredContent?.account === "dana.desk");

  // ---- Beside the vendor's server the company has an HTTP API of its own. There the gateway exchanges each
  // caller's company sign-in for a token the API takes, so every caller's token goes to the token address.
  // Another token address on the live service waits for a second person in the same way.
  const ordersSpec = {
    openapi: "3.0.3",
    info: { title: "Orders", version: "1.0.0" },
    servers: [{ url: "http://127.0.0.2:9/" }],
    paths: { "/whoami": { get: { operationId: "whoami", summary: "Who am I", description: "Returns the person the API sees behind this call." } } },
  };
  const exchangedAt = (token_url) => ({ mode: "token_exchange", token_url, client_id: "kronborg-gateway", audience: "orders-api", scope: "orders" });
  const tokensAt = `${company}/protocol/openid-connect/token`;
  const tokensElsewhere = `${desk}/protocol/openid-connect/token`;
  const orders = (await asThePage(admin, "POST", "/services", { slug: "orders", name: "Orders", spec: JSON.stringify(ordersSpec) })).json;
  const ordersSet = await asThePage(admin, "PUT", `/services/${orders.id}/credential`, { identity: exchangedAt(tokensAt), secret: "only-for-this-check-exchange" });
  check("an HTTP API with token exchange is registered beside the server", ordersSet.status === 200, JSON.stringify(ordersSet));
  const ordersReview = await must("GET", `/revisions/${orders.revision}`);
  await must("POST", `/revisions/${orders.revision}/approve`, { content_hash: ordersReview.content_hash });
  await admin.goto(`${url}/#/services/${orders.id}`);
  await panel(admin, "Credential").getByRole("button", { name: "Replace" }).click();
  const ordersDialog = admin.getByRole("dialog", { name: "Replace the credential" });
  await ordersDialog.waitFor();
  check("the dialog says that another token exchange setting waits for a second person", (await ordersDialog.innerText()).includes("waits for a second person. Until then calls go on as they are."), (await ordersDialog.innerText()).slice(0, 600));
  await ordersDialog.getByRole("textbox", { name: /^Token URL/ }).fill(tokensElsewhere);
  await ordersDialog.getByRole("textbox", { name: /^Client secret/ }).fill("only-for-this-check-exchange");
  await ordersDialog.getByRole("button", { name: "Save credential" }).click();
  const exchangeWaits = admin.getByText("Another token exchange setting for this service waits for a second person.");
  await exchangeWaits.waitFor();
  const exchangeNotice = await admin.locator("main .notice.hold").first().innerText();
  check(
    "the page shows where callers' tokens are sent and where they would be sent",
    exchangeNotice.includes(tokensAt) && exchangeNotice.includes(tokensElsewhere) && exchangeNotice.includes("Held here") && exchangeNotice.includes("Would be") && exchangeNotice.includes("You stored it"),
    exchangeNotice.slice(0, 800),
  );
  check("it says that no caller's token is sent there until it is decided", exchangeNotice.includes("no caller's token is sent where it says until it is decided"));
  check("it shows only what would change, and no secret", !exchangeNotice.includes("orders-api") && !exchangeNotice.includes("only-for-this-check-exchange"), exchangeNotice.slice(0, 800));
  check("and tells her that somebody else has to approve it", exchangeNotice.includes("Somebody else has to approve it"));
  await shot(admin, "6-token-exchange-waits-for-a-second-person");
  check("on a phone the page is not wider than the screen", await fitsAPhone(admin, "6-token-exchange-waits-for-a-second-person"));
  check("with larger text it is not wider either", await fitsAPhone(admin, "6-token-exchange-waits-for-a-second-person", true));
  const ordersNow = await must("GET", `/services/${orders.id}`);
  check("nothing of it is in effect: the service holds the approved token address", ordersNow.identity.token_url === tokensAt && ordersNow.credential_change?.identity?.token_url === tokensElsewhere, JSON.stringify(ordersNow.credential_change));
  const ordersOwnYes = await asThePage(admin, "POST", `/services/${orders.id}/approve-credential-change`, { mark: ordersNow.credential_change.mark });
  check("she cannot approve her own change", ordersOwnYes.status === 403 && JSON.stringify(ordersOwnYes.json).includes("Every caller's sign-in token is sent to the address it names"), JSON.stringify(ordersOwnYes));
  await must("POST", `/services/${orders.id}/approve-credential-change`, { mark: ordersNow.credential_change.mark, note: "The identity team moved the token address." });
  await admin.reload();
  await panel(admin, "Credential").waitFor();
  const ordersThen = await must("GET", `/services/${orders.id}`);
  check("approved by a second person, the service holds the new token address and the page no longer shows a change", ordersThen.identity.token_url === tokensElsewhere && !ordersThen.credential_change && (await exchangeWaits.count()) === 0, JSON.stringify(ordersThen.identity));
  const exchangeRecords = [(await records("service.credential.proposed"))[0], (await records("service.credential.approved"))[0]];
  check(
    "who stored it and who approved are on record, and they are two people",
    exchangeRecords[0]?.target === "orders" && exchangeRecords[1]?.target === "orders" && exchangeRecords[1].detail?.stored_by === exchangeRecords[0].actor && exchangeRecords[1].actor !== exchangeRecords[0].actor,
    JSON.stringify(exchangeRecords).slice(0, 600),
  );

  // ---- One shared credential in place of each caller's own identity: every caller would then act with that
  // credential's rights at the API. On the live service it waits for a second person like every other way for
  // the calls to reach the API, and so does taking the credential away. A new secret alone does not wait.
  await panel(admin, "Credential").getByRole("button", { name: "Replace" }).click();
  const sharedDialog = admin.getByRole("dialog", { name: "Replace the credential" });
  await sharedDialog.waitFor();
  await sharedDialog.getByRole("combobox", { name: /^Who the API sees/ }).selectOption("gateway");
  const sharedDialogSays = await sharedDialog.innerText();
  check(
    "the dialog says that another credential waits for a second person, and that a new secret does not",
    sharedDialogSays.includes("another kind of credential, another host or none at all waits for a second person") && sharedDialogSays.includes("A new secret of the same kind is in effect at once."),
    sharedDialogSays.slice(0, 600),
  );
  await sharedDialog.getByRole("combobox", { name: /^Credential the gateway sends/ }).selectOption("bearer");
  await sharedDialog.getByRole("textbox", { name: /^Secret/ }).fill("only-for-this-check-shared");
  await sharedDialog.getByRole("button", { name: "Save credential" }).click();
  const sharedWaits = admin.getByText("One shared credential for every caller of this service waits for a second person.");
  await sharedWaits.waitFor();
  const sharedNotice = await admin.locator("main .notice.hold").first().innerText();
  check(
    "the page shows who the API sees now and who it would see, and how the credential would be sent",
    sharedNotice.includes("each caller, by exchanging their sign-in token") && sharedNotice.includes("the gateway, with one credential for every caller") &&
      sharedNotice.includes("as a bearer token") && sharedNotice.includes(tokensElsewhere) && sharedNotice.includes("You stored it"),
    sharedNotice.slice(0, 900),
  );
  check(
    "it says that every call would carry it, whoever calls, and that nothing of it is in effect",
    sharedNotice.includes("every call carries this credential, whoever calls") && sharedNotice.includes("No caller's sign-in token is exchanged any more.") &&
      sharedNotice.includes("Nothing of it is in effect: calls go out as they did until it is decided."),
    sharedNotice.slice(0, 900),
  );
  check("it shows no secret, and tells her that somebody else has to approve it", !sharedNotice.includes("only-for-this-check") && sharedNotice.includes("Somebody else has to approve it"), sharedNotice.slice(0, 900));
  await shot(admin, "6b-one-shared-credential-waits-for-a-second-person");
  check("on a phone the page is not wider than the screen", await fitsAPhone(admin, "6b-one-shared-credential-waits-for-a-second-person"));
  check("with larger text it is not wider either", await fitsAPhone(admin, "6b-one-shared-credential-waits-for-a-second-person", true));
  const sharedNow = await must("GET", `/services/${orders.id}`);
  check(
    "nothing of it is in effect: the service still exchanges each caller's token",
    sharedNow.identity?.token_url === tokensElsewhere && sharedNow.auth?.type === "none" && sharedNow.credential_change?.auth?.type === "bearer" && !sharedNow.credential_change.identity,
    JSON.stringify([sharedNow.auth, sharedNow.credential_change]),
  );
  const sharedOwnYes = await asThePage(admin, "POST", `/services/${orders.id}/approve-credential-change`, { mark: sharedNow.credential_change.mark });
  check("she cannot approve it herself, and is told what it would do", sharedOwnYes.status === 403 && JSON.stringify(sharedOwnYes.json).includes("would carry the credential it names, whoever calls"), JSON.stringify(sharedOwnYes));
  const sharedSecret = await asThePage(admin, "PUT", `/services/${orders.id}/credential`, { identity: sharedNow.identity, secret: "only-for-this-check-exchange" });
  const sharedStill = await must("GET", `/services/${orders.id}`);
  check(
    "a new client secret for the setting in effect does not wait, and leaves what waits",
    sharedSecret.status === 200 && sharedStill.credential_change?.mark === sharedNow.credential_change.mark && !sharedStill.credential_change.lapsed,
    JSON.stringify([sharedSecret, sharedStill.credential_change]),
  );
  await must("POST", `/services/${orders.id}/reject-credential-change`, { mark: sharedNow.credential_change.mark, note: "Each caller stays themselves at this API." });
  const sharedRecords = [(await records("service.credential.proposed"))[0], (await records("service.credential.rejected"))[0]];
  check(
    "a second person turns it down, and the records say what was stored and what the service kept, without a secret",
    sharedRecords[0]?.detail?.auth?.type === "bearer" && sharedRecords[0].detail.identity === null && sharedRecords[0].detail.identity_before?.mode === "token_exchange" &&
      sharedRecords[1]?.detail?.kept?.mode === "token_exchange" && sharedRecords[1].actor !== sharedRecords[0].actor && !JSON.stringify(sharedRecords).includes("only-for-this-check"),
    JSON.stringify(sharedRecords).slice(0, 900),
  );
  const noneStored = await asThePage(admin, "PUT", `/services/${orders.id}/credential`, { auth: { type: "none" } });
  await admin.reload();
  const noneWaits = admin.getByText("Taking this service's credential away waits for a second person.");
  await noneWaits.waitFor();
  const noneNotice = await admin.locator("main .notice.hold").first().innerText();
  check(
    "taking the credential away waits too, and the page says what the calls would go out with",
    noneStored.status === 202 && noneStored.json?.waits === true && noneNotice.includes("the gateway, without a credential") && noneNotice.includes("the calls of this service go out without a credential"),
    noneNotice.slice(0, 900),
  );
  await shot(admin, "6c-taking-the-credential-away-waits-for-a-second-person");
  check("on a phone the page is not wider than the screen", await fitsAPhone(admin, "6c-taking-the-credential-away-waits-for-a-second-person"));
  check("with larger text it is not wider either", await fitsAPhone(admin, "6c-taking-the-credential-away-waits-for-a-second-person", true));
  await must("POST", `/services/${orders.id}/reject-credential-change`, { mark: noneStored.json.credential_change.mark });
  await admin.reload();
  await panel(admin, "Credential").waitFor();
  const sharedThen = await must("GET", `/services/${orders.id}`);
  check(
    "turned down, the service holds what it held and the page shows no change",
    sharedThen.identity?.token_url === tokensElsewhere && !sharedThen.credential_change && (await admin.locator("main .notice.hold").count()) === 0,
    JSON.stringify([sharedThen.identity, sharedThen.credential_change ?? null]),
  );

  // ---- A change that waits was stored beside the setting the service had then. An older version that writes the
  // service during a way back drops that setting. The change is still there, and nobody can put it in effect.
  if (process.env.GATEWAY_DB) {
    const lapsedPut = { identity: exchangedAt(tokensAt), secret: "only-for-this-check-exchange" };
    const lapsedStored = await asThePage(admin, "PUT", `/services/${orders.id}/credential`, lapsedPut);
    check("one more change of the token address waits", lapsedStored.status === 202 && lapsedStored.json?.waits === true, JSON.stringify(lapsedStored));
    anOlderVersionWrites(orders.id, { type: "none" });
    await admin.reload();
    const lapsedSays = admin.getByText("A change that waited for a second person can no longer be put in effect.");
    await lapsedSays.waitFor();
    const lapsedNotice = admin.locator("main .notice.hold").filter({ hasText: "can no longer be put in effect" });
    const lapsedText = await lapsedNotice.innerText();
    check(
      "after an older version dropped the setting, the page says that the change cannot be put in effect, and why",
      lapsedText.includes("You stored it") && lapsedText.includes("The service has another setting now") && lapsedText.includes("nobody can approve it"),
      lapsedText.slice(0, 800),
    );
    check(
      "it shows what the service holds now beside what the change was, and no secret",
      (await lapsedNotice.locator("dd span", { hasText: "Held here" }).count()) > 0 && (await lapsedNotice.locator("dd span", { hasText: "The change" }).count()) > 0 &&
        lapsedText.includes(tokensAt) && !lapsedText.includes("only-for-this-check-exchange"),
      lapsedText.slice(0, 800),
    );
    check(
      "it offers to take it away, and nothing to approve",
      (await lapsedNotice.getByRole("button", { name: "Take it away" }).count()) === 1 && (await lapsedNotice.getByRole("button", { name: /Approve/ }).count()) === 0,
    );
    await shot(admin, "7-a-change-that-can-no-longer-be-put-in-effect");
    check("on a phone the page is not wider than the screen", await fitsAPhone(admin, "7-a-change-that-can-no-longer-be-put-in-effect"));
    check("with larger text it is not wider either", await fitsAPhone(admin, "7-a-change-that-can-no-longer-be-put-in-effect", true));
    await lapsedNotice.getByRole("textbox", { name: "Why, for the record" }).fill("Stored before the way back.");
    await lapsedNotice.getByRole("button", { name: "Take it away" }).click();
    await lapsedSays.waitFor({ state: "detached" });
    const lapsedTaken = (await records("service.credential.rejected"))[0];
    check(
      "taken away in the page, it is gone, and the record says that it could not have been put in effect",
      !(await must("GET", `/services/${orders.id}`)).credential_change && lapsedTaken?.target === "orders" && lapsedTaken.detail?.lapsed === true && lapsedTaken.detail?.note === "Stored before the way back.",
      JSON.stringify(lapsedTaken).slice(0, 500),
    );
    // Once more, and this time somebody tries to approve it.
    const lapsedAgain = await asThePage(admin, "PUT", `/services/${orders.id}/credential`, lapsedPut);
    anOlderVersionWrites(orders.id, { type: "bearer" });
    const lapsedMark = lapsedAgain.json?.credential_change?.mark;
    const lapsedHers = await asThePage(admin, "POST", `/services/${orders.id}/approve-credential-change`, { mark: lapsedMark });
    check(
      "the one who stored it is told that nobody can approve it, not that somebody else has to",
      lapsedAgain.status === 202 && lapsedHers.status === 409 && JSON.stringify(lapsedHers.json).includes("a setting that the service no longer has"),
      JSON.stringify(lapsedHers),
    );
    const lapsedAfter = await must("GET", `/services/${orders.id}`);
    const lapsedEnded = (await records("service.credential.ended"))[0];
    check(
      "that attempt ended it, nothing of it is in effect, and the record says why",
      !lapsedAfter.credential_change && !lapsedAfter.identity && lapsedEnded?.target === "orders" && lapsedEnded.detail?.mark === lapsedMark &&
        lapsedEnded.detail?.reason === "the service no longer has the setting it was stored against" && lapsedEnded.detail?.auth_now?.type === "bearer",
      JSON.stringify([lapsedAfter.identity ?? null, lapsedEnded]).slice(0, 600),
    );
    const lapsedSecond = await api("POST", `/services/${orders.id}/approve-credential-change`, { body: { mark: lapsedMark } });
    check("and a second person finds nothing left to approve", lapsedSecond.status === 409, JSON.stringify(lapsedSecond.json));
  }

  // ---- The vendor moves its sign-in: the server now names another sign-in server than the one that was approved.
  await serverWith(company);
  const there = `${company}/protocol/openid-connect/auth`;
  await admin.goto(`${url}/#/services/${service.id}`);
  await admin.getByRole("button", { name: "Check for changes" }).click();
  const moved = admin.locator("main .notice.hold").filter({ hasText: "now names other addresses to sign in at" });
  await moved.waitFor();
  const says = await moved.innerText();
  check("when the server names another sign-in server, the page says so and shows both", says.includes("Held here") && says.includes("Named now") && says.includes(`${oidc}/auth`) && says.includes(there), says.slice(0, 700));
  await shot(admin, "7-sign-in-moved");
  check("on a phone the page is not wider than the screen", await fitsAPhone(admin, "7-sign-in-moved"));
  check("with larger text it is not wider either", await fitsAPhone(admin, "7-sign-in-moved", true));
  const noted = await records("sign_in.moved");
  check("it is on record, once", noted.length === 1, JSON.stringify(noted).slice(0, 300));
  const held = await asThePage(page, "POST", "/connections/start", { service: "desk" });
  check("nobody new is signed in, at the old address or the new one", held.status === 409 && !JSON.stringify(held.json).includes("/auth?"), JSON.stringify(held).slice(0, 300));
  // An administrator takes the new addresses. With two-person review that waits for a second person too.
  await moved.getByRole("button", { name: "Take the new addresses" }).click();
  const take = admin.getByRole("dialog", { name: "Take the addresses the server names now" });
  await take.waitFor();
  const offered = await take.innerText();
  check("the dialog shows the addresses the server names now, and says that they wait for a second person", offered.includes(there) && offered.includes("wait for a second person"), offered.slice(0, 500));
  await shot(admin, "8-take-the-new-addresses");
  check("on a phone the dialog is not wider than the screen", await fitsAPhone(admin, "8-take-the-new-addresses"));
  check("with larger text it is not wider either", await fitsAPhone(admin, "8-take-the-new-addresses", true));
  await take.getByRole("textbox", { name: /^Client ID/ }).fill("kronborg-at-the-new-place");
  await take.getByRole("textbox", { name: /^Client secret/ }).fill("another-secret-for-the-new-place");
  await take.getByRole("button", { name: "Take these addresses" }).click();
  await waits.waitFor();
  const taken = await must("GET", `/services/${service.id}`);
  check("taken by one administrator, the new addresses are not in effect", taken.identity.authorization_url === `${oidc}/auth` && taken.credential_change?.identity?.authorization_url === there && !!taken.sign_in_moved, JSON.stringify(taken.credential_change).slice(0, 400));
  const sideBySide = await admin.locator("main .notice.hold").filter({ hasText: "waits for a second person" }).first().innerText();
  check("the page shows the address people would be sent to beside the one they are sent to now", sideBySide.includes(`${oidc}/auth`) && sideBySide.includes(there), sideBySide.slice(0, 600));
  await must("POST", `/services/${service.id}/reject-credential-change`, { mark: taken.credential_change.mark, note: "The vendor says nothing about a move." });
  // A reviewer keeps the addresses the service holds.
  await admin.reload();
  await moved.waitFor();
  await moved.getByLabel("Why, for the record").fill("The vendor says nothing about a move.");
  await moved.getByRole("button", { name: "Keep the addresses this service holds" }).click();
  const kept = admin.locator("main details.notice");
  await kept.waitFor();
  check("a reviewer keeps the addresses the service holds, and the page says who decided", (await kept.innerText()).includes("decided that the addresses this service holds stay"), (await kept.innerText()).slice(0, 300));
  check("on a phone the page is not wider than the screen", await fitsAPhone(admin, "9-kept"));
  const again = await asThePage(page, "POST", "/connections/start", { service: "desk" });
  check("and people are signed in at those again", again.status === 200 && String(again.json?.url).startsWith(`${oidc}/auth?`), JSON.stringify(again).slice(0, 300));
  check("the decision is on record", (await records("sign_in.keep")).length === 1);

  // ---- Nothing secret was written anywhere.
  const all = JSON.stringify(await audit());
  check("the audit log holds no token and no client secret", !tokenLike.test(all) && !all.includes(CLIENT[1]) && !all.includes("another-secret") && !all.includes("only-for-this-check"));
  if (log) {
    const text = readFileSync(log, "utf8");
    check("the gateway's log holds no token and no client secret", !tokenLike.test(text) && !text.includes(CLIENT[1]) && !text.includes("another-secret") && !text.includes("only-for-this-check"));
  }
  check("no page raised an error", errors.length === 0, errors.join("; "));
} catch (e) {
  failed.push(`the walk stopped: ${e.stack ?? e}`);
  console.log(`FAIL the walk stopped: ${e.stack ?? e}`);
} finally {
  await browser.close();
}
console.log(`\n${passed} checks passed, ${failed.length} failed.`);
for (const f of failed) console.log(`  failed: ${f}`);
process.exit(failed.length ? 1 : 0);
