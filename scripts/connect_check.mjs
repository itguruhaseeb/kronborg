// A person connects their own account at an API, in a browser, against a real identity provider.
// Usage: node scripts/connect_check.mjs <gateway URL> <Keycloak URL> <administrator's token> [gateway log]
// It expects Keycloak with examples/keycloak/realm.json (the company) and examples/keycloak/ledger-realm.json
// (an API with accounts of its own), and an empty gateway that signs people in at the company's realm.
// `scripts/connect_check.sh` starts all of it and runs this.
//
// What it does: a person without a console role calls a tool and is told where to connect. They follow the
// address, sign in with their company account, land on the one page they have, and connect their account at
// the API's own sign-in. Their calls then reach the API as that account, also after the API's token ran out
// and was renewed. An administrator sees who is connected and connects an account for an agent. Each of them
// reaches only their own account. Disconnecting hands the tokens back, and the API stops taking them.
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";

const { chromium } = createRequire(import.meta.url)("playwright");
const [url, keycloak, token, log] = process.argv.slice(2);
if (!token) {
  console.error("Usage: node scripts/connect_check.mjs <gateway URL> <Keycloak URL> <administrator's token> [gateway log]");
  process.exit(2);
}
const company = `${keycloak}/realms/acme`;
const ledger = `${keycloak}/realms/ledger`;
const oidc = `${ledger}/protocol/openid-connect`;
// The client of examples/keycloak/ledger-realm.json. The secret is in that file, for this example only.
const CLIENT = ["kronborg", "only-for-this-example-connect"];
const COOKIE = "__Host-kronborg_session";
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
async function form(address, fields, headers = {}) {
  const r = await fetch(address, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded", ...headers }, body: new URLSearchParams(fields) });
  return { status: r.status, json: await r.json().catch(() => null) };
}
const audit = async () => (await api("GET", "/audit?limit=1000")).json ?? [];
const records = async (action) => (await audit()).filter((r) => r.action === action);

// ---- The stand-in API. It takes a token only if its own sign-in server says whose it is, as an API of
// yours would, and it remembers the last token of each account, to ask later whether it is still taken.
const last = new Map();
const whose = async (bearer) => {
  const r = await fetch(`${oidc}/userinfo`, { headers: { Authorization: `Bearer ${bearer}` } });
  return r.status === 200 ? (await r.json()).preferred_username : null;
};
const ledgerApi = createServer(async (req, res) => {
  const answer = (status, body) => {
    res.writeHead(status, { "Content-Type": "application/json" });
    res.end(JSON.stringify(body));
  };
  if (req.url !== "/balance") return answer(404, { error: "no such path" });
  const sent = req.headers.authorization ?? "";
  const account = sent.startsWith("Bearer ") ? await whose(sent.slice(7)) : null;
  if (!account) return answer(401, { error: "this token is not good at Ledger" });
  last.set(account, sent.slice(7));
  answer(200, { account, balance: account.length * 100 });
});
await new Promise((r) => ledgerApi.listen(0, "127.0.0.1", r));
const base = `http://127.0.0.1:${ledgerApi.address().port}`;
const SPEC = {
  openapi: "3.0.3",
  info: { title: "Ledger", version: "1.0.0" },
  servers: [{ url: base }],
  paths: { "/balance": { get: { operationId: "balance", summary: "My balance", description: "Returns the balance of the account that the call is made with.", responses: { 200: { description: "ok" } } } } },
};

/** A tool call as an MCP client of 2026-07-28 sends it. `opens` says that the client can open an address for its person. */
async function call(bearer, { opens = false, answer } = {}) {
  const version = "2026-07-28";
  const meta = { "io.modelcontextprotocol/protocolVersion": version, "io.modelcontextprotocol/clientCapabilities": opens ? { elicitation: { url: {} } } : {} };
  const headers = { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: `Bearer ${bearer}`, "MCP-Protocol-Version": version, "Mcp-Method": "tools/call", "Mcp-Name": "ledger_balance" };
  const params = { name: "ledger_balance", arguments: {}, _meta: meta };
  if (answer) params.inputResponses = { connect_account: { action: answer } };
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
const fits = (page) => page.evaluate(() => document.documentElement.scrollWidth <= innerWidth);
/** The page as it is now, at a phone's width: does it fit? The width it had is put back. */
const fitsAPhone = async (page) => {
  const before = page.viewportSize();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.waitForTimeout(300);
  const ok = await fits(page);
  await page.setViewportSize(before);
  await page.waitForTimeout(300);
  return ok;
};
const sessionCookie = async (context) => (await context.cookies()).find((c) => c.name === COOKIE);
const tokenLike = /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/;

const browser = await chromium.launch();
try {
  // ---- An administrator sets the service up, as they would in the console.
  const service = await must("POST", "/services", { slug: "ledger", name: "Ledger", spec: JSON.stringify(SPEC), base_url: base });
  const setting = { mode: "user_connection", authorization_url: `${oidc}/auth`, token_url: `${oidc}/token`, revocation_url: `${oidc}/revoke`, client_id: CLIENT[0], scope: "openid profile" };
  const set = (more = {}) => api("PUT", `/services/${service.id}/credential`, { body: { identity: { ...setting, ...more }, secret: CLIENT[1] } });
  check("the setting is taken", (await set()).status === 200);
  const seen = await must("GET", `/revisions/${service.revision}`);
  check("the review page names the mode, the two addresses and the client, and no secret", seen.credential?.identity?.mode === "user_connection" && seen.credential.identity.authorization_url === setting.authorization_url && seen.credential.identity.token_url === setting.token_url && seen.credential.identity.client_id === CLIENT[0] && !JSON.stringify(seen).includes(CLIENT[1]), JSON.stringify(seen.credential));
  await must("POST", `/revisions/${service.revision}/approve`, { content_hash: seen.content_hash });
  const agent = await must("POST", "/consumers", { slug: "bot", name: "Bot" });
  const key = (await must("POST", `/consumers/${agent.id}/keys`, { name: "check" })).token;
  await must("POST", "/servers", { slug: "ops", name: "Ops", members: [{ service_id: service.id }], access: [{ subject: "authenticated", max_risk: "read" }, { subject: `agent:${agent.id}`, max_risk: "read" }] });

  // ---- Erin has no role in the console. She calls a tool with her own token.
  const erin = await own("erin");
  const first = await call(erin);
  const where = first.structuredContent?.url ?? "";
  check("a call by a person who has not connected is a normal result that says so", first.isError === false && first.structuredContent?.status === "connection_needed", JSON.stringify(first).slice(0, 300));
  check("it carries the address to connect at, which holds no token", where.startsWith(`${url}/#/connections?service=ledger&for=`) && !tokenLike.test(where), where);
  const asked = await call(erin, { opens: true });
  check("a client that can open an address is asked to open the same one", asked.resultType === "input_required" && asked.inputRequests?.connect_account?.params?.mode === "url" && asked.inputRequests.connect_account.params.url === where, JSON.stringify(asked).slice(0, 300));
  check("nothing reached the API", last.size === 0);

  // ---- She follows the address in her browser.
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  await page.goto(where);
  await page.getByRole("link", { name: "Sign in with your company account" }).waitFor();
  check("not signed in, she is told why she is asked to sign in", (await page.getByRole("status").first().innerText()).includes("needs your own account"));
  await shot(page, "1-sign-in-phone");
  await page.getByRole("link", { name: "Sign in with your company account" }).click();
  check("she signs in at the company's Keycloak", await atKeycloak(page, company, "erin"));
  await page.getByRole("heading", { name: "My connections" }).waitFor();
  check("and comes back to the address she followed", page.url().startsWith(`${url}/#/connections?service=ledger`), page.url());
  await page.getByRole("heading", { name: "Ledger" }).waitFor();
  check("the page names the service and says that nothing is connected", (await page.locator("main").innerText()).includes("Not connected"));
  check("there is no menu and no other page for her", (await page.getByRole("link", { name: "Services" }).count()) === 0 && (await page.getByRole("button", { name: "Menu" }).count()) === 0);
  check("on a phone the page is not wider than the screen", await fits(page));
  await shot(page, "2-not-connected-phone");
  const me = await page.evaluate(() => fetch("/api/me").then((r) => r.json()));
  check("the console knows her as a person without a role", me.member === true && me.roles.length === 0 && me.label.startsWith("user:"), JSON.stringify(me));
  const cookie = (await sessionCookie(context))?.value ?? "none";
  const reach = async (path) => (await fetch(`${url}/api${path}`, { headers: { Cookie: `${COOKIE}=${cookie}` } })).status;
  check("her session reads her own connections", (await reach("/connections/mine")) === 200);
  for (const path of ["/services", "/audit", "/operators", "/connections", "/sessions", "/servers", `/revisions/${service.revision}`, "/approvals", "/overview"]) {
    const status = await reach(path);
    check(`and not ${path}`, status === 403, String(status));
  }
  await page.goto(`${url}/#/services`);
  await page.getByRole("heading", { name: "My connections" }).waitFor();
  check("another address of the console shows her the same one page", (await page.getByRole("heading", { level: 1 }).innerText()) === "My connections");
  await page.goto(where);
  await page.getByRole("button", { name: "Connect your account" }).waitFor();

  // The service's settings name no issuer yet, and Keycloak names itself in its answer: refused, and said.
  await page.getByRole("button", { name: "Connect your account" }).click();
  check("the API's own sign-in asks her who she is there", await signInAt(page, ledger, "erin.ledger"));
  await page.getByRole("status").first().waitFor();
  check("an answer that names a sign-in server the settings do not name connects nothing", (await page.getByRole("status").first().innerText()).includes("another sign-in server") && (await must("GET", "/connections")).connections.length === 0);
  check("and the address no longer carries the result", !page.url().includes("result="), page.url());
  check("the administrator names it in the settings", (await set({ issuer: ledger })).status === 200);

  await page.getByRole("button", { name: "Connect your account" }).click();
  // She is still signed in at Ledger, so its sign-in sends her straight back.
  await page.getByRole("button", { name: "Disconnect" }).waitFor();
  const said = await page.locator("main").innerText();
  check("she comes back connected, and the page says as which account", said.includes("Your account at Ledger is connected") && said.includes("Connected as erin.ledger"), said.slice(0, 300));
  check("on a phone the page is not wider than the screen", await fits(page));
  await shot(page, "3-connected-phone");
  const inPage = await page.evaluate(() => ({ cookie: document.cookie, local: JSON.stringify({ ...localStorage }), session: JSON.stringify({ ...sessionStorage }), html: document.documentElement.outerHTML }));
  check("the page and the browser's storage hold no token", ![inPage.cookie, inPage.local, inPage.session, inPage.html].some((t) => tokenLike.test(t)));
  const leftovers = (await context.cookies()).filter((c) => !c.path.startsWith("/realms/") && c.name !== COOKIE).map((c) => c.name);
  check("the gateway left no cookie but the session's", leftovers.length === 0, leftovers.join(", "));

  const second = await call(erin);
  check("her call now reaches the API as her account there", second.structuredContent?.account === "erin.ledger", JSON.stringify(second).slice(0, 300));
  const record = (await audit()).find((r) => r.kind === "call" && r.outcome === "ok");
  check("the record names the mode, her, and who the API saw", record?.detail?.identity?.mode === "user_connection" && record.detail.identity.issuer === company && !!record.detail.identity.upstream_subject, JSON.stringify(record?.detail?.identity));

  // ---- An agent's key has no person. It is refused until an administrator connects an account for the agent.
  const byKey = await call(key);
  check("a call with an agent's key is refused, and not made with anybody's account", byKey.isError === true && last.size === 1, JSON.stringify(byKey).slice(0, 200));

  // ---- Dana is an administrator. She sees who is connected, and connects an account for the agent.
  const adminContext = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const admin = await adminContext.newPage();
  admin.on("pageerror", (e) => errors.push(String(e)));
  await admin.goto(`${url}/#/services/${service.id}`);
  await admin.getByRole("link", { name: "Sign in with your company account" }).click();
  await atKeycloak(admin, company, "dana");
  await admin.getByRole("heading", { name: "Connected accounts" }).waitFor();
  const rows = admin.locator("section.panel", { has: admin.getByRole("heading", { name: "Connected accounts" }) }).locator("tbody tr");
  await rows.first().waitFor();
  check("the service's page lists one connected account, by person and by account", (await rows.count()) === 1 && (await rows.first().innerText()).includes("user:") && (await rows.first().innerText()).includes("erin.ledger"), await rows.first().innerText());
  await shot(admin, "4-service-page");
  // The addresses of the setting are long and have nowhere to break but inside a word.
  check("on a phone the service's page is not wider than the screen, with the addresses of its setting on it", await fitsAPhone(admin));
  check("the menu offers her own connections", (await admin.getByRole("link", { name: "My connections" }).count()) === 1);
  await admin.goto(`${url}/#/agents/bot`);
  await admin.getByRole("heading", { name: "Accounts at APIs" }).waitFor();
  await admin.getByRole("button", { name: "Connect", exact: true }).click();
  check("the API's sign-in asks the administrator which account the agent is to use", await signInAt(admin, ledger, "svc-bot"));
  await admin.getByRole("heading", { name: "Accounts at APIs" }).waitFor();
  await admin.getByRole("status").first().waitFor();
  check("she comes back to the agent's page, which says that it is connected", admin.url().startsWith(`${url}/#/agents/bot`) && (await admin.getByRole("status").first().innerText()).includes("connected for this agent"), admin.url());
  await shot(admin, "5-agent-page");
  check("on a phone the agent's page is not wider than the screen", await fitsAPhone(admin));
  const forAgent = await call(key);
  check("the agent's call reaches the API as the account connected for it", forAgent.structuredContent?.account === "svc-bot", JSON.stringify(forAgent).slice(0, 300));
  const dana = await own("dana");
  const hers = await call(dana);
  check("the administrator's own call has no account: the agent's is not hers", hers.structuredContent?.status === "connection_needed", JSON.stringify(hers).slice(0, 200));
  check("and Erin's still reaches her own", (await call(erin)).structuredContent?.account === "erin.ledger");

  // ---- Ledger's tokens last 30 seconds. After that the gateway has renewed them at Ledger, and nobody was asked.
  await new Promise((r) => setTimeout(r, 34_000));
  const later = await call(await own("erin"));
  check("after the API's token ran out her call still works: the gateway renewed it", later.structuredContent?.account === "erin.ledger", JSON.stringify(later).slice(0, 300));
  check("and the agent's too", (await call(key)).structuredContent?.account === "svc-bot");

  // ---- She connects the same account once more. Her browser is signed in at Ledger, and Keycloak ends a
  // browser's whole session there when one of its tokens is handed back: the connection she just made would
  // end with the one it replaced. The gateway leaves the old tokens where they are, and says so.
  const herConnection = async () => (await must("GET", "/connections")).connections.find((c) => !c.agent && c.account_name === "erin.ledger")?.id;
  const before = await herConnection();
  await page.reload();
  await page.getByRole("button", { name: "Connect again" }).click();
  let now = before;
  for (let i = 0; i < 100 && now === before; i++) {
    await new Promise((r) => setTimeout(r, 150));
    now = await herConnection();
  }
  check("connecting the same account once more makes a new connection in place of the old one", !!before && !!now && now !== before, `${before} ${now}`);
  await page.getByRole("button", { name: "Disconnect" }).waitFor();
  const again = await call(await own("erin"));
  check("and her call still reaches the API as her account: the new connection did not end with the old one", again.structuredContent?.account === "erin.ledger", JSON.stringify(again).slice(0, 300));
  const kept = await records("connection.revoke");
  check("the old tokens were left at the API, and the record says why", kept.length === 1 && kept[0].outcome === "kept" && String(kept[0].detail?.reason).startsWith("the same account is still connected here"), JSON.stringify(kept).slice(0, 300));
  check("the agent's account was not touched by it", (await call(key)).structuredContent?.account === "svc-bot");

  // ---- She disconnects. The tokens are handed back, and the API stops taking them.
  const hadToken = last.get("erin.ledger");
  check("the token the API got for her was good until now", (await whose(hadToken)) === "erin.ledger");
  await page.reload();
  await page.getByRole("button", { name: "Disconnect" }).click();
  await page.getByRole("button", { name: "Disconnect" }).click();
  await page.getByRole("button", { name: "Connect your account" }).waitFor();
  check("after Disconnect the page says that nothing is connected", (await page.locator("main").innerText()).includes("Not connected"));
  const after = await call(await own("erin"));
  check("her next call says where to connect again", after.structuredContent?.status === "connection_needed", JSON.stringify(after).slice(0, 200));
  check("the API no longer takes the token it had for her", (await whose(hadToken)) === null);
  const handed = await records("connection.revoke");
  check("handing the tokens back is on record, and it worked", handed.length === 2 && handed.filter((r) => r.outcome === "ok").length === 1, JSON.stringify(handed).slice(0, 300));
  check("the agent's account was not touched", (await call(key)).structuredContent?.account === "svc-bot");
  const ended = await records("connection.end");
  check("the end is on record under her name", ended.length === 1 && ended[0].actor.startsWith("user:") && ended[0].detail.owner === ended[0].actor, JSON.stringify(ended).slice(0, 300));

  // ---- The administrator ends the agent's account from the agent's page.
  await admin.reload();
  await admin.getByRole("heading", { name: "Accounts at APIs" }).waitFor();
  await admin.getByRole("button", { name: "End", exact: true }).click();
  await admin.getByRole("button", { name: "End", exact: true }).click();
  await admin.getByRole("button", { name: "Connect", exact: true }).waitFor();
  check("after the administrator ends it, the agent is refused again", (await call(key)).isError === true);
  check("nobody is connected any more", (await must("GET", "/connections")).connections.length === 0);

  // ---- When the service stops connecting accounts, a person without a role is not let in any more.
  await must("PUT", `/services/${service.id}/credential`, { auth: { type: "none" } });
  const fresh = await browser.newContext();
  const visitor = await fresh.newPage();
  await visitor.goto(where);
  await visitor.getByRole("link", { name: "Sign in with your company account" }).click();
  await atKeycloak(visitor, company, "erin");
  await visitor.getByRole("alert").first().waitFor();
  check("with no such service left, she gets no session and is told why", (await visitor.getByRole("alert").first().innerText()).includes("no service of this gateway asks people to connect an account any more") && !(await sessionCookie(fresh)));

  // ---- Nothing secret was written anywhere.
  const all = JSON.stringify(await audit());
  check("the audit log holds no token and no client secret", !tokenLike.test(all) && !all.includes(CLIENT[1]) && !all.includes(hadToken));
  if (log) {
    const text = readFileSync(log, "utf8");
    check("the gateway's log holds no token and no client secret", !tokenLike.test(text) && !text.includes(CLIENT[1]));
  }
  check("no page raised an error", errors.length === 0, errors.join("; "));
} catch (e) {
  failed.push(`the walk stopped: ${e.stack ?? e}`);
  console.log(`FAIL the walk stopped: ${e.stack ?? e}`);
} finally {
  await browser.close();
  ledgerApi.close();
}
console.log(`\n${passed} checks passed, ${failed.length} failed.`);
for (const f of failed) console.log(`  failed: ${f}`);
process.exit(failed.length ? 1 : 0);
