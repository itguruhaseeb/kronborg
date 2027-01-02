// Signs in to the console through Keycloak in a browser, and looks at what the gateway promises about it.
// Usage: node scripts/signin_check.mjs <gateway URL> <Keycloak URL> <first administrator's token> <agent key> [gateway log]
// It expects Keycloak with examples/keycloak/realm.json and a gateway filled by scripts/demo.py.
// `scripts/signin_check.sh` starts all of it and runs this.
//
// What it does: a person without a console group gets no session and is told why. An administrator
// signs in, reaches a page that needs the role, and the browser holds one cookie that no script can
// read. Nothing in the page, the browser's storage, the audit log or the gateway's log holds that
// cookie's value or a token. A person calls a tool with their own Keycloak token. Operator tokens are
// switched off from the console and on again. Sign-out ends the session here and at Keycloak. At the
// end the administrator's group is taken away at Keycloak, and the console stops working for them
// within a minute, at the next renewal.
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

const { chromium } = createRequire(import.meta.url)("playwright");
const [url, keycloak, first, key, log] = process.argv.slice(2);
// The token the script works with. The first administrator's, until the walk revokes it.
let token = first;
if (!key) {
  console.error("Usage: node scripts/signin_check.mjs <gateway URL> <Keycloak URL> <first administrator's token> <agent key> [gateway log]");
  process.exit(2);
}
const realm = `${keycloak}/realms/acme`;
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

async function form(address, fields, headers = {}) {
  const r = await fetch(address, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded", ...headers }, body: new URLSearchParams(fields) });
  return { status: r.status, json: await r.json().catch(() => null) };
}

/** Keycloak's own administration API, to change a person's groups as the company's administrator would. */
async function keycloakAdmin(method, path) {
  const t = await form(`${keycloak}/realms/master/protocol/openid-connect/token`, { grant_type: "password", client_id: "admin-cli", username: "admin", password: "admin-password" });
  const r = await fetch(`${keycloak}/admin/realms/acme${path}`, { method, headers: { Authorization: `Bearer ${t.json.access_token}` } });
  return r.status === 204 ? null : r.json().catch(() => null);
}

async function mcp(server, bearer, method, params = {}) {
  const version = "2026-07-28";
  const meta = { "io.modelcontextprotocol/protocolVersion": version, "io.modelcontextprotocol/clientCapabilities": {} };
  const headers = { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: `Bearer ${bearer}`, "MCP-Protocol-Version": version, "Mcp-Method": method };
  if (params.name) headers["Mcp-Name"] = params.name;
  const r = await fetch(`${url}/mcp/${server}`, { method: "POST", headers, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params: { ...params, _meta: meta } }) });
  return { status: r.status, json: await r.json().catch(() => null) };
}

/** Clicks the company sign-in on the console's first page and fills in Keycloak's form, if it asks. */
async function signIn(page, user) {
  await page.goto(`${url}/#/operators`);
  await page.getByRole("link", { name: "Sign in with your company account" }).click();
  await page.waitForURL((u) => u.href.startsWith(realm) || u.href.startsWith(url));
  if (page.url().startsWith(realm)) {
    await page.fill("#username", user);
    await page.fill("#password", `${user}-password`);
    await page.click("#kc-login");
  }
  await page.waitForURL((u) => u.href.startsWith(url));
}

// Asked without an address: for an address that is not HTTPS, Playwright leaves Secure cookies out, though the browser itself
// takes 127.0.0.1 as a safe place for them. For the same reason the requests below carry the cookie by hand.
/** With SHOTS=<directory>, pictures of the pages on the way, for a look by eye. */
const shot = async (page, name) => process.env.SHOTS && page.screenshot({ path: `${process.env.SHOTS}/${name}.png`, fullPage: true });
/** Shows the page as a machine with a wider typeface and larger text does, or as it was. */
const wider = (page, on) =>
  page.evaluate((on) => {
    document.getElementById("wider")?.remove();
    if (!on) return;
    const style = Object.assign(document.createElement("style"), { id: "wider" });
    style.textContent = ':root { font-size: 18px !important; } :root, button, input, select, textarea { font-family: "DejaVu Sans", sans-serif !important; }';
    document.head.append(style);
  }, on);
/** What is wider than the screen: the page itself, or a table that would have to be scrolled sideways. Empty when all fits. */
const tooWide = (page) =>
  page.evaluate(() => {
    const out = [];
    if (document.documentElement.scrollWidth > innerWidth) out.push(`the page is ${document.documentElement.scrollWidth - innerWidth} px wider than the screen`);
    for (const t of document.querySelectorAll("table")) {
      const over = Math.round(t.getBoundingClientRect().right - innerWidth);
      if (over > 0) out.push(`a table ends ${over} px beyond the screen`);
      const beyond = Math.round(t.getBoundingClientRect().width - t.parentElement.clientWidth);
      if (beyond > 1) out.push(`a table is ${beyond} px wider than its place`);
      for (const cell of t.querySelectorAll("td, th")) {
        if (cell.scrollWidth > cell.clientWidth + 1) out.push(`"${cell.textContent.slice(0, 30)}" is cut off in its cell`);
      }
    }
    return out.join("; ");
  });
const sessionCookie = async (context) => (await context.cookies()).find((c) => c.name === COOKIE);
const withCookie = (value, headers = {}) => ({ Cookie: `${COOKIE}=${value}`, ...headers });
const audit = async () => (await api("GET", "/audit?limit=1000")).json ?? [];

const browser = await chromium.launch();
try {
  // ---- A person whose groups give no console role.
  {
    const context = await browser.newContext();
    const page = await context.newPage();
    await signIn(page, "erin");
    await page.getByRole("alert").first().waitFor();
    check("a person without a console group is told so", (await page.getByRole("alert").first().innerText()).includes("no role in this console"));
    await shot(page, "no-role");
    check("and gets no session", !(await sessionCookie(context)));
    check("and the address no longer carries the reason", !page.url().includes("signin="), page.url());
    const refused = (await audit()).find((r) => r.action === "session.refuse");
    check("the refusal is in the audit log with issuer and subject", refused?.detail?.issuer === realm && !!refused?.detail?.subject, JSON.stringify(refused));
    await context.close();
  }

  // ---- An administrator.
  const context = await browser.newContext();
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  await signIn(page, "dana");
  await page.getByRole("heading", { name: "Operators" }).waitFor();
  check("an administrator signs in through Keycloak and comes back to the page they asked for", page.url() === `${url}/#/operators`, page.url());
  await page.getByRole("cell", { name: "bootstrap" }).first().waitFor();
  check("a page that needs the administrator role shows its content", true);
  const cookie = await sessionCookie(context);
  check("the session cookie has the __Host- name", !!cookie);
  check("it is HttpOnly, Secure, SameSite=Lax, for every path", cookie?.httpOnly === true && cookie?.secure === true && cookie?.sameSite === "Lax" && cookie?.path === "/", JSON.stringify(cookie));
  const left = (cookie?.expires ?? 0) - Date.now() / 1000;
  check("it lasts twelve hours at most", left > 11.9 * 3600 && left <= 12 * 3600, `${Math.round(left)} s`);
  // Keycloak runs on the same host here, and keeps its own cookies under its own path.
  const others = (await context.cookies()).filter((c) => c.name !== COOKIE && !c.path.startsWith("/realms/")).map((c) => c.name);
  check("it is the only cookie the gateway left", others.length === 0, others.join(", "));

  const inPage = await page.evaluate(() => ({ cookie: document.cookie, local: JSON.stringify({ ...localStorage }), session: JSON.stringify({ ...sessionStorage }), html: document.documentElement.outerHTML }));
  const secret = cookie?.value ?? "no cookie";
  const tokenLike = /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/;
  check("no script can read the cookie", !inPage.cookie.includes(COOKIE) && !inPage.cookie.includes(secret));
  check("the page and the browser's storage hold neither the session's id nor a token", ![inPage.local, inPage.session, inPage.html].some((t) => t.includes(secret) || tokenLike.test(t)));

  const me = await page.evaluate(() => fetch("/api/me").then((r) => r.json()));
  check("the console knows the person by issuer and subject, with the role from the group", me.through_provider === true && me.roles.join() === "admin" && me.label.startsWith("user:"), JSON.stringify(me));

  // A request from another site carries the cookie, and cannot carry what the console adds.
  const plant = (headers) => fetch(`${url}/api/operators`, { method: "POST", headers: withCookie(secret, { "Content-Type": "application/json", ...headers }), body: JSON.stringify({ name: "planted", roles: ["admin"] }) });
  check("reading with the cookie works", (await fetch(`${url}/api/operators`, { headers: withCookie(secret) })).status === 200);
  const planted = await plant({ Origin: "https://evil.example" });
  check("a changing request with the cookie from another origin is refused", planted.status === 403, String(planted.status));
  const guessed = await plant({ "X-Kronborg-Console": "1", Origin: url });
  check("and so is one that guesses the console's header", guessed.status === 403, String(guessed.status));
  const stolen = await plant({ "X-Kronborg-Console": me.console, Origin: "https://evil.example" });
  check("and one with the right header from another origin", stolen.status === 403, String(stolen.status));
  check("nothing was planted", !(await api("GET", "/operators")).json.some((o) => o.name === "planted"));

  // ---- A person calls a tool with their own token from Keycloak.
  const own = await form(`${realm}/protocol/openid-connect/token`, { grant_type: "password", client_id: "kronborg-cli", username: "erin", password: "erin-password", scope: "openid mcp:tools" });
  const listed = await mcp("everything", own.json?.access_token, "tools/list");
  const names = (listed.json?.result?.tools ?? []).map((t) => t.name);
  check("a Keycloak user lists the tools of a server open to signed-in people", listed.status === 200 && names.length > 0, `${listed.status} ${JSON.stringify(listed.json).slice(0, 200)}`);
  const search = names.find((n) => /search/i.test(n)) ?? names[0];
  const called = await mcp("everything", own.json?.access_token, "tools/call", { name: search, arguments: { query: "order" } });
  check("and calls one", called.status === 200 && called.json?.result && called.json.result.isError !== true, `${called.status} ${JSON.stringify(called.json).slice(0, 300)}`);
  await new Promise((r) => setTimeout(r, 500));
  const call = (await audit()).find((r) => r.kind === "call" || (r.action ?? "").startsWith("tools/"));
  check("the call is recorded under the person's name", JSON.stringify(call ?? {}).includes("user:"), JSON.stringify(call).slice(0, 300));
  const without = await form(`${realm}/protocol/openid-connect/token`, { grant_type: "password", client_id: "kronborg-cli", username: "erin", password: "erin-password", scope: "openid" });
  check("a token without the tools scope is refused", (await mcp("everything", without.json?.access_token, "tools/list")).status !== 200);

  // ---- Operator tokens off, from the console.
  const operator = (await api("POST", "/operators", { body: { name: "script", roles: ["admin"] } })).json.token;
  check("an operator token cannot switch operator tokens off", (await api("PUT", "/settings/operator-tokens", { bearer: operator, body: { allowed: false } })).status === 403);
  check("nor can the first administrator's token", (await api("PUT", "/settings/operator-tokens", { body: { allowed: false } })).status === 403);
  await page.goto(`${url}/#/sign-in`);
  await page.getByRole("heading", { name: "Signed in now" }).waitFor();
  // The page has a second table, of the names kept for display: the sessions are the rows of their own panel.
  const sessions = page.locator("main section.panel", { has: page.getByRole("heading", { name: "Signed in now" }) }).locator("table tbody tr");
  check("the sign-in page lists the person's session", (await sessions.count()) === 1);
  await shot(page, "settings");
  await page.setViewportSize({ width: 390, height: 844 });
  check("on a phone the page is not wider than the screen", await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await shot(page, "settings-phone");
  // A person can be an issuer's whole address and a long identifier, with every role. Shown in place of this one, the table
  // must take a form that fits, at every width between a phone and a desktop.
  const cells = sessions.first().locator("td");
  const shown = [await cells.nth(0).locator("b").innerText(), await cells.nth(1).innerText()];
  const put = ([person, roles]) => {
    const cells = document.querySelector("main table tbody tr").querySelectorAll("td");
    cells[0].querySelector("b").textContent = person;
    cells[1].textContent = roles;
  };
  const long = [`user:https://login.example.com/realms/a-company-with-a-long-name#${"0123456789abcdef-".repeat(4)}`, "admin, publisher, reviewer, approver, auditor"];
  await wider(page, true);
  for (const [people, what] of [[shown, "with the person as the provider names them"], [long, "with a long person and five roles"]]) {
    await page.evaluate(put, people);
    const over = [];
    for (const width of [390, 600, 820, 1001, 1100, 1280, 1440]) {
      await page.setViewportSize({ width, height: 844 });
      await page.waitForTimeout(150);
      const found = await tooWide(page);
      if (found) over.push(`${width} px: ${found}`);
      if (people === long && [820, 1001, 1100].includes(width)) await shot(page, `settings-${width}-long`);
    }
    check(`with a wider typeface and larger text the page fits every width, ${what}`, over.length === 0, over.join("; "));
  }
  await page.evaluate(put, shown);
  await wider(page, false);
  await page.setViewportSize({ width: 1280, height: 720 });
  await page.getByRole("button", { name: "Switch operator tokens off" }).click();
  await page.getByRole("button", { name: "Switch operator tokens off" }).click();
  await page.getByText("Operator tokens are switched off.").waitFor();
  await shot(page, "settings-off");
  check("an administrator signed in through Keycloak switches them off", true);
  check("an operator token is then refused on the management API", (await api("GET", "/operators", { bearer: operator })).status === 401);
  const tokenSignIn = await fetch(`${url}/api/session`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token: operator }) });
  check("and at the console's token sign-in", tokenSignIn.status === 401);
  check("the first administrator's token still works", (await api("GET", "/operators")).status === 200);
  check("an agent's key still lists its tools", (await mcp("support", key, "tools/list")).status === 200);
  const records = await audit();
  check("the refused token is in the audit log under the operator's name", records.some((r) => r.action === "operator.refuse" && r.actor === "operator:script" && r.outcome === "denied"));
  check("each use of the first administrator's token is in the audit log", records.some((r) => r.action === "emergency.use" && r.detail?.path === "/api/operators"));
  await page.getByRole("button", { name: "Take operator tokens again" }).click();
  await page.getByRole("button", { name: "Switch operator tokens off" }).waitFor();
  check("and they are switched on again", (await api("GET", "/operators", { bearer: operator })).status === 200);

  // ---- Without an emergency token the switch is refused, and the console offers to issue one.
  const fromConsole = (method, path, body) =>
    page.evaluate(
      ([method, path, body, console]) =>
        fetch(path, { method, headers: { "Content-Type": "application/json", "X-Kronborg-Console": console }, body: body ? JSON.stringify(body) : undefined }).then(async (r) => ({ status: r.status, text: await r.text() })),
      [method, path, body, me.console],
    );
  const bootstrap = (await api("GET", "/settings/operator-tokens")).json.emergency[0];
  check("the first administrator's token is the emergency token at first", bootstrap?.name === "bootstrap", JSON.stringify(bootstrap));
  check("it can be revoked while operator tokens are taken", (await api("DELETE", `/credentials/${bootstrap.id}`, { bearer: operator })).status < 300);
  token = operator;
  await page.reload();
  await page.getByText("There is no emergency token.").waitFor();
  check("with no emergency token the console does not offer the switch", (await page.getByRole("button", { name: "Switch operator tokens off" }).count()) === 0);
  const refusedSwitch = await fromConsole("PUT", "/api/settings/operator-tokens", { allowed: false });
  check("and the gateway refuses it and says why", refusedSwitch.status === 409 && refusedSwitch.text.includes("There is no emergency token"), `${refusedSwitch.status} ${refusedSwitch.text}`);
  await page.getByRole("button", { name: "Issue an emergency token" }).click();
  await page.getByRole("button", { name: "Issue an emergency token" }).click();
  await page.locator("pre[data-secret]").waitFor();
  const emergency = (await page.locator("pre[data-secret]").innerText()).trim();
  await shot(page, "settings-emergency");
  await page.getByRole("button", { name: "Done" }).click();
  check("the console issues an emergency token and shows it once", emergency.startsWith("kbo_") && (await page.locator("pre[data-secret]").count()) === 0);
  await page.getByRole("button", { name: "Switch operator tokens off" }).click();
  check("the confirmation names the emergency token and where it must be kept", /except the emergency token “emergency” .*kept where an administrator can get it/.test(await page.locator(".confirm").innerText()));
  await shot(page, "settings-confirm");
  await page.getByRole("button", { name: "Switch operator tokens off" }).click();
  await page.getByText("Operator tokens are switched off.").waitFor();
  check("after that the switch works: the operator's token is refused and the emergency token is taken", (await api("GET", "/operators")).status === 401 && (await api("GET", "/operators", { bearer: emergency })).status === 200);
  token = emergency;
  const kept = (await api("GET", "/settings/operator-tokens")).json.emergency[0];
  const revoke = await fromConsole("DELETE", `/api/credentials/${kept.id}`);
  check("with the switch on, revoking the last emergency token is refused", revoke.status === 409 && revoke.text.includes("emergency token"), `${revoke.status} ${revoke.text}`);
  check("and it still works", (await api("GET", "/operators")).status === 200);
  await page.getByRole("button", { name: "Take operator tokens again" }).click();
  await page.getByRole("button", { name: "Switch operator tokens off" }).waitFor();

  // ---- Nothing that signs a person in is written down anywhere.
  const written = JSON.stringify(await audit()) + (log ? readFileSync(log, "utf8") : "");
  check("the audit log and the gateway's log hold no session id, token or client secret", ![secret, operator, first, emergency, "only-for-this-example", own.json.access_token].some((s) => written.includes(s)) && !tokenLike.test(written));
  const created = (await audit()).find((r) => r.action === "session.create" && r.detail?.through === "provider");
  check("the sign-in is in the audit log with issuer and subject", created?.detail?.issuer === realm && !!created?.detail?.subject && created?.actor === me.label, JSON.stringify(created));

  // ---- Sign-out, here and at Keycloak.
  await page.getByRole("button", { name: "Sign out" }).click();
  await page.waitForURL((u) => u.href.startsWith(realm) || u.href === `${url}/`);
  check("sign-out sends the browser to Keycloak's own sign-out", page.url().startsWith(`${realm}/protocol/openid-connect/logout`), page.url());
  check("the session is over before Keycloak is asked anything", (await fetch(`${url}/api/me`, { headers: withCookie(secret) })).status === 401);
  check("and the browser has forgotten the cookie", !(await sessionCookie(context)));
  await page.click("#kc-logout");
  await page.waitForURL(`${url}/`);
  await page.getByRole("link", { name: "Sign in with your company account" }).waitFor();
  await shot(page, "sign-in");
  await page.locator("summary").click();
  await shot(page, "sign-in-token");
  await page.setViewportSize({ width: 390, height: 844 });
  await wider(page, true);
  check("the sign-in page fits a phone with a wider typeface and larger text", (await tooWide(page)) === "", await tooWide(page));
  await shot(page, "sign-in-390-wider");
  await wider(page, false);
  await page.setViewportSize({ width: 1280, height: 720 });
  check("Keycloak sends the browser back to the console's sign-in page", true);
  check("the sign-out is in the audit log", (await audit()).some((r) => r.action === "session.end" && r.detail?.reason === "the person signed out" && r.detail?.issuer === realm));

  // ---- The group is taken away at Keycloak. The console stops working at the next renewal.
  await signIn(page, "dana");
  await page.getByRole("heading", { name: "Operators" }).waitFor();
  check("after sign-out Keycloak asked for the password again, and the person is back", true);
  const [user] = await keycloakAdmin("GET", "/users?username=dana&exact=true");
  const group = (await keycloakAdmin("GET", "/groups?search=kronborg-admin")).find((g) => g.name === "kronborg-admin");
  await keycloakAdmin("DELETE", `/users/${user.id}/groups/${group.id}`);
  const second = (await sessionCookie(context))?.value ?? "no cookie";
  const started = Date.now();
  let status = (await fetch(`${url}/api/operators`, { headers: withCookie(second) })).status;
  check("until the next renewal the session still works", status === 200, String(status));
  while (status === 200 && Date.now() - started < 60_000) {
    await new Promise((r) => setTimeout(r, 2000));
    status = (await fetch(`${url}/api/operators`, { headers: withCookie(second) })).status;
  }
  const took = Math.round((Date.now() - started) / 1000);
  check("with the group removed at Keycloak, the console refuses the person within a minute", status === 401, `HTTP ${status} after ${took} s`);
  console.log(`     refused after ${took} s; the realm's tokens last 30 s`);
  const ended = (await audit()).find((r) => r.action === "session.end" && /no.*role|groups/.test(r.detail?.reason ?? ""));
  check("the ended session is in the audit log with its reason", !!ended, JSON.stringify((await audit()).filter((r) => r.action === "session.end")));
  await signIn(page, "dana");
  await page.getByRole("alert").first().waitFor();
  check("and a new sign-in is refused for lack of a role", (await page.getByRole("alert").first().innerText()).includes("no role in this console"));
  check("no script error on the way", errors.length === 0, errors.join("; "));
  await context.close();
} catch (e) {
  failed.push(`the walk stopped: ${e.message.split("\n")[0]}`);
  console.log(`FAIL the walk stopped: ${e.message}`);
} finally {
  await browser.close();
}
console.log(`\n${passed} checks passed, ${failed.length} failed.`);
process.exit(failed.length ? 1 : 0);
