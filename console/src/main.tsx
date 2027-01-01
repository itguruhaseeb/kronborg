import { StrictMode, useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { Audit, Operators } from "./access";
import { AgentPage } from "./agent";
import { Agents, AgentsPanel, StopBanner, StopButton, useFresh, useStop } from "./agents";
import { ApprovalPage, Approvals } from "./approvals";
import { Models } from "./models";
import { type Me, type Overview, api } from "./api";
import { CallsChart } from "./chart";
import { RevisionPage, Reviews } from "./review";
import { Runs } from "./runs";
import { ServerPage, Servers } from "./servers";
import { ServicePage, Services } from "./services";
import "./style.css";
import { Badge, Field, Page, Panel, Problem, num, useAction, useApi, useTableLabels, when } from "./ui";

function SignIn({ onDone }: { onDone: () => void }) {
  const [token, setToken] = useState("");
  const { busy, error, run } = useAction();
  return (
    <div className="signin">
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          if (await run(() => api("POST", "/session", { token }))) onDone();
        }}
      >
        <img src="/logo.svg" alt="" width="52" height="52" />
        <h1>Kronborg</h1>
        <p className="motto">Nothing passes undeclared.</p>
        <p className="note">Sign in with an operator token. The first one is printed in the gateway's log when it starts with an empty database.</p>
        <Field label="Operator token">
          <input type="password" autoComplete="current-password" value={token} onChange={(e) => setToken(e.target.value)} placeholder="kbo_…" required autoFocus />
        </Field>
        <Problem text={error} />
        <button type="submit" className="primary" disabled={busy}>
          Sign in
        </button>
      </form>
    </div>
  );
}

function Home({ me }: { me: Me }) {
  const { data: o, error, reload } = useApi<Overview>("/overview");
  useFresh(reload);
  if (!o) return <Page title="Overview"><Problem text={error} /></Page>;
  const calls = o.hours.reduce((a, h) => a + h.calls, 0);
  const max = Math.max(...o.top_tools.map((t) => t.calls), 1);
  const steps = [
    { done: o.services > 0, text: "Register a service", href: "#/services" },
    { done: o.live_services > 0, text: "Approve its tools", href: "#/reviews" },
    { done: o.servers > 0, text: "Publish an MCP server", href: "#/servers" },
    { done: o.agents > 0 || me.issuers.length > 0, text: "Give an agent a key", href: "#/agents" },
  ];
  return (
    <Page title="Overview" actions={<StopButton me={me} />}>
      {steps.some((s) => !s.done) && (
        <Panel title="Get an agent connected">
          <ol className="steps">
            {steps.map((s) => (
              <li key={s.text} className={s.done ? "done" : ""}>
                <a href={s.href}>{s.text}</a>
              </li>
            ))}
          </ol>
        </Panel>
      )}
      <div className="tiles">
        <div>
          <span>Services live</span>
          <b>{num(o.live_services)}</b>
          <small>of {num(o.services)} registered</small>
        </div>
        <div>
          <span>Tools published</span>
          <b>{num(o.tools)}</b>
          <small>
            on {num(o.servers)} MCP {o.servers === 1 ? "server" : "servers"}
          </small>
        </div>
        <div>
          <span>Agents</span>
          <b>{num(o.agents)}</b>
          <small>{o.stop ? "all stopped" : o.paused > 0 ? `${num(o.paused)} paused` : "with their own keys"}</small>
        </div>
        <div>
          <span>Calls, last 24 hours</span>
          <b>{num(calls)}</b>
          <small>{num(o.hours.filter((h) => h.outcome === "ok").reduce((a, h) => a + h.calls, 0))} completed</small>
        </div>
      </div>
      {o.pending.length > 0 && (
        <Panel title="Waiting for review">
          <table className="waiting">
            <tbody>
              {o.pending.map((p) => (
                <tr key={p.id}>
                  <td>
                    <a href={`#/revisions/${p.id}`}>
                      {p.service}, revision {p.number}
                    </a>
                  </td>
                  <td>
                    {p.origin === "drift" ? <Badge tone="warn">changed upstream</Badge> : `Submitted by ${p.created_by}`}
                  </td>
                  <td className="n">{when(p.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      )}
      <AgentsPanel me={me} />
      <Panel title="Tool calls per hour">
        <CallsChart hours={o.hours} />
      </Panel>
      {o.top_tools.length > 0 && (
        <Panel title="Busiest tools, last 24 hours">
          <table className="bars">
            <tbody>
              {o.top_tools.map((t) => (
                <tr key={t.tool}>
                  <td className="mono">{t.tool}</td>
                  <td>
                    <span className="bar">
                      <i style={{ width: `${(t.calls / max) * 100}%` }} />
                    </span>
                  </td>
                  <td className="n">{num(t.calls)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      )}
    </Page>
  );
}

const NAV: [string, string, string[]][] = [
  ["", "Overview", []],
  ["approvals", "Approvals", []],
  ["services", "Services", []],
  ["reviews", "Reviews", []],
  ["servers", "MCP servers", []],
  ["agents", "Agents", []],
  ["models", "Models", []],
  ["runs", "Runs", ["auditor", "approver"]],
  ["audit", "Audit log", ["auditor"]],
  ["operators", "Operators", ["none"]],
];

function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  const [path, setPath] = useState(location.hash.slice(2));
  const load = useCallback(() => {
    api<Me>("GET", "/me").then(setMe, () => setMe(null));
  }, []);
  useEffect(() => {
    load();
    const hash = () => {
      setPath(location.hash.slice(2));
      scrollTo(0, 0);
    };
    const out = () => setMe(null);
    addEventListener("hashchange", hash);
    addEventListener("signed-out", out);
    return () => {
      removeEventListener("hashchange", hash);
      removeEventListener("signed-out", out);
    };
  }, [load]);
  useTableLabels();
  const waiting = useStop()?.approvals_waiting ?? 0;
  if (me === undefined) return null;
  if (me === null) return <SignIn onDone={load} />;

  const [section = "", id] = path.split("/");
  const page = () => {
    if (section === "runs") return <Runs key={path} path={path} />;
    if (id && section === "services") return <ServicePage key={id} id={id} me={me} />;
    if (id && section === "revisions") return <RevisionPage key={id} id={id} me={me} />;
    if (id && section === "agents") return <AgentPage key={id} id={id} me={me} />;
    if (id && section === "servers") return <ServerPage key={id} slug={id} me={me} />;
    if (id && section === "approvals") return <ApprovalPage key={id} id={id} />;
    if (section === "approvals") return <Approvals />;
    if (section === "services") return <Services />;
    if (section === "reviews") return <Reviews />;
    if (section === "servers") return <Servers />;
    // The page was called Consumers at first, and old links still lead here.
    if (section === "agents" || section === "consumers") return <Agents me={me} />;
    if (section === "models") return <Models me={me} />;
    if (section === "operators") return <Operators />;
    // A link can carry the words to search for, as in #/audit/service.credential.
    if (section === "audit") return <Audit key={id ?? ""} search={decodeURIComponent(id ?? "")} />;
    return <Home me={me} />;
  };
  const current = section === "revisions" ? "reviews" : section === "consumers" ? "agents" : section;
  return (
    <div className="shell">
      <nav>
        <a className="brand" href="#/">
          <img src="/logo.svg" alt="" width="28" height="28" />
          Kronborg
        </a>
        <ul>
          {NAV.filter(([, , roles]) => !roles.length || me.roles.some((r) => r === "admin" || roles.includes(r))).map(([p, l]) => (
            <li key={p}>
              <a href={`#/${p}`} aria-current={current === p ? "page" : undefined}>
                {l}
                {p === "approvals" && waiting > 0 && (
                  <span className="count" aria-label={`${waiting} waiting`}>
                    {waiting}
                  </span>
                )}
              </a>
            </li>
          ))}
        </ul>
        <footer>
          <b>{me.label.replace(/^operator:/, "")}</b>
          <small>{me.roles.join(", ")}</small>
          <button
            type="button"
            className="quiet"
            onClick={async () => {
              await api("DELETE", "/session");
              setMe(null);
            }}
          >
            Sign out
          </button>
          <small>Version {me.version}</small>
        </footer>
      </nav>
      <div className="content">
        <StopBanner me={me} />
        {page()}
      </div>
    </div>
  );
}

const root = document.getElementById("root");
if (root)
  createRoot(root).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
