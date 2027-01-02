import { useState } from "react";
import { PauseButton, StatusOf, may, useFresh } from "./agents";
import { type Agent, type Inbox, type Me, api } from "./api";
import { AgentConnections } from "./connections";
import { RunTable, type RunRow } from "./runs";
import { Badge, Confirm, Field, Modal, Page, Panel, Problem, RiskBadge, Secret, count, num, useAction, useApi, when, named, reviewer, whose } from "./ui";

/** Who says yes before a call that needs a person, by the server's setting. */
const ASKS = {
  client: "The person at the client confirms",
  inbox: "An approver decides",
  client_or_inbox: "The person at the client confirms, or an approver decides",
};

interface Uses {
  caller: string;
  servers: {
    slug: string;
    name: string;
    enabled: boolean;
    of: number;
    through: string[];
    asks: keyof typeof ASKS;
    tools: { name: string; title: string; risk: "read" | "write" | "destructive"; effect: string | null; effect_declared_by?: string | null; service: string; asks_first: boolean }[];
  }[];
  routes: { slug: string; name: string; enabled: boolean; models: { model: string; provider: string; format: string; priced: boolean; usable: boolean }[] }[];
  turned_off: { kind: "server" | "route"; slug: string; name: string }[];
  runs: { runs: RunRow[]; more: number; outside: number; last_call: string | null } | null;
}

interface BudgetOf {
  budget: { daily_tokens: number; daily_cost: number | null };
  used: { tokens: number; input_tokens: number; output_tokens: number; cost: number; requests: number; estimated_requests: number; reserved_tokens: number };
  resets_in_seconds: number;
}

const who = (label: string) => named(label, label.replace(/^operator:/, ""));
// A few hundred tokens cost less than any coin, and "$0.00" would read as free.
const money = (n: number) => (n > 0 && n < 0.0001 ? "under $0.0001" : n.toLocaleString(undefined, { style: "currency", currency: "USD", maximumFractionDigits: n > 0 && n < 1 ? 4 : 2 }));

/** How an access rule lets the agent in, in words. */
const through = (t: string[]) =>
  t.includes("by name") ? "A rule names this agent." : t.includes("authenticated") ? "Open to every agent with a key." : t.includes("public") ? "Open to anyone, without a key." : "";

/** A share of a limit as a bar, with the numbers beside it so that the bar is never the only way to read it. */
function Share({ used, of, unit }: { used: number; of: number; unit: (n: number) => string }) {
  const part = of > 0 ? Math.min(1, used / of) : 0;
  return (
    <div className="share">
      <b>{unit(used)}</b> {of > 0 ? `of ${unit(of)}` : "with no limit"}
      {of > 0 && (
        <span className={`bar ${used > of ? "over" : ""}`} role="img" aria-label={`${Math.round((used / of) * 100)} percent used`}>
          <i style={{ width: `${part * 100}%` }} />
        </span>
      )}
    </div>
  );
}

function NewKey({ agent, onClose, onDone }: { agent: Agent; onClose: () => void; onDone: (token: string) => void }) {
  const [label, setLabel] = useState("");
  const [days, setDays] = useState("90");
  const act = useAction();
  return (
    <Modal title={`New key for ${agent.name}`} onClose={onClose}>
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          await act.run(async () => {
            const r = await api<{ token: string }>("POST", `/agents/${agent.id}/keys`, { name: label, expires_days: days ? Number(days) : null });
            onDone(r.token);
          });
        }}
      >
        <Field label="Label">
          <input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="production" required autoFocus />
        </Field>
        <Field label="Expires">
          <select value={days} onChange={(e) => setDays(e.target.value)}>
            <option value="30">In 30 days</option>
            <option value="90">In 90 days</option>
            <option value="365">In a year</option>
            <option value="">Never</option>
          </select>
        </Field>
        <Problem text={act.error} />
        <footer>
          <button type="submit" className="primary" disabled={act.busy}>
            Create key
          </button>
        </footer>
      </form>
    </Modal>
  );
}

export function AgentPage({ id, me, query = "" }: { id: string; me: Me; query?: string }) {
  const agent = useApi<Agent>(`/agents/${id}`);
  const uses = useApi<Uses>(`/agents/${id}/uses`);
  const budget = useApi<BudgetOf>(`/agents/${id}/budget`);
  const inbox = useApi<Inbox>("/approvals");
  const [adding, setAdding] = useState(false);
  const [token, setToken] = useState("");
  useFresh(() => {
    agent.reload();
    uses.reload();
    inbox.reload();
  });
  const a = agent.data;
  if (!a)
    return (
      <Page title="Agent">
        <Problem text={agent.error} />
        {agent.error && (
          <p>
            <a href="#/agents">All agents</a>
          </p>
        )}
      </Page>
    );
  const admin = may(me, "admin");
  const u = uses.data;
  const b = budget.data;
  const active = a.keys.filter((k) => k.active).length;
  const reach = u ? u.servers.length + u.routes.length : 0;
  const audit = `#/audit/${encodeURIComponent(u?.caller ?? `consumer:${a.slug}`)}`;
  const waits = inbox.data?.waiting.filter((r) => r.agent?.id === a.id) ?? [];
  return (
    <Page
      title={
        <>
          {a.name} <StatusOf agent={a} />
        </>
      }
      note={
        <>
          {a.purpose || "No purpose is written down for this agent."} <a href="#/agents">All agents</a>
        </>
      }
      actions={<PauseButton agent={a} me={me} />}
    >
      <Problem text={uses.error || budget.error} />
      {a.status === "paused" && (
        <p className="notice bad" role="status">
          Paused by {who(a.paused_by ?? "")} on {when(a.paused_at)}: {a.pause_reason}
        </p>
      )}
      {waits.length > 0 && (
        <Panel title="Waiting for approval" note="Calls of this agent that run only when an approver says yes.">
          <table>
            <thead>
              <tr>
                <th>Call</th>
                <th>On</th>
                <th>Can it be undone?</th>
                <th>Asked</th>
              </tr>
            </thead>
            <tbody>
              {waits.slice(0, 5).map((r) => (
                <tr key={r.id}>
                  <td className="named">
                    <a href={`#/approvals/${r.id}`}>{r.title || r.tool}</a>
                    <small className="mono">{r.tool}</small>
                  </td>
                  <td>{r.server.name}</td>
                  <td>{whose(r.effect.text, r.effect.declared_by)}</td>
                  <td className="nowrap">{when(r.requested_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {waits.length > 5 && (
            <p className="note pad">
              The five that have waited longest, of {num(waits.length)}. <a href="#/approvals">All that wait</a>
            </p>
          )}
        </Panel>
      )}
      <div className="tiles">
        <div>
          <span>Owner</span>
          <b className="small">{a.owner || "Not named"}</b>
          <small>known as {a.slug}</small>
        </div>
        <div>
          <span>Last call</span>
          <b className="small">{a.last_seen ? when(a.last_seen) : "None yet"}</b>
          <small>{a.daily_quota ? `may make ${num(a.daily_quota)} tool calls a day` : "no daily limit on tool calls"}</small>
        </div>
        <div>
          <span>Keys</span>
          <b>{num(active)}</b>
          <small>{active === a.keys.length ? "in use" : `in use, ${num(a.keys.length - active)} revoked or expired`}</small>
        </div>
        <div>
          <span>Tokens today</span>
          <b>{b ? num(b.used.tokens) : "…"}</b>
          <small>{b?.used.cost ? `${money(b.used.cost)} by the prices entered` : b?.used.requests ? `in ${count(b.used.requests, "request")} to models` : "no request to a model today"}</small>
        </div>
      </div>

      <Panel
        title="Keys"
        note="A key is shown once, when it is made. Revoking one stops it at once and leaves the others."
        actions={
          admin && (
            <button type="button" onClick={() => setAdding(true)}>
              Create a key
            </button>
          )
        }
      >
        {a.keys.length === 0 ? (
          <div className="pad">
            <p className="note">This agent has no key, so it cannot connect. {admin ? "Create one and give it to the agent." : "An administrator creates one."}</p>
          </div>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Key</th>
                <th>State</th>
                <th>Created</th>
                <th>Expires</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {a.keys.map((k) => (
                <tr key={k.id} className={k.active ? "" : "off"}>
                  <td>
                    {k.name}
                    <small className="mono">{k.hint}</small>
                  </td>
                  <td>{k.active ? <Badge tone="good">active</Badge> : <Badge>{k.revoked_at ? "revoked" : "expired"}</Badge>}</td>
                  <td>{when(k.created_at)}</td>
                  <td>{when(k.expires_at)}</td>
                  <td className="n">
                    {k.active && admin && (
                      <Confirm
                        label="Revoke"
                        sure="Stops working at once."
                        onYes={async () => {
                          await api("DELETE", `/credentials/${k.id}`);
                          await agent.reload();
                        }}
                      />
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>

      {u && u.turned_off.length > 0 && (
        <Panel title="Turned off" note="A rule lets this agent in, and nothing is served while these are off.">
          <div className="pad">
            {u.turned_off.map((o) => (
              <p key={`${o.kind} ${o.slug}`}>
                {o.kind === "server" ? "MCP server" : "Model route"}{" "}
                <a href={o.kind === "server" ? `#/servers/${o.slug}` : "#/models/routes"}>{o.name}</a> <Badge>turned off</Badge>
              </p>
            ))}
          </div>
        </Panel>
      )}
      <AgentConnections agent={a.id} slug={a.slug} connections={a.connections ?? []} me={me} query={query} reload={agent.reload} />
      {u && reach === 0 && u.turned_off.length === 0 && (
        <Panel title="What it may use">
          <div className="pad">
            <p className="note">
              Nothing yet. No MCP server and no model route has a rule that lets this agent in. Add a rule for it on an <a href="#/servers">MCP server</a> or a{" "}
              <a href="#/models/routes">model route</a>.
            </p>
          </div>
        </Panel>
      )}
      {u?.servers.map((s) => (
        <Panel
          key={s.slug}
          title={
            <>
              Tools on <a href={`#/servers/${s.slug}`}>{s.name}</a> {!s.enabled && <Badge>server is off</Badge>}
            </>
          }
          note={`${num(s.tools.length)} of the server's ${num(s.of)} tools. ${through(s.through)}`}
        >
          {s.tools.length === 0 ? (
            <div className="pad">
              <p className="note">A rule lets this agent in, and no tool on the server fits the rule.</p>
            </div>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Tool</th>
                  <th>Risk</th>
                  <th>Effect</th>
                  <th>Before it runs</th>
                </tr>
              </thead>
              <tbody>
                {s.tools.map((t) => (
                  <tr key={t.name}>
                    <td>
                      <span className="mono">{t.name}</span>
                      <small>{t.title}</small>
                    </td>
                    <td>
                      <RiskBadge risk={t.risk} />
                    </td>
                    <td>{t.effect && t.effect !== "read" ? <Badge tone={t.effect === "irreversible" ? "bad" : "warn"}>{t.effect}</Badge> : (t.effect ?? "not declared")}{t.effect_declared_by && <small> by the reviewer, not by the vendor: {reviewer(t.effect_declared_by)}</small>}</td>
                    <td>{t.asks_first ? ASKS[s.asks] : "Nothing"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>
      ))}
      {u?.routes.map((r) => (
        <Panel
          key={r.slug}
          title={
            <>
              Models on <a href="#/models/routes">{r.name}</a> {!r.enabled && <Badge>route is off</Badge>}
            </>
          }
        >
          {r.models.length === 0 ? (
            <div className="pad">
              <p className="note">A rule lets this agent in, and it names no model that a provider of this route has.</p>
            </div>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Model</th>
                  <th>Provider</th>
                  <th>Price</th>
                </tr>
              </thead>
              <tbody>
                {r.models.map((m) => (
                  <tr key={`${m.format} ${m.model}`}>
                    <td className="mono">{m.model}</td>
                    <td>
                      {m.provider}, {m.format === "anthropic" ? "Anthropic" : "OpenAI"} format {!m.usable && <Badge tone="warn">no usable credential</Badge>}
                    </td>
                    <td>{m.priced ? "entered" : "none entered, so it counts tokens only"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>
      ))}

      {b && (
        <Panel title="Budget for models, today" note={`For the day in UTC, over all routes. The day ends in ${Math.max(1, Math.round(b.resets_in_seconds / 3600))}\u00a0h. Budgets are set on the Models page.`}>
          <div className="pad shares">
            <Share used={b.used.tokens} of={b.budget.daily_tokens} unit={(n) => `${num(n)} tokens`} />
            <Share used={b.used.cost} of={b.budget.daily_cost ?? 0} unit={money} />
            {b.used.reserved_tokens > 0 && <p className="note">{num(b.used.reserved_tokens)} tokens are held for requests that are running now.</p>}
          </div>
        </Panel>
      )}

      {u?.runs && (
        <Panel
          title="Recent runs"
          note={
            <>
              {u.runs.more > 0 && `${num(u.runs.more)} more among its newest calls. `}
              {u.runs.outside > 0 && (
                <>
                  <a href={`#/runs/${encodeURIComponent(u.caller)}`}>{count(u.runs.outside, "call")} outside any run</a>.{" "}
                </>
              )}
              <a href="#/runs">All runs</a>
              {may(me, "auditor") && (
                <>
                  {" "}
                  and <a href={audit}>its records in the audit log</a>
                </>
              )}
              .
            </>
          }
        >
          {u.runs.runs.length > 0 ? (
            <RunTable runs={u.runs.runs} />
          ) : (
            <div className="pad">
              <p className="note">
                {u.runs.last_call
                  ? "Its calls name no run. An agent names one with the header X-Kronborg-Run on each request of one piece of work."
                  : "This agent has not called yet. Its first calls show here."}
              </p>
            </div>
          )}
        </Panel>
      )}
      {u && !u.runs && may(me, "auditor") === false && <p className="note">What this agent did is shown to auditors and approvers.</p>}
      {adding && (
        <NewKey
          agent={a}
          onClose={() => setAdding(false)}
          onDone={async (t) => {
            setAdding(false);
            setToken(t);
            await agent.reload();
          }}
        />
      )}
      {token && <Secret token={token} what="Your new key" onClose={() => setToken("")} />}
    </Page>
  );
}
