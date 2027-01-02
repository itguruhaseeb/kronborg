import { type ReactNode, useEffect, useState } from "react";
import { AgentsPanel, StopButton, may, readStop, useFresh } from "./agents";
import type { Me, Overview } from "./api";
import { CallsChart } from "./chart";
import { Badge, Page, Panel, Problem, num, useApi, when, named, labelled } from "./ui";

/** Why the gateway stopped a call, in the words of the page. The gateway sends the reason as one word. */
const REASONS: Record<string, string> = {
  paused: "the agent was paused",
  service: "the service was stopped",
  rule: "not allowed by a rule",
  person: "a person said no",
  asked: "held for a person to decide",
  limit: "over a rate limit or a quota",
  budget: "over the budget of the day",
  check: "did not pass a check of the gateway",
  unavailable: "a limit could not be checked",
};

const plural = (n: number, one: string, many: string) => `${num(n)} ${n === 1 ? one : many}`;
const short = (n: number) => (n < 10_000 ? num(n) : n.toLocaleString(undefined, { notation: "compact", maximumFractionDigits: 1 }));
const dollars = (micro: number) => {
  const n = micro / 1_000_000;
  return n.toLocaleString(undefined, { style: "currency", currency: "USD", maximumFractionDigits: n > 0 && n < 1 ? 4 : 2 });
};

/** One of the four answers at the top: a question in a few words, a figure, and what is behind it. */
function Answer({ title, figure, unit, children }: { title: string; figure: ReactNode; unit?: string; children?: ReactNode }) {
  return (
    <section>
      <h2>{title}</h2>
      <p className="figure">
        <b>{figure}</b>
        {unit && <span>{unit}</span>}
      </p>
      {children}
    </section>
  );
}

function Waiting({ o, me }: { o: Overview; me: Me }) {
  const { approvals, reviews } = o.waiting;
  return (
    <Answer title="Waiting for a person" figure={num(approvals + reviews)}>
      <ul>
        {approvals > 0 && (
          <li>
            <a href="#/approvals">{plural(approvals, "call waits", "calls wait")}</a> for {may(me, "approver") ? "your approval" : "an approver"}
          </li>
        )}
        {reviews > 0 && (
          <li>
            <a href="#/reviews">{plural(reviews, "change of an API waits", "changes of APIs wait")}</a> for {may(me, "reviewer") ? "your review" : "a reviewer"}
          </li>
        )}
        {approvals + reviews === 0 && <li className="note">No call waits for approval and no change waits for review.</li>}
      </ul>
    </Answer>
  );
}

function Active({ o }: { o: Overview }) {
  const { agents, callers, busiest } = o.active;
  const people = callers - agents;
  return (
    <Answer title="Active agents" figure={o.agents ? `${num(agents)} of ${num(o.agents)}` : num(agents)} unit="called in the last 24 hours">
      <ul>
        {o.stop && (
          <li>
            <Badge tone="bad">stopped</Badge> All agent traffic is stopped.
          </li>
        )}
        {busiest.slice(0, 3).map((b) => (
          <li key={b.caller}>
            {b.agent ? <a href={`#/agents/${b.agent}`}>{b.name}</a> : <span className="mono">{labelled(b.caller)}</span>}, {plural(b.calls, "call", "calls")}
            {b.paused && (
              <>
                {" "}
                <Badge tone="bad">paused</Badge>
              </>
            )}
          </li>
        ))}
        {people > 0 && <li>{plural(people, "person who signs in", "people who sign in")} also called.</li>}
        {o.paused > 0 && !busiest.slice(0, 3).some((b) => b.paused) && (
          <li>
            <a href="#/agents">{num(o.paused)} paused</a>
          </li>
        )}
        {callers === 0 && (
          <li className="note">
            {o.agents ? "No agent has called a tool or a model in the last 24 hours." : <>No agent yet. <a href="#/agents">Add one</a> and give it a key.</>}
          </li>
        )}
      </ul>
    </Answer>
  );
}

function Stopped({ o, me }: { o: Overview; me: Me }) {
  const total = o.stopped.reduce((a, s) => a + s.calls, 0);
  return (
    <Answer title="Stopped by the gateway" figure={num(total)} unit="in the last 24 hours">
      <ul>
        {o.services_stopped > 0 && (
          <li>
            <Badge tone="bad">stopped</Badge>{" "}
            <a href="#/services">{o.services_stopped === 1 ? "1 service is stopped" : `${num(o.services_stopped)} services are stopped`}</a>: nothing goes to{" "}
            {o.services_stopped === 1 ? "its API" : "their APIs"}.
          </li>
        )}
        {o.stopped.slice(0, 4).map((s) => {
          const words = REASONS[s.reason] ?? s.reason;
          return (
            <li key={s.reason}>
              <b>{num(s.calls)}</b> {may(me, "auditor") ? <a href={`#/audit/outcome:${[...new Set(s.outcomes.map((x) => x.outcome))].join(",")}`}>{words}</a> : words}
            </li>
          );
        })}
        {total === 0 && <li className="note">No call and no model request was refused or held.</li>}
      </ul>
    </Answer>
  );
}

function Cost({ o }: { o: Overview }) {
  const t = o.today;
  const hours = Math.max(1, Math.round(t.resets_in_seconds / 3600));
  return (
    <Answer title="Cost today" figure={t.cost_micro > 0 ? dollars(t.cost_micro) : short(t.tokens)} unit={t.cost_micro > 0 ? undefined : "tokens"}>
      <ul>
        {t.requests > 0 ? (
          <>
            <li>
              {t.cost_micro > 0 && `${short(t.tokens)} tokens in `}
              <a href="#/models/routes">{plural(t.requests, "model request", "model requests")}</a>
            </li>
            {t.cost_micro === 0 && <li className="note">No model used today has a price, so there is no sum in money.</li>}
            <li className="note">The day is counted in UTC and starts again in {hours}&nbsp;h.</li>
          </>
        ) : (
          <li className="note">
            {o.model_routes ? (
              "No agent has called a model today."
            ) : (
              <>
                No model route yet. <a href="#/models/routes">Send the requests of agents to models</a> through the gateway to count and limit them.
              </>
            )}
          </li>
        )}
      </ul>
    </Answer>
  );
}

const LATER = "kronborg.models-later";

/** What is left to set up, for tools and for models. Each list goes away when it is done. */
function Setup({ o, me }: { o: Overview; me: Me }) {
  const [later, setLater] = useState(() => localStorage.getItem(LATER) === "yes");
  const tools = [
    { done: o.services > 0, text: "Register a service", href: "#/services" },
    { done: o.live_services > 0, text: "Approve its tools", href: "#/reviews" },
    { done: o.servers > 0, text: "Publish an MCP server", href: "#/servers" },
    { done: o.agents > 0 || me.issuers.length > 0, text: "Give an agent a key", href: "#/agents" },
  ];
  const models = [
    { done: o.model_providers > 0, text: "Add a model provider", href: "#/models/providers" },
    { done: o.model_routes > 0, text: "Add a route that names your agents", href: "#/models/routes" },
  ];
  const open = (steps: typeof tools) => steps.some((s) => !s.done);
  const list = (steps: typeof tools) => (
    <ol className="steps">
      {steps.map((s) => (
        <li key={s.text} className={s.done ? "done" : ""}>
          <a href={s.href}>{s.text}</a>
        </li>
      ))}
    </ol>
  );
  return (
    <>
      {open(tools) && <Panel title="Give an agent its tools">{list(tools)}</Panel>}
      {open(models) && !later && (
        <Panel
          title="Send its model requests through the gateway"
          actions={
            <button
              type="button"
              className="quiet"
              onClick={() => {
                localStorage.setItem(LATER, "yes");
                setLater(true);
              }}
            >
              Not now
            </button>
          }
        >
          {list(models)}
        </Panel>
      )}
    </>
  );
}

export function Home({ me }: { me: Me }) {
  const { data: o, error, reload } = useApi<Overview>("/overview");
  // What waits and what was stopped change without anybody touching this page.
  useFresh(reload, 30_000);
  // The menu counts the waiting approvals too, and reads them on a clock of its own. Two numbers for
  // one thing on one screen must agree, so each answer here has the menu read again.
  const waits = o?.waiting.approvals;
  useEffect(() => {
    if (waits !== undefined) void readStop();
  }, [waits]);
  if (!o)
    return (
      <Page title="Overview">
        <Problem text={error} />
      </Page>
    );
  const calls = o.hours.reduce((a, h) => a + h.calls, 0);
  const completed = o.hours.filter((h) => h.outcome === "ok").reduce((a, h) => a + h.calls, 0);
  const max = Math.max(...o.top_tools.map((t) => t.calls), 1);
  return (
    <Page title="Overview" actions={<StopButton me={me} />}>
      <Setup o={o} me={me} />
      <div className="answers">
        <Waiting o={o} me={me} />
        <Active o={o} />
        <Stopped o={o} me={me} />
        <Cost o={o} />
      </div>
      <p className="note inventory">
        In service: {num(o.live_services)} of {plural(o.services, "service", "services")} live, {plural(o.tools, "tool", "tools")} on{" "}
        {plural(o.servers, "MCP server", "MCP servers")}, {plural(o.model_routes, "model route", "model routes")}. {plural(calls, "tool call", "tool calls")} in the last 24
        hours, {num(completed)} completed.
      </p>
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
                  <td>{p.origin === "drift" ? <Badge tone="warn">changed upstream</Badge> : `Submitted by ${named(p.created_by)}`}</td>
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
