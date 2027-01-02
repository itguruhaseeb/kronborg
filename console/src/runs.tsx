import type { ReactNode } from "react";
import { Badge, Empty, Page, Panel, Problem, count, num, useApi, when, named, reviewer, labelled } from "./ui";

interface Totals {
  tools: number;
  models: number;
  not_completed: number;
  input_tokens: number;
  output_tokens: number;
  cost_micro: number;
  waiting_for_approval: number;
}

export interface RunRow {
  caller: string;
  by: "run" | "trace";
  id: string;
  first: string;
  last: string;
  totals: Totals;
}

interface Step {
  type: "tool" | "model" | "approval" | "stop";
  at: string;
  replica: string;
  outcome: string;
  ms?: number;
  tool?: string;
  server?: string;
  service?: string;
  risk?: string;
  effect?: string;
  /** The reviewer who declared the effect, where the tool is a vendor's and cannot say it. */
  effect_declared_by?: string;
  arguments?: string[] | null;
  confirmed?: boolean;
  preview?: boolean;
  stopped?: unknown;
  approval?: { id?: string; by?: string };
  /** The call's arguments were kept for an undo: where that stands, and whether this reader may run it. */
  undo?: { id: string; state?: string; until?: string; may?: boolean; last?: { by: string; at: string; outcome?: string } };
  model?: string;
  route?: string;
  provider?: string;
  input_tokens?: number;
  output_tokens?: number;
  estimated?: boolean;
  cost_micro?: number;
  decision?: "approved" | "refused" | "expired";
  by?: string;
  note?: string;
  action?: string;
  reason?: string;
}

interface Run extends RunRow {
  replicas: number;
  calls: number;
  truncated: boolean;
  uncounted: boolean;
  steps: Step[];
}

interface RunList {
  runs: RunRow[];
  outside: { caller: string; calls: number; last: string }[];
  from_calls: number;
  more_before: string | null;
}

const agent = (caller: string) => labelled(caller, caller.replace(/^(consumer|agent):/, ""));
// A run of a few hundred tokens costs less than any coin, and "$0.00" would read as free.
const money = (micro: number) =>
  micro > 0 && micro < 100 ? "under $0.0001" : (micro / 1e6).toLocaleString(undefined, { style: "currency", currency: "USD", maximumFractionDigits: micro < 1e6 ? 4 : 2 });
const link = (r: { caller: string; by: string; id: string }) => `#/runs/${encodeURIComponent(r.caller)}/${r.by}/${r.id}`;
const clock = (iso: string) => new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" });

/// How long something took, in the unit a person would say it in.
function lasted(ms: number) {
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  if (ms < 3_600_000) return `${Math.floor(ms / 60_000)} min ${Math.round((ms % 60_000) / 1000)} s`;
  return `${Math.floor(ms / 3_600_000)} h ${Math.round((ms % 3_600_000) / 60_000)} min`;
}

const span = (r: { first: string; last: string }) => lasted(new Date(r.last).getTime() - new Date(r.first).getTime());

const tone = (o: string) =>
  o === "ok" ? "good" : ["confirmation_requested", "approval_requested", "waiting_for_approval", "connection_needed"].includes(o) ? "plain" : ["denied", "unknown_tool", "paused", "service_stopped", "approval_refused", "approval_by_key_issuer", "key_revoked", "no_person", "identity_refused"].includes(o) ? "bad" : "warn";

function Numbers({ t }: { t: Totals }) {
  return (
    <>
      {t.not_completed > 0 && <Badge tone="warn">{num(t.not_completed)} not completed</Badge>}
      {t.not_completed > 0 && t.waiting_for_approval > 0 && " "}
      {t.waiting_for_approval > 0 && <Badge tone="warn">waiting for approval</Badge>}
    </>
  );
}

const HOW = (
  <>
    <p>
      A run is what one agent did in one piece of work. An agent starts one by sending the header <span className="mono">X-Kronborg-Run</span> with a name of its own, up to 64 letters, digits and dashes, on
      each request of that work. An agent that traces its work needs nothing more: requests that carry one <span className="mono">traceparent</span> are one run.
    </p>
    <p>Two agents that use the same name have two runs. Argument values, prompts and answers are never stored, so they are not here.</p>
  </>
);

/** Runs as rows: when each began, how long it took and what it used. */
export function RunTable({ runs, withAgent }: { runs: RunRow[]; withAgent?: boolean }) {
  return (
    <div className="scroll">
      <table className={withAgent ? "runs by-agent" : "runs"}>
        <thead>
          <tr>
            <th>Run</th>
            {withAgent && <th>Agent</th>}
            <th>Started</th>
            <th className="n">Lasted</th>
            <th className="n">Tool calls</th>
            <th className="n">Model calls</th>
            <th className="n">Tokens</th>
            <th className="n">Cost</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {runs.map((r) => (
            <tr key={`${r.caller} ${r.by} ${r.id}`}>
              <td>
                <a className="mono" href={link(r)}>
                  {r.by === "trace" ? `trace ${r.id.slice(0, 8)}…` : r.id}
                </a>
              </td>
              {withAgent && <td>{agent(r.caller)}</td>}
              <td className="date">{when(r.first)}</td>
              <td className="n nowrap">{span(r)}</td>
              <td className="n">{num(r.totals.tools)}</td>
              <td className="n">{num(r.totals.models)}</td>
              <td className="n">{r.totals.models ? num(r.totals.input_tokens + r.totals.output_tokens) : ""}</td>
              <td className="n nowrap">{r.totals.cost_micro ? money(r.totals.cost_micro) : ""}</td>
              <td className="wide">
                <Numbers t={r.totals} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function List() {
  const { data, error, reload } = useApi<RunList>("/runs");
  return (
    <Page
      title="Runs"
      note="What each agent did in one piece of work: its model calls, tool calls, approvals and refusals, in order."
      actions={
        <button type="button" className="quiet" onClick={reload}>
          Refresh
        </button>
      }
    >
      <Problem text={error} />
      {data && data.runs.length === 0 && (
        <Panel title="No runs yet">
          <div className="pad">{HOW}</div>
        </Panel>
      )}
      {data && data.runs.length > 0 && (
        <Panel note={data.more_before ? `From the newest ${num(data.from_calls)} calls. A run that began before them shows in full on its own page.` : undefined}>
          <RunTable runs={data.runs} withAgent />
        </Panel>
      )}
      {data && data.outside.length > 0 && (
        <Panel title="Calls outside any run" note="These calls named no run and came without a trace of the agent's own. They are listed by agent and time, and are not a run.">
          <table>
            <thead>
              <tr>
                <th>Agent</th>
                <th className="n">Calls</th>
                <th className="n">Latest</th>
              </tr>
            </thead>
            <tbody>
              {data.outside.map((o) => (
                <tr key={o.caller}>
                  <td>
                    <a href={`#/runs/${encodeURIComponent(o.caller)}`}>{agent(o.caller)}</a>
                  </td>
                  <td className="n">{num(o.calls)}</td>
                  <td className="n">{when(o.last)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      )}
    </Page>
  );
}

/// What a step was, in the words of the page and not of the record.
function what(s: Step): { kind: string; name: ReactNode; about: ReactNode } {
  if (s.type === "model")
    return {
      kind: "Model",
      name: <span className="mono">{s.model}</span>,
      about: (
        <>
          route {s.route}
          {s.provider ? `, provider ${s.provider}` : ""}
        </>
      ),
    };
  if (s.type === "approval")
    return {
      kind: "Approval",
      name: <span className="mono">{s.tool}</span>,
      about: (
        <>
          {s.decision === "expired" ? "Nobody decided in time" : `${s.decision === "approved" ? "Approved" : "Refused"} by ${named(s.by, (s.by ?? "").replace(/^operator:/, ""))}`}
          {s.note ? `: ${s.note}` : ""}
        </>
      ),
    };
  if (s.type === "stop") {
    const words: Record<string, string> = {
      "agent.pause": "Agent paused",
      "agent.resume": "Agent resumed",
      "user.pause": "Person paused",
      "user.resume": "Person resumed",
      "gateway.stop": "All agent traffic stopped",
      "gateway.resume": "All agent traffic resumed",
    };
    return {
      kind: "Operator",
      name: words[s.action ?? ""] ?? s.action,
      about: (
        <>
          by {named(s.by, (s.by ?? "").replace(/^operator:/, ""))}
          {s.reason ? `: ${s.reason}` : ""}
        </>
      ),
    };
  }
  // A call that was refused before its arguments were read has none on record.
  const args = !s.arguments ? "" : s.arguments.length ? `arguments ${s.arguments.join(", ")}` : "no arguments";
  return {
    kind: "Tool",
    name: <span className="mono">{s.tool}</span>,
    about: (
      <>
        {[s.server ? `server ${s.server}` : "", args].filter(Boolean).join(", ")}
        {s.approval?.by ? `, approved by ${named(s.approval.by, s.approval.by.replace(/^operator:/, ""))}` : s.confirmed ? ", confirmed by the person at the agent" : ""}
        {s.approval?.id && (s.outcome === "approval_requested" || s.outcome === "waiting_for_approval") && (
          <>
            , <a href={`#/approvals/${s.approval.id}`}>the request to an approver</a>
          </>
        )}
        {s.preview ? ", preview only" : ""}
        <Undo u={s.undo} />
      </>
    ),
  };
}

function Steps({ steps, start }: { steps: Step[]; start?: string }) {
  const zero = start ? new Date(start).getTime() : 0;
  return (
    <div className="scroll">
      <table className="stepped">
        <thead>
          <tr>
            <th>{start ? "After" : "Time"}</th>
            <th>Step</th>
            <th>What</th>
            <th>Risk and effect</th>
            <th>Result</th>
            <th className="n">Took</th>
            <th className="n">Tokens</th>
          </tr>
        </thead>
        <tbody>
          {steps.map((s, i) => {
            const w = what(s);
            return (
              // Steps have no id of their own, and the list is never reordered.
              <tr key={i}>
                <td className="nowrap">
                  {start ? `+${lasted(new Date(s.at).getTime() - zero)}` : clock(s.at)}
                  {start && <small>{new Date(s.at).toLocaleTimeString()}</small>}
                </td>
                <td className="step">
                  <small>{w.kind}</small> {w.name}
                </td>
                <td>{w.about}</td>
                <td className="stack">
                  {/* Two different things: the risk the gateway gives the tool, and the effect its definition declares and a reviewer accepted. */}
                  {s.risk && <Badge tone={s.risk === "read" ? "plain" : s.risk === "destructive" ? "bad" : "warn"}>{s.risk}</Badge>}
                  {s.type === "tool" && s.risk && <small>{s.effect ? `declared effect: ${s.effect}${s.effect_declared_by ? `, declared by the reviewer, not by the vendor: ${reviewer(s.effect_declared_by)}` : ""}` : "no accepted effect"}</small>}
                </td>
                <td className="wide">{(s.type === "tool" || s.type === "model") && <Badge tone={tone(s.outcome)}>{s.outcome.replaceAll("_", " ")}</Badge>}</td>
                <td className="n nowrap">{s.ms === undefined ? "" : lasted(s.ms)}</td>
                <td className="n nowrap">
                  {s.type === "model" && s.input_tokens !== undefined ? `${num(s.input_tokens)} in, ${num(s.output_tokens ?? 0)} out${s.estimated ? ", estimated" : ""}` : ""}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function One({ caller, by, id }: { caller: string; by: string; id: string }) {
  const { data: r, error } = useApi<Run>(`/runs/one?caller=${encodeURIComponent(caller)}&${by === "trace" ? "trace" : "run"}=${encodeURIComponent(id)}`);
  const title = by === "trace" ? `Trace ${id.slice(0, 8)}…` : id;
  if (!r)
    return (
      <Page title={title}>
        <Problem text={error} />
        {error && (
          <p>
            <a href="#/runs">All runs</a>
          </p>
        )}
      </Page>
    );
  const t = r.totals;
  return (
    <Page
      title={title}
      note={
        <>
          A run of <b>{agent(r.caller)}</b>, {by === "trace" ? <>trace <span className="mono">{id}</span></> : "named by the agent"}. <a href="#/runs">All runs</a>
        </>
      }
    >
      <div className="tiles">
        <div>
          <span>Started</span>
          <b className="small">{when(r.first)}</b>
          <small>lasted {span(r)}</small>
        </div>
        <div>
          <span>Tool calls</span>
          <b>{num(t.tools)}</b>
          <small>{t.waiting_for_approval > 0 ? `${num(t.waiting_for_approval)} waiting for approval` : t.not_completed > 0 ? `${count(t.not_completed, "call")} not completed` : "all completed"}</small>
        </div>
        <div>
          <span>Model calls</span>
          <b>{num(t.models)}</b>
          <small>
            {num(t.input_tokens)} tokens in, {num(t.output_tokens)} out
          </small>
        </div>
        <div>
          <span>Cost</span>
          <b>{t.cost_micro ? money(t.cost_micro) : "none"}</b>
          <small>{t.cost_micro ? "by the prices entered" : t.models ? "no price is entered for its models" : "no model was called"}</small>
        </div>
      </div>
      {r.truncated && (
        <p className="notice" role="status">
          This run has {r.uncounted ? "more than " : ""}
          {num(r.calls)} calls. The numbers above are of {r.uncounted ? "those" : "all of them"}, and the steps below are the first {num(2000)} calls with what happened between them.
        </p>
      )}
      <Panel title="In order" note={r.replicas > 1 ? `Recorded by ${r.replicas} replicas and put in order by the time each step ended.` : "By the time each step ended, counted from the first."}>
        <Steps steps={r.steps} start={r.first} />
      </Panel>
    </Page>
  );
}

function Outside({ caller }: { caller: string }) {
  const { data, error } = useApi<{ steps: Step[] }>(`/runs/outside?caller=${encodeURIComponent(caller)}`);
  return (
    <Page
      title={`Calls of ${agent(caller)} outside any run`}
      note={
        <>
          The newest calls that named no run and came without a trace of the agent's own, newest first. They are not a run. <a href="#/runs">All runs</a>
        </>
      }
    >
      <Problem text={error} />
      {data && (data.steps.length ? <Panel><Steps steps={data.steps} /></Panel> : <Empty>Every recent call of this agent belongs to a run.</Empty>)}
    </Page>
  );
}

/// `path` is what follows `#/`: `runs`, `runs/<caller>` or `runs/<caller>/<run|trace>/<id>`.
/** What became of the undo of a call whose arguments were kept, and the way to it for an approver. */
function Undo({ u }: { u: Step["undo"] }) {
  if (!u?.state) return null;
  const by = u.last ? named(u.last.by, u.last.by.replace(/^operator:/, "")) : "";
  if (u.state === "done") return <>, undone by {by}</>;
  if (u.state === "running") return <>, an undo by {by} is at the API</>;
  if (u.state === "open" || u.state === "unknown") {
    const said = u.state === "unknown" ? `an undo by ${by} was sent and its end is not known` : u.may ? "" : "an approver can undo it";
    return (
      <>
        {said && `, ${said}`}
        {u.may && (
          <>
            , <a href={`#/undo/${u.id}`}>{u.state === "unknown" ? "look at it" : "undo it"}</a>
          </>
        )}
      </>
    );
  }
  return null;
}

export function Runs({ path }: { path: string }) {
  const [, caller, by, id] = path.split("/");
  if (caller && by && id) return <One caller={decodeURIComponent(caller)} by={by} id={decodeURIComponent(id)} />;
  if (caller) return <Outside caller={decodeURIComponent(caller)} />;
  return <List />;
}
