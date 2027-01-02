import { useEffect, useState } from "react";
import { readStop, useFresh } from "./agents";
import { type ApprovalRequest, type ArgumentLine, type Inbox, api } from "./api";
import { Badge, Empty, Page, Panel, Problem, RiskBadge, useAction, useApi, when, named, whose } from "./ui";

const who = (label: string) => named(label, label.replace(/^(operator|consumer):/, ""));

/** How long ago something was, in as few words as a phone has room for. */
function ago(iso: string) {
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return when(iso);
}

const OUTCOME: Record<ApprovalRequest["status"], [string, "good" | "warn" | "bad" | "plain"]> = {
  waiting: ["waiting", "warn"],
  approved: ["approved, not run yet", "good"],
  used: ["approved and run", "good"],
  refused: ["refused", "bad"],
  expired: ["expired", "plain"],
};
const Outcome = ({ r }: { r: ApprovalRequest }) => <Badge tone={OUTCOME[r.status][1]}>{OUTCOME[r.status][0]}</Badge>;

/** Who made the call: the agent by its name and owner, or the person who signed in. */
function Caller({ r }: { r: ApprovalRequest }) {
  if (!r.agent) return <>{who(r.caller)}</>;
  return (
    <>
      <a href="#/agents">{r.agent.name}</a>
      {r.agent.owner && <small> owned by {r.agent.owner}</small>}
    </>
  );
}

/** Which covered values the approver has opened, and how to open or cover one. */
interface Opened {
  has: (name: string) => boolean;
  set: (name: string, open: boolean) => void;
}

/** One value. What the server masks stays covered until the approver asks for it. */
function Shown({ line, opened }: { line: ArgumentLine; opened: Opened }) {
  if (line.sensitive && !opened.has(line.name))
    return (
      <>
        <span className="covered">Covered: the server masks this kind of data.</span>{" "}
        <button type="button" className="quiet" onClick={() => opened.set(line.name, true)}>
          Show
        </button>
      </>
    );
  return (
    <>
      <span className="mono">{line.value}</span>
      {line.sensitive && (
        <>
          {" "}
          <button type="button" className="quiet" onClick={() => opened.set(line.name, false)}>
            Cover
          </button>
        </>
      )}
    </>
  );
}

/** The call's arguments: every value for an approver, and the names for everybody else. */
function Call({ r, whole, opened }: { r: ApprovalRequest; whole: boolean; opened: Opened }) {
  const a = r.arguments;
  if (!a) {
    const names = r.argument_names.length ? r.argument_names.join(", ") : "none";
    return (
      <p className="note">
        Arguments: <span className="mono">{names}</span>.{" "}
        {r.status === "waiting" || r.status === "approved"
          ? "Their values are shown to approvers."
          : "Their values were erased when the request ended."}
      </p>
    );
  }
  if (a.unreadable) return <p className="notice">The arguments of this call cannot be read any more, so it cannot be approved. It can be refused.</p>;
  if (a.values === 0) return <p className="note">The call has no arguments.</p>;
  const partial = !whole && (a.shortened > 0 || a.left_out > 0);
  return (
    <>
      <dl className="args">
        {a.lines.map((l) => (
          <div key={l.name}>
            <dt className="mono">{l.name}</dt>
            <dd>
              <Shown line={l} opened={opened} />
            </dd>
          </div>
        ))}
      </dl>
      {partial && (
        <p className="note" data-partial>
          {a.shortened > 0 && `${a.shortened === 1 ? "One long value is" : `${a.shortened} long values are`} shortened here. `}
          {a.left_out > 0 && `${a.not_shown} `}
          <a href={`#/approvals/${r.id}`}>Read the whole call</a> to approve it.
        </p>
      )}
    </>
  );
}

/** A request with everything an approver decides on, and the two buttons. */
function Request({ r, whole, onDone }: { r: ApprovalRequest; whole: boolean; onDone: (told?: string) => unknown }) {
  const act = useAction();
  const [asking, setAsking] = useState<"" | "approve" | "refuse">("");
  const [note, setNote] = useState("");
  const [seen, setSeen] = useState<string[]>([]);
  const opened: Opened = {
    has: (name) => seen.includes(name),
    set: (name, open) => setSeen((s) => (open ? [...s, name] : s.filter((n) => n !== name))),
  };
  const a = r.arguments;
  const partial = !whole && !!a && (a.shortened > 0 || a.left_out > 0);
  const covered = a?.lines.filter((l) => l.sensitive && !seen.includes(l.name)) ?? [];
  const decide = async (what: "approve" | "refuse") => {
    let told = "";
    const ok = await act.run(async () => {
      try {
        await api("POST", `/approvals/${r.id}/${what}`, { note: what === "refuse" ? note : "" });
      } catch (e) {
        // Somebody else may have decided first. The page says so after the request has left the list.
        told = (e as Error).message.replace(/\boperator:/g, "");
        throw e;
      }
    });
    setAsking("");
    // The count in the menu goes by the same answer as this page.
    void readStop();
    await onDone(ok ? "" : told);
  };
  return (
    <article className="panel request" data-request={r.id}>
      <header>
        <div>
          <h2>{whole ? "The call" : <a href={`#/approvals/${r.id}`}>{r.title || r.tool}</a>}</h2>
          <p className="mono">{r.tool}</p>
        </div>
        <div className="actions">
          {r.status !== "waiting" && <Outcome r={r} />}
          <RiskBadge risk={r.risk} />
        </div>
      </header>
      <div className="pad">
        <p className="does">{whose(r.effect.text, r.effect.declared_by)}</p>
        {r.held_because?.map((b) => (
          <p key={b} className="does" data-held-because>
            <b>Held because:</b> {b}
          </p>
        ))}
        <dl>
          <dt>Asked by</dt>
          <dd>
            <Caller r={r} />
            {r.client && <small> through {r.client}</small>}
          </dd>
          <dt>On</dt>
          <dd>
            <a href={`#/servers/${r.server.slug}`}>{r.server.name}</a>, service {r.service}
          </dd>
          <dt>Asked</dt>
          <dd>
            {ago(r.requested_at)}
            {r.status === "waiting" && <small> and waits until {when(r.expires_at)}</small>}
          </dd>
          {r.decided_by && (
            <>
              <dt>{r.status === "refused" ? "Refused by" : "Approved by"}</dt>
              <dd>
                {who(r.decided_by)} on {when(r.decided_at)}
                {r.by_key_issuer && <small> who had issued a key of this agent</small>}
                {r.note && <span className="said"> “{r.note}”</span>}
              </dd>
            </>
          )}
        </dl>
        <Call r={r} whole={whole} opened={opened} />
        {r.status === "approved" && <p className="note">The agent's next call with these arguments runs. If none comes by {when(r.expires_at)}, the approval expires.</p>}
        {r.status === "waiting" && r.tool_changed && (
          <p className="notice">The tool or the server changed after this call was made, so an approval could not run it. Refuse it, or let it expire: the agent's next call asks again.</p>
        )}
        {r.status === "waiting" && r.stopped && (
          <p className="notice">
            {r.stopped === "everything" ? "All agent traffic is stopped." : "This caller is paused."} An approval runs nothing while the stop holds.
          </p>
        )}
        {r.status === "waiting" && r.may_refuse && r.why_not && <p className="notice">{r.why_not}</p>}
        {r.status === "waiting" && r.may_approve && r.issued_key && (
          <p className="note">You issued a key of this agent. Your approval will be marked as given by the person who issued the key.</p>
        )}
        <Problem text={act.error} />
        {r.status === "waiting" && r.may_refuse && asking === "" && (
          <div className="actions">
            {r.may_approve && !r.tool_changed && !a?.unreadable && !partial && (
              <button type="button" className="primary" onClick={() => setAsking("approve")}>
                Approve…
              </button>
            )}
            <button type="button" className="danger" onClick={() => setAsking("refuse")}>
              Refuse…
            </button>
          </div>
        )}
        {asking === "approve" && (
          <div className="ask">
            <p>
              <b>Approve this one call?</b> {whose(r.effect.text, r.effect.declared_by)} The approval is for exactly these arguments.
            </p>
            {covered.length > 0 && (
              <p data-covered>
                {covered.length === 1 ? "One value is still covered." : `${covered.length} values are still covered.`} You would approve it without having read it.{" "}
                <button type="button" className="quiet" onClick={() => setSeen(a?.lines.map((l) => l.name) ?? [])}>
                  Show
                </button>
              </p>
            )}
            <div className="actions">
              <button type="button" className="primary" disabled={act.busy} onClick={() => decide("approve")}>
                Approve
              </button>
              <button type="button" className="quiet" onClick={() => setAsking("")}>
                Cancel
              </button>
            </div>
          </div>
        )}
        {asking === "refuse" && (
          <form
            className="ask"
            onSubmit={(e) => {
              e.preventDefault();
              void decide("refuse");
            }}
          >
            <label className="field">
              <span>Note for the agent, if you like</span>
              <input value={note} onChange={(e) => setNote(e.target.value)} maxLength={500} autoFocus />
              <small>The agent is told that an approver refused, and this note. It is not told who.</small>
            </label>
            <div className="actions">
              <button type="submit" className="danger solid" disabled={act.busy}>
                Refuse
              </button>
              <button type="button" className="quiet" onClick={() => setAsking("")}>
                Cancel
              </button>
            </div>
          </form>
        )}
      </div>
    </article>
  );
}

/** What waits for an approver, oldest first, and what was decided lately. It reads again by itself. */
export function Approvals() {
  const { data, error, reload } = useApi<Inbox>("/approvals");
  useFresh(reload, 3000);
  const [told, setTold] = useState("");
  // When a request comes or goes, the count in the menu is read again, so that the two never disagree for long.
  const waiting = data?.waiting.length;
  useEffect(() => {
    if (waiting !== undefined) void readStop();
  }, [waiting]);
  const note = data
    ? `Calls that wait for a person's yes. An approval is for exactly the call shown and is good for ${data.decision_minutes} minutes.`
    : "Calls that wait for a person's yes.";
  return (
    <Page title="Approvals" note={note}>
      <Problem text={error} />
      {told && (
        <p className="notice" role="status">
          {told}{" "}
          <button type="button" className="quiet" onClick={() => setTold("")}>
            OK
          </button>
        </p>
      )}
      {data && !data.approver && <p className="notice">You can see what waits. Deciding, and seeing the values of a call, needs the approver role.</p>}
      {data?.waiting.length === 0 && (
        <Empty>
          <p>Nothing waits for approval.</p>
          <p>
            A call comes here when its MCP server asks an approver before calls of its kind. Choose that under “Who is asked” on{" "}
            <a href="#/servers">a server's page</a>.
          </p>
        </Empty>
      )}
      {data?.waiting.map((r) => (
        <Request
          key={r.id}
          r={r}
          whole={false}
          onDone={async (t) => {
            setTold(t ?? "");
            await reload();
          }}
        />
      ))}
      {!!data?.closed.length && (
        <Panel title="Decided lately" note="The last thirty. The values of a call are erased when it has run, was refused or expired.">
          <table>
            <thead>
              <tr>
                <th>Call</th>
                <th>Asked by</th>
                <th>Outcome</th>
                <th>Decided by</th>
                <th>Asked</th>
              </tr>
            </thead>
            <tbody>
              {data.closed.map((r) => (
                <tr key={r.id}>
                  <td>
                    <a href={`#/approvals/${r.id}`}>{r.title || r.tool}</a>
                    <small className="mono">{r.tool}</small>
                  </td>
                  <td>
                    <Caller r={r} />
                  </td>
                  <td>
                    <Outcome r={r} />
                  </td>
                  <td>
                    {r.decided_by ? who(r.decided_by) : "nobody"}
                    {r.note && <small>“{r.note}”</small>}
                  </td>
                  <td>{ago(r.requested_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      )}
    </Page>
  );
}

/** One request with the whole call: every value, however long. */
export function ApprovalPage({ id }: { id: string }) {
  const { data, error, reload } = useApi<ApprovalRequest>(`/approvals/${id}`);
  useFresh(reload, 3000);
  return (
    <Page title={data ? data.title || data.tool : "Approval"} note={data?.status === "waiting" ? "Waits for an approver." : undefined} actions={<a href="#/approvals">All approvals</a>}>
      <Problem text={error} />
      {data && <Request r={data} whole onDone={reload} />}
    </Page>
  );
}
