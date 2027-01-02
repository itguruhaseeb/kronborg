import { type ReactNode, useEffect, useState, useSyncExternalStore } from "react";
import { type Agent, ApiError, type Me, type Pause, type PauseRow, type Role, type StopState, api } from "./api";
import { Badge, Confirm, Empty, Field, Modal, Page, Panel, Problem, Secret, num, slugify, useAction, useApi, when, named, labelled } from "./ui";

/** Whether this operator may do what the role allows. An administrator may do everything. */
export const may = (me: Me, role: Role) => me.roles.includes("admin") || me.roles.includes(role);

const STOPS = "stops-changed";
/** Tells every part of the console that shows a stop to read it again. */
export const stopsChanged = () => dispatchEvent(new Event(STOPS));

/** Reads again when a stop was set or lifted here, and every few seconds if asked to, since a colleague may have done it. */
export function useFresh(reload: () => unknown, everyMs = 0) {
  useEffect(() => {
    const again = () => void reload();
    addEventListener(STOPS, again);
    const timer = everyMs ? setInterval(again, everyMs) : undefined;
    return () => {
      removeEventListener(STOPS, again);
      clearInterval(timer);
    };
  }, [reload, everyMs]);
}

/**
 * Whether all agent traffic is stopped, read once for the whole console: the banner, the button and
 * every mark of an agent's state go by the same answer. The banner keeps it current.
 */
let stopState: StopState | null = null;
const stopWatchers = new Set<() => void>();
export async function readStop() {
  try {
    stopState = await api<StopState>("GET", "/stop");
    for (const w of stopWatchers) w();
  } catch (e) {
    // What was read last stays on the screen. Only a session that has ended changes the page.
    if (e instanceof ApiError && e.status === 401) dispatchEvent(new Event("signed-out"));
  }
}
const watchStop = (w: () => void) => {
  stopWatchers.add(w);
  return () => void stopWatchers.delete(w);
};
export const useStop = () => useSyncExternalStore(watchStop, () => stopState);

const who = (label: string) => named(label, label.replace(/^operator:/, ""));

/** What no stop can take back, with how much of it there is right now. */
export function AtUpstream({ n, whose }: { n: number | undefined; whose: string }) {
  const now =
    n === undefined ? "" : n === 0 ? `Right now ${whose} has none there.` : n === 1 ? `Right now ${whose} has 1 call there.` : `Right now ${whose} has ${num(n)} calls there.`;
  return (
    <p className="note" data-at-upstream={n ?? ""}>
      A call that is already at an upstream API cannot be recalled. The upstream may still act on it, and its answer is not passed on. {now}
    </p>
  );
}

export function Reason({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <Field label="Reason" hint="For the audit log and your colleagues. Callers are not told the reason.">
      <input value={value} onChange={(e) => onChange(e.target.value)} maxLength={500} required autoFocus />
    </Field>
  );
}

function PauseAgent({ agent, onClose }: { agent: Agent; onClose: () => void }) {
  const [reason, setReason] = useState("");
  const act = useAction();
  // The number is read again while the dialog is open: it is what the operator decides on.
  const { data: now, reload } = useApi<Agent>(`/agents/${agent.id}`);
  useFresh(reload, 2000);
  return (
    <Modal title={`Pause ${agent.name}`} onClose={onClose}>
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          if (await act.run(() => api("POST", `/agents/${agent.id}/pause`, { reason }))) {
            stopsChanged();
            onClose();
          }
        }}
      >
        <p>
          Every call and every request for its tools gets an error that says an operator paused this agent, on all replicas within two seconds. Its keys stay
          valid. Resuming takes an administrator.
        </p>
        <AtUpstream n={now?.at_upstream} whose="this agent" />
        <Reason value={reason} onChange={setReason} />
        <Problem text={act.error} />
        <footer>
          <button type="button" className="quiet" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="danger solid" disabled={act.busy}>
            Pause agent
          </button>
        </footer>
      </form>
    </Modal>
  );
}

function PausePerson({ me, onClose }: { me: Me; onClose: () => void }) {
  const [issuer, setIssuer] = useState(me.issuers.length === 1 ? me.issuers[0] : "");
  const [name, setName] = useState("");
  const [reason, setReason] = useState("");
  const act = useAction();
  return (
    <Modal title="Pause a person" onClose={onClose}>
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          const subject = me.issuers.length > 1 ? `user:${issuer}#${name.trim()}` : `user:${name.trim()}`;
          if (await act.run(() => api("POST", "/pauses", { subject, reason }))) {
            stopsChanged();
            onClose();
          }
        }}
      >
        <p>A person who signs in through your identity provider is paused like an agent: every call and every request for tools gets an error, on every MCP server and every model route.</p>
        {me.issuers.length > 1 && (
          <Field label="Signs in at">
            <select value={issuer} onChange={(e) => setIssuer(e.target.value)} required>
              <option value="">Choose the issuer…</option>
              {me.issuers.map((x) => (
                <option key={x} value={x}>
                  {x.replace(/^https?:\/\//, "")}
                </option>
              ))}
            </select>
          </Field>
        )}
        <Field label="User" hint="The subject your identity provider gives this person. The audit log shows it after user:.">
          <input className="mono" value={name} onChange={(e) => setName(e.target.value)} placeholder="alice" required />
        </Field>
        <Field label="Reason" hint="For the audit log and your colleagues. Callers are not told the reason.">
          <input value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} required />
        </Field>
        <Problem text={act.error} />
        <footer>
          <button type="button" className="quiet" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="danger solid" disabled={act.busy}>
            Pause person
          </button>
        </footer>
      </form>
    </Modal>
  );
}

/** The words an operator types to stop all agent traffic. The gateway asks for the same. */
const STOP_WORDS = "stop everything";

export function StopEverything({ onClose }: { onClose: () => void }) {
  const [reason, setReason] = useState("");
  const [typed, setTyped] = useState("");
  const act = useAction();
  const now = useStop();
  // The number of calls at upstreams is what the operator decides on, so it is read again while the dialog is open.
  useEffect(() => {
    void readStop();
    const timer = setInterval(() => void readStop(), 2000);
    return () => clearInterval(timer);
  }, []);
  const sure = typed.trim().toLowerCase() === STOP_WORDS;
  return (
    <Modal title="Stop all agent traffic" onClose={onClose}>
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          if (sure && (await act.run(() => api("POST", "/stop", { reason, confirm: typed })))) {
            stopsChanged();
            onClose();
          }
        }}
      >
        <p>
          Every agent and every person who signs in gets an error on every MCP server and every model route of this gateway, on all replicas within two seconds. Operators and this
          console keep working. Resuming takes an administrator.
        </p>
        <AtUpstream n={now?.at_upstream} whose="the gateway" />
        <Reason value={reason} onChange={setReason} />
        <Field label={`Type "${STOP_WORDS}" to confirm`}>
          <input value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" autoCapitalize="off" spellCheck={false} required />
        </Field>
        <Problem text={act.error} />
        <footer>
          <button type="button" className="quiet" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="danger solid" disabled={act.busy || !sure}>
            Stop everything
          </button>
        </footer>
      </form>
    </Modal>
  );
}

/**
 * Lifts a stop: on one agent, on one person, on one service, or on everything. A service is
 * started again, and the dialog says so in the field and on the button.
 */
export function Resume({
  title,
  was,
  path,
  subject,
  starts,
  onClose,
}: {
  title: string;
  was: Pause;
  path: string;
  subject?: string;
  starts?: boolean;
  onClose: () => void;
}) {
  const [reason, setReason] = useState("");
  const act = useAction();
  return (
    <Modal title={title} onClose={onClose}>
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          if (await act.run(() => api("POST", path, subject ? { reason, subject } : { reason }))) {
            stopsChanged();
            onClose();
          }
        }}
      >
        <p>
          {who(was.by)} stopped this on {when(was.at)}: {was.reason}
        </p>
        <Field label={starts ? "Reason for starting it again" : "Reason for resuming"} hint="For the audit log.">
          <input value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} required autoFocus />
        </Field>
        <Problem text={act.error} />
        <footer>
          <button type="button" className="quiet" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="primary" disabled={act.busy}>
            {starts ? "Start again" : "Resume"}
          </button>
        </footer>
      </form>
    </Modal>
  );
}

const pauseOf = (a: Agent): Pause => ({ subject: `agent:${a.id}`, by: a.paused_by ?? "", at: a.paused_at ?? "", reason: a.pause_reason ?? "" });

/** The button that pauses an agent, or resumes it, for the operators who may. It brings its own dialog. */
export function PauseButton({ agent, me }: { agent: Agent; me: Me }) {
  const [open, setOpen] = useState(false);
  if (agent.status === "paused") {
    if (!may(me, "admin")) return null;
    return (
      <>
        <button type="button" onClick={() => setOpen(true)}>
          Resume…
        </button>
        {open && <Resume title={`Resume ${agent.name}`} was={pauseOf(agent)} path={`/agents/${agent.id}/resume`} onClose={() => setOpen(false)} />}
      </>
    );
  }
  if (!may(me, "approver")) return null;
  return (
    <>
      <button type="button" className="danger" onClick={() => setOpen(true)}>
        Pause…
      </button>
      {open && <PauseAgent agent={agent} onClose={() => setOpen(false)} />}
    </>
  );
}

/** The state of one agent. While all agent traffic is stopped, none is shown as active. */
export function StatusOf({ agent }: { agent: Agent }) {
  const stop = useStop()?.stop;
  if (agent.status === "paused") return <Badge tone="bad">paused</Badge>;
  if (agent.disabled) return <Badge>disabled</Badge>;
  return stop ? <Badge tone="bad">stopped</Badge> : <Badge tone="good">active</Badge>;
}

/** The one control that refuses all agent traffic, for the operators who may use it. */
export function StopButton({ me }: { me: Me }) {
  const [open, setOpen] = useState(false);
  const state = useStop();
  // Until the state is known there is no button: it must not offer a stop that is already on.
  if (!may(me, "approver") || !state || state.stop) return null;
  return (
    <>
      <button type="button" className="danger" onClick={() => setOpen(true)}>
        Stop all agents…
      </button>
      {open && <StopEverything onClose={() => setOpen(false)} />}
    </>
  );
}

/** Shown on every page while all agent traffic is stopped. */
export function StopBanner({ me }: { me: Me }) {
  const stop = useStop()?.stop;
  const [resuming, setResuming] = useState(false);
  // A colleague may stop or resume at any time, so this asks every few seconds, and at once after a change made here.
  useFresh(readStop, 5000);
  useEffect(() => void readStop(), []);
  if (!stop) return null;
  return (
    <>
      <div className="banner" role="alert">
        <p>
          <b>All agent traffic is stopped.</b> {who(stop.by)} stopped it on {when(stop.at)}: {stop.reason}
        </p>
        {may(me, "admin") ? (
          <button type="button" onClick={() => setResuming(true)}>
            Resume…
          </button>
        ) : (
          <small>An administrator can resume.</small>
        )}
      </div>
      {/* Outside the banner, so that the dialog does not take its colours. */}
      {resuming && <Resume title="Resume agent traffic" was={stop} path="/stop/resume" onClose={() => setResuming(false)} />}
    </>
  );
}

/** On the Overview: the agents that were seen last, each with the button that pauses it. */
export function AgentsPanel({ me }: { me: Me }) {
  const { data, reload } = useApi<Agent[]>("/agents");
  useFresh(reload);
  if (!data?.length) return null;
  const recent = [...data].sort((a, b) => (b.last_seen ?? "").localeCompare(a.last_seen ?? "")).slice(0, 6);
  return (
    <Panel title="Agents" note={data.length > recent.length ? `The ${recent.length} seen last, of ${num(data.length)}.` : undefined} actions={<a href="#/agents">All agents</a>}>
      <table>
        <thead>
          <tr>
            <th>Agent</th>
            <th>State</th>
            <th>Last seen</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {recent.map((a) => (
            <tr key={a.id}>
              <td>
                {a.name}
                {a.owner && <small>{a.owner}</small>}
              </td>
              <td>
                <StatusOf agent={a} />
              </td>
              <td>{when(a.last_seen)}</td>
              <td className="n">
                <PauseButton agent={a} me={me} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </Panel>
  );
}

/** The name of a paused person and the issuer it is from, out of user:<issuer>#<name> or user:<name>. */
function person(subject: string, issuers: string[]) {
  const rest = subject.replace(/^user:/, "");
  const issuer = issuers.find((i) => rest.startsWith(`${i}#`)) ?? "";
  return { issuer, name: issuer ? rest.slice(issuer.length + 1) : rest };
}

function People({ me }: { me: Me }) {
  const { data, reload } = useApi<PauseRow[]>("/pauses");
  const [adding, setAdding] = useState(false);
  const [lifting, setLifting] = useState<PauseRow | null>(null);
  useFresh(reload);
  const people = data?.filter((p) => p.kind === "user") ?? [];
  // Without an issuer nobody signs in, so there is nobody to pause.
  if (me.issuers.length === 0 && people.length === 0) return null;
  return (
    <Panel
      title="People who sign in"
      note="They have no key here. A person can be paused by name, on every MCP server and model route at once."
      actions={
        may(me, "approver") &&
        me.issuers.length > 0 && (
          <button type="button" className="danger" onClick={() => setAdding(true)}>
            Pause a person…
          </button>
        )
      }
    >
      {people.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>Person</th>
              <th>Paused by</th>
              <th>Since</th>
              <th>Reason</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {people.map((p) => (
              <tr key={p.subject}>
                <td>
                  <span className="mono">{labelled(p.subject, person(p.subject, me.issuers).name)}</span>
                  {person(p.subject, me.issuers).issuer && <small>signs in at {person(p.subject, me.issuers).issuer.replace(/^https?:\/\//, "")}</small>}
                </td>
                <td>{who(p.by)}</td>
                <td>{when(p.at)}</td>
                <td>{p.reason}</td>
                <td className="n">
                  {may(me, "admin") && (
                    <button type="button" onClick={() => setLifting(p)}>
                      Resume…
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {adding && <PausePerson me={me} onClose={() => setAdding(false)} />}
      {lifting && <Resume title="Resume this person" was={lifting} path="/pauses/resume" subject={lifting.subject} onClose={() => setLifting(null)} />}
    </Panel>
  );
}

/** What an agent is for, and under it who owns it, how much it may call and when it last did. */
const about = (a: Agent): ReactNode => (
  <>
    {a.purpose && (
      <>
        {a.purpose}
        <br />
      </>
    )}
    {[a.owner && `Owner: ${a.owner}.`, a.daily_quota ? `Up to ${num(a.daily_quota)} calls a day.` : "No daily limit.", a.last_seen ? `Last seen ${when(a.last_seen)}.` : "Not seen yet."]
      .filter(Boolean)
      .join(" ")}
  </>
);

export function Agents({ me }: { me: Me }) {
  const { data, error, reload } = useApi<Agent[]>("/agents");
  const [edit, setEdit] = useState<Partial<Agent> | null>(null);
  const [keyFor, setKeyFor] = useState<Agent | null>(null);
  const [days, setDays] = useState("90");
  const [label, setLabel] = useState("");
  const [token, setToken] = useState("");
  const act = useAction();
  useFresh(reload);
  const admin = may(me, "admin");
  return (
    <Page
      title="Agents"
      note="Agents and applications that connect with a key. Each one can be paused alone, with its keys left as they are."
      actions={
        <>
          <StopButton me={me} />
          {admin && (
            <button type="button" className="primary" onClick={() => setEdit({ name: "", owner: "", purpose: "", daily_quota: 0 })}>
              Add an agent
            </button>
          )}
        </>
      }
    >
      <Problem text={error || act.error} />
      {data?.length === 0 && (
        <Empty>
          <p>
            No agents yet. {admin ? "Add one for each agent or application" : "An administrator adds one for each agent or application"}, so that its calls
            can be told apart and it can be paused alone.
          </p>
        </Empty>
      )}
      {data?.map((c) => (
        <Panel
          key={c.id}
          title={
            <>
              <a href={`#/agents/${c.id}`}>{c.name}</a> <StatusOf agent={c} />
            </>
          }
          note={about(c)}
          actions={
            <>
              <PauseButton agent={c} me={me} />
              {admin && (
                <>
                  <button type="button" className="quiet" onClick={() => setEdit(c)}>
                    Edit
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setLabel("");
                      setKeyFor(c);
                    }}
                  >
                    Create a key
                  </button>
                </>
              )}
            </>
          }
        >
          {c.status === "paused" && (
            <p className="notice bad" role="status">
              Paused by {who(c.paused_by ?? "")} on {when(c.paused_at)}: {c.pause_reason}
            </p>
          )}
          {c.keys.length > 0 && (
            <table>
              <thead>
                <tr>
                  <th>Key</th>
                  <th>State</th>
                  <th>Created</th>
                  <th>Issued by</th>
                  <th>Expires</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {c.keys.map((k) => (
                  <tr key={k.id} className={k.active ? "" : "off"}>
                    <td>
                      {k.name}
                      <small className="mono">{k.hint}</small>
                    </td>
                    <td>{k.active ? <Badge tone="good">active</Badge> : <Badge>{k.revoked_at ? "revoked" : "expired"}</Badge>}</td>
                    <td>{when(k.created_at)}</td>
                    <td>{k.issued_by ? who(k.issued_by) : "not on record"}</td>
                    <td>{when(k.expires_at)}</td>
                    <td className="n">
                      {k.active && admin && (
                        <Confirm
                          label="Revoke"
                          sure="Stops working at once."
                          onYes={async () => {
                            await api("DELETE", `/credentials/${k.id}`);
                            await reload();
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
      ))}
      <People me={me} />
      {edit && (
        <Modal title={edit.id ? "Edit agent" : "Add an agent"} onClose={() => setEdit(null)}>
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              // What the gateway adds when it shows an agent is not sent back.
              const { keys: _k, status: _s, paused_by: _b, paused_at: _a, pause_reason: _r, last_seen: _l, at_upstream: _u, ...c } = edit;
              const body = { ...c, slug: c.slug || slugify(c.name ?? "") };
              if (await act.run(() => (edit.id ? api("PUT", `/agents/${edit.id}`, body) : api("POST", "/agents", body)))) {
                setEdit(null);
                await reload();
              }
            }}
          >
            <Field label="Name">
              <input value={edit.name} onChange={(e) => setEdit({ ...edit, name: e.target.value })} placeholder="Support copilot" required autoFocus />
            </Field>
            <Field label="Owner" hint="The team or person to ask about this agent.">
              <input value={edit.owner} onChange={(e) => setEdit({ ...edit, owner: e.target.value })} placeholder="Customer operations" required={!edit.id} />
            </Field>
            <Field label="Purpose" hint="What it is for, in a sentence. Whoever has to decide about it later reads this.">
              <input value={edit.purpose ?? ""} onChange={(e) => setEdit({ ...edit, purpose: e.target.value })} placeholder="Answers customers about their orders" />
            </Field>
            <Field label="Calls per day" hint="0 means no limit.">
              <input type="number" min={0} value={edit.daily_quota} onChange={(e) => setEdit({ ...edit, daily_quota: Number(e.target.value) })} />
            </Field>
            {edit.id && edit.disabled && (
              <label className="check">
                <input type="checkbox" checked={edit.disabled} onChange={(e) => setEdit({ ...edit, disabled: e.target.checked })} />
                <span>
                  Disabled: all its keys are refused as unknown. Untick this, and use Pause when it has to stop, which says who did it and why.
                </span>
              </label>
            )}
            <Problem text={act.error} />
            <footer>
              <button type="submit" className="primary" disabled={act.busy}>
                Save
              </button>
            </footer>
          </form>
        </Modal>
      )}
      {keyFor && (
        <Modal title={`New key for ${keyFor.name}`} onClose={() => setKeyFor(null)}>
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              const ok = await act.run(async () => {
                const r = await api<{ token: string }>("POST", `/agents/${keyFor.id}/keys`, { name: label, expires_days: days ? Number(days) : null });
                setToken(r.token);
              });
              if (ok) {
                setKeyFor(null);
                await reload();
              }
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
      )}
      {token && <Secret token={token} what="Your new key" onClose={() => setToken("")} />}
    </Page>
  );
}
