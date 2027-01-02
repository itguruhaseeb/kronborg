import { useState } from "react";
import { type ConfirmBy, type Consumer, type DataClass, type Me, type Risk, type Server, type ServerRow, type ServerView, type Service, api } from "./api";
import { ServerRules } from "./policies";
import { Badge, Confirm, Copy, Empty, Field, Modal, Page, Panel, Problem, RiskBadge, go, list, num, slugify, useAction, useApi, when, whose } from "./ui";

const BLANK: Server = {
  slug: "",
  name: "",
  instructions: "",
  mode: "direct",
  enabled: true,
  members: [],
  prefix_names: true,
  access: [],
  confirm_at: "destructive",
  confirm_by: "client_or_inbox",
  approval_wait_seconds: 20,
  redact: ["credential", "financial"],
  rate_per_minute: 0,
};

/** What each answer to "Who is asked" means. */
const ASKED: Record<ConfirmBy, string> = {
  client_or_inbox: "The agent's client asks its user where it can. Where it cannot, the call waits under Approvals.",
  inbox: "The call waits under Approvals. Whoever runs the agent is never the one who says yes.",
  client: "The agent's client asks its user. A client that cannot ask gets an error.",
};

export function Servers() {
  const { data, error } = useApi<ServerRow[]>("/servers");
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState("");
  const act = useAction();
  return (
    <Page
      title="MCP servers"
      note="Endpoints that agents connect to. Each one publishes a chosen set of tools to chosen callers."
      actions={
        <button type="button" className="primary" onClick={() => setAdding(true)}>
          New server
        </button>
      }
    >
      <Problem text={error} />
      {data?.length === 0 && (
        <Empty>
          <p>No servers yet. Create one, add the services it should offer, and say who may use it.</p>
        </Empty>
      )}
      {!!data?.length && (
        <Panel>
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th>Server</th>
                  <th>Endpoint</th>
                  <th className="n">Tools</th>
                  <th>Presented as</th>
                  <th>Access</th>
                </tr>
              </thead>
              <tbody>
                {data.map((s) => (
                  <tr key={s.id}>
                    <td>
                      <a href={`#/servers/${s.slug}`}>{s.name}</a> {!s.enabled && <Badge>off</Badge>}{" "}
                      {s.clashes.length + s.unmatched.length > 0 && <Badge tone="bad">needs attention</Badge>}
                    </td>
                    <td>
                      <span className="mono">{s.url}</span> <Copy text={s.url} />
                    </td>
                    <td className="n">{num(s.tools)}</td>
                    <td>{s.mode === "search" ? "Search, 2 tools" : `Full list, about ${num(s.tokens)} tokens`}</td>
                    <td>
                      {s.access.length === 0 ? (
                        <Badge tone="warn">nobody yet</Badge>
                      ) : s.access.some((a) => a.subject === "public") ? (
                        <Badge tone="warn">public</Badge>
                      ) : (
                        `${s.access.length} ${s.access.length === 1 ? "rule" : "rules"}`
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
      {adding && (
        <Modal title="New MCP server" onClose={() => setAdding(false)}>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void act.run(async () => {
                const slug = slugify(name);
                await api("POST", "/servers", { ...BLANK, name, slug });
                go(`/servers/${slug}`);
              });
            }}
          >
            <Field label="Name" hint={`Agents connect to ${location.origin}/mcp/${slugify(name) || "…"}`}>
              <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Support desk" required autoFocus />
            </Field>
            <Problem text={act.error} />
            <footer>
              <button type="submit" className="primary" disabled={act.busy}>
                Create server
              </button>
            </footer>
          </form>
        </Modal>
      )}
    </Page>
  );
}

const CLASSES: [DataClass, string][] = [
  ["credential", "Credentials"],
  ["financial", "Payment and bank details"],
  ["personal", "Personal details"],
];

/** The parts of a rule for a user or a group: which kind, which issuer it names, and the name. */
function named(subject: string, issuers: string[]) {
  const kind = subject.split(":")[0];
  const rest = subject.slice(subject.indexOf(":") + 1);
  const issuer = issuers.find((i) => rest.startsWith(`${i}#`)) ?? "";
  return { kind, issuer, name: issuer ? rest.slice(issuer.length + 1) : rest };
}

function Editor({
  view,
  services,
  consumers,
  issuers,
  onSaved,
}: {
  view: ServerView;
  services: Service[];
  consumers: Consumer[];
  issuers: string[];
  onSaved: () => void;
}) {
  const { url: _u, tools: _t, clashes, unmatched, ...initial } = view;
  const [s, setS] = useState<Server>(initial);
  const [dirty, setDirty] = useState(false);
  const act = useAction();
  const set = (c: Partial<Server>) => {
    setS({ ...s, ...c });
    setDirty(true);
  };
  const at = <T,>(xs: T[], i: number, c: Partial<T>) => xs.map((x, j) => (i === j ? { ...x, ...c } : x));
  const free = services.filter((x) => !s.members.some((m) => m.service_id === x.id));
  const custom = (x: string) => /^(user|group):/.test(x);
  return (
    <form
      onSubmit={async (e) => {
        e.preventDefault();
        if (await act.run(() => api("PUT", `/servers/${s.id}`, s))) {
          setDirty(false);
          onSaved();
        }
      }}
    >
      <Panel title="Services offered" note="Tool names can be narrowed with patterns such as get* or *Order.">
        {clashes.length > 0 && (
          <div className="notice bad" role="status">
            <b>{clashes.length === 1 ? "Two tools have one name" : "Some tools share a name"}</b>
            <ul>
              {clashes.map((c) => (
                <li key={c.name}>
                  <span className="mono">{c.name}</span> would be{" "}
                  {c.tools.map((t) => (t.service ? `${t.tool} of ${t.service}` : "a tool of the gateway itself")).join(" and ")}.
                </li>
              ))}
            </ul>
            <p>An agent could not tell them apart, so neither is offered. Leave one of them out under "Never these".</p>
          </div>
        )}
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>Service</th>
                <th>Only these tools</th>
                <th>Never these</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {s.members.map((m, i) => (
                <tr key={m.service_id}>
                  <td>{services.find((x) => x.id === m.service_id)?.name ?? "Deleted service"}</td>
                  <td>
                    <input
                      className="mono"
                      aria-label="Only these tools"
                      placeholder="all"
                      defaultValue={m.include.join(" ")}
                      onChange={(e) => set({ members: at(s.members, i, { include: list(e.target.value) }) })}
                    />
                  </td>
                  <td>
                    <input
                      className="mono"
                      aria-label="Never these tools"
                      placeholder="none"
                      defaultValue={m.exclude.join(" ")}
                      onChange={(e) => set({ members: at(s.members, i, { exclude: list(e.target.value) }) })}
                    />
                  </td>
                  <td className="n">
                    <button type="button" className="quiet" onClick={() => set({ members: s.members.filter((_, j) => j !== i) })}>
                      Remove
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {s.members.length === 1 && (
          <label className="check pad">
            <input type="checkbox" checked={s.prefix_names} onChange={(e) => set({ prefix_names: e.target.checked })} />
            <span>
              Start tool names with the service
              <small>Turn this off to keep the names an existing MCP server already uses.</small>
            </span>
          </label>
        )}
        {free.length > 0 && (
          <div className="pad">
            <select
              aria-label="Add a service"
              value=""
              onChange={(e) => set({ members: [...s.members, { service_id: e.target.value, include: [], exclude: [] }], prefix_names: true })}
            >
              <option value="">Add a service…</option>
              {free.map((x) => (
                <option key={x.id} value={x.id}>
                  {x.name}
                </option>
              ))}
            </select>
          </div>
        )}
      </Panel>

      <Panel title="Who may use it" note="Without a rule, nobody can. A caller gets a tool when any one rule allows it.">
        {unmatched.length > 0 && (
          <div className="notice bad" role="status">
            <b>{unmatched.length === 1 ? "A rule needs attention" : `${unmatched.length} rules need attention`}</b>
            <ul>
              {unmatched.map((u) => (
                <li key={u.subject}>
                  <span className="mono">{u.subject}</span> {u.reason}
                </li>
              ))}
            </ul>
          </div>
        )}
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>Caller</th>
                <th>Up to</th>
                <th>Only these tools</th>
                <th>Unattended</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {s.access.map((a, i) => (
                <tr key={i}>
                  <td>
                    <div className="pair">
                      <select
                        aria-label="Caller"
                        // A rule may name an agent as agent:<id> or, as at first, consumer:<id>. Both are the same agent.
                        value={custom(a.subject) ? `${a.subject.split(":")[0]}:` : a.subject.replace(/^agent:/, "consumer:")}
                        onChange={(e) =>
                          set({
                            access: at(
                              s.access,
                              i,
                              e.target.value === "public"
                                ? { subject: "public", max_risk: "read", skip_confirmation: false }
                                : { subject: e.target.value },
                            ),
                          })
                        }
                      >
                        <optgroup label="Agents with a key">
                          {consumers.map((c) => (
                            <option key={c.id} value={`consumer:${c.id}`}>
                              {c.name}
                            </option>
                          ))}
                        </optgroup>
                        <optgroup label="People and agents that sign in">
                          <option value="group:">Group…</option>
                          <option value="user:">User…</option>
                          <option value="authenticated">Anyone signed in</option>
                        </optgroup>
                        <option value="public">Everyone, without sign-in</option>
                      </select>
                      {custom(a.subject) && issuers.length < 2 && (
                        <input
                          aria-label="Group or user"
                          required
                          value={a.subject.slice(a.subject.indexOf(":") + 1)}
                          onChange={(e) => set({ access: at(s.access, i, { subject: `${a.subject.split(":")[0]}:${e.target.value}` }) })}
                        />
                      )}
                      {custom(a.subject) &&
                        issuers.length > 1 &&
                        (() => {
                          const p = named(a.subject, issuers);
                          const put = (issuer: string, name: string) =>
                            set({ access: at(s.access, i, { subject: issuer ? `${p.kind}:${issuer}#${name}` : `${p.kind}:${name}` }) });
                          return (
                            <>
                              <select aria-label="Signs in at" required value={p.issuer} onChange={(e) => put(e.target.value, p.name)}>
                                <option value="">Signs in at…</option>
                                {issuers.map((x) => (
                                  <option key={x} value={x}>
                                    {x.replace(/^https?:\/\//, "")}
                                  </option>
                                ))}
                              </select>
                              <input aria-label="Group or user" required value={p.name} onChange={(e) => put(p.issuer, e.target.value)} />
                            </>
                          );
                        })()}
                    </div>
                    {/* Nothing is wrong with such a rule, so this is a remark and no warning. */}
                    {custom(a.subject) && issuers.length === 0 && (
                      <small>Applies once sign-in is set up. No issuer is trusted yet, so this rule matches nobody for now.</small>
                    )}
                  </td>
                  <td>
                    <select
                      className={`risk ${a.max_risk}`}
                      aria-label="Highest risk allowed"
                      value={a.max_risk}
                      disabled={a.subject === "public"}
                      onChange={(e) => set({ access: at(s.access, i, { max_risk: e.target.value as Risk }) })}
                    >
                      <option value="read">read</option>
                      <option value="write">write</option>
                      <option value="destructive">destructive</option>
                    </select>
                  </td>
                  <td>
                    <input
                      className="mono"
                      aria-label="Only these tools"
                      placeholder="all"
                      defaultValue={a.tools.join(" ")}
                      onChange={(e) => set({ access: at(s.access, i, { tools: list(e.target.value) }) })}
                    />
                  </td>
                  <td>
                    <label className="check">
                      <input
                        type="checkbox"
                        checked={a.skip_confirmation}
                        disabled={a.subject === "public"}
                        onChange={(e) => set({ access: at(s.access, i, { skip_confirmation: e.target.checked }) })}
                      />
                      <span>skip confirmation</span>
                    </label>
                  </td>
                  <td className="n">
                    <button type="button" className="quiet" onClick={() => set({ access: s.access.filter((_, j) => j !== i) })}>
                      Remove
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="pad">
          <button
            type="button"
            onClick={() =>
              set({
                access: [
                  ...s.access,
                  { subject: consumers[0] ? `consumer:${consumers[0].id}` : "authenticated", max_risk: "read", tools: [], skip_confirmation: false },
                ],
              })
            }
          >
            Add a rule
          </button>
        </div>
      </Panel>

      <Panel title="Policy">
        <div className="pad">
          <div className="row">
            <Field label="Ask a person before" hint="Each yes covers one call.">
              <select value={s.confirm_at ?? ""} onChange={(e) => set({ confirm_at: (e.target.value || null) as Risk | null })}>
                <option value="destructive">Destructive calls</option>
                <option value="write">Any call that changes data</option>
                <option value="read">Every call</option>
                <option value="">Never</option>
              </select>
            </Field>
            {s.confirm_at && (
              <Field label="Who is asked" hint={ASKED[s.confirm_by ?? "client"]}>
                <select value={s.confirm_by ?? "client"} onChange={(e) => set({ confirm_by: e.target.value as ConfirmBy })}>
                  <option value="client_or_inbox">The agent's user, or an approver</option>
                  <option value="inbox">An approver</option>
                  <option value="client">The agent's user</option>
                </select>
              </Field>
            )}
            {s.confirm_at && (s.confirm_by ?? "client") !== "client" && (
              <Field label="Hold the call open, seconds" hint="While an approver decides. After that the agent is told to call again. 0 answers at once, 60 is the most.">
                <input type="number" min={0} max={60} value={s.approval_wait_seconds ?? 20} onChange={(e) => set({ approval_wait_seconds: Number(e.target.value) })} />
              </Field>
            )}
            <Field label="Present tools as" hint="Search keeps large catalogs out of the agent's context.">
              <select value={s.mode} onChange={(e) => set({ mode: e.target.value as Server["mode"] })}>
                <option value="direct">A full list</option>
                <option value="search">Search and call, 2 tools</option>
              </select>
            </Field>
            <Field label="Calls per minute, per caller" hint="0 means no limit.">
              <input type="number" min={0} value={s.rate_per_minute} onChange={(e) => set({ rate_per_minute: Number(e.target.value) })} />
            </Field>
          </div>
          <fieldset>
            <legend>Mask in responses</legend>
            {CLASSES.map(([k, l]) => (
              <label className="check" key={k}>
                <input
                  type="checkbox"
                  checked={s.redact.includes(k)}
                  onChange={(e) => set({ redact: e.target.checked ? [...s.redact, k] : s.redact.filter((x) => x !== k) })}
                />
                <span>{l}</span>
              </label>
            ))}
          </fieldset>
          <label className="check" data-keep-for-undo>
            <input type="checkbox" checked={!!s.keep_for_undo} onChange={(e) => set({ keep_for_undo: e.target.checked })} />
            <span>
              Keep arguments for undo
              <small>
                When a call runs that its API says can be undone, the gateway keeps the call's arguments, so that an approver can take the call back from its run.
                They are encrypted with the master key, kept for as long as the API says the call can be undone (7 days where it names no time, never more than 30)
                and erased then, when the call is undone or when you turn this off. Only approvers can read them. Answers are not kept. Off keeps no argument
                value anywhere.
              </small>
            </span>
          </label>
          {s.keep_for_undo && (
            <div className="row">
              <Field label="Keep at most, MiB" hint="Between 1 and 256. At the limit calls run as before, keep nothing and cannot be undone from here.">
                <input type="number" min={1} max={256} value={s.undo_keep_mib ?? 256} onChange={(e) => set({ undo_keep_mib: Number(e.target.value) })} />
              </Field>
              {s.id && <KeptForUndo id={s.id} />}
            </div>
          )}
          <Field label="Instructions for agents" hint="Sent when a client connects.">
            <textarea rows={3} value={s.instructions} onChange={(e) => set({ instructions: e.target.value })} />
          </Field>
          <label className="check">
            <input type="checkbox" checked={s.enabled} onChange={(e) => set({ enabled: e.target.checked })} />
            <span>This server accepts connections</span>
          </label>
        </div>
      </Panel>
      <Problem text={act.error} />
      <div className="decide">
        <div>
          <b>{dirty ? "Unsaved changes" : "Everything is saved"}</b>
          <small>Changes reach every replica within about a second.</small>
        </div>
        <button type="submit" className="primary" disabled={act.busy || !dirty}>
          Save changes
        </button>
      </div>
    </form>
  );
}

/** How much a server keeps for undo now. Sizes and a date, never a value. */
function KeptForUndo({ id }: { id: string }) {
  const { data } = useApi<{ keeping: boolean; bytes: number; calls: number; oldest: string | null; limit_bytes: number; full: boolean }>(`/servers/${id}/kept-for-undo`);
  if (!data) return null;
  const size = data.bytes < 1024 * 1024 ? `${Math.ceil(data.bytes / 1024)} KiB` : `${(data.bytes / 1024 / 1024).toFixed(1)} MiB`;
  return (
    <div className="field" data-kept-for-undo>
      <span>Kept now</span>
      <p>{data.calls === 0 ? "Nothing." : `${size} from ${data.calls} ${data.calls === 1 ? "call" : "calls"}, the oldest of ${when(data.oldest ?? "")}.`}</p>
      {data.full && <small>The limit is reached or close, so calls keep nothing now and have no undo. Room comes back as calls are undone or their time ends.</small>}
    </div>
  );
}

export function ServerPage({ slug, me }: { slug: string; me: Me }) {
  const [as, setAs] = useState("");
  const { data: s, error, reload } = useApi<ServerView>(`/servers/${slug}?as=${encodeURIComponent(as)}`);
  const [kept, setKept] = useState<ServerView | null>(null);
  const { data: services } = useApi<Service[]>("/services");
  const { data: consumers } = useApi<Consumer[]>("/consumers");
  // Keep the last view while another caller's view loads.
  if (s && s !== kept) setKept(s);
  const v = s ?? kept;
  if (!v || !services || !consumers) return <Page title="MCP server"><Problem text={error} /></Page>;
  const config = { mcpServers: { [v.slug]: { type: "http", url: v.url, headers: { Authorization: "Bearer YOUR_KEY" } } } };
  return (
    <Page title={v.name} note={<><span className="mono">{v.url}</span> <Copy text={v.url} /></>}>
      <Editor key={v.id} view={v} services={services} consumers={consumers} issuers={me.issuers} onSaved={reload} />
      <Panel
        title="What a caller sees"
        note={as ? `${v.tools.filter((t) => t.allowed).length} of ${v.tools.length} tools` : "Pick a caller to check a policy before anyone relies on it."}
        actions={
          <select aria-label="View as" value={as} onChange={(e) => setAs(e.target.value)}>
            <option value="">View as…</option>
            {consumers.map((c) => (
              <option key={c.id} value={`agent:${c.id},consumer:${c.id},authenticated,public`}>
                {c.name}
              </option>
            ))}
            {[...new Set(v.access.map((a) => a.subject).filter((x) => /^(user|group):/.test(x)))].map((x) => (
              <option key={x} value={`${x},authenticated,public`}>
                {x.replace(":", " ")}
              </option>
            ))}
            <option value="public">Someone without a key</option>
          </select>
        }
      >
        {v.tools.length === 0 ? (
          <p className="note pad">No tools yet. Add a service with an approved revision.</p>
        ) : (
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  {as && <th>Access</th>}
                  <th>Tool</th>
                  <th>Risk</th>
                  <th>Effect</th>
                  <th>Digest</th>
                  <th>Service</th>
                </tr>
              </thead>
              <tbody>
                {v.tools.slice(0, 200).map((t) => (
                  <tr key={t.name} className={as && !t.allowed ? "off" : ""}>
                    {as && <td>{t.allowed ? <Badge tone="good">allowed</Badge> : <Badge>hidden</Badge>}</td>}
                    <td>
                      <span className="mono">{t.name}</span>
                      <small className="clip">{t.description}</small>
                    </td>
                    <td>
                      <RiskBadge risk={t.risk} />
                    </td>
                    <td title={t.effect ? whose(t.effect.summary, t.effect.declared_by) : undefined}>{t.effect?.class ?? "–"}</td>
                    <td className="mono nowrap" title={t.digest}>
                      {t.digest.slice(7, 15)}…
                    </td>
                    <td>{t.service}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      <ServerRules slug={v.slug} me={me} />
      <Panel title="Connect a client" note="Works with any client that speaks Streamable HTTP." actions={<Copy text={JSON.stringify(config, null, 2)} />}>
        <pre className="pad">{JSON.stringify(config, null, 2)}</pre>
      </Panel>
      <Confirm
        label="Delete server"
        sure="Agents using this endpoint stop working at once."
        onYes={async () => {
          await api("DELETE", `/servers/${v.id}`);
          go("/servers");
        }}
      />
    </Page>
  );
}
