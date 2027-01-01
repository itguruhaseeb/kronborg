import { useState } from "react";
import { type AuditRow, type Consumer, type OperatorRow, type Role, api } from "./api";
import { Badge, Confirm, Empty, Field, Modal, Page, Panel, Problem, Secret, num, slugify, useAction, useApi, when } from "./ui";

export function Consumers() {
  const { data, error, reload } = useApi<Consumer[]>("/consumers");
  const [edit, setEdit] = useState<Partial<Consumer> | null>(null);
  const [keyFor, setKeyFor] = useState<Consumer | null>(null);
  const [days, setDays] = useState("90");
  const [label, setLabel] = useState("");
  const [token, setToken] = useState("");
  const act = useAction();
  return (
    <Page
      title="Consumers"
      note="Agents and applications that connect with a key. People can sign in through your identity provider instead."
      actions={
        <button type="button" className="primary" onClick={() => setEdit({ name: "", owner: "", daily_quota: 0 })}>
          Add a consumer
        </button>
      }
    >
      <Problem text={error || act.error} />
      {data?.length === 0 && <Empty><p>No consumers yet. Add one for each agent or application, so its calls can be told apart and cut off alone.</p></Empty>}
      {data?.map((c) => (
        <Panel
          key={c.id}
          title={
            <>
              {c.name} {c.disabled && <Badge tone="bad">disabled</Badge>}
            </>
          }
          note={`${c.owner ? `${c.owner}. ` : ""}${c.daily_quota ? `Up to ${num(c.daily_quota)} calls a day.` : "No daily limit."}`}
          actions={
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
          }
        >
          {c.keys.length > 0 && (
            <div className="scroll">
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
                  {c.keys.map((k) => (
                    <tr key={k.id} className={k.active ? "" : "off"}>
                      <td>
                        {k.name}
                        <small className="mono">{k.hint}</small>
                      </td>
                      <td>{k.active ? <Badge tone="good">active</Badge> : <Badge>{k.revoked_at ? "revoked" : "expired"}</Badge>}</td>
                      <td>{when(k.created_at)}</td>
                      <td>{when(k.expires_at)}</td>
                      <td className="n">
                        {k.active && (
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
            </div>
          )}
        </Panel>
      ))}
      {edit && (
        <Modal title={edit.id ? "Edit consumer" : "Add a consumer"} onClose={() => setEdit(null)}>
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              const { keys: _k, ...c } = edit;
              const body = { ...c, slug: c.slug || slugify(c.name ?? "") };
              if (await act.run(() => (edit.id ? api("PUT", `/consumers/${edit.id}`, body) : api("POST", "/consumers", body)))) {
                setEdit(null);
                await reload();
              }
            }}
          >
            <Field label="Name">
              <input value={edit.name} onChange={(e) => setEdit({ ...edit, name: e.target.value })} placeholder="Support copilot" required autoFocus />
            </Field>
            <Field label="Owner">
              <input value={edit.owner} onChange={(e) => setEdit({ ...edit, owner: e.target.value })} />
            </Field>
            <Field label="Calls per day" hint="0 means no limit.">
              <input type="number" min={0} value={edit.daily_quota} onChange={(e) => setEdit({ ...edit, daily_quota: Number(e.target.value) })} />
            </Field>
            {edit.id && (
              <label className="check">
                <input type="checkbox" checked={edit.disabled} onChange={(e) => setEdit({ ...edit, disabled: e.target.checked })} />
                <span>Refuse all its keys for now</span>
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
                const r = await api<{ token: string }>("POST", `/consumers/${keyFor.id}/keys`, { name: label, expires_days: days ? Number(days) : null });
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

const ROLES: [Role, string][] = [
  ["admin", "Does everything, including servers, access and operators"],
  ["publisher", "Registers services and submits changes"],
  ["reviewer", "Approves and rejects changes"],
  ["auditor", "Reads the audit log"],
];

export function Operators() {
  const { data, error, reload } = useApi<OperatorRow[]>("/operators");
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState("");
  const [roles, setRoles] = useState<Role[]>([]);
  const [token, setToken] = useState("");
  const act = useAction();
  return (
    <Page
      title="Operators"
      note="People and pipelines that manage the gateway."
      actions={
        <button type="button" className="primary" onClick={() => setAdding(true)}>
          Add an operator
        </button>
      }
    >
      <Problem text={error} />
      {data && (
        <Panel>
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th>Operator</th>
                  <th>Roles</th>
                  <th>State</th>
                  <th>Created</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {data.map((o) => (
                  <tr key={o.id} className={o.active ? "" : "off"}>
                    <td>
                      {o.name}
                      <small className="mono">{o.hint}</small>
                    </td>
                    <td>{o.roles.join(", ")}</td>
                    <td>{o.active ? <Badge tone="good">active</Badge> : <Badge>{o.revoked_at ? "revoked" : "expired"}</Badge>}</td>
                    <td>{when(o.created_at)}</td>
                    <td className="n">
                      {o.active && (
                        <Confirm
                          label="Revoke"
                          sure="Signs them out at once."
                          onYes={async () => {
                            await api("DELETE", `/credentials/${o.id}`);
                            await reload();
                          }}
                        />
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
        <Modal title="Add an operator" onClose={() => setAdding(false)}>
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              const ok = await act.run(async () => setToken((await api<{ token: string }>("POST", "/operators", { name, roles })).token));
              if (ok) {
                setAdding(false);
                setName("");
                setRoles([]);
                await reload();
              }
            }}
          >
            <Field label="Name" hint="Appears in the audit log and cannot be reused.">
              <input value={name} onChange={(e) => setName(e.target.value)} required autoFocus />
            </Field>
            <fieldset>
              <legend>Roles</legend>
              {ROLES.map(([r, d]) => (
                <label className="check" key={r}>
                  <input
                    type="checkbox"
                    checked={roles.includes(r)}
                    onChange={(e) => setRoles(e.target.checked ? [...roles, r] : roles.filter((x) => x !== r))}
                  />
                  <span>
                    {r}
                    <small>{d}</small>
                  </span>
                </label>
              ))}
            </fieldset>
            <Problem text={act.error} />
            <footer>
              <button type="submit" className="primary" disabled={act.busy}>
                Create token
              </button>
            </footer>
          </form>
        </Modal>
      )}
      {token && <Secret token={token} what="Operator token" onClose={() => setToken("")} />}
    </Page>
  );
}

const tone = (o: string) => (o === "ok" ? "good" : o === "denied" || o === "unknown_tool" || o === "declined" ? "bad" : o.startsWith("confirmation_") ? "plain" : "warn");

export function Audit({ search = "" }: { search?: string }) {
  const [kind, setKind] = useState("");
  const [q, setQ] = useState(search);
  const [open, setOpen] = useState("");
  const [limit, setLimit] = useState(100);
  const { data, error, reload } = useApi<AuditRow[]>(`/audit?kind=${kind}&q=${encodeURIComponent(q)}&limit=${limit}`);
  const [report, setReport] = useState<{ ok: boolean; records: number; chains: { chain: string; problem: string | null }[] } | null>(null);
  const act = useAction();
  return (
    <Page
      title="Audit log"
      note="Every call and every change, in chains where each signature covers the record before it. Argument values are never stored."
      actions={
        <button type="button" disabled={act.busy} onClick={() => act.run(async () => setReport(await api("GET", "/audit/verify")))}>
          {act.busy ? "Verifying…" : "Verify the chains"}
        </button>
      }
    >
      <Problem text={error || act.error} />
      {report && (
        <p className={`notice ${report.ok ? "good" : "bad"}`} role="status">
          {report.ok
            ? `Intact. ${num(report.records)} records in ${report.chains.length} ${report.chains.length === 1 ? "chain" : "chains"} match their signatures.`
            : `Tampering or loss detected: ${report.chains.filter((c) => c.problem).map((c) => c.problem).join("; ")}.`}
        </p>
      )}
      <Panel
        actions={
          <>
            <input type="search" placeholder="Caller, tool or server" aria-label="Search" value={q} onChange={(e) => setQ(e.target.value)} />
            <select value={kind} aria-label="Kind" onChange={(e) => setKind(e.target.value)}>
              <option value="">Calls and changes</option>
              <option value="call">Calls</option>
              <option value="admin">Changes</option>
            </select>
            <button type="button" className="quiet" onClick={reload}>
              Refresh
            </button>
          </>
        }
      >
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Who</th>
                <th>Did</th>
                <th>To</th>
                <th>Result</th>
                <th className="n">Took</th>
              </tr>
            </thead>
            <tbody>
              {data?.map((a) => {
                const id = `${a.chain}/${a.seq}`;
                const ms = a.detail.duration_ms ?? a.detail.ms;
                return [
                  <tr key={id}>
                    <td className="nowrap">{new Date(a.at).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" })}</td>
                    <td>{a.actor}</td>
                    <td>
                      <button type="button" className="link mono" aria-expanded={open === id} onClick={() => setOpen(open === id ? "" : id)}>
                        {a.action}
                      </button>
                    </td>
                    <td className="mono">{a.target}</td>
                    <td>
                      <Badge tone={tone(a.outcome)}>{a.outcome.replaceAll("_", " ")}</Badge>
                    </td>
                    <td className="n">{ms === undefined ? "" : `${String(ms)} ms`}</td>
                  </tr>,
                  open === id && (
                    <tr key={`${id}d`} className="open">
                      <td colSpan={6}>
                        <pre>{JSON.stringify({ ...a.detail, record: a.seq, chain: a.chain, signature: a.hash }, null, 2)}</pre>
                      </td>
                    </tr>
                  ),
                ];
              })}
            </tbody>
          </table>
          {data?.length === 0 && <p className="note pad">No records match.</p>}
          {data?.length === limit && limit < 1000 && (
            <p className="pad">
              <button type="button" onClick={() => setLimit(Math.min(1000, limit * 3))}>
                Show more
              </button>
            </p>
          )}
        </div>
      </Panel>
    </Page>
  );
}
