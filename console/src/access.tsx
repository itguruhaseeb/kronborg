import { useState } from "react";
import { type AuditRow, type OperatorRow, type Role, api } from "./api";
import { Badge, Confirm, Field, Modal, Page, Panel, Problem, Secret, num, useAction, useApi, when, labelled } from "./ui";

const ROLES: [Role, string][] = [
  ["admin", "Does everything, including servers, access and operators"],
  ["approver", "Pauses agents and stops all agent traffic"],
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

const REFUSED = ["denied", "unknown_tool", "declined", "paused", "service_stopped", "approval_refused", "approval_by_key_issuer", "key_revoked", "no_person", "identity_refused"];
const WAITS = ["approval_requested", "waiting_for_approval", "connection_needed"];
// Done on purpose, and nothing for anybody to do: tokens left at an API because the same account is still connected.
const AS_MEANT = ["kept"];
const tone = (o: string) =>
  o === "ok" ? "good" : REFUSED.includes(o) ? "bad" : o.startsWith("confirmation_") || WAITS.includes(o) || AS_MEANT.includes(o) ? "plain" : "warn";

export function Audit({ search = "" }: { search?: string }) {
  // A link can ask for records with certain results, as the Overview does for what the gateway stopped: #/audit/outcome:denied,paused.
  const asked = search.startsWith("outcome:") ? search.slice(8).split(",").filter((o) => /^[a-z0-9_]+$/.test(o)) : [];
  const [outcomes, setOutcomes] = useState(asked);
  const [kind, setKind] = useState("");
  const [q, setQ] = useState(asked.length ? "" : search);
  const [open, setOpen] = useState("");
  const [limit, setLimit] = useState(100);
  const { data, error, reload } = useApi<AuditRow[]>(`/audit?kind=${kind}&outcome=${outcomes.join(",")}&q=${encodeURIComponent(q)}&limit=${limit}`);
  const [report, setReport] = useState<{
    ok: boolean;
    records: number;
    removed?: number;
    chains: { chain: string; problem: string | null; removed_through?: string | null }[];
  } | null>(null);
  // Records removed for their age: how many, and the time of the youngest of them.
  const removedThrough = report?.chains.map((c) => c.removed_through || "").sort().pop();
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
            ? `Intact. ${num(report.records)} records in ${report.chains.length} ${report.chains.length === 1 ? "chain" : "chains"} match their signatures.` +
              (report.removed && removedThrough
                ? ` ${num(report.removed)} older records were removed for their age, the last of them from ${new Date(removedThrough).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" })}, and the chains were checked from the signed checkpoints left in their place.`
                : "")
            : `Tampering or loss detected: ${report.chains.filter((c) => c.problem).map((c) => c.problem).join("; ")}.`}
        </p>
      )}
      <Panel
        actions={
          <>
            <input type="search" placeholder="Caller, tool or server" aria-label="Search" value={q} onChange={(e) => setQ(e.target.value)} />
            <select value={kind} aria-label="Kind" onChange={(e) => setKind(e.target.value)}>
              <option value="">Everything</option>
              <option value="call">Tool calls</option>
              <option value="model">Model requests</option>
              <option value="admin">Changes</option>
            </select>
            <button type="button" className="quiet" onClick={reload}>
              Refresh
            </button>
          </>
        }
      >
        {outcomes.length > 0 && (
          <p className="pad filter">
            Only records with the result {outcomes.map((o) => o.replaceAll("_", " ")).join(", or ")}.{" "}
            <button type="button" className="quiet" onClick={() => setOutcomes([])}>
              Show all
            </button>
          </p>
        )}
        <div className="scroll">
          <table className="audit">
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
                    <td>{labelled(a.actor)}</td>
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
