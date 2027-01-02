import { Fragment, type ReactNode, useMemo, useState } from "react";
import { type Auth, type Declared, type EffectClass, type Me, type Override, type Revision, type ReviewerDeclared, type Risk, type Tool, api } from "./api";
import { Badge, Empty, Page, Panel, Problem, RiskBadge, StatusBadge, count, go, num, useAction, useApi, when, named, reviewer } from "./ui";

interface Row {
  id: string;
  number: number;
  origin: string;
  created_by: string;
  created_at: string;
  tools: number;
  service: string;
  diff: Revision["diff"];
}

const summary = (r: Row) => {
  if (!r.diff) return `First version, ${count(r.tools, "tool")}`;
  const p = [
    [r.diff.added.length, "added"],
    [r.diff.changed.length, "changed"],
    [r.diff.removed.length, "removed"],
  ].filter(([n]) => n);
  return p.length ? p.map(([n, w]) => `${n} ${w}`).join(", ") : "Review settings only";
};

/** How a secret is sent, in words. */
function sentAs(a: Auth): string {
  switch (a.type) {
    case "bearer":
      return "as a bearer token";
    case "basic":
      return "as a user name and password";
    case "header":
      return `in the header ${a.name}`;
    case "query":
      return `in the query parameter ${a.name}`;
    case "client_credentials":
      return `as the secret of the OAuth client ${a.client_id}, which gets its token at ${a.token_url}`;
    default:
      return "";
  }
}

/** Scheme, host and port of an address, which is what a secret is bound to. */
function hostOf(url: string): string {
  try {
    return new URL(url).origin;
  } catch {
    return url;
  }
}

/**
 * The credential that calls of this revision would carry. What the tools can do at the API depends
 * on it as much as on their definition, so it is part of what a reviewer approves.
 */
function CredentialPanel({ r }: { r: Revision }) {
  const c = r.credential;
  // A replica of 0.1 answers without it.
  if (!c) return null;
  const who = c.by ? ` by ${named(c.by)} on ${when(c.at ?? "")}` : c.at ? ` on ${when(c.at)}. The version that did it did not note who` : "";
  const host = <span className="mono">{c.origin}</span>;
  const calls = <span className="mono">{hostOf(r.base_url)}</span>;
  let says: ReactNode;
  let warns: ReactNode = null;
  // Said beside any other warning: the token address is another name for the machine of the API itself.
  let sameMachine: ReactNode = null;
  const i = c.identity;
  if (i && i.mode === "token_exchange") {
    const to = c.tokens_sent_to;
    const address = to?.address ?? i.token_url;
    says = (
      <>
        The API sees each caller as themselves. Every caller's sign-in token is sent to{" "}
        {address ? <span className="mono">{address}</span> : <>the token address that the issuer publishes, which could not be read just now</>}
        {to?.published && address && <> (the token address that the issuer publishes; none is written here)</>}
        {to?.encrypted === false && (
          <>
            {" "}
            <strong>not encrypted</strong>
          </>
        )}
        , where the gateway exchanges it as the client <span className="mono">{i.client_id}</span>
        {i.audience && (
          <>
            , for the audience <span className="mono">{i.audience}</span>
          </>
        )}
        {i.scope && (
          <>
            , with the scope <span className="mono">{i.scope}</span>
          </>
        )}
        . Only sign-ins from <span className="mono">{i.issuer}</span> are exchanged, and a call with an agent's key is refused. Set{who}.
      </>
    );
    if (!c.stored) warns = <>The client secret is not stored, so no call can be made yet.</>;
    else if (to?.encrypted === false)
      warns = (
        <>
          The way to the token address is plain http. The gateway takes that only inside the networks it was opened for, and whoever can read
          that network can read every caller's sign-in token and the client secret.
        </>
      );
    if (to?.same_machine)
      sameMachine = (
        <>
          The token address leads to the same machine as the API: both reach <span className="mono">{to.same_machine.at}</span>. Every
          caller's sign-in token is sent to the token address, and the API must never be given it. Approve only if what answers there is
          your sign-in provider, and not the API under another name. The record of your approval will say that you were shown this.
        </>
      );
  } else if (i && i.mode === "user_connection") {
    const plain = [i.authorization_url, i.token_url, i.revocation_url].filter((a) => a?.startsWith("http://"));
    // An upstream MCP server where each person signs in names the server that every token is for.
    const server = !!i.resource;
    says = (
      <>
        {server
          ? "The server sees each caller as themselves, with the account that the person signed in with there."
          : "The API sees each caller as themselves, with an account that the person connects."}{" "}
        A person signs in at <span className="mono">{i.authorization_url}</span> and gives the access. The gateway gets tokens at{" "}
        <span className="mono">{i.token_url}</span> as the client <span className="mono">{i.client_id}</span>
        {i.scope ? (
          <>
            , asking for the scope <span className="mono">{i.scope}</span> for every person
          </>
        ) : (
          <>, asking for no scope by name, so the API decides what it gives</>
        )}
        , keeps them encrypted and renews them.{" "}
        {i.revocation_url ? (
          <>
            When a connection ends it hands them back at <span className="mono">{i.revocation_url}</span>.
          </>
        ) : (
          <>No address is set to hand tokens back, so a connection that ends here stays valid at the {server ? "server" : "API"} until it runs out there.</>
        )}{" "}
        {server && (
          <>
            Every token is asked for <span className="mono">{i.resource_as || i.resource}</span> and sent to{" "}
            <span className="mono">{i.resource}</span> only.{" "}
            {i.found_at ? (
              <>
                The gateway read these addresses from the server itself, at <span className="mono">{i.found_at}</span>, and reads them again at
                every check: if the server names others later, nobody new is signed in until a reviewer has looked.
              </>
            ) : (
              <>These addresses were written by hand, so the gateway does not compare them with what the server publishes.</>
            )}{" "}
            The tools below were listed with the reading account, which no call ever goes out with.{" "}
          </>
        )}
        A call by a person who has not connected does not run and says where to connect. A call with an agent's key is refused unless an
        administrator connected an account for that agent. Set{who}.
      </>
    );
    if (!c.stored) warns = <>The client secret is not stored, so nobody can connect an account yet.</>;
    else if (plain.length)
      warns = (
        <>
          {plain.length === 1 ? "One address is" : "Some addresses are"} plain http: <span className="mono">{plain.join(", ")}</span>. The gateway
          takes that only inside the networks it was opened for, and whoever can read that network can read what passes: the client secret and
          every person's tokens.
        </>
      );
  } else if (i) {
    says = <>The API is to see each caller as themselves, in a way that this version of the gateway does not know ({i.mode}).</>;
    warns = <>This version does not call a service with that setting. A newer version wrote it.</>;
  } else if (c.sent) {
    says = (
      <>
        Calls carry a secret {sentAs(c.auth)}, only to {host}. Stored{who}.
      </>
    );
  } else if (c.stored && c.auth.type !== "none") {
    says = <>A secret is stored for {host}, and calls of this revision do not carry it.</>;
    warns = (
      <>
        This revision calls {calls}, and the secret was stored for {host}. The gateway sends a secret only to the host it was stored for, so these
        calls go out without one until it is stored again.
      </>
    );
  } else if (c.auth.type !== "none") {
    says = <>Calls go out without a credential.</>;
    warns = <>The service is set to send a secret {sentAs(c.auth)}, but none is stored.</>;
  } else if (c.stored) {
    says = <>Calls go out without a credential. A secret is still stored for {host} and is not sent.</>;
  } else {
    says = <>Calls go out without a credential.{c.at && ` One was removed${who}.`}</>;
  }
  return (
    <Panel
      title="Credential"
      note={
        <>
          {says}
          {r.status === "pending" &&
            " This is part of what you approve. If it is stored again, replaced or removed before you decide, the approval is refused and you are asked to look again."}{" "}
          <small>Credential version {c.version}.</small>
        </>
      }
    >
      {warns && (
        <p className="notice bad" role="status">
          {warns}
        </p>
      )}
      {sameMachine && (
        <p className="notice bad" role="status">
          {sameMachine}
        </p>
      )}
    </Panel>
  );
}

export function Reviews() {
  const { data, error } = useApi<Row[]>("/revisions");
  return (
    <Page title="Reviews" note="Definitions waiting for a decision. Agents keep the approved version until then.">
      <Problem text={error} />
      {data?.length === 0 && <Empty><p>Nothing is waiting.</p></Empty>}
      {!!data?.length && (
        <Panel>
          <table>
            <thead>
              <tr>
                <th>Service</th>
                <th>Change</th>
                <th>Submitted</th>
              </tr>
            </thead>
            <tbody>
              {data.map((r) => (
                <tr key={r.id}>
                  <td>
                    <a href={`#/revisions/${r.id}`}>
                      {r.service}, revision {r.number}
                    </a>
                  </td>
                  <td>
                    {summary(r)}{" "}
                    {r.diff?.changed.some((c) => c.security.length > 0) && <Badge tone="bad">needs a close look</Badge>}
                  </td>
                  <td>
                    {r.origin === "drift" ? "Found by the gateway" : named(r.created_by)}
                    <small>{when(r.created_at)}</small>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      )}
    </Page>
  );
}

const tone = { info: "plain", warning: "warn", high: "bad" } as const;
const rank = { read: 0, write: 1, destructive: 2 } as const;
/** A declaration that asks for less caution than the gateway applies, and that no reviewer has accepted. */
const claim = (d: Declared | null | undefined, risk: Risk) => !!d && !d.in_force && rank[d.risk] < rank[risk];
/** A declared preview that no reviewer has accepted. It would let one form of the call skip the confirmation. */
const previewClaim = (d: Declared | null | undefined) => !!d && !!d.preview && !d.preview_accepted;
const classWords: Record<EffectClass, string> = {
  read: "Changes nothing",
  reversible: "Can be undone",
  compensable: "Can be made good, and a trace remains",
  irreversible: "Cannot be undone",
};
/** A reviewer's declaration in a sentence, with whose word it is. */
function said(d: ReviewerDeclared, names: Map<string, string>) {
  const undoes = d.undo ? ` with ${names.get(d.undo) ?? d.undo}${d.within_spoken ? ` for ${d.within_spoken}` : ""}` : "";
  const elsewhere = !d.undo && (d.class === "reversible" || d.class === "compensable") ? ", but not through the gateway" : "";
  return `${classWords[d.class]}${undoes}${elsewhere}. Declared by the reviewer, not by the vendor: ${reviewer(d.by)}.`;
}

/**
 * Whether a call of a vendor's tool can be undone. An MCP server has no way to say it, so a reviewer here can,
 * and wherever that is shown it is shown as the reviewer's word.
 */
function ReviewerSays({
  name,
  now,
  before,
  others,
  names,
  editable,
  onDeclare,
}: {
  name: string;
  now?: ReviewerDeclared | null;
  before?: ReviewerDeclared | null;
  others: string[];
  names: Map<string, string>;
  editable: boolean;
  onDeclare: (d: { class: EffectClass; undo?: string; within?: string } | null) => void;
}) {
  const [cls, setCls] = useState<EffectClass | "">(now?.class ?? "");
  const [undo, setUndo] = useState(now?.undo ?? "");
  const [within, setWithin] = useState(now?.within ?? "");
  const undoable = cls === "reversible" || cls === "compensable";
  const same = !!now && cls === now.class && (undoable ? undo : "") === (now.undo ?? "") && (undoable && undo ? within : "") === (now.within ?? "");
  return (
    <div className="effect">
      <h4>Whether it can be undone</h4>
      {now ? (
        <p>{said(now, names)}</p>
      ) : (
        <p className="note">
          An MCP server has no way to say whether a call of this tool can be undone, so an approver is told that nobody said. A reviewer can declare it here. Wherever it is shown,
          it reads “declared by the reviewer, not by the vendor”, with the reviewer's name.
        </p>
      )}
      {before && !now && (
        <p className="note">
          For the text before this one it was declared: {said(before, names)} The vendor has since changed this tool or the tool that undoes it, so that holds no longer. Declare it
          again if it is still true.
        </p>
      )}
      {editable && (
        <p className="actions">
          <select aria-label={`What a call of ${name} does`} value={cls} onChange={(x) => setCls(x.target.value as EffectClass | "")}>
            <option value="">Nothing declared</option>
            <option value="read">Changes nothing</option>
            <option value="reversible">Can be undone</option>
            <option value="compensable">Can be made good</option>
            <option value="irreversible">Cannot be undone</option>
          </select>
          {undoable && (
            <select aria-label={`The tool that undoes ${name}`} value={undo} onChange={(x) => setUndo(x.target.value)}>
              <option value="">Not with a tool of this server</option>
              {others.map((o) => (
                <option key={o} value={o}>
                  with {names.get(o) ?? o}
                </option>
              ))}
            </select>
          )}
          {undoable && undo && (
            <select aria-label={`For how long ${name} can be undone`} value={within} onChange={(x) => setWithin(x.target.value)}>
              <option value="">No time stated</option>
              {within && !["PT1H", "P1D", "P7D", "P30D"].includes(within) && <option value={within}>{within}</option>}
              <option value="PT1H">for 1 hour</option>
              <option value="P1D">for 1 day</option>
              <option value="P7D">for 7 days</option>
              <option value="P30D">for 30 days</option>
            </select>
          )}
          {cls !== "" && !same && (
            <button type="button" onClick={() => onDeclare({ class: cls, undo: undoable && undo ? undo : undefined, within: undoable && undo && within ? within : undefined })}>
              Declare
            </button>
          )}
          {now && (
            <button type="button" className="quiet" onClick={() => onDeclare(null)}>
              Take the declaration away
            </button>
          )}
        </p>
      )}
    </div>
  );
}

/** Anything in a declaration that waits for a reviewer. */
const waiting = (d: Declared | null | undefined, risk: Risk) => claim(d, risk) || previewClaim(d);

function Effect({
  declared,
  risk,
  accepted,
  editable,
  onAccept,
}: {
  declared?: Declared | null;
  risk: Risk;
  accepted: boolean;
  editable: boolean;
  onAccept: (what: "all" | "class" | "none") => void;
}) {
  if (!declared)
    return (
      <div className="effect">
        <h4>Declared effect</h4>
        <p className="note">
          The API definition says nothing about what this operation does (no <span className="mono">x-effect</span>), so the risk comes from the HTTP method
          and the wording.
        </p>
      </div>
    );
  return (
    <div className={`effect ${waiting(declared, risk) ? "claim" : ""}`}>
      <h4>Declared effect</h4>
      <p>
        <b>{declared.class}</b>: {declared.summary}.
      </p>
      {declared.preview && (
        <p>
          <b>Preview</b>: the definition says that a call with <span className="mono">{declared.preview.parameter}</span> set to{" "}
          <span className="mono">{JSON.stringify(declared.preview.value)}</span> changes nothing.{" "}
          {declared.preview_accepted
            ? "A reviewer accepted the preview, so such a call is not confirmed. It is logged as a preview."
            : "Nobody has accepted the preview, so such a call is confirmed like the real one, and agents are not told that there is a preview."}
        </p>
      )}
      <p className="note">
        {declared.in_force
          ? accepted
            ? `A reviewer accepted the declared class, ${declared.class}. The risk follows it, and agents are told the class.`
            : `The risk on this page matches the declared class, ${declared.class}, so agents are told the class.`
          : claim(declared, risk)
            ? `The API's author asks for this to count as ${declared.risk}. It stays ${risk}, and agents are not told the class, until a reviewer accepts.`
            : "The risk on this page was set by hand and differs from the declared class, so agents are not told the class."}
      </p>
      {editable && (waiting(declared, risk) || accepted) && (
        <p className="actions">
          {waiting(declared, risk) && (
            <button type="button" onClick={() => onAccept("all")}>
              {declared.preview ? "Accept the class and the preview" : "Accept the declaration"}
            </button>
          )}
          {declared.preview && (claim(declared, risk) || declared.preview_accepted) && (
            <button type="button" className="quiet" onClick={() => onAccept("class")}>
              Accept the class only
            </button>
          )}
          {accepted && (
            <button type="button" className="quiet" onClick={() => onAccept("none")}>
              Withdraw the acceptance
            </button>
          )}
        </p>
      )}
    </div>
  );
}

function Detail({
  tool,
  before,
  description,
  editable,
  onDescription,
  children,
}: {
  tool: Tool;
  before?: Tool;
  description: string;
  editable: boolean;
  onDescription: (d: string | undefined) => void;
  children?: ReactNode;
}) {
  const [text, setText] = useState(description);
  const b = tool.binding;
  return (
    <div className="detail">
      {tool.findings.length > 0 && (
        <ul className="findings">
          {tool.findings.map((f, i) => (
            <li key={i}>
              <Badge tone={tone[f.severity]}>{f.severity}</Badge> {f.message}
            </li>
          ))}
        </ul>
      )}
      {before && before.description !== tool.description && (
        <div className="compare">
          <div>
            <h4>Approved description</h4>
            <p>{before.description}</p>
          </div>
          <div className="new">
            <h4>New description</h4>
            <p>{tool.description}</p>
          </div>
        </div>
      )}
      <label className="field">
        <span>What agents read</span>
        <textarea rows={3} value={text} disabled={!editable} onChange={(e) => setText(e.target.value)} />
      </label>
      {editable && text !== description && (
        <p className="actions">
          <button type="button" onClick={() => onDescription(text === tool.description ? undefined : text)}>
            Use this text
          </button>
          <button type="button" className="quiet" onClick={() => setText(tool.description)}>
            Back to the original
          </button>
        </p>
      )}
      {children}
      <dl>
        <dt>Calls</dt>
        <dd className="mono">{b.method ? `${b.method} ${b.path}` : `MCP tool ${String(b.tool ?? b.name ?? tool.name)}`}</dd>
        {tool.sensitive.length > 0 && (
          <>
            <dt>Sensitive fields</dt>
            <dd>
              {tool.sensitive.map((s) => (
                <span key={`${s.direction}${s.path}`} className="tag mono">
                  {s.path} ({s.class}, {s.direction})
                </span>
              ))}
            </dd>
          </>
        )}
        <dt>Pinned as</dt>
        <dd className="mono">{tool.hash.slice(0, 24)}…</dd>
      </dl>
      <details>
        <summary>Input schema</summary>
        <pre>{JSON.stringify(tool.input_schema, null, 2)}</pre>
      </details>
    </div>
  );
}

export function RevisionPage({ id, me }: { id: string; me: Me }) {
  const { data: r, error, reload } = useApi<Revision>(`/revisions/${id}`);
  const [filter, setFilter] = useState<"all" | "attention" | "changed">("all");
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const act = useAction();
  const effective = useMemo(() => new Map(r?.effective.map((e) => [e.name, e])), [r]);
  if (!r) return <Page title="Revision"><Problem text={error} /></Page>;

  const can = (...roles: string[]) => me.roles.some((x) => x === "admin" || roles.includes(x));
  const pending = r.status === "pending";
  const editable = pending && can("publisher", "reviewer");
  const setCredential = !!r.credential?.set_by_you;
  const mine = me.two_person_review && ([r.created_by, ...r.edited_by, ...(r.contributors ?? [])].includes(me.label) || setCredential);
  // An upstream MCP server where each person signs in lists its tools for the reading account, and
  // whoever connected that account is among the authors of what was read.
  const readsWithAccount = r.service.kind === "mcp" && r.credential?.identity?.mode === "user_connection";
  const changes = new Map(r.diff?.changed.map((c) => [c.name, c]));
  const added = new Set(r.diff?.added);
  const attention = (t: Tool) => {
    const e = effective.get(t.name);
    return t.findings.some((f) => f.severity !== "info") || !!changes.get(t.name)?.security.length || (!!e && waiting(e.declared, e.risk));
  };
  const tools = r.catalog.tools.filter(
    (t) =>
      (filter === "all" || (filter === "attention" ? attention(t) : changes.has(t.name) || added.has(t.name))) &&
      `${t.name} ${t.title} ${t.description}`.toLowerCase().includes(query.toLowerCase()),
  );
  const patch = (name: string, change: Override) =>
    act.run(async () => {
      await api("PATCH", `/revisions/${id}`, { overrides: { [name]: { ...r.overrides[name], ...change } } });
      await reload();
    });
  const declare = (name: string, d: { class: EffectClass; undo?: string; within?: string } | null) =>
    act.run(async () => {
      await api("PATCH", `/revisions/${id}`, { declared: { [name]: d } });
      await reload();
    });
  const decide = (what: "approve" | "reject") =>
    act.run(async () => {
      // An approval says that the warning about the token address was on the page it was given from.
      const shown = what === "approve" && r.credential?.tokens_sent_to?.same_machine ? { same_machine_seen: true } : {};
      await api("POST", `/revisions/${id}/${what}`, { note, content_hash: r.content_hash, ...shown });
      go(`/services/${r.service.id}`);
    });
  const on = r.effective.filter((e) => e.enabled);

  return (
    <Page
      title={
        <>
          {r.service.name}, revision {r.number} <StatusBadge status={r.status} />
        </>
      }
      note={
        <>
          {r.origin === "drift" ? "Found by the gateway" : `Submitted by ${named(r.created_by)}`} on {when(r.created_at)}. Calls go to{" "}
          <span className="mono">{r.base_url}</span>.
          {!!r.contributors?.length &&
            ` Its content was read from an address chosen by, ${readsWithAccount ? "with a reading account connected by, " : ""}or in a check asked for by: ${r.contributors.map((c) => named(c)).join(", ")}.`}
          {r.origin === "drift" &&
            r.service.kind === "http" &&
            r.service.source_set_by?.length === 0 &&
            " Nobody is on record as having chosen the source of this service, so two-person review cannot count that person."}
        </>
      }
    >
      <Problem text={act.error} />
      {r.previous_base_url && r.previous_base_url !== r.base_url && (
        <p className="notice bad">
          The host changes from <span className="mono">{r.previous_base_url}</span>. The stored credential stays behind until someone enters it again.
        </p>
      )}
      <CredentialPanel r={r} />
      {!!r.rules?.length && (
        <Panel title="Rules on arguments that this touches" note="These rules are about a tool whose input this revision changes or takes away.">
          <ul className="changes" data-rules-touched>
            {r.rules.map((x) => (
              <li key={`${x.server} ${x.state} ${x.rule} ${x.tool}`}>
                <a href={`#/servers/${x.server}`}>{x.server}</a>, {x.state}: {x.sentence} <span className="mono">({x.rule}, {x.tool})</span>{" "}
                {x.removed ? (
                  <Badge tone="warn">the tool goes, so the rule holds nothing</Badge>
                ) : x.gone.length ? (
                  <Badge tone="bad">
                    names {x.gone.join(", ")}, which the tool no longer has: once this is live, every call of the tool waits for a person until the rules are changed
                  </Badge>
                ) : (
                  <Badge>the arguments it names stay</Badge>
                )}
              </li>
            ))}
          </ul>
        </Panel>
      )}
      {r.diff && (
        <Panel title="Compared with what is live">
          <ul className="changes">
            {r.diff.changed.map((c) => (
              <li key={c.name}>
                <button type="button" className="link mono" onClick={() => setOpen(c.name)}>
                  {c.name}
                </button>{" "}
                changed: {c.fields.join(", ")}
                {c.security.map((x) => (
                  <Badge key={x} tone="bad">
                    {x}
                  </Badge>
                ))}
                {c.breaking.map((x) => (
                  <Badge key={x} tone="warn">
                    {x}
                  </Badge>
                ))}
              </li>
            ))}
            {r.diff.added.length > 0 && (
              <li>
                Added: <span className="mono">{r.diff.added.join(", ")}</span>
              </li>
            )}
            {r.diff.removed.length > 0 && (
              <li>
                Removed: <span className="mono">{r.diff.removed.join(", ")}</span>
              </li>
            )}
            <li className="note">{num(r.diff.unchanged)} unchanged</li>
          </ul>
        </Panel>
      )}
      <Panel
        title={`${on.length} of ${r.catalog.tools.length} tools on`}
        note={`About ${num(on.reduce((a, e) => a + e.est_tokens, 0))} tokens of context when all are listed.`}
        actions={
          <>
            <input type="search" placeholder="Find a tool" aria-label="Find a tool" value={query} onChange={(e) => setQuery(e.target.value)} />
            <select value={filter} aria-label="Show" onChange={(e) => setFilter(e.target.value as typeof filter)}>
              <option value="all">All tools</option>
              <option value="attention">Needs attention</option>
              {r.diff && <option value="changed">Added or changed</option>}
            </select>
          </>
        }
      >
        <div className="scroll">
          <table className="tools">
            <thead>
              <tr>
                <th>On</th>
                <th>Tool</th>
                <th>Risk</th>
                <th>Declared effect</th>
                <th>Findings</th>
                <th className="n">Quality</th>
              </tr>
            </thead>
            <tbody>
              {tools.slice(0, 300).map((t) => {
                const e = effective.get(t.name);
                if (!e) return null;
                const worst = (["high", "warning"] as const).find((s) => t.findings.some((f) => f.severity === s));
                return (
                  <Fragment key={t.name}>
                    <tr className={e.enabled ? "" : "off"}>
                      <td>
                        <input
                          type="checkbox"
                          aria-label={`${t.name} is on`}
                          checked={e.enabled}
                          disabled={!editable || act.busy}
                          onChange={(x) => patch(t.name, { enabled: x.target.checked })}
                        />
                      </td>
                      <td>
                        <button type="button" className="link" aria-expanded={open === t.name} onClick={() => setOpen(open === t.name ? null : t.name)}>
                          <span className="mono">{e.exposed_name}</span>
                        </button>
                        {added.has(t.name) && <Badge tone="good">new</Badge>}
                        {changes.has(t.name) && <Badge tone="warn">changed</Badge>}
                        <small className="clip">{e.description}</small>
                      </td>
                      <td>
                        {editable ? (
                          <select
                            className={`risk ${e.risk}`}
                            aria-label={`Risk of ${t.name}`}
                            value={e.risk}
                            disabled={act.busy}
                            onChange={(x) =>
                              patch(t.name, { risk: x.target.value === t.risk ? undefined : (x.target.value as Risk), accept_effect: undefined, accept_preview: undefined })
                            }
                          >
                            <option value="read">read</option>
                            <option value="write">write</option>
                            <option value="destructive">destructive</option>
                          </select>
                        ) : (
                          <RiskBadge risk={e.risk} />
                        )}
                      </td>
                      <td>
                        {e.declared ? (
                          <>
                            {e.declared.class} {waiting(e.declared, e.risk) && <Badge tone="warn">claim</Badge>}
                          </>
                        ) : e.reviewer_declared ? (
                          <>
                            {e.reviewer_declared.class} <small>by the reviewer</small>
                          </>
                        ) : (
                          "–"
                        )}
                      </td>
                      <td>{worst ? <Badge tone={tone[worst]}>{t.findings.filter((f) => f.severity !== "info").length} to check</Badge> : "–"}</td>
                      <td className="n">{t.quality}</td>
                    </tr>
                    {open === t.name && (
                      <tr className="open">
                        <td colSpan={6}>
                          <Detail
                            key={r.content_hash}
                            tool={t}
                            before={r.previous?.[t.name]}
                            description={e.description}
                            editable={editable}
                            onDescription={(d) => patch(t.name, { description: d })}
                          >
                            {e.reviewer_declares && (
                              <ReviewerSays
                                key={`${r.content_hash} ${t.name}`}
                                name={t.name}
                                now={e.reviewer_declared}
                                before={e.reviewer_declared_before}
                                others={r.effective.filter((x) => x.reviewer_declares && x.name !== t.name).map((x) => x.name)}
                                names={new Map(r.effective.map((x) => [x.name, x.exposed_name]))}
                                editable={editable && !act.busy}
                                onDeclare={(d) => declare(t.name, d)}
                              />
                            )}
                            {!e.reviewer_declares && <Effect
                              declared={e.declared}
                              risk={e.risk}
                              accepted={!!r.overrides[t.name]?.accept_effect}
                              editable={editable && !act.busy}
                              onAccept={(what) =>
                                patch(
                                  t.name,
                                  what === "none"
                                    ? { accept_effect: undefined, accept_preview: undefined }
                                    : { accept_effect: true, accept_preview: what === "all" && !!e.declared?.preview ? true : undefined, risk: undefined },
                                )
                              }
                            />}
                          </Detail>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
          {tools.length > 300 && <p className="note pad">Showing 300 of {num(tools.length)}. Search to narrow the list.</p>}
          {tools.length === 0 && <p className="note pad">No tools match.</p>}
        </div>
      </Panel>
      {pending && (
        <div className="decide">
          <div>
            <b>Approve exactly what is on this page</b>
            <small className="mono">{r.content_hash.slice(0, 24)}…</small>
            {/* Beside the button, so that nobody approves past the warning without having been told of it. */}
            {r.credential?.tokens_sent_to?.same_machine && <small className="danger">Read the warning under Credential before you approve.</small>}
          </div>
          <input placeholder="Note for the record" aria-label="Note" value={note} onChange={(e) => setNote(e.target.value)} />
          <button type="button" disabled={act.busy || !can("reviewer")} onClick={() => decide("reject")}>
            Reject
          </button>
          <button
            type="button"
            className="primary"
            disabled={act.busy || !can("reviewer") || mine}
            title={mine ? "Two-person review is on, so someone else has to approve this." : ""}
            onClick={() => decide("approve")}
          >
            Approve and publish
          </button>
        </div>
      )}
      {pending && mine && (
        <p className="notice">
          {setCredential
            ? "Two-person review is on. You set the credential that calls of this revision would carry, and it is part of what is approved, so someone else has to approve it."
            : "Two-person review is on. You worked on this revision, so someone else has to approve it. Choosing the address its content was read from, asking for the check that found it, and storing, replacing or removing its credential count as working on it."}
        </p>
      )}
    </Page>
  );
}
