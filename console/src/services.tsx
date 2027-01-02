import { type ReactNode, useState } from "react";
import { type Auth, type Identity, type Me, type Service, type Settings, api } from "./api";
import { ServiceConnections } from "./connections";
import { Badge, Confirm, Copy, Empty, Field, Modal, Page, Panel, Problem, StatusBadge, count, go, num, slugify, useAction, useApi, when } from "./ui";

export function AuthFields({ auth, secret, onAuth, onSecret }: { auth: Auth; secret: string; onAuth: (a: Auth) => void; onSecret: (s: string) => void }) {
  const pick = (type: string) => {
    if (type === "header") onAuth({ type, name: "X-Api-Key" });
    else if (type === "query") onAuth({ type, name: "api_key" });
    else if (type === "client_credentials") onAuth({ type, token_url: "", client_id: "", scope: "" });
    else onAuth({ type: type as "none" | "bearer" | "basic" });
  };
  const label = auth.type === "client_credentials" ? "Client secret" : auth.type === "basic" ? "User and password" : "Secret";
  return (
    <>
      <Field label="Credential the gateway sends">
        <select value={auth.type} onChange={(e) => pick(e.target.value)}>
          <option value="none">None</option>
          <option value="bearer">Bearer token</option>
          <option value="header">API key in a header</option>
          <option value="query">API key in the query string</option>
          <option value="basic">Basic authentication</option>
          <option value="client_credentials">OAuth client credentials</option>
        </select>
      </Field>
      {(auth.type === "header" || auth.type === "query") && (
        <Field label={auth.type === "header" ? "Header name" : "Parameter name"}>
          <input value={auth.name} onChange={(e) => onAuth({ ...auth, name: e.target.value })} required />
        </Field>
      )}
      {auth.type === "client_credentials" && (
        <>
          <Field label="Token URL">
            <input type="url" value={auth.token_url} onChange={(e) => onAuth({ ...auth, token_url: e.target.value })} required />
          </Field>
          <div className="row">
            <Field label="Client ID">
              <input value={auth.client_id} onChange={(e) => onAuth({ ...auth, client_id: e.target.value })} required />
            </Field>
            <Field label="Scope">
              <input value={auth.scope} onChange={(e) => onAuth({ ...auth, scope: e.target.value })} />
            </Field>
          </div>
        </>
      )}
      {auth.type !== "none" && (
        <Field label={label} hint="Encrypted at rest and sent only to this service's host. Agents never see it.">
          <input
            type="password"
            autoComplete="off"
            value={secret}
            onChange={(e) => onSecret(e.target.value)}
            placeholder={auth.type === "basic" ? "user:password" : ""}
            required
          />
        </Field>
      )}
    </>
  );
}

function Register({ onClose }: { onClose: () => void }) {
  const [from, setFrom] = useState<"url" | "file" | "mcp">("url");
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [owner, setOwner] = useState("");
  const [url, setUrl] = useState("");
  const [base, setBase] = useState("");
  const [spec, setSpec] = useState("");
  const [auth, setAuth] = useState<Auth>({ type: "none" });
  const [secret, setSecret] = useState("");
  const { busy, error, run } = useAction();
  const submit = () =>
    run(async () => {
      const r = await api<{ revision: string }>("POST", "/services", {
        name,
        slug: slug || slugify(name),
        owner,
        kind: from === "mcp" ? "mcp" : "http",
        source_url: from === "url" ? url : "",
        spec: from === "file" ? spec : "",
        base_url: from === "mcp" ? url : base,
        auth,
        secret,
      });
      go(`/revisions/${r.revision}`);
    });
  return (
    <Modal title="Register a service" onClose={onClose}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <div className="tabs" role="tablist">
          {(
            [
              ["url", "From a URL"],
              ["file", "From a file"],
              ["mcp", "Existing MCP server"],
            ] as const
          ).map(([k, l]) => (
            <button type="button" role="tab" key={k} aria-selected={from === k} onClick={() => setFrom(k)}>
              {l}
            </button>
          ))}
        </div>
        <div className="row">
          <Field label="Name">
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Orders" required autoFocus />
          </Field>
          <Field label="Identifier" hint="Starts every tool name.">
            <input value={slug} onChange={(e) => setSlug(e.target.value)} placeholder={slugify(name) || "orders"} pattern="[a-z0-9]([a-z0-9\-]*[a-z0-9])?" />
          </Field>
        </div>
        {from === "url" && (
          <Field
            label="API or definition URL"
            hint="Point at an OpenAPI or Swagger document, or at the API itself and the gateway looks in the usual places."
          >
            <input type="url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://api.example.com" required />
          </Field>
        )}
        {from === "mcp" && (
          <Field label="MCP endpoint" hint="Streamable HTTP. The gateway reads the tool list and pins it for review.">
            <input type="url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://tools.example.com/mcp" required />
          </Field>
        )}
        {from === "file" && (
          <Field
            label="Definition"
            hint="OpenAPI 3.x or Swagger 2.0 in JSON or YAML. No definition? Record the application in your browser's network panel, export a HAR file, and the gateway infers one from the traffic."
          >
            <input
              type="file"
              accept=".json,.yaml,.yml,.har"
              required
              onChange={async (e) => setSpec((await e.target.files?.[0]?.text()) ?? "")}
            />
          </Field>
        )}
        {from !== "mcp" && (
          <Field label="Base URL" hint="Leave empty to use the one in the definition.">
            <input type="url" value={base} onChange={(e) => setBase(e.target.value)} />
          </Field>
        )}
        <Field label="Owner">
          <input value={owner} onChange={(e) => setOwner(e.target.value)} placeholder="Team or person to ask" />
        </Field>
        <AuthFields auth={auth} secret={secret} onAuth={setAuth} onSecret={setSecret} />
        <Problem text={error} />
        <footer>
          <p className="note">Nothing reaches agents until the result is approved.</p>
          <button type="submit" className="primary" disabled={busy}>
            {busy ? "Reading…" : "Register"}
          </button>
        </footer>
      </form>
    </Modal>
  );
}

export function Services() {
  const { data, error } = useApi<Service[]>("/services");
  const [adding, setAdding] = useState(false);
  const add = (
    <button type="button" className="primary" onClick={() => setAdding(true)}>
      Register a service
    </button>
  );
  return (
    <Page title="Services" note="The APIs and MCP servers the gateway can reach." actions={add}>
      <Problem text={error} />
      {data?.length === 0 && (
        <Empty>
          <p>No services yet. Register an API by its URL and the gateway turns its operations into tools you can review.</p>
        </Empty>
      )}
      {!!data?.length && (
        <Panel>
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th>Service</th>
                  <th>State</th>
                  <th className="n">Tools on</th>
                  <th>By risk</th>
                  <th className="n">Definition quality</th>
                  <th>Last checked</th>
                </tr>
              </thead>
              <tbody>
                {data.map((s) => (
                  <tr key={s.id}>
                    <td>
                      <a href={`#/services/${s.id}`}>{s.name}</a>
                      <small className="mono">
                        {s.slug} · {s.kind === "mcp" ? "MCP server" : "HTTP API"}
                      </small>
                    </td>
                    <td>
                      {s.live ? <Badge tone="good">live</Badge> : <Badge>not live</Badge>}{" "}
                      {s.pending && (
                        <a href={`#/revisions/${s.pending.id}`}>
                          <Badge tone="warn">{s.pending.origin === "drift" ? "changed upstream" : "review"}</Badge>
                        </a>
                      )}{" "}
                      {s.breaker === "open" && <Badge tone="bad">paused after failures</Badge>}
                    </td>
                    <td className="n">{s.live ? `${s.live.tools.enabled} of ${s.live.tools.total}` : "–"}</td>
                    <td>{s.live ? `${s.live.tools.read} read, ${s.live.tools.write} write, ${s.live.tools.destructive} destructive` : "–"}</td>
                    <td className="n">{s.live ? `${s.live.tools.quality}/100` : "–"}</td>
                    <td>{when(s.last_check?.at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
      {adding && <Register onClose={() => setAdding(false)} />}
    </Page>
  );
}

/** The settings of token exchange: where the caller's sign-in is exchanged, and for what. */
function ExchangeFields({ id, secret, onId, onSecret }: { id: Identity; secret: string; onId: (i: Identity) => void; onSecret: (s: string) => void }) {
  return (
    <>
      <p className="note">
        The gateway exchanges each caller's own sign-in at your identity provider for a token that the API takes (OAuth 2.0 Token Exchange, RFC
        8693). The API then applies that person's own permissions. A call with an agent's key has no person behind it and is refused.
      </p>
      <Field
        label="Token URL"
        hint="Every caller's sign-in token is sent there and nowhere else. Leave it empty to use the address that the issuer publishes. It has to start with https:// and cannot be the API's own address."
      >
        <input type="url" value={id.token_url ?? ""} onChange={(e) => onId({ ...id, token_url: e.target.value })} />
      </Field>
      <div className="row">
        <Field label="Client ID" hint="The gateway's own client at the identity provider.">
          <input value={id.client_id ?? ""} onChange={(e) => onId({ ...id, client_id: e.target.value })} required />
        </Field>
        <Field label="Client secret" hint="Encrypted at rest. The API never sees it.">
          <input type="password" autoComplete="off" value={secret} onChange={(e) => onSecret(e.target.value)} required />
        </Field>
      </div>
      <div className="row">
        <Field label="Audience" hint="Whom the exchanged token is for, as the identity provider names the API.">
          <input value={id.audience ?? ""} onChange={(e) => onId({ ...id, audience: e.target.value })} />
        </Field>
        <Field label="Scope">
          <input value={id.scope ?? ""} onChange={(e) => onId({ ...id, scope: e.target.value })} />
        </Field>
      </div>
      <Field label="Issuer" hint="Whose sign-ins are exchanged. Leave it empty if the gateway trusts one issuer only.">
        <input type="url" value={id.issuer ?? ""} onChange={(e) => onId({ ...id, issuer: e.target.value })} />
      </Field>
    </>
  );
}

/** The settings of an account that each person connects: where they sign in at the API, and where the gateway gets and renews tokens. */
function ConnectionFields({ id, secret, onId, onSecret, s, me }: { id: Identity; secret: string; onId: (i: Identity) => void; onSecret: (s: string) => void; s: Service; me: Me }) {
  const back = `${me.public_url}/api/connections/callback/${s.slug}`;
  return (
    <>
      <p className="note">
        Each person signs in at the API once and lets the gateway act for them there (OAuth 2.0 authorization code with PKCE). The gateway keeps
        what it gets encrypted, renews it, and uses it only for that person's own calls. A call by a person who has not connected does not run
        and says where to connect. A call with an agent's key is refused, unless an administrator connected an account for that agent.
      </p>
      {s.identity?.mode === "user_connection" && (
        <p className="notice">
          People have connected accounts under the settings as they are. If you change anything here but the client secret, every one of those
          connections ends, and each person connects again.
        </p>
      )}
      <Field label="Redirect address to register at the API" hint="The API sends a person back to this address and to no other. Register it for the gateway's client there, exactly as written.">
        <span className="copyable">
          <span className="mono">{back}</span> <Copy text={back} />
        </span>
      </Field>
      <Field label="Authorization URL" hint="Where a person signs in at the API and gives the access. It has to start with https://.">
        <input type="url" value={id.authorization_url ?? ""} onChange={(e) => onId({ ...id, authorization_url: e.target.value })} required />
      </Field>
      <Field label="Token URL" hint="Where the gateway gets the tokens and renews them. It has to start with https://.">
        <input type="url" value={id.token_url ?? ""} onChange={(e) => onId({ ...id, token_url: e.target.value })} required />
      </Field>
      <div className="row">
        <Field label="Client ID" hint="The gateway's own client at the API.">
          <input value={id.client_id ?? ""} onChange={(e) => onId({ ...id, client_id: e.target.value })} required />
        </Field>
        <Field label="Client secret" hint="Encrypted at rest. It is sent to the token URL only.">
          <input type="password" autoComplete="off" value={secret} onChange={(e) => onSecret(e.target.value)} required />
        </Field>
      </div>
      <div className="row">
        <Field label="Scope" hint="What the gateway asks for, for every person. Ask for what the tools need and no more.">
          <input value={id.scope ?? ""} onChange={(e) => onId({ ...id, scope: e.target.value })} />
        </Field>
        <Field label="The secret is sent">
          <select value={id.client_auth ?? "basic"} onChange={(e) => onId({ ...id, client_auth: e.target.value as "basic" | "post" })}>
            <option value="basic">In the Authorization header</option>
            <option value="post">In the form</option>
          </select>
        </Field>
      </div>
      <Field label="Revocation URL" hint="Where the gateway hands tokens back when a connection ends. Leave it empty if the API has none.">
        <input type="url" value={id.revocation_url ?? ""} onChange={(e) => onId({ ...id, revocation_url: e.target.value })} />
      </Field>
      <Field label="Issuer" hint="The name that the API's sign-in server gives itself in its answers, if it gives one. An answer that names another is refused.">
        <input value={id.issuer ?? ""} onChange={(e) => onId({ ...id, issuer: e.target.value })} />
      </Field>
    </>
  );
}

const EXCHANGE: Identity = { mode: "token_exchange", token_url: "", client_id: "", issuer: "", audience: "", scope: "" };
const CONNECTION: Identity = { mode: "user_connection", authorization_url: "", token_url: "", client_id: "", scope: "", revocation_url: "", issuer: "", client_auth: "basic" };
const SETTABLE = ["token_exchange", "user_connection"];

function CredentialForm({ s, me, onDone }: { s: Service; me: Me; onDone: () => void }) {
  const [auth, setAuth] = useState<Auth>(s.auth);
  // A mode of a later version cannot be edited here: the form starts from token exchange then.
  const [id, setId] = useState<Identity | null>(s.identity ? (SETTABLE.includes(s.identity.mode) ? s.identity : EXCHANGE) : null);
  const [secret, setSecret] = useState("");
  const { busy, error, run } = useAction();
  // Each caller's own identity is for an HTTP API. An upstream MCP server is called with the service's credential.
  const choice = s.kind === "http";
  return (
    <Modal title={hasCredential(s) ? "Replace the credential" : "Set the credential"} onClose={onDone}>
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          const body = id ? { identity: id, secret } : { auth, secret };
          if (await run(() => api("PUT", `/services/${s.id}/credential`, body))) onDone();
        }}
      >
        {choice && (
          <Field label="Who the API sees">
            <select
              value={id ? id.mode : "gateway"}
              onChange={(e) => {
                const same = s.identity?.mode === e.target.value ? s.identity : null;
                setId(e.target.value === "token_exchange" ? (same ?? EXCHANGE) : e.target.value === "user_connection" ? (same ?? CONNECTION) : null);
                setSecret("");
              }}
            >
              <option value="gateway">The gateway, for every caller</option>
              <option value="token_exchange">Each caller as themselves, by token exchange</option>
              <option value="user_connection">Each caller as themselves, with an account they connect</option>
            </select>
          </Field>
        )}
        {id?.mode === "user_connection" ? (
          <ConnectionFields id={id} secret={secret} onId={setId} onSecret={setSecret} s={s} me={me} />
        ) : id ? (
          <ExchangeFields id={id} secret={secret} onId={setId} onSecret={setSecret} />
        ) : (
          <AuthFields auth={auth} secret={secret} onAuth={setAuth} onSecret={setSecret} />
        )}
        <Problem text={error} />
        <footer>
          <button type="submit" className="primary" disabled={busy}>
            Save credential
          </button>
        </footer>
      </form>
    </Modal>
  );
}

function SettingsForm({ s, onDone }: { s: Service; onDone: () => void }) {
  const [v, setV] = useState<Settings>(s.settings);
  const [source, setSource] = useState(s.source_url);
  const [saved, setSaved] = useState(false);
  const { busy, error, run } = useAction();
  const n = (k: "timeout_ms" | "max_response_bytes" | "retries") => (e: { target: { value: string } }) => setV({ ...v, [k]: Number(e.target.value) });
  return (
    <form
      className="pad"
      onSubmit={async (e) => {
        e.preventDefault();
        if (await run(() => api("PATCH", `/services/${s.id}`, { settings: v, source_url: source }))) {
          setSaved(true);
          onDone();
        }
      }}
      onChange={() => setSaved(false)}
    >
      <div className="row">
        <Field label="Timeout (ms)">
          <input type="number" min={100} max={600000} value={v.timeout_ms} onChange={n("timeout_ms")} />
        </Field>
        <Field label="Largest response (bytes)">
          <input type="number" min={1024} max={33554432} value={v.max_response_bytes} onChange={n("max_response_bytes")} />
        </Field>
        <Field label="Retries" hint="Only for calls that are safe to repeat.">
          <input type="number" min={0} max={5} value={v.retries} onChange={n("retries")} />
        </Field>
      </div>
      {s.kind === "http" && (
        <Field label="Definition URL" hint="Checked for changes on a schedule. Empty turns the check off.">
          <input type="url" value={source} onChange={(e) => setSource(e.target.value)} />
        </Field>
      )}
      <label className="check">
        <input type="checkbox" checked={v.quarantine_on_drift} onChange={(e) => setV({ ...v, quarantine_on_drift: e.target.checked })} />
        <span>
          Withhold a tool as soon as its definition changes upstream
          <small>Otherwise agents keep the approved version while the change waits for review.</small>
        </span>
      </label>
      <Problem text={error} />
      <footer>
        {saved && <span className="note">Saved.</span>}
        <button type="submit" disabled={busy}>
          Save settings
        </button>
      </footer>
    </form>
  );
}

const hasCredential = (s: Service) => s.auth.type !== "none" || !!s.credential_origin || !!s.identity;

/** What the service page says about whose identity the API sees. Addresses and names that an operator typed
 *  are set in the fixed-width face, which breaks anywhere: a long address must not make a phone's page wider. */
function identityNote(i: Identity): ReactNode {
  const typed = (x?: string) => <span className="mono">{x ?? ""}</span>;
  if (i.mode === "user_connection") {
    return (
      <>
        The API sees each caller as themselves, with the account that the person connected. A person signs in at {typed(i.authorization_url)},
        and the gateway gets and renews tokens at {typed(i.token_url)} as the client {typed(i.client_id)}
        {i.scope ? <> with the scope {typed(i.scope)}</> : null}. A call by a person who has not connected does not run and says where to
        connect. A call with an agent's key is refused unless an administrator connected an account for that agent.
      </>
    );
  }
  if (i.mode !== "token_exchange") {
    return <>The API is to see each caller as themselves in a way this version does not know ({typed(i.mode)}), so it does not call this service.</>;
  }
  return (
    <>
      The API sees each caller as themselves. The gateway exchanges the caller's sign-in at{" "}
      {i.token_url ? typed(i.token_url) : "the token address that the issuer publishes"} as the client {typed(i.client_id)}
      {i.audience ? <> for the audience {typed(i.audience)}</> : null}
      {i.scope ? <> with the scope {typed(i.scope)}</> : null}. A call with an agent's key is refused.
    </>
  );
}

/** Who last changed the credential, as far as the gateway has it on record. */
function CredentialChange({ s }: { s: Service }) {
  const c = s.credential_changed;
  if (!c) return null;
  const verb = c.stored ? "Last stored" : "Removed";
  if (c.by) return <> {verb} by {c.by} on {when(c.at)}.</>;
  return (
    <>
      {" "}
      {verb} on {when(c.at)}. The version that stored it did not note who did. <a href="#/audit/service.credential">The audit log</a> has the record.
    </>
  );
}

export function ServicePage({ id, me }: { id: string; me: Me }) {
  const { data: s, error, reload } = useApi<Service>(`/services/${id}`);
  const act = useAction();
  const [cred, setCred] = useState(false);
  const [note, setNote] = useState("");
  if (!s) return <Page title="Service"><Problem text={error} /></Page>;
  // With two-person review on, a publisher does not change the credential under tools in use.
  const adminOnly = me.two_person_review && !!s.live && !me.roles.includes("admin");
  const t = s.live?.tools;
  // Whether the revision that waits is the one to decide about the difference from the source.
  const held = !!s.pending && (s.pending.origin === "drift" || s.pending.catalog === s.drift?.catalog);
  return (
    <Page
      title={s.name}
      note={
        <span className="mono">
          {s.live?.base_url ?? s.slug}
          {s.owner && ` · ${s.owner}`}
        </span>
      }
      actions={
        <>
          <button
            type="button"
            disabled={act.busy}
            onClick={() =>
              act.run(async () => {
                const r = await api<{ result: string; message: string } | null>("POST", `/services/${s.id}/check`, {});
                setNote(
                  r?.result === "changed"
                    ? `The source differs from the live revision. ${r.message || "Nothing new was put up for review: the difference already waits, or a reviewer decided against it."}`
                    : r?.result === "error"
                      ? `The check failed. ${r.message}`
                      : "No changes upstream.",
                );
                await reload();
              })
            }
          >
            Check for changes
          </button>
          {s.live && (
            <button
              type="button"
              disabled={act.busy}
              onClick={() => act.run(async () => go(`/revisions/${(await api<{ revision: string }>("POST", `/services/${s.id}/edit`, {})).revision}`))}
            >
              Change tools
            </button>
          )}
          {s.pending && (
            <a className="button primary" href={`#/revisions/${s.pending.id}`}>
              Review revision {s.pending.number}
            </a>
          )}
        </>
      }
    >
      <Problem text={act.error} />
      {note && <p className="notice">{note}</p>}
      {s.drift && (
        <p className="notice">
          The source has differed from the live revision since {when(s.drift.since)}, and no reviewer has decided about it.{" "}
          {s.settings.quarantine_on_drift
            ? `${num(s.drift.tools.length)} ${s.drift.tools.length === 1 ? "tool is" : "tools are"} withheld from agents until a reviewer decides about the change. Until then the source address and the quarantine setting stay as they are.`
            : "Agents keep the approved version. Quarantine is off for this service."}
          {held
            ? ` Revision ${s.pending?.number} holds the change and is waiting for review.`
            : s.pending
              ? ` Revision ${s.pending.number}, which is waiting for review, is about something else. A reviewer can also decide to keep the live revision as it is.`
              : " No revision holds the change now. The next check that can read the source puts it up for review. A reviewer can also decide to keep the live revision as it is."}
          {!held && (
            <>
              {" "}
              <Confirm
                label="Keep the live revision"
                sure={`What the source says is not taken, and is not put up for review again unless it changes.${s.settings.quarantine_on_drift ? " The withheld tools go back into service as they were approved." : ""}`}
                onYes={async () => {
                  await api("POST", `/services/${s.id}/keep-live`, { catalog: s.drift?.catalog, note: "" });
                  await reload();
                }}
              />
            </>
          )}
        </p>
      )}
      {!s.drift && s.kept_over && s.last_check?.result === "changed" && (
        <p className="note">
          The source differs from the live revision. On {when(s.kept_over.at)}, {s.kept_over.by}{" "}
          {s.kept_over.how === "rejected" ? "rejected that change" : "decided to keep the live revision"}, so that content is not put up for review again
          while this revision is live.
          {s.kept_over.carried_to && " The decision was made for the revision before this one, which was the same in its address, its tools and its settings."}
        </p>
      )}
      {t && (
        <div className="tiles">
          <div>
            <span>Tools on</span>
            <b>{num(t.enabled)}</b>
            <small>of {num(t.total)} in the definition</small>
          </div>
          <div>
            <span>Can change data</span>
            <b>{num(t.write + t.destructive)}</b>
            <small>{num(t.destructive)} destructive</small>
          </div>
          <div>
            <span>Definition quality</span>
            <b>{t.quality}</b>
            <small>out of 100</small>
          </div>
          <div>
            <span>Context cost</span>
            <b>{num(t.tokens)}</b>
            <small>estimated tokens to list every tool</small>
          </div>
        </div>
      )}
      <Panel title="Revisions" note="Every definition the gateway has seen, and who decided on it.">
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>Revision</th>
                <th>State</th>
                <th>Submitted</th>
                <th>Decided</th>
                <th>Note</th>
              </tr>
            </thead>
            <tbody>
              {s.revisions?.map((r) => (
                <tr key={r.id}>
                  <td>
                    <a href={`#/revisions/${r.id}`}>
                      {r.number} ({count(r.tools, "tool")})
                    </a>
                  </td>
                  <td>
                    <StatusBadge status={r.status} />
                  </td>
                  <td>
                    {r.origin === "drift" ? "Found by the gateway" : r.created_by}
                    <small>{when(r.created_at)}</small>
                  </td>
                  <td>{r.decided_by ? <>{r.decided_by}<small>{when(r.decided_at)}</small></> : "–"}</td>
                  <td>{r.note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
      <Panel
        title="Credential"
        note={
          <>
            {s.identity
              ? identityNote(s.identity)
              : s.auth.type === "none"
                ? "Calls go out without a credential."
                : (
                    <>
                      Sent as {s.auth.type.replace("_", " ")}, only to {s.credential_origin ? <span className="mono">{s.credential_origin}</span> : "nowhere yet"}.
                    </>
                  )}
            <CredentialChange s={s} />
            {adminOnly && " This service is live and two-person review is on, so changing the credential needs the admin role."}
          </>
        }
        actions={
          adminOnly ? undefined : (
            <button type="button" onClick={() => setCred(true)}>
              {hasCredential(s) ? "Replace" : "Set"}
            </button>
          )
        }
      >
        {s.tokens_sent_to?.same_machine ? (
          <p className="notice bad" role="status">
            The token address leads to the same machine as this service's API: both reach{" "}
            <span className="mono">{s.tokens_sent_to.same_machine.at}</span>. Every caller's sign-in token is sent to the token address, and
            the API must never be given it. If what answers there is not your sign-in provider, replace the setting.
          </p>
        ) : null}
      </Panel>
      {s.identity?.mode === "user_connection" && <ServiceConnections s={s} me={me} />}
      <Panel title="Settings">
        <SettingsForm key={s.id} s={s} onDone={reload} />
      </Panel>
      <Confirm
        label="Delete service"
        sure="This removes the service and all its revisions."
        onYes={async () => {
          await api("DELETE", `/services/${s.id}`);
          go("/services");
        }}
      />
      {cred && (
        <CredentialForm
          s={s}
          me={me}
          onDone={() => {
            setCred(false);
            void reload();
          }}
        />
      )}
    </Page>
  );
}
