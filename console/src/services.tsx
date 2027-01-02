import { type ReactNode, useEffect, useRef, useState } from "react";
import { ApiError, type Auth, type Identity, type Me, type Service, type Settings, type SignInFound, api } from "./api";
import { AtUpstream, Reason, Resume, may, stopsChanged, useFresh } from "./agents";
import { ServiceConnections, cameBack, connect, keptThere, useArrival } from "./connections";
import { Badge, Confirm, Copy, Empty, Field, Modal, Page, Panel, Problem, Shown, StatusBadge, count, go, num, slugify, useAction, useApi, when, named } from "./ui";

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

/** Addresses, each under what it is for. They are long, so each has a line of its own at every width. */
function Where({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="where">
      {rows.map(([what, address]) => (
        <div key={what}>
          <dt>{what}</dt>
          <dd>{address}</dd>
        </div>
      ))}
    </dl>
  );
}

const typed = (x?: string) => <span className="mono">{x ?? ""}</span>;
/** What the gateway says about a failure, closed as a sentence where it is not one yet. */
const sentence = (m: string) => (/[.!?]$/.test(m.trim()) ? m.trim() : `${m.trim()}.`);
const plainHttp = (addresses: (string | undefined)[]) => addresses.filter((a): a is string => !!a?.startsWith("http://"));

/** How the sign-in server takes the client secret, where it takes it both ways. */
function SecretWay({ ways, way, onWay }: { ways: ("basic" | "post")[]; way: "basic" | "post"; onWay: (w: "basic" | "post") => void }) {
  if (ways.length < 2) return null;
  return (
    <Field label="The secret is sent">
      <select value={way} onChange={(e) => onWay(e.target.value as "basic" | "post")}>
        <option value="basic">In the Authorization header</option>
        <option value="post">In the form</option>
      </select>
    </Field>
  );
}

/**
 * The second step of registering an MCP server that asks each person to sign in: what the gateway
 * read from the server about where, and the client that an operator registered there.
 */
function SignInStep({
  name,
  found,
  stale,
  busy,
  error,
  onBack,
  onAgain,
  onRegister,
}: {
  name: string;
  found: SignInFound;
  stale: boolean;
  busy: boolean;
  error: string;
  onBack: () => void;
  onAgain: () => void;
  onRegister: (client: string, secret: string, way: "basic" | "post") => void;
}) {
  const [client, setClient] = useState("");
  const [secret, setSecret] = useState("");
  const [way, setWay] = useState<"basic" | "post">(found.client_auth[0] ?? "basic");
  const plain = plainHttp([found.authorization_url, found.token_url, found.revocation_url]);
  const others = found.others ?? [];
  const can = found.client_auth.length > 0;
  // The step takes the place of the first one in a dialog that is open: it is read from its top,
  // addresses first, and a reader that follows the focus starts there too.
  const top = useRef<HTMLParagraphElement>(null);
  useEffect(() => {
    top.current?.closest("dialog")?.scrollTo(0, 0);
    top.current?.focus({ preventScroll: true });
  }, []);
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        onRegister(client, secret, way);
      }}
    >
      <p className="note" ref={top} tabIndex={-1}>
        {name || "This server"} answers only to a person who signed in there. So each person will sign in with their own account, and the
        server sees who is calling. The gateway read where people sign in from the server itself. Look at the addresses before you go on:
        your people will type their passwords there.
      </p>
      <Where
        rows={[
          ["People sign in at", typed(found.authorization_url)],
          ["The gateway gets tokens at", typed(found.token_url)],
          ["Tokens are handed back at", found.revocation_url ? typed(found.revocation_url) : "Nowhere: the server names no address for that."],
          ["The sign-in server calls itself", typed(found.issuer)],
          ["Every person is asked for", found.scope ? typed(found.scope) : "No scope by name, so the server decides what it gives."],
          ["Read from", typed(found.found_at)],
        ]}
      />
      {others.length > 0 && (
        <p className="note">
          The server names {others.length === 1 ? "one more sign-in server" : `${others.length} more sign-in servers`}:{" "}
          <span className="mono">{others.join(", ")}</span>. The gateway uses the first one, shown above.
        </p>
      )}
      {plain.length > 0 && (
        <p className="notice bad" role="status">
          {plain.length === 1 ? "One address is" : "Some addresses are"} plain http: <span className="mono">{plain.join(", ")}</span>. The gateway
          takes that only inside the networks it was opened for, and whoever can read that network can read what passes: the client secret
          and every person's tokens.
        </p>
      )}
      <Shown
        label="Redirect address to register at the sign-in server"
        hint="Register the gateway as a client there, with a client secret and exactly this address. Then fill in what you were given."
      >
        <span className="copyable">
          <span className="mono">{found.redirect_uri}</span> <Copy text={found.redirect_uri} />
        </span>
      </Shown>
      {can ? (
        <>
          <div className="row">
            <Field label="Client ID" hint="The gateway's own client at the sign-in server.">
              <input value={client} onChange={(e) => setClient(e.target.value)} required />
            </Field>
            <Field label="Client secret" hint="Encrypted at rest. It is sent to the token address only.">
              <input type="password" autoComplete="off" value={secret} onChange={(e) => setSecret(e.target.value)} required />
            </Field>
          </div>
          <SecretWay ways={found.client_auth} way={way} onWay={setWay} />
        </>
      ) : (
        <p className="notice bad" role="status">
          The sign-in server takes a client secret in neither of the two ways that this version knows, in the Authorization header or in the
          form. So the gateway cannot be its client yet, and this server cannot be registered this way.
        </p>
      )}
      <Problem text={error} />
      <footer>
        <p className="note">Next, an administrator connects one account to read the tool list with. Nothing reaches agents until a reviewer approved it.</p>
        <button type="button" className="quiet" onClick={onBack}>
          Back
        </button>
        {stale ? (
          <button type="button" className="primary" disabled={busy} onClick={onAgain}>
            {busy ? "Reading…" : "Read the addresses again"}
          </button>
        ) : (
          <button type="submit" className="primary" disabled={busy || !can}>
            {busy ? "Reading…" : "Register"}
          </button>
        )}
      </footer>
    </form>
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
  // An MCP server that asks each person to sign in: what the gateway read from it about where.
  const [found, setFound] = useState<SignInFound | null>(null);
  // The server named other addresses by the time the client was sent. They are read again before anything is stored.
  const [stale, setStale] = useState(false);
  const service = () => ({
    name,
    slug: slug || slugify(name),
    owner,
    kind: from === "mcp" ? "mcp" : "http",
    source_url: from === "url" ? url : "",
    spec: from === "file" ? spec : "",
    base_url: from === "mcp" ? url : base,
  });
  const submit = () =>
    run(async () => {
      try {
        const r = await api<{ revision: string }>("POST", "/services", { ...service(), auth, secret });
        go(`/revisions/${r.revision}`);
      } catch (e) {
        const asks = e instanceof ApiError && from === "mcp" ? (e.body as { sign_in?: SignInFound } | null)?.sign_in : undefined;
        if (!asks) throw e;
        setFound(asks);
        setStale(false);
      }
    });
  const register = (client: string, clientSecret: string, way: "basic" | "post") =>
    run(async () => {
      try {
        const identity = { mode: "user_connection", client_id: client, client_auth: way };
        const r = await api<{ id: string }>("POST", "/services", { ...service(), identity, secret: clientSecret, sign_in_mark: found?.mark });
        go(`/services/${r.id}`);
      } catch (e) {
        if (e instanceof ApiError && e.status === 409) setStale(true);
        throw e;
      }
    });
  if (found)
    return (
      <Modal title="This server asks each person to sign in" onClose={onClose}>
        <SignInStep
          key={found.mark}
          name={name}
          found={found}
          stale={stale}
          busy={busy}
          error={error}
          onBack={() => setFound(null)}
          onAgain={() => void submit()}
          onRegister={register}
        />
      </Modal>
    );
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
          <Field
            label="MCP endpoint"
            hint="Streamable HTTP. The gateway reads the tool list and pins it for review. For a server where each person signs in with their own account, leave the credential at none: the gateway reads where people sign in and shows you."
          >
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
                      {/* First, because it is what decides whether a call goes out at all. */}
                      {s.stopped && (
                        <>
                          <Badge tone="bad">stopped</Badge>{" "}
                        </>
                      )}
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
/**
 * With two-person review, another way for the calls to reach the API under tools that are in use
 * waits for a second person: another credential or none, another host, where people sign in, and
 * where callers' tokens are exchanged. A new secret alone does not.
 */
const waitsForSecond = (s: Service, me: Me) => me.two_person_review && !!s.live;

function ExchangeFields({ id, secret, onId, onSecret, s, me }: { id: Identity; secret: string; onId: (i: Identity) => void; onSecret: (s: string) => void; s: Service; me: Me }) {
  return (
    <>
      <p className="note">
        The gateway exchanges each caller's own sign-in at your identity provider for a token that the API takes (OAuth 2.0 Token Exchange, RFC
        8693). The API then applies that person's own permissions. A call with an agent's key has no person behind it and is refused.
      </p>
      {waitsForSecond(s, me) && (
        <p className="notice">
          Two-person review is on, and tools of this service are in use. Every caller's sign-in token is sent where this setting says, so
          whatever you change here but the client secret waits for a second person. Until then calls go on as they are.
          {s.identity?.mode === "user_connection" ? " Approved, every account that people connected ends." : ""}
        </p>
      )}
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
/** What changing the sign-in setting of a service does, said before anybody does it. */
function changeSays(s: Service, me: Me, reader: boolean): string {
  const connected = s.identity?.mode === "user_connection";
  const ends = `every one of those connections ends,${reader ? " the reading account too," : ""} and each person connects again`;
  if (waitsForSecond(s, me))
    return `Two-person review is on, and tools of this service are in use. So whatever you change here but the client secret waits for a second person, and nothing changes until then.${connected ? ` Approved, ${ends}.` : ""}`;
  return `People have connected accounts under the settings as they are. If you change anything here but the client secret, ${ends}.`;
}

function ConnectionFields({ id, secret, onId, onSecret, s, me }: { id: Identity; secret: string; onId: (i: Identity) => void; onSecret: (s: string) => void; s: Service; me: Me }) {
  const back = `${me.public_url}/api/connections/callback/${s.slug}`;
  return (
    <>
      <p className="note">
        Each person signs in at the API once and lets the gateway act for them there (OAuth 2.0 authorization code with PKCE). The gateway keeps
        what it gets encrypted, renews it, and uses it only for that person's own calls. A call by a person who has not connected does not run
        and says where to connect. A call with an agent's key is refused, unless an administrator connected an account for that agent.
      </p>
      {(s.identity?.mode === "user_connection" || waitsForSecond(s, me)) && <p className="notice">{changeSays(s, me, false)}</p>}
      <Shown label="Redirect address to register at the API" hint="The API sends a person back to this address and to no other. Register it for the gateway's client there, exactly as written.">
        <span className="copyable">
          <span className="mono">{back}</span> <Copy text={back} />
        </span>
      </Shown>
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

/**
 * The gateway's client at the sign-in server of an upstream MCP server, where the gateway read the
 * addresses itself. They are shown and not typed: with `take`, the ones the server names now.
 */
function ReadSignInFields({
  id,
  secret,
  onId,
  onSecret,
  s,
  me,
  take,
}: {
  id: Identity;
  secret: string;
  onId: (i: Identity) => void;
  onSecret: (s: string) => void;
  s: Service;
  me: Me;
  take?: Service["sign_in_moved"];
}) {
  const back = `${me.public_url}/api/connections/callback/${s.slug}`;
  const at = take ?? id;
  return (
    <>
      {take ? (
        <p className="notice" role="status">
          {waitsForSecond(s, me)
            ? "Two-person review is on, so the addresses that the server names now wait for a second person once you save, and nothing changes until then. Approved, the service holds them, every"
            : "The service will hold the addresses that the server names now. Every"}{" "}
          account that was connected at the old ones ends, the reading account too, and each person connects again. The gateway reads the
          server once more when you save: if it names yet other addresses by then, nothing is stored.
        </p>
      ) : (
        <p className="notice">{changeSays(s, me, true)}</p>
      )}
      <Where
        rows={[
          ["People sign in at", typed(at.authorization_url)],
          ["The gateway gets tokens at", typed(at.token_url)],
          ["Tokens are handed back at", at.revocation_url ? typed(at.revocation_url) : "Nowhere: the server names no address for that."],
          ["The sign-in server calls itself", typed(at.issuer)],
        ]}
      />
      <Shown label="Redirect address registered at the sign-in server" hint="The sign-in server sends a person back to this address and to no other.">
        <span className="copyable">
          <span className="mono">{back}</span> <Copy text={back} />
        </span>
      </Shown>
      <div className="row">
        <Field label="Client ID" hint="The gateway's own client at the sign-in server.">
          <input value={id.client_id ?? ""} onChange={(e) => onId({ ...id, client_id: e.target.value })} required />
        </Field>
        <Field label="Client secret" hint="Encrypted at rest. It is sent to the token address only.">
          <input type="password" autoComplete="off" value={secret} onChange={(e) => onSecret(e.target.value)} required />
        </Field>
      </div>
      <Field label="The secret is sent">
        <select value={id.client_auth ?? "basic"} onChange={(e) => onId({ ...id, client_auth: e.target.value as "basic" | "post" })}>
          <option value="basic">In the Authorization header</option>
          <option value="post">In the form</option>
        </select>
      </Field>
    </>
  );
}

const EXCHANGE: Identity = { mode: "token_exchange", token_url: "", client_id: "", issuer: "", audience: "", scope: "" };
const CONNECTION: Identity = { mode: "user_connection", authorization_url: "", token_url: "", client_id: "", scope: "", revocation_url: "", issuer: "", client_auth: "basic" };
const SETTABLE = ["token_exchange", "user_connection"];

function CredentialForm({ s, me, onDone, take }: { s: Service; me: Me; onDone: () => void; take?: Service["sign_in_moved"] }) {
  const [auth, setAuth] = useState<Auth>(s.auth);
  // A mode of a later version cannot be edited here: the form starts from token exchange then.
  const [id, setId] = useState<Identity | null>(s.identity ? (SETTABLE.includes(s.identity.mode) ? s.identity : EXCHANGE) : null);
  const [secret, setSecret] = useState("");
  const { busy, error, run } = useAction();
  // Token exchange and a connected account are chosen here for an HTTP API. An upstream MCP server is called with the
  // service's credential, or it was registered as one where each person signs in, and stays one.
  const choice = s.kind === "http";
  // The gateway read this server's sign-in addresses itself: they are not typed here.
  const read = s.kind === "mcp" && id?.mode === "user_connection" && !!s.identity?.found_at;
  return (
    <Modal title={take ? "Take the addresses the server names now" : hasCredential(s) ? "Replace the credential" : "Set the credential"} onClose={onDone}>
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          // With the addresses left out the gateway reads them from the server, and stores them only if they are the ones shown here.
          const taken = take && id ? { identity: { mode: id.mode, client_id: id.client_id, client_auth: id.client_auth }, secret, sign_in_mark: take.mark } : null;
          const body = taken ?? (id ? { identity: id, secret } : { auth, secret });
          // Where a second person has to look first, the gateway takes it and says that it waits. The page then shows it.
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
        {read && id ? (
          <ReadSignInFields id={id} secret={secret} onId={setId} onSecret={setSecret} s={s} me={me} take={take} />
        ) : id?.mode === "user_connection" ? (
          <>
            {s.kind === "mcp" && (
              <p className="note">
                The sign-in addresses of this server were written by hand. The gateway does not compare them with what the server publishes.
              </p>
            )}
            <ConnectionFields id={id} secret={secret} onId={setId} onSecret={setSecret} s={s} me={me} />
          </>
        ) : id ? (
          <ExchangeFields id={id} secret={secret} onId={setId} onSecret={setSecret} s={s} me={me} />
        ) : (
          <>
            {waitsForSecond(s, me) && (
              <p className="notice">
                Two-person review is on, and tools of this service are in use. What the calls carry decides what those tools can do at the
                API, so another kind of credential, another host or none at all waits for a second person, and calls go on as they are
                until then. A new secret of the same kind is in effect at once.
                {s.identity?.mode === "user_connection" ? " Approved, every account that people connected ends." : ""}
              </p>
            )}
            <AuthFields auth={auth} secret={secret} onAuth={setAuth} onSecret={setSecret} />
          </>
        )}
        <Problem text={error} />
        <footer>
          <button type="submit" className="primary" disabled={busy}>
            {take ? "Take these addresses" : "Save credential"}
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
  if (i.mode === "user_connection" && i.resource) {
    return (
      <>
        This server sees each caller as themselves, with the account that the person signed in with there. A person signs in at{" "}
        {typed(i.authorization_url)}, and the gateway gets and renews tokens at {typed(i.token_url)} as the client {typed(i.client_id)}
        {i.scope ? <> with the scope {typed(i.scope)}</> : null}. Every token is asked for {typed(i.resource_as || i.resource)} and sent to{" "}
        {typed(i.resource)} only.{" "}
        {i.found_at ? (
          <>The gateway read these addresses from the server ({typed(i.found_at)}) and reads them again at every check.</>
        ) : (
          <>These addresses were written by hand, so they are not compared with what the server publishes.</>
        )}{" "}
        A call by a person who has not connected does not run and says where to connect. A call with an agent's key is refused unless an
        administrator connected an account for that agent.
      </>
    );
  }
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
  if (c.by) return <> {verb} by {named(c.by)} on {when(c.at)}.</>;
  return (
    <>
      {" "}
      {verb} on {when(c.at)}. The version that stored it did not note who did. <a href="#/audit/service.credential">The audit log</a> has the record.
    </>
  );
}

/**
 * The one account that the gateway lists the tools of an upstream MCP server with, where each
 * person signs in there. An administrator connects it. No call ever goes out with it.
 */
function ReadingAccount({ s, me, word, reload }: { s: Service; me: Me; word: string; reload: () => Promise<void> }) {
  const { busy, error, run } = useAction();
  const r = s.reading_account;
  if (!r) return null;
  const admin = me.roles.includes("admin");
  const held = (!!s.sign_in_moved && !s.sign_in_moved.kept_by) || (!!s.credential_change && !s.credential_change.lapsed);
  const said =
    word === "connected"
      ? {
          good: true,
          text: s.pending
            ? `The reading account is connected. What it lists is revision ${s.pending.number}, which is waiting for review.`
            : "The reading account is connected. The checks for changes read the server's tools with it.",
        }
      : word === "connected-unread"
        ? {
            good: false,
            text: `The reading account is connected, and the server's tools could not be listed with it${s.last_check?.message ? `: ${s.last_check.message}` : ""}. Nothing new is up for review. "Check for changes" tries again.`,
          }
        : word
          ? cameBack(word, s.name)
          : null;
  return (
    <Panel
      title="Reading account"
      note="Nothing can be listed at this server without an account. The gateway lists its tools with this one account, for review and to notice changes. It is never used for anybody's call: each caller's calls go out with the account that they signed in with themselves."
    >
      {said && (
        <p className={said.good ? "notice good" : "notice"} role="status">
          {said.text}
        </p>
      )}
      <Problem text={error} />
      <div className="pad">
        {r.connected ? (
          <p>
            Connected{r.account_name || r.account ? <> as <bdi className={r.account_name ? undefined : "mono"}>{r.account_name || r.account}</bdi></> : ""} by{" "}
            {r.made_by === me.label ? "you" : <bdi>{named(r.made_by)}</bdi>} on {when(r.since ?? "")}. {r.used ? `Last used ${when(r.used)}. ` : ""}
            {r.renews
              ? "The gateway renews it by itself."
              : "The server gave nothing to renew it with, so it has to be connected again when it runs out."}
          </p>
        ) : (
          <p>
            Not connected.{" "}
            {s.revisions?.length
              ? "The checks for changes cannot read the server's tools until an administrator connects one."
              : "No tools have been read yet. When an administrator connects it, what it lists is put up for review."}
          </p>
        )}
        {r.waits && <p className="note">An account that was signed in to waits to be confirmed, at the top of this page. Nothing is read with it yet.</p>}
        {s.stopped ? (
          <p className="note">Nobody is sent to sign in while the service is stopped. Start it again first.</p>
        ) : held ? (
          <p className="note">Nobody new is signed in until what is said at the top of this page is decided.</p>
        ) : !admin ? (
          <p className="note">Connecting it needs the admin role.</p>
        ) : !me.through_provider ? (
          <p className="note">
            To connect it, sign in to the console with your company account. The record then names the person who did it, which a session that
            began with an operator token cannot.
          </p>
        ) : (
          <>
            <p className="note">
              You will be sent to {typed(s.identity?.authorization_url)} to sign in.{" "}
              {!s.live && "No reviewer has looked at this address yet: check that it is the vendor's own before you type a password there. "}
              Use an account that sees what your people are to be offered, such as a service account, and not your own. The server is asked to
              have you sign in even if this browser is signed in there, and you are shown the account before anything is read with it.
            </p>
            <button type="button" disabled={busy} onClick={() => run(() => connect({ service: s.slug, reader: true }))}>
              {r.waits ? "Sign in as another account" : r.connected ? "Connect another account" : "Connect the reading account"}
            </button>
          </>
        )}
        {r.connected && admin && r.id && (
          <Confirm
            label="End"
            sure={`The checks for changes cannot read the server's tools until a reading account is connected again. Nobody's calls are affected.${s.stopped ? ` ${keptThere("the server")}` : ""}`}
            onYes={async () => {
              await api("POST", `/connections/${r.id}/end`);
              await reload();
            }}
          />
        )}
      </div>
    </Panel>
  );
}

/**
 * Said at the top of the page after somebody signed in for the reading account. A browser that is
 * signed in at the server can come back as another account than the one that was meant, so the
 * one who signed in is shown the account and says whether it is the reading account. Nothing is
 * read with it before that.
 */
function ReadingAccountWaits({ s, me, reload, say }: { s: Service; me: Me; reload: () => Promise<void>; say: (text: string) => void }) {
  const { busy, error, run } = useAction();
  const w = s.reading_account?.waits;
  if (!w) return null;
  const admin = me.roles.includes("admin");
  const name = w.account_name || w.account;
  const account = name ? <bdi className={w.account_name ? undefined : "mono"}>{name}</bdi> : "an account that the server's token does not name";
  const yes = () =>
    run(async () => {
      const r = await api<{ read: { ok: boolean; revision?: number | null } }>("POST", `/services/${s.id}/confirm-reading-account`, { mark: w.mark });
      say(
        !r.read.ok
          ? 'The reading account is connected, and the server\'s tools could not be listed with it. Nothing new is up for review. "Check for changes" tries again and says why.'
          : r.read.revision
            ? `The reading account is connected. What it lists is revision ${r.read.revision}, which is waiting for review.`
            : "The reading account is connected. The checks for changes read the server's tools with it from now on.",
      );
      await reload();
    });
  const no = () =>
    run(async () => {
      await api("POST", `/services/${s.id}/reject-reading-account`, { mark: w.mark });
      say("That account was not taken. Nothing was read with it.");
      await reload();
    });
  return (
    <div className="notice hold" role="status">
      {w.by_you ? (
        <>
          <p>
            <strong>You signed in as {account}. Is this the reading account?</strong> Nothing has been read with it yet. The gateway would list
            this server's tools with it, for review and to notice changes.
          </p>
          <p>
            A browser that was signed in at the server can come back as your own account.{" "}
            {name
              ? "If this is not the account you meant, say no. Then sign out at the server, or use a private window, and connect again."
              : "The gateway cannot show which account it is. Say yes only if you typed the reading account's name and password just now."}{" "}
            It waits for an hour from {when(w.at)}.
          </p>
        </>
      ) : (
        <p>
          <strong>
            <bdi>{named(w.by)}</bdi> signed in as {account} for the reading account and has not confirmed it yet.
          </strong>{" "}
          Nothing is read with it. Only the person who signed in can say that it is the account they meant. It waits for an hour from{" "}
          {when(w.at)}.
        </p>
      )}
      <Problem text={error} />
      {admin && (
        <div className="actions">
          {w.by_you && (
            <button type="button" className="primary" disabled={busy} onClick={yes}>
              Yes, read the tools with this account
            </button>
          )}
          <button type="button" disabled={busy} onClick={no}>
            {w.by_you ? "No, not this account" : "Turn it down"}
          </button>
        </div>
      )}
    </div>
  );
}

/**
 * Said at the top of the page while an upstream MCP server names other sign-in addresses than the
 * ones the service holds. People type their passwords at that address, so somebody has to look.
 */
function SignInMoved({ s, me, reload, onTake }: { s: Service; me: Me; reload: () => Promise<void>; onTake: () => void }) {
  const [why, setWhy] = useState("");
  const { busy, error, run } = useAction();
  const m = s.sign_in_moved;
  const i = s.identity;
  if (!m || !i) return null;
  const all: [string, string | undefined, string | undefined][] = [
    ["The sign-in server calls itself", i.issuer, m.issuer],
    ["People sign in at", i.authorization_url, m.authorization_url],
    ["The gateway gets tokens at", i.token_url, m.token_url],
    ["Tokens are handed back at", i.revocation_url, m.revocation_url],
  ];
  const differ = all.filter(([, holds, names]) => (holds ?? "") !== (names ?? ""));
  const compared = (
    <dl className="held">
      {differ.map(([what, holds, names]) => (
        <div key={what}>
          <dt>{what}</dt>
          <dd>
            <span>Held here</span> {holds ? typed(holds) : "nowhere"}
          </dd>
          <dd>
            <span>Named now</span> {names ? typed(names) : "nowhere"}
          </dd>
        </div>
      ))}
    </dl>
  );
  if (m.kept_by)
    return (
      <details className="notice">
        <summary>
          This server names other addresses to sign in at than the ones this service holds, since {when(m.since)}.{" "}
          {m.kept_by === me.label ? "You" : <bdi>{named(m.kept_by)}</bdi>} decided that the addresses this service holds stay.
        </summary>
        {compared}
        <p>People are signed in at the addresses this service holds. If the server names yet other addresses later, a reviewer is asked again.</p>
      </details>
    );
  return (
    <div className="notice hold" role="status">
      <p>
        <strong>This server now names other addresses to sign in at than the ones this service holds</strong>, since {when(m.since)}. Nobody new is
        signed in until a reviewer has decided. People who are connected go on, and their tokens are renewed at the addresses this service
        holds. Nothing is sent to the new ones.
      </p>
      {compared}
      <p>
        People type their passwords at the sign-in address. If you do not know why it changed, ask the vendor before you decide. Taking the
        new addresses ends every connection, and each person connects again.
      </p>
      <Problem text={error} />
      <div className="actions">
        <input aria-label="Why, for the record" placeholder="Why, for the record" value={why} onChange={(e) => setWhy(e.target.value)} />
        <button
          type="button"
          disabled={busy}
          onClick={() =>
            run(async () => {
              await api("POST", `/services/${s.id}/keep-sign-in`, { mark: m.mark, note: why });
              await reload();
            })
          }
        >
          Keep the addresses this service holds
        </button>
        {me.roles.includes("admin") && (
          <button type="button" disabled={busy} onClick={onTake}>
            Take the new addresses
          </button>
        )}
      </div>
    </div>
  );
}

/** What a sign-in setting says, part by part, in the order a reviewer reads it. */
const SETTING: [string, (i: Identity) => string | undefined][] = [
  ["People sign in at", (i) => i.authorization_url],
  ["The gateway gets tokens at", (i) => i.token_url],
  ["Tokens are handed back at", (i) => i.revocation_url],
  ["The sign-in server calls itself", (i) => i.issuer],
  ["The gateway's client there", (i) => i.client_id],
  ["The client secret is sent", (i) => (i.client_auth === "post" ? "in the form" : "in the Authorization header")],
  ["Every person is asked for", (i) => i.scope],
  ["Every token is for", (i) => i.resource_as || i.resource],
  ["The addresses were", (i) => (i.resource ? (i.found_at ? `read from ${i.found_at}` : "written by hand") : undefined)],
  ["An answer without the sign-in server's name", (i) => (i.iss_required ? "is refused" : undefined)],
];

/** What a token exchange setting says, part by part, in the order a reviewer reads it. */
const EXCHANGE_SETTING: [string, (i: Identity) => string | undefined][] = [
  ["Every caller's sign-in token is sent to", (i) => i.token_url || "the address that the issuer publishes"],
  ["Sign-ins are exchanged that come from", (i) => i.issuer],
  ["The gateway's client there", (i) => i.client_id],
  ["The exchanged token is for", (i) => i.audience],
  ["It is asked for with the scope", (i) => i.scope],
];

/** How a service's calls reach its API: a shared credential or none, the setting for each caller's own identity, and the host the stored secret is bound to. */
type Reach = { auth: Auth; identity?: Identity | null; origin?: string | null };

/** Who the API sees under a setting, in a few words. */
const seenAs = (r: Reach) =>
  !r.identity
    ? r.auth.type === "none"
      ? "the gateway, without a credential"
      : "the gateway, with one credential for every caller"
    : r.identity.mode === "token_exchange"
      ? "each caller, by exchanging their sign-in token"
      : r.identity.mode === "user_connection"
        ? "each person, with the account they connected"
        : `each caller, in a way this console does not know (${r.identity.mode})`;

/** How one shared credential is sent, in words. Nothing where there is none. */
const sentAs = (a: Auth) =>
  a.type === "none"
    ? undefined
    : a.type === "bearer"
      ? "as a bearer token"
      : a.type === "basic"
        ? "as user name and password (Basic)"
        : a.type === "header"
          ? `in the header ${a.name}`
          : a.type === "query"
            ? `in the query parameter ${a.name}`
            : "as a token that the gateway gets with its own client credentials";

/** What one shared credential says, part by part, in the order a reviewer reads it. */
const SHARED: [string, (a: Auth) => string | undefined][] = [
  ["The credential is sent", sentAs],
  ["The gateway gets that token at", (a) => (a.type === "client_credentials" ? a.token_url : undefined)],
  ["As the client", (a) => (a.type === "client_credentials" ? a.client_id : undefined)],
  ["With the scope", (a) => (a.type === "client_credentials" ? a.scope : undefined)],
];

/** The rows whose values are words of this console, not something an operator typed. */
const WORDS = new Set(["The API sees", "The credential is sent"]);

/** The parts of one way to reach the API, each with how to read it. Its kind names which parts there are. */
function partsOf(r: Reach): { kind: string; parts: [string, string | undefined][] } {
  const i = r.identity;
  if (i?.mode === "token_exchange") return { kind: i.mode, parts: EXCHANGE_SETTING.map(([what, of]) => [what, of(i)]) };
  if (i?.mode === "user_connection") return { kind: i.mode, parts: SETTING.map(([what, of]) => [what, of(i)]) };
  if (i) return { kind: i.mode, parts: [] };
  return { kind: "shared", parts: SHARED.map(([what, of]) => [what, of(r.auth)]) };
}

/**
 * What a setting that waits would change: each part that differs, with what the service holds
 * and what it would hold. Two settings of one kind are compared part by part. Where the kind
 * changes, the parts of the old one go and the parts of the new one come. The host that the
 * stored secret is bound to is a part of every kind.
 */
function changedParts(now: Reach, would: Reach): [string, string | undefined, string | undefined][] {
  const rows: [string, string | undefined, string | undefined][] = [];
  const [held, next] = [partsOf(now), partsOf(would)];
  if (held.kind === next.kind) {
    next.parts.forEach(([what, value], n) => rows.push([what, held.parts[n][1], value]));
  } else {
    rows.push(["The API sees", seenAs(now), seenAs(would)]);
    for (const [what, value] of held.parts) rows.push([what, value, undefined]);
    for (const [what, value] of next.parts) rows.push([what, undefined, value]);
  }
  rows.push(["For calls to", now.origin ?? undefined, would.origin ?? undefined]);
  return rows.filter(([, a, b]) => (a ?? "") !== (b ?? ""));
}

/**
 * Another way for this service's calls to reach the API that waits for a second person: what
 * the service holds and what it would hold, side by side, and the decision. What the calls
 * carry decides what the tools can do at the API, people type their password where a sign-in
 * setting says, and every caller's sign-in token goes where a token exchange setting says.
 */
function CredentialWaits({ s, me, reload }: { s: Service; me: Me; reload: () => Promise<void> }) {
  const [why, setWhy] = useState("");
  const { busy, error, run } = useAction();
  const c = s.credential_change;
  if (!c) return null;
  const connected = s.identity?.mode === "user_connection";
  const kind = c.identity?.mode === "token_exchange" ? "exchange" : c.identity ? "sign-in" : c.auth.type === "none" ? "none" : "shared";
  const rows = changedParts({ auth: s.auth, identity: s.identity, origin: s.credential_origin }, c);
  const reviewer = me.roles.includes("admin") || me.roles.includes("reviewer");
  const own = !!c.stored_by_you && me.two_person_review;
  const decide = (what: "approve" | "reject") =>
    run(async () => {
      await api("POST", `/services/${s.id}/${what}-credential-change`, { mark: c.mark, note: why });
      await reload();
    });
  const shown = (what: string, value?: string) => (value ? (WORDS.has(what) ? value : typed(value)) : "nothing");
  // Stored beside a setting that this service has no more. Whoever decided would say yes to
  // something else than what was shown when it was stored, so there is nothing to approve.
  if (c.lapsed)
    return (
      <div className="notice hold" role="status">
        <p>
          <strong>A change that waited for a second person can no longer be put in effect.</strong>{" "}
          {c.stored_by_you ? "You" : <bdi>{named(c.by)}</bdi>} stored it on {when(c.at)}, beside the setting this service had then. The service has
          another setting now: somebody replaced it, or an older version of the gateway wrote this service and dropped it. Nothing of the
          change is in effect, and nobody can approve it. Take it away, and store it again if it is still wanted.
        </p>
        <dl className="held">
          {rows.map(([what, holds, would], n) => (
            <div key={n}>
              <dt>{what}</dt>
              <dd>
                <span>Held here</span> {shown(what, holds)}
              </dd>
              <dd>
                <span>The change</span> {shown(what, would)}
              </dd>
            </div>
          ))}
        </dl>
        <Problem text={error} />
        {!reviewer ? (
          <p className="note">Taking it away needs the reviewer role.</p>
        ) : (
          <div className="actions">
            <input aria-label="Why, for the record" placeholder="Why, for the record" value={why} onChange={(e) => setWhy(e.target.value)} />
            <button type="button" disabled={busy} onClick={() => decide("reject")}>
              Take it away
            </button>
          </div>
        )}
      </div>
    );
  const ends = connected ? " Every account that is connected ends." : s.identity?.mode === "token_exchange" ? " No caller's sign-in token is exchanged any more." : "";
  return (
    <div className="notice hold" role="status">
      <p>
        <strong>
          {kind === "exchange"
            ? "Another token exchange setting for this service waits for a second person."
            : kind === "sign-in"
              ? "Another sign-in setting for this service waits for a second person."
              : kind === "none"
                ? "Taking this service's credential away waits for a second person."
                : s.identity
                  ? "One shared credential for every caller of this service waits for a second person."
                  : "Another credential for this service's calls waits for a second person."}
        </strong>{" "}
        {c.stored_by_you ? "You" : <bdi>{named(c.by)}</bdi>} stored it on {when(c.at)}.{" "}
        {connected
          ? "Nothing of it is in effect: people who are connected go on, and their tokens are renewed where this service holds. Nobody new is signed in until it is decided."
          : kind === "exchange"
            ? "Nothing of it is in effect: calls go out as they did, and no caller's token is sent where it says until it is decided."
            : kind === "sign-in"
              ? "Nothing of it is in effect: calls go out as they did, and nobody is signed in where it says until it is decided."
              : "Nothing of it is in effect: calls go out as they did until it is decided."}
      </p>
      <dl className="held">
        {rows.map(([what, holds, would], n) => (
          <div key={n}>
            <dt>{what}</dt>
            <dd>
              <span>Held here</span> {shown(what, holds)}
            </dd>
            <dd>
              <span>Would be</span> {shown(what, would)}
            </dd>
          </div>
        ))}
        {rows.length === 0 && (
          <div>
            <dt>The setting</dt>
            <dd>It reads as the one this service holds. Load the page again.</dd>
          </div>
        )}
      </dl>
      <p>
        {kind === "exchange"
          ? `Every caller's sign-in token is sent to the address it names, and what comes back decides what each call may do at the API. Approved, calls are exchanged as it says from then on.${connected ? " Every account that is connected ends." : ""} The client secret that was stored with it is not shown.`
          : kind === "sign-in"
            ? connected
              ? "People type their password at the sign-in address. Approved, every account that is connected ends, and each person connects again under the new setting. The client secret that was stored with it is not shown."
              : "From then on each person signs in with their own account, and types a password at the sign-in address. The client secret that was stored with it is not shown."
            : kind === "none"
              ? `Approved, the calls of this service go out without a credential.${ends}`
              : `What the calls carry decides what this service's tools can do at the API. Approved, every call carries this credential, whoever calls, with the rights it has there.${ends} The secret that was stored with it is not shown.`}
      </p>
      <Problem text={error} />
      {!reviewer ? (
        <p className="note">Deciding about it needs the reviewer role.</p>
      ) : (
        <div className="actions">
          <input aria-label="Why, for the record" placeholder="Why, for the record" value={why} onChange={(e) => setWhy(e.target.value)} />
          {own ? (
            <span className="note">Two-person review is on, and you stored this. Somebody else has to approve it.</span>
          ) : (
            <button type="button" className="primary" disabled={busy} onClick={() => decide("approve")}>
              Approve the new setting
            </button>
          )}
          <button type="button" disabled={busy} onClick={() => decide("reject")}>
            {own ? "Take it back" : "Turn it down"}
          </button>
        </div>
      )}
    </div>
  );
}

/**
 * Stops one service, for the operators who may. What it says is what happens: nothing goes to the
 * API any more, whoever asks, and everything else goes on.
 */
function StopService({ s, onClose }: { s: Service; onClose: () => void }) {
  const [reason, setReason] = useState("");
  const act = useAction();
  // The number is read again while the dialog is open: it is what the operator decides on.
  const { data: now, reload } = useApi<Service>(`/services/${s.id}`);
  useFresh(reload, 2000);
  return (
    <Modal title={`Stop ${s.name}`} onClose={onClose}>
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          if (await act.run(() => api("POST", `/services/${s.id}/stop`, { reason }))) {
            stopsChanged();
            onClose();
          }
        }}
      >
        <p>
          From now on nothing goes to the API of this service, on all replicas within two seconds. Every caller is told that an operator stopped the
          service. A call that waits for an approver does not run, and no call is undone there. Its tools stay listed, and every other service goes on.
          Starting it again takes an administrator.
        </p>
        <AtUpstream n={now?.at_upstream} whose="this service" />
        <Reason value={reason} onChange={setReason} />
        <Problem text={act.error} />
        <footer>
          <button type="button" className="quiet" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="danger solid" disabled={act.busy}>
            Stop service
          </button>
        </footer>
      </form>
    </Modal>
  );
}

/** At the top of a stopped service's page: who stopped it and why, what that means, and the way back. */
function ServiceStopped({ s, me }: { s: Service; me: Me }) {
  const [starting, setStarting] = useState(false);
  const stop = s.stopped;
  if (!stop) return null;
  return (
    <div className="notice hold" role="status" data-stopped="">
      <p>
        <strong>This service is stopped.</strong> <bdi>{named(stop.by)}</bdi> stopped it on {when(stop.at)}: <bdi>{stop.reason}</bdi>
      </p>
      <p>
        Nothing goes to its API. Callers are told that an operator stopped the service, a call that waits for an approver does not run, no call is undone
        there, and the gateway makes no check for changes of its own. Its tools stay listed, and a change that waits can still be decided.
      </p>
      {may(me, "admin") ? (
        <div className="actions">
          <button type="button" onClick={() => setStarting(true)}>
            Start again…
          </button>
        </div>
      ) : (
        <p className="note">Starting it again takes an administrator.</p>
      )}
      {starting && (
        <Resume
          title={`Start ${s.name} again`}
          was={{ subject: `service:${s.id}`, ...stop }}
          path={`/services/${s.id}/start`}
          starts
          onClose={() => setStarting(false)}
        />
      )}
    </div>
  );
}

export function ServicePage({ id, me, query }: { id: string; me: Me; query: string }) {
  const came = useArrival(query);
  const { data: s, error, reload } = useApi<Service>(`/services/${id}`);
  // A stop set or lifted here shows at once.
  useFresh(reload);
  const act = useAction();
  const [stopping, setStopping] = useState(false);
  const [cred, setCred] = useState(false);
  const [take, setTake] = useState(false);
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
                      ? `The check failed: ${sentence(r.message)}`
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
          {s.live && !s.stopped && may(me, "approver") && (
            <button type="button" className="danger" onClick={() => setStopping(true)}>
              Stop this service…
            </button>
          )}
        </>
      }
    >
      <Problem text={act.error} />
      <ServiceStopped s={s} me={me} />
      {stopping && <StopService s={s} onClose={() => setStopping(false)} />}
      {note && <p className="notice">{note}</p>}
      <CredentialWaits s={s} me={me} reload={reload} />
      <SignInMoved s={s} me={me} reload={reload} onTake={() => setTake(true)} />
      <ReadingAccountWaits s={s} me={me} reload={reload} say={setNote} />
      {s.reading_account && !s.revisions?.length && !s.reading_account.connected && !s.reading_account.waits && (
        <p className="notice">
          This server is registered, and none of its tools has been read yet: it answers only to somebody who signed in. The next step is
          below, under Reading account.
        </p>
      )}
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
          The source differs from the live revision. On {when(s.kept_over.at)}, {named(s.kept_over.by)}{" "}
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
                    {r.origin === "drift" ? "Found by the gateway" : named(r.created_by)}
                    <small>{when(r.created_at)}</small>
                  </td>
                  <td>{r.decided_by ? <>{named(r.decided_by)}<small>{when(r.decided_at)}</small></> : "–"}</td>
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
      <ReadingAccount s={s} me={me} word={came.get("reading") ?? ""} reload={reload} />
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
      {(cred || take) && (
        <CredentialForm
          s={s}
          me={me}
          take={take ? s.sign_in_moved : undefined}
          onDone={() => {
            setCred(false);
            setTake(false);
            void reload();
          }}
        />
      )}
    </Page>
  );
}
