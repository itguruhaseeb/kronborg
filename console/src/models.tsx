import { useState } from "react";
import { may } from "./agents";
import { type Me, api } from "./api";
import { Badge, Confirm, Copy, Empty, Field, Modal, Page, Panel, Problem, list, num, slugify, useAction, useApi, when, named, labelled } from "./ui";

type Format = "openai" | "anthropic";
interface Price {
  input: number;
  output: number;
  cached_input?: number;
}
interface Provider {
  id: string;
  slug: string;
  name: string;
  format: Format;
  base_url: string;
  models: string[];
  prices: Record<string, Price>;
  usage_in_stream: boolean;
  credential: { stored: boolean; host: string | null; by: string | null; at: string | null; usable: boolean };
  /** Another address, kind or credential that waits for a second person. */
  credential_change?: {
    base_url: string;
    format: Format;
    credential: "new" | "removed" | "kept";
    by: string;
    at: string;
    mark: string;
    lapsed: boolean;
    stored_by_you?: boolean;
  } | null;
  routes: string[];
  breaker: string;
}
interface Rule {
  subject: string;
  models: string[];
}
interface Route {
  id: string;
  slug: string;
  name: string;
  enabled: boolean;
  providers: string[];
  access: Rule[];
  default_max_output: number;
  provider_list: { id: string; slug: string; name: string; format: Format; models: string[] }[];
  endpoints: { openai: string | null; anthropic: string | null };
  attention: { subject: string; why: string }[];
  /** Providers of the list that get no prompt: they have another address or key than the route let in. Only under two-person review. */
  held_back?: { id: string; slug: string; name: string }[];
  providers_change?: {
    providers: { id: string; slug: string | null; name: string | null; base_url: string | null; format: Format | null; adds: boolean }[];
    by: string;
    at: string;
    mark: string;
    lapsed: boolean;
    stored_by_you?: boolean;
  } | null;
}
interface Used {
  tokens: number;
  input_tokens: number;
  output_tokens: number;
  cached_tokens: number;
  cost: number;
  requests: number;
  estimated_requests: number;
  reserved_tokens: number;
}
interface Budget {
  daily_tokens: number;
  daily_cost: number | null;
}
interface BudgetRow {
  id: string;
  slug: string;
  name: string;
  owner: string;
  budget: Budget;
  used: Used;
}
interface Budgets {
  resets_in_seconds: number;
  agents: BudgetRow[];
  others: { subject: string; used: Used }[];
}

const KIND: Record<Format, string> = { openai: "OpenAI format", anthropic: "Anthropic format" };
const ADDRESS: Record<Format, string> = { openai: "https://api.openai.com/v1", anthropic: "https://api.anthropic.com" };
const money = (n: number) => n.toLocaleString(undefined, { style: "currency", currency: "USD", maximumFractionDigits: n > 0 && n < 1 ? 4 : 2 });
const who = (s: string | null) => named(s, (s ?? "").replace(/^operator:/, ""));

function ProviderForm({ from, onClose, onDone }: { from: Provider | null; onClose: () => void; onDone: () => void }) {
  const [name, setName] = useState(from?.name ?? "");
  const [slug, setSlug] = useState(from?.slug ?? "");
  const [format, setFormat] = useState<Format>(from?.format ?? "openai");
  const [address, setAddress] = useState(from?.base_url ?? "");
  const [models, setModels] = useState(from?.models.join("\n") ?? "");
  const [secret, setSecret] = useState("");
  const [inStream, setInStream] = useState(from?.usage_in_stream ?? true);
  const [prices, setPrices] = useState<Record<string, { input: string; output: string; cached: string }>>(
    Object.fromEntries(
      Object.entries(from?.prices ?? {}).map(([m, p]) => [m, { input: String(p.input), output: String(p.output), cached: p.cached_input == null ? "" : String(p.cached_input) }]),
    ),
  );
  const act = useAction();
  const names = list(models.replace(/,/g, "\n"));
  const moved = from?.credential.stored && address.trim() !== from.base_url;
  return (
    <Modal title={from ? `Edit ${from.name}` : "Add a model provider"} onClose={onClose} wide>
      <form
        className="pad"
        onSubmit={async (e) => {
          e.preventDefault();
          const priced = Object.fromEntries(
            names
              .filter((m) => prices[m]?.input && prices[m]?.output)
              .map((m) => [m, { input: Number(prices[m].input), output: Number(prices[m].output), ...(prices[m].cached ? { cached_input: Number(prices[m].cached) } : {}) }]),
          );
          const body = { slug: slug || slugify(name), name, format, base_url: address.trim(), models: names, prices: priced, usage_in_stream: inStream };
          const ok = await act.run(() => (from ? api("PUT", `/model-providers/${from.id}`, body) : api("POST", "/model-providers", secret ? { ...body, secret } : body)));
          if (ok) onDone();
        }}
      >
        <div className="row">
          <Field label="Name">
            <input value={name} onChange={(e) => setName(e.target.value)} required maxLength={80} />
          </Field>
          <Field label="Identifier" hint="Short, for routes and the audit log.">
            <input className="mono" value={slug} placeholder={slugify(name)} onChange={(e) => setSlug(slugify(e.target.value))} />
          </Field>
        </div>
        <div className="row">
          <Field label="Speaks" hint="The gateway passes requests on as they come. It does not translate between the two.">
            <select value={format} onChange={(e) => setFormat(e.target.value as Format)}>
              <option value="openai">OpenAI format (chat completions)</option>
              <option value="anthropic">Anthropic format (messages)</option>
            </select>
          </Field>
          <Field label="Address" hint={`What you would give this provider's SDK as its base URL, for example ${ADDRESS[format]}`}>
            <input className="mono" type="url" value={address} onChange={(e) => setAddress(e.target.value)} placeholder={ADDRESS[format]} required />
          </Field>
        </div>
        {moved && (
          <p className="notice">The stored credential is bound to the address it was stored for. After this change it is not sent until you store it again.</p>
        )}
        <Field label="Models" hint="One name on each line, as the provider spells them. Only these can be called, and a route can narrow them further.">
          <textarea className="mono" rows={4} value={models} onChange={(e) => setModels(e.target.value)} required />
        </Field>
        {!from && (
          <Field label="API key" hint="Sealed at once and never shown again. It is sent only to the address above. You can also store it later.">
            <input type="password" autoComplete="off" value={secret} onChange={(e) => setSecret(e.target.value)} />
          </Field>
        )}
        {format === "openai" && (
          <label className="check">
            <input type="checkbox" checked={inStream} onChange={(e) => setInStream(e.target.checked)} />
            <span>
              Ask for token usage in streamed answers
              <small>Turn this off for a server that speaks the OpenAI format but rejects the option. Usage of streamed answers is then estimated.</small>
            </span>
          </label>
        )}
        {names.length > 0 && (
          <details open={Object.keys(prices).length > 0}>
            <summary>Prices, if agents should have a budget in money</summary>
            <p className="note">In US dollars for a million tokens, as your contract says. The gateway ships no price list. A model without a price costs nothing here.</p>
            {names.map((m) => {
              const p = prices[m] ?? { input: "", output: "", cached: "" };
              const put = (k: "input" | "output" | "cached", v: string) => setPrices({ ...prices, [m]: { ...p, [k]: v } });
              return (
                <fieldset key={m}>
                  <legend className="mono">{m}</legend>
                  <div className="row">
                    {(["input", "output", "cached"] as const).map((k) => (
                      <Field key={k} label={k === "cached" ? "Cached input" : k === "input" ? "Input" : "Output"}>
                        <input
                          type="number"
                          min="0"
                          step="any"
                          inputMode="decimal"
                          aria-label={`${k === "cached" ? "Cached input" : k === "input" ? "Input" : "Output"} price of ${m}`}
                          value={p[k]}
                          onChange={(e) => put(k, e.target.value)}
                        />
                      </Field>
                    ))}
                  </div>
                </fieldset>
              );
            })}
          </details>
        )}
        <Problem text={act.error} />
        <footer>
          <button type="button" className="quiet" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="primary" disabled={act.busy}>
            {from ? "Save" : "Add provider"}
          </button>
        </footer>
      </form>
    </Modal>
  );
}

function CredentialForm({ provider, onClose, onDone }: { provider: Provider; onClose: () => void; onDone: () => void }) {
  const [secret, setSecret] = useState("");
  const act = useAction();
  const store = (value: string) => act.run(() => api("PUT", `/model-providers/${provider.id}/credential`, { secret: value })).then((ok) => ok && onDone());
  return (
    <Modal title={`API key for ${provider.name}`} onClose={onClose}>
      <form
        className="pad"
        onSubmit={(e) => {
          e.preventDefault();
          void store(secret);
        }}
      >
        <p>
          The key is sealed and never shown again. It is sent only to <span className="mono">{provider.base_url.replace(/^(https?:\/\/[^/]+).*/, "$1")}</span>, and agents never
          see it.
        </p>
        <Field label="API key">
          <input type="password" autoComplete="off" value={secret} onChange={(e) => setSecret(e.target.value)} required />
        </Field>
        <Problem text={act.error} />
        <footer>
          {provider.credential.stored && (
            <button type="button" className="danger" disabled={act.busy} onClick={() => void store("")}>
              Remove the stored key
            </button>
          )}
          <button type="button" className="quiet" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="primary" disabled={act.busy}>
            Store key
          </button>
        </footer>
      </form>
    </Modal>
  );
}

const custom = (subject: string) => /^(user|group):/.test(subject);

function RouteForm({
  from,
  providers,
  agents,
  me,
  onClose,
  onDone,
}: {
  from: Route | null;
  providers: Provider[];
  agents: BudgetRow[];
  me: Me;
  onClose: () => void;
  onDone: () => void;
}) {
  const [name, setName] = useState(from?.name ?? "");
  const [slug, setSlug] = useState(from?.slug ?? "");
  const [enabled, setEnabled] = useState(from?.enabled ?? true);
  const [chosen, setChosen] = useState<string[]>(from?.providers ?? (providers.length === 1 ? [providers[0].id] : []));
  const [output, setOutput] = useState(String(from?.default_max_output ?? 4096));
  const [access, setAccess] = useState<{ subject: string; models: string }[]>(from?.access.map((a) => ({ subject: a.subject, models: a.models.join(" ") })) ?? []);
  const act = useAction();
  const at = (i: number, change: Partial<{ subject: string; models: string }>) => setAccess(access.map((a, j) => (j === i ? { ...a, ...change } : a)));
  const offered = providers.filter((p) => chosen.includes(p.id)).flatMap((p) => p.models);
  return (
    <Modal title={from ? `Edit ${from.name}` : "Add a model route"} onClose={onClose} wide>
      <form
        className="pad"
        onSubmit={async (e) => {
          e.preventDefault();
          const body = {
            slug: slug || slugify(name),
            name,
            enabled,
            providers: chosen,
            default_max_output: Number(output) || 4096,
            access: access.map((a) => ({ subject: a.subject.trim(), models: list(a.models).length ? list(a.models) : ["*"] })),
          };
          if (await act.run(() => (from ? api("PUT", `/model-routes/${from.id}`, body) : api("POST", "/model-routes", body)))) onDone();
        }}
      >
        <div className="row">
          <Field label="Name">
            <input value={name} onChange={(e) => setName(e.target.value)} required maxLength={80} />
          </Field>
          <Field label="Identifier" hint={`Agents call ${me.public_url}/models/${slug || slugify(name) || "…"}`}>
            <input className="mono" value={slug} placeholder={slugify(name)} onChange={(e) => setSlug(slugify(e.target.value))} />
          </Field>
        </div>
        <fieldset>
          <legend>Providers behind this route</legend>
          {providers.map((p) => (
            <label className="check" key={p.id}>
              <input type="checkbox" checked={chosen.includes(p.id)} onChange={(e) => setChosen(e.target.checked ? [...chosen, p.id] : chosen.filter((x) => x !== p.id))} />
              <span>
                {p.name}
                <small>
                  {KIND[p.format]}: {p.models.join(", ")}
                </small>
              </span>
            </label>
          ))}
        </fieldset>
        <fieldset>
          <legend>Who may call which models</legend>
          {access.length === 0 && <p className="note">Nobody yet. Without a rule the route answers no one.</p>}
          {access.map((a, i) => (
            <div className="row" key={i}>
              <div className="pair">
                <select
                  aria-label="Caller"
                  value={custom(a.subject) ? `${a.subject.split(":")[0]}:` : a.subject.replace(/^consumer:/, "agent:")}
                  onChange={(e) => at(i, { subject: e.target.value })}
                >
                  <optgroup label="Agents with a key">
                    {agents.map((c) => (
                      <option key={c.id} value={`agent:${c.id}`}>
                        {c.name}
                      </option>
                    ))}
                  </optgroup>
                  <optgroup label="People and agents that sign in">
                    <option value="group:">Group…</option>
                    <option value="user:">User…</option>
                    <option value="authenticated">Anyone with a key or a sign-in</option>
                  </optgroup>
                </select>
                {custom(a.subject) && (
                  <input
                    aria-label={me.issuers.length > 1 ? "Issuer, #, then the group or user" : "Group or user"}
                    placeholder={me.issuers.length > 1 ? "issuer#name" : "name"}
                    required
                    value={a.subject.slice(a.subject.indexOf(":") + 1)}
                    onChange={(e) => at(i, { subject: `${a.subject.split(":")[0]}:${e.target.value}` })}
                  />
                )}
              </div>
              <div className="pair">
                <input className="mono" aria-label="Models this caller may use" placeholder="all models" value={a.models === "*" ? "" : a.models} onChange={(e) => at(i, { models: e.target.value })} />
                <button type="button" className="quiet" onClick={() => setAccess(access.filter((_, j) => j !== i))}>
                  Remove
                </button>
              </div>
            </div>
          ))}
          <div>
            <button type="button" onClick={() => setAccess([...access, { subject: agents[0] ? `agent:${agents[0].id}` : "authenticated", models: "" }])}>
              Add a rule
            </button>
          </div>
          <small>
            Model names are separated by spaces, and <span className="mono">*</span> stands for any run of characters
            {offered.length > 0 && (
              <>
                . This route offers <span className="mono">{offered.join(" ")}</span>
              </>
            )}
            . A model a caller may not use looks to it as if it did not exist.
          </small>
        </fieldset>
        <div className="row">
          <Field label="Tokens of output to reserve" hint="Held against an agent's budget for a request that sets no limit of its own.">
            <input type="number" min="1" max="1000000" value={output} onChange={(e) => setOutput(e.target.value)} required />
          </Field>
          <label className="check">
            <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
            <span>
              In service
              <small>Turned off, the route answers as if it were not there.</small>
            </span>
          </label>
        </div>
        <Problem text={act.error} />
        <footer>
          <button type="button" className="quiet" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="primary" disabled={act.busy || chosen.length === 0}>
            {from ? "Save" : "Add route"}
          </button>
        </footer>
      </form>
    </Modal>
  );
}

function BudgetForm({ row, onClose, onDone }: { row: BudgetRow; onClose: () => void; onDone: () => void }) {
  const [tokens, setTokens] = useState(row.budget.daily_tokens ? String(row.budget.daily_tokens) : "");
  const [cost, setCost] = useState(row.budget.daily_cost ? String(row.budget.daily_cost) : "");
  const act = useAction();
  return (
    <Modal title={`Daily budget of ${row.name}`} onClose={onClose}>
      <form
        className="pad"
        onSubmit={async (e) => {
          e.preventDefault();
          const body = { daily_tokens: Number(tokens) || 0, daily_cost: Number(cost) || null };
          if (await act.run(() => api("PUT", `/agents/${row.id}/budget`, body))) onDone();
        }}
      >
        <p>
          Counted over all model routes for each day in UTC. A request that would go over is refused before any provider is called, and the agent is told when the
          budget starts again.
        </p>
        <Field label="Tokens a day" hint="Input and output together. Empty is no limit.">
          <input type="number" min="0" step="1" inputMode="numeric" value={tokens} onChange={(e) => setTokens(e.target.value)} />
        </Field>
        <Field label="US dollars a day" hint="Counted with the prices you entered for the models. A model without a price cannot be called by an agent with this limit. Empty is no limit.">
          <input type="number" min="0" step="any" inputMode="decimal" value={cost} onChange={(e) => setCost(e.target.value)} />
        </Field>
        <Problem text={act.error} />
        <footer>
          <button type="button" className="quiet" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="primary" disabled={act.busy}>
            Save
          </button>
        </footer>
      </form>
    </Modal>
  );
}

/** What waits for a second person at a provider, beside what the provider has, and the decision. */
function ProviderChange({ p, me, reload }: { p: Provider; me: Me; reload: () => Promise<unknown> }) {
  const act = useAction();
  const c = p.credential_change;
  if (!c) return null;
  const decide = (what: "approve" | "reject") =>
    act.run(async () => {
      await api("POST", `/model-providers/${p.id}/${what}-credential-change`, { mark: c.mark, note: "" });
      await reload();
    });
  const may = me.roles.includes("admin") || me.roles.includes("reviewer");
  const own = !!c.stored_by_you && me.two_person_review;
  const kind = (f: Format) => (f === "openai" ? "OpenAI-compatible" : "Anthropic");
  const key = c.credential === "new" ? "a new key, stored with this change and not shown" : c.credential === "removed" ? "no key" : "the key it has, if it is for the same host";
  return (
    <div className="notice hold" role="status">
      <p>
        <strong>
          {c.lapsed ? `A change of ${p.name} can no longer be put in effect.` : `Where the prompts of ${p.name} go waits for a second person.`}
        </strong>{" "}
        {c.stored_by_you ? "You" : <bdi>{named(c.by)}</bdi>} stored it on {when(c.at)}.{" "}
        {c.lapsed
          ? "The provider has another address or credential now than when it was stored. Take it away, and store it again if it is still wanted."
          : `Nothing of it is in effect: ${p.routes.length === 1 ? "the route" : "the routes"} ${p.routes.join(", ")} ${p.routes.length === 1 ? "sends" : "send"} prompts where they did until it is decided.`}
      </p>
      <dl className="held">
        <div>
          <dt>Address</dt>
          <dd>
            <span>Held here</span> <span className="mono">{p.base_url}</span>
          </dd>
          <dd>
            <span>Would be</span> <span className="mono">{c.base_url}</span>
          </dd>
        </div>
        {c.format !== p.format && (
          <div>
            <dt>Speaks</dt>
            <dd>
              <span>Held here</span> {kind(p.format)}
            </dd>
            <dd>
              <span>Would be</span> {kind(c.format)}
            </dd>
          </div>
        )}
        <div>
          <dt>Key</dt>
          <dd>
            <span>Held here</span> {p.credential.stored ? (p.credential.usable ? "a key for this address" : "a key for another address, sent nowhere") : "no key"}
          </dd>
          <dd>
            <span>Would be</span> {key}
          </dd>
        </div>
      </dl>
      {!c.lapsed && <p>Approved, every prompt and answer that comes through this provider passes through the address it names, with the key it names.</p>}
      <Problem text={act.error} />
      {may && (
        <div className="actions">
          {!c.lapsed && (
            <button type="button" className="primary" disabled={act.busy || own} onClick={() => void decide("approve")}>
              Approve
            </button>
          )}
          <button type="button" disabled={act.busy} onClick={() => void decide("reject")}>
            {c.lapsed || c.stored_by_you ? "Take it away" : "Turn it down"}
          </button>
          {own && !c.lapsed && <small>Two-person review is on: someone other than you approves it.</small>}
        </div>
      )}
    </div>
  );
}

/** Providers in a route's list that get no prompt, because they are not as a second person approved them for this route. */
function RouteHoldsBack({ r }: { r: Route }) {
  const held = r.held_back ?? [];
  if (held.length === 0) return null;
  return (
    <div className="notice hold" role="status" data-route-holds-back>
      <p>
        <strong>
          The route {r.name} sends no prompt to {held.map((p) => p.name).join(", ")}.
        </strong>{" "}
        {held.length === 1 ? "This provider has" : "These providers have"} another address or key than a second person approved for this route.
        Store the route's providers again: what is there now then waits for a second person.
      </p>
    </div>
  );
}

/** More providers for a route that wait for a second person, with the address each would send prompts to, and the decision. */
function RouteChange({ r, me, reload }: { r: Route; me: Me; reload: () => Promise<unknown> }) {
  const act = useAction();
  const c = r.providers_change;
  if (!c) return null;
  const decide = (what: "approve" | "reject") =>
    act.run(async () => {
      await api("POST", `/model-routes/${r.id}/${what}-providers`, { mark: c.mark, note: "" });
      await reload();
    });
  const may = me.roles.includes("admin") || me.roles.includes("reviewer");
  const own = !!c.stored_by_you && me.two_person_review;
  const adds = c.providers.filter((p) => p.adds);
  return (
    <div className="notice hold" role="status" data-route-waits>
      <p>
        <strong>{c.lapsed ? `A change of the route ${r.name} can no longer be put in effect.` : `More providers for the route ${r.name} wait for a second person.`}</strong>{" "}
        {c.stored_by_you ? "You" : <bdi>{named(c.by)}</bdi>} stored it on {when(c.at)}.{" "}
        {c.lapsed
          ? "A provider it adds is gone, or has another address or key now than when it was stored. Take it away, and store it again if it is still wanted."
          : r.provider_list.length === 0
            ? "Nothing of it is in effect: the route sends no prompt anywhere until it is decided."
            : `Nothing of it is in effect: the route sends prompts to ${r.provider_list.map((p) => p.name).join(", ")} and nowhere else until it is decided.`}
      </p>
      <dl className="held">
        {adds.map((p) => (
          <div key={p.id}>
            <dt>
              <bdi>{p.name ?? "A provider that is gone"}</bdi>
            </dt>
            <dd>
              <span>Would get prompts at</span> <span className="mono">{p.base_url ?? "nowhere"}</span>
            </dd>
          </div>
        ))}
        <div>
          <dt>Order</dt>
          <dd>
            <span>Would be</span> {c.providers.map((p) => p.name ?? "gone").join(", ")}
          </dd>
        </div>
      </dl>
      {!c.lapsed && <p>Approved, prompts and answers of this route pass through {adds.length === 1 ? "that address" : "those addresses"}, with the key stored for {adds.length === 1 ? "it" : "each"}.</p>}
      <Problem text={act.error} />
      {may && (
        <div className="actions">
          {!c.lapsed && (
            <button type="button" className="primary" disabled={act.busy || own} onClick={() => void decide("approve")}>
              Approve
            </button>
          )}
          <button type="button" disabled={act.busy} onClick={() => void decide("reject")}>
            {c.lapsed || c.stored_by_you ? "Take it away" : "Turn it down"}
          </button>
          {own && !c.lapsed && <small>Two-person review is on: someone other than you approves it.</small>}
        </div>
      )}
    </div>
  );
}

function CredentialState({ p }: { p: Provider }) {
  const c = p.credential;
  if (!c.stored) return <Badge tone="warn">no key stored</Badge>;
  if (!c.usable)
    return (
      <>
        <Badge tone="warn">stored for another address</Badge>
        <small>Store it again for the address this provider has now.</small>
      </>
    );
  return (
    <>
      <Badge tone="good">key stored</Badge>
      <small>
        {c.by ? `by ${who(c.by)}, ` : ""}
        {when(c.at)}
      </small>
    </>
  );
}

function usedOf(u: Used, b?: Budget) {
  const limit = b?.daily_tokens ? ` of ${num(b.daily_tokens)}` : "";
  return (
    <>
      {num(u.tokens)}
      {limit}
      {b?.daily_tokens && u.tokens > b.daily_tokens ? <small>over the budget: requests that were running when it was reached have finished</small> : null}
      {u.reserved_tokens > 0 && <small>{num(u.reserved_tokens)} held for requests that are running</small>}
      {u.estimated_requests > 0 && <small>estimated for {num(u.estimated_requests)} of the requests</small>}
    </>
  );
}

/** Models are two pages in the menu: the routes that agents call, with what was used, and the providers behind them. */
export function Models({ me, view }: { me: Me; view: "routes" | "providers" }) {
  const providers = useApi<Provider[]>("/model-providers");
  const routes = useApi<Route[]>("/model-routes");
  const budgets = useApi<Budgets>("/model-budgets");
  const [provider, setProvider] = useState<Provider | "new" | null>(null);
  const [keyFor, setKeyFor] = useState<Provider | null>(null);
  const [route, setRoute] = useState<Route | "new" | null>(null);
  const [budget, setBudget] = useState<BudgetRow | null>(null);
  const admin = may(me, "admin");
  const reload = () => Promise.all([providers.reload(), routes.reload(), budgets.reload()]);
  const done = (close: () => void) => () => {
    close();
    void reload();
  };
  const none = providers.data?.length === 0;
  const quiet = budgets.data ? ![...budgets.data.agents, ...budgets.data.others].some((a) => a.used.requests > 0) : false;
  return (
    <Page
      title={view === "routes" ? "Model routes" : "Model providers"}
      note={
        view === "routes"
          ? "Agents call models through the gateway with their own key. The provider's key stays here, every call is counted and recorded, and a paused agent is cut off in the middle of an answer."
          : "Where the model requests of agents go. A provider's key is stored sealed and is sent only to the address it was stored for."
      }
      actions={
        admin &&
        !none &&
        (view === "routes" ? (
          <button type="button" className="primary" onClick={() => setRoute("new")}>
            Add a route
          </button>
        ) : (
          <button type="button" className="primary" onClick={() => setProvider("new")}>
            Add a provider
          </button>
        ))
      }
    >
      <Problem text={providers.error || routes.error || budgets.error} />
      {none && (
        <Empty>
          <p>
            No model provider yet. {admin ? "Add one with its address and API key" : "An administrator adds one with its address and API key"}, then a route that says which
            agents may call which models. An agent then uses its usual SDK with two changes: the route's address as base URL and its Kronborg key as API key.
          </p>
          {admin && (
            <p>
              <button type="button" className="primary" onClick={() => setProvider("new")}>
                Add a provider
              </button>
            </p>
          )}
        </Empty>
      )}

      {!none && view === "routes" && routes.data && (
        <Panel title="Routes" note={<>What agents call. A route offers the models of its <a href="#/models/providers">providers</a> to the callers its rules name.</>}>
          {routes.data.map((r) => (
            <RouteChange key={r.id} r={r} me={me} reload={reload} />
          ))}
          {routes.data.map((r) => (
            <RouteHoldsBack key={r.id} r={r} />
          ))}
          {routes.data.length === 0 ? (
            <p className="note pad">No route yet, so no agent can call a model. {admin ? "Add a route and say who may use it." : "An administrator adds one."}</p>
          ) : (
            <div className="scroll">
              <table>
                <thead>
                  <tr>
                    <th>Route</th>
                    <th>Base URL for the SDK</th>
                    <th>Who may call</th>
                    <th>State</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {routes.data.map((r) => (
                    <tr key={r.id} className={r.enabled ? "" : "off"}>
                      <td>
                        {r.name}
                        <small>{r.provider_list.map((p) => p.name).join(", ")}</small>
                      </td>
                      <td>
                        {(["openai", "anthropic"] as const).map(
                          (f) =>
                            r.endpoints[f] && (
                              <div key={f}>
                                <small>{f === "openai" ? "OpenAI SDK" : "Anthropic SDK"}</small>
                                <span className="mono">{r.endpoints[f]}</span> <Copy text={r.endpoints[f] ?? ""} />
                              </div>
                            ),
                        )}
                      </td>
                      <td>
                        {r.access.length === 0 && "nobody"}
                        {r.access.map((a) => {
                          const agent = budgets.data?.agents.find((c) => a.subject === `agent:${c.id}` || a.subject === `consumer:${c.id}`);
                          return (
                            <div key={a.subject}>
                              {agent ? agent.name : a.subject === "authenticated" ? "anyone with a key or a sign-in" : <span className="mono">{a.subject}</span>}
                              <small className="mono">{a.models.join(" ") === "*" ? "all models" : a.models.join(" ")}</small>
                            </div>
                          );
                        })}
                      </td>
                      <td>
                        {!r.enabled ? <Badge>turned off</Badge> : r.attention.length > 0 ? <Badge tone="bad">needs attention</Badge> : <Badge tone="good">in service</Badge>}
                        {r.attention.map((a) => (
                          <small key={a.subject + a.why}>{a.why}</small>
                        ))}
                      </td>
                      <td className="n">
                        {admin && (
                          <>
                            <button type="button" className="quiet" onClick={() => setRoute(r)}>
                              Edit
                            </button>{" "}
                            <Confirm
                              label="Delete"
                              sure="Agents lose this address at once."
                              onYes={async () => {
                                await api("DELETE", `/model-routes/${r.id}`);
                                await reload();
                              }}
                            />
                          </>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}

      {!none && view === "providers" && providers.data && (
        <Panel title="Providers" note={<>Agents reach them through <a href="#/models/routes">routes</a>, never directly.</>}>
          {providers.data.map((p) => (
            <ProviderChange key={p.id} p={p} me={me} reload={reload} />
          ))}
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th>Provider</th>
                  <th>Address</th>
                  <th>Models</th>
                  <th>Key</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {providers.data.map((p) => (
                  <tr key={p.id}>
                    <td>
                      {p.name}
                      <small>{KIND[p.format]}</small>
                      {p.breaker !== "closed" && <Badge tone="warn">failing, left alone for a moment</Badge>}
                    </td>
                    <td className="mono">{p.base_url}</td>
                    <td className="mono">{p.models.join(" ")}</td>
                    <td>
                      <CredentialState p={p} />
                    </td>
                    <td className="n">
                      {admin && (
                        <>
                          <button type="button" onClick={() => setKeyFor(p)}>
                            {p.credential.stored ? "Replace key…" : "Store key…"}
                          </button>{" "}
                          <button type="button" className="quiet" onClick={() => setProvider(p)}>
                            Edit
                          </button>{" "}
                          {p.routes.length === 0 && (
                            <Confirm
                              label="Delete"
                              sure="Its key is deleted with it."
                              onYes={async () => {
                                await api("DELETE", `/model-providers/${p.id}`);
                                await reload();
                              }}
                            />
                          )}
                        </>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      {!none && view === "routes" && budgets.data && (
        <Panel
          title="Usage today and budgets"
          note={`For each agent over all routes, for the day in UTC. The day ends in ${Math.max(1, Math.round(budgets.data.resets_in_seconds / 3600))}\u00a0h.`}
        >
          {budgets.data.agents.length === 0 && budgets.data.others.length === 0 ? (
            <div className="pad">
              <p className="note">
                No agent yet. <a href="#/agents">Add an agent</a> and give it a key, then name it in a route.
              </p>
            </div>
          ) : (
            <div className="scroll">
              <table>
                <thead>
                  <tr>
                    <th>Caller</th>
                    <th>Tokens today</th>
                    <th>Requests</th>
                    <th>Cost today</th>
                    <th>Daily budget</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {budgets.data.agents.map((a) => (
                    <tr key={a.id}>
                      <td>
                        {a.name}
                        {a.owner && <small>{a.owner}</small>}
                      </td>
                      <td>{usedOf(a.used, a.budget)}</td>
                      <td>{num(a.used.requests)}</td>
                      <td>{a.used.cost > 0 || a.budget.daily_cost ? money(a.used.cost) : "no prices"}</td>
                      <td>
                        {a.budget.daily_tokens > 0 && <div>{num(a.budget.daily_tokens)} tokens</div>}
                        {a.budget.daily_cost ? <div>{money(a.budget.daily_cost)}</div> : null}
                        {!a.budget.daily_tokens && !a.budget.daily_cost && "no limit"}
                      </td>
                      <td className="n">
                        {admin && (
                          <button type="button" onClick={() => setBudget(a)}>
                            Set budget…
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                  {budgets.data.others.map((o) => (
                    <tr key={o.subject}>
                      <td>
                        <span className="mono">{labelled(o.subject)}</span>
                        <small>signs in, has no key here</small>
                      </td>
                      <td>{usedOf(o.used)}</td>
                      <td>{num(o.used.requests)}</td>
                      <td>{o.used.cost > 0 ? money(o.used.cost) : "no prices"}</td>
                      <td>no limit</td>
                      <td />
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="pad">
            <p className="note">
              Each call is in the <a href="#/audit/model">audit log</a> with its agent, model, tokens and time, and never with what was asked or answered.
              {quiet && " Nothing has been called today."}
            </p>
          </div>
        </Panel>
      )}

      {provider && <ProviderForm from={provider === "new" ? null : provider} onClose={() => setProvider(null)} onDone={done(() => setProvider(null))} />}
      {keyFor && <CredentialForm provider={keyFor} onClose={() => setKeyFor(null)} onDone={done(() => setKeyFor(null))} />}
      {route && providers.data && (
        <RouteForm
          from={route === "new" ? null : route}
          providers={providers.data}
          agents={budgets.data?.agents ?? []}
          me={me}
          onClose={() => setRoute(null)}
          onDone={done(() => setRoute(null))}
        />
      )}
      {budget && <BudgetForm row={budget} onClose={() => setBudget(null)} onDone={done(() => setBudget(null))} />}
    </Page>
  );
}
