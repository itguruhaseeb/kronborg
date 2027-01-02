import { useEffect, useState } from "react";
import { type Connection, type Me, type MyConnections as Mine, type MyService, type Service, api } from "./api";
import { Badge, Confirm, Empty, Panel, Problem, useAction, useApi, when, named, labelled } from "./ui";

/**
 * What the page says when the browser comes back from an API, by the word in the address.
 * Only "connected" means that anything is kept. Every other word means that nothing changed.
 */
const CAME_BACK: Record<string, (api: string) => string> = {
  connected: (a) => `Your account at ${a} is connected. Calls that you make through this gateway now reach ${a} as you.`,
  declined: (a) => `${a} did not give the access, or you said no there. Nothing is connected.`,
  expired: () => "That took longer than ten minutes, or the answer came back in another browser than the one you started in. Nothing is connected. Start again below.",
  "signed-out": (a) => `You were no longer signed in here when ${a} sent you back. Nothing is connected. Start again below.`,
  "other-person": (a) => `Another person is signed in here than the one who started at ${a}. Nothing is connected, for either of you.`,
  refused: (a) => `The answer from ${a} was not accepted. Nothing is connected. Start again below. If it happens again, the gateway's log says why.`,
  changed: (a) => `How this gateway connects to ${a} was changed while you were away. Nothing is connected. Start again below.`,
  issuer: (a) => `The answer named another sign-in server than the one this gateway is set up with for ${a}. Nothing is connected. An administrator of the gateway has to look at the service's settings.`,
  unreachable: (a) => `${a} could not be reached to finish, or the gateway could not keep what it got. Nothing is connected. Try again in a moment.`,
  stopped: (a) => `${a} was stopped at this gateway while you were signing in, so the sign-in was not finished and nothing is connected. You can connect once an administrator has started the service again.`,
};

/**
 * Said before a connection is ended at a stopped service. The gateway sends nothing to a stopped
 * service, so the access is erased here and stays valid there.
 */
export function keptThere(there: string): string {
  return `The service is stopped, so nothing is handed back: this access stays valid at ${there} until it runs out, or until it is ended there.`;
}

/** The sentence for a word in the address, with its tone. `null` for a word this page does not know. */
export function cameBack(word: string, apiName: string): { good: boolean; text: string } | null {
  const say = CAME_BACK[word];
  return say ? { good: word === "connected", text: say(apiName) } : null;
}

const NOTHING: string[] = [];

/** What the address carries after `?`, read once, and then taken out of the address so that a reload does not repeat it. */
export function useArrival(query: string, keep: string[] = NOTHING) {
  const [came] = useState(() => new URLSearchParams(query));
  useEffect(() => {
    if (!query) return;
    const stays = new URLSearchParams();
    for (const k of keep) {
      const v = came.get(k);
      if (v) stays.set(k, v);
    }
    const [page] = location.hash.split("?");
    const rest = stays.toString();
    history.replaceState(null, "", `${location.pathname}${page}${rest ? `?${rest}` : ""}`);
  }, [query, came, keep]);
  return came;
}

/** Sends the browser to the API's own sign-in. The gateway answers with the address and remembers what was asked. */
export async function connect(body: { service: string; for?: string; agent?: string; reader?: boolean } & Meant) {
  const r = await api<{ url: string }>("POST", "/connections/start", body);
  location.assign(r.url);
  // The page is about to be left. Nothing after this line should treat the action as finished.
  await new Promise(() => {});
}

/** What the one who connects says after the API signed them in as a service's reading account. */
type Meant = { same_as_reader?: boolean; another_account?: boolean };

/** The words in the address for a sign-in that came back as the service's reading account. Nothing was connected. */
const READING = ["reading-account", "reading-account-waits"];

/**
 * Said where the API signed the browser in as the account that the gateway reads the service's
 * tools with. A browser in which somebody signed in as that account gets it again without a
 * question, so the gateway connects nothing until the one who connects has said which account
 * they mean. The page does not name the account: the address that brought the browser back carries no name.
 */
function IsReadingAccount({ word, apiName, agent, again }: { word: string; apiName: string; agent: boolean; again: (meant: Meant) => Promise<void> }) {
  const { busy, error, run } = useAction();
  return (
    <div className="notice hold" role="status">
      <p>
        <strong>
          {apiName} signed you in as{" "}
          {word === "reading-account-waits"
            ? "the account that waits to be confirmed as this service's reading account"
            : "this service's reading account"}
          , so nothing was connected.
        </strong>{" "}
        The reading account is the one that this gateway lists the tools of {apiName} with. A browser in which somebody signed in as it is
        given the same account again without being asked.
      </p>
      <p>
        {agent
          ? `Connected like this, this agent's calls to ${apiName} would run as the reading account.`
          : `Connected like this, your calls to ${apiName} would run as the reading account and not as you.`}{" "}
        To connect another account, sign in as it when {apiName} asks. If {apiName} shows the reading account's name there, choose to sign
        in as somebody else, or use a private window.
      </p>
      <Problem text={error} />
      <div className="actions">
        <button type="button" className="primary" disabled={busy} onClick={() => run(() => again({ another_account: true }))}>
          Sign in as another account
        </button>
        <button type="button" disabled={busy} onClick={() => run(() => again({ same_as_reader: true }))}>
          {agent ? "Use the reading account for this agent" : "Use the reading account for my calls"}
        </button>
      </div>
    </div>
  );
}

const KEEP = ["service", "for"];

function One({ s, madeFor, asked, reload }: { s: MyService; madeFor: string; asked: boolean; reload: () => Promise<void> }) {
  const { busy, error, run } = useAction();
  const start = () => run(() => connect(asked && madeFor ? { service: s.service, for: madeFor } : { service: s.service }));
  return (
    <Panel
      title={s.service_name}
      note={
        s.connected ? (
          <>
            Connected{s.account_name || s.account ? <> as <bdi className={s.account_name ? undefined : "mono"}>{s.account_name || s.account}</bdi></> : ""} since{" "}
            {when(s.since)}.{" "}
            {s.used ? `Last used ${when(s.used)}.` : "Not used yet."}
            {s.scope && <> It may do this there: <bdi className="mono">{s.scope}</bdi>.</>}{" "}
            {s.renews
              ? "The gateway renews it by itself until you disconnect it, or until it has not been used for a long time."
              : `${s.service_name} gave nothing to renew it with, so you will be asked to connect again when it runs out.`}
          </>
        ) : (
          <>
            Not connected. Until you connect, calls that you make to {s.service_name} through this gateway do not run.
          </>
        )
      }
      actions={
        s.connected ? (
          <>
            {!s.stopped && (
              <button type="button" disabled={busy} onClick={start}>
                Connect again
              </button>
            )}
            <Confirm
              label="Disconnect"
              sure={
                s.stopped
                  ? `The gateway forgets your access to ${s.service_name}. ${keptThere(s.service_name)}`
                  : `The gateway forgets your access to ${s.service_name} and hands it back there. Your calls to it stop until you connect again.`
              }
              onYes={async () => {
                await api("POST", "/connections/end", { service: s.service });
                await reload();
              }}
            />
          </>
        ) : s.stopped ? undefined : (
          <button type="button" className="primary" disabled={busy} onClick={start}>
            Connect your account
          </button>
        )
      }
    >
      {s.stopped && (
        <p className="notice" role="status" data-stopped>
          An operator stopped {s.service_name} at this gateway. No call reaches it, and nobody can connect an account until an administrator
          starts it again.
        </p>
      )}
      <Problem text={error} />
    </Panel>
  );
}

/**
 * The accounts that the signed-in person connected at APIs, and where they connect one.
 *
 * It is the only page of a person without a console role, so it explains itself and links nowhere else.
 */
export function MyConnections({ me, query }: { me: Me; query: string }) {
  const came = useArrival(query, KEEP);
  const [service, madeFor, result] = [came.get("service") ?? "", came.get("for") ?? "", came.get("result") ?? ""];
  const { data, error, reload } = useApi<Mine>(`/connections/mine${service ? `?service=${encodeURIComponent(service)}` : ""}`);
  const named = data?.services.find((s) => s.service === service);
  const said = result ? cameBack(result, named?.service_name ?? (service || "the API")) : null;
  // An address says for whom it was made. Made for somebody else, it is of no use to the one who is signed in.
  const others = !!madeFor && !!data && madeFor !== data.for;
  const list = data ? [...data.services].sort((a, b) => Number(b.service === service) - Number(a.service === service)) : [];
  return (
    <main>
      <header className="page">
        <div>
          <h1>My connections</h1>
          <p className="note">
            Some APIs behind this gateway act for you with your own account there, and not with one shared account. You connect that account once,
            at the API's own sign-in. The gateway keeps what the API gives it encrypted, uses it only for calls that you make, and never shows it
            to anyone, you included.
          </p>
        </div>
      </header>
      {said && (
        <p className={said.good ? "notice good" : "notice"} role="status">
          {said.text}
        </p>
      )}
      {/* Once the page knows the service's name: the notice names it. */}
      {READING.includes(result) && service && data && (
        <IsReadingAccount
          word={result}
          apiName={named?.service_name ?? service}
          agent={false}
          again={(meant) => connect(madeFor && !others ? { service, for: madeFor, ...meant } : { service, ...meant })}
        />
      )}
      {others && (
        <p className="notice" role="status">
          This address was made for another person's call, and you are signed in as <bdi className="mono">{me.label}</bdi>. Connecting here would
          not help them: they have to open it signed in as themselves. You can still connect your own account below, for your own calls.
        </p>
      )}
      <Problem text={error} />
      {data && !list.length && (
        <Panel>
          <Empty>
            {service
              ? "No service by that name asks people to connect an account. The address may be old. Ask your agent to try the call again, and it will give you a new one."
              : me.member
                ? "You have connected no account. When an agent says that an account has to be connected, it gives you an address that leads here."
                : "No service of this gateway asks people to connect an account."}
          </Empty>
        </Panel>
      )}
      {list.map((s) => (
        <One key={s.service} s={s} madeFor={others ? "" : madeFor} asked={s.service === service} reload={reload} />
      ))}
    </main>
  );
}

/** What "My connections" says to somebody who signed in with an operator token: there is no person to connect an account for. */
export function NoPerson() {
  return (
    <main>
      <header className="page">
        <div>
          <h1>My connections</h1>
          <p className="note">
            You are signed in with an operator token, which stands for no person. An account at an API is connected for a person, so sign out and
            sign in with your company account to connect one.
          </p>
        </div>
      </header>
    </main>
  );
}

/** The account as the API names it, and under it the identifier that the records carry. */
function Account({ c }: { c: Connection }) {
  if (!c.account_name) return <bdi className="mono">{c.account || "–"}</bdi>;
  return (
    <>
      <bdi>{c.account_name}</bdi>
      {c.account && c.account !== c.account_name && (
        <small className="mono">
          <bdi>{c.account}</bdi>
        </small>
      )}
    </>
  );
}

/** Who is connected at one service. For operators, on the service's page. An administrator can end each. */
export function ServiceConnections({ s, me }: { s: Service; me: Me }) {
  const { data, error, reload } = useApi<{ connections: Connection[] }>("/connections");
  // The reading account is no caller's account. It has a panel of its own.
  const rows = data?.connections.filter((c) => c.service === s.slug && !c.reader) ?? [];
  const admin = me.roles.includes("admin");
  const there = s.kind === "mcp" ? "the server" : "the API";
  return (
    <Panel
      title="Connected accounts"
      note={`Each person's calls reach ${there} with the account that they connected themselves. Nobody's account is used for anybody else. ${
        s.stopped
          ? `While the service is stopped, ending one erases it here and hands nothing back, so it stays valid at ${there} until it runs out.`
          : `Ending one hands it back to ${there}, and that person's calls stop until they connect again.`
      }`}
    >
      <Problem text={error} />
      {data && !rows.length && <Empty>Nobody has connected an account yet. A person is given the address to connect at when a call of theirs needs it.</Empty>}
      {rows.length > 0 && (
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>Whose calls</th>
                <th>Account at {there}</th>
                <th>Connected</th>
                <th>Last used</th>
                {admin && <th />}
              </tr>
            </thead>
            <tbody>
              {rows.map((c) => (
                <tr key={c.id}>
                  <td>
                    {c.agent ? <a href={`#/agents/${c.agent}`}>{c.owner}</a> : <bdi>{labelled(c.owner)}</bdi>}
                    {c.made_by !== c.owner && <small>connected by {named(c.made_by)}</small>}
                  </td>
                  <td>
                    <Account c={c} />
                    {!c.renews && (
                      <small>
                        <Badge>not renewed</Badge>
                      </small>
                    )}
                  </td>
                  <td>{when(c.since)}</td>
                  <td>{c.used ? when(c.used) : "–"}</td>
                  {admin && (
                    <td className="end">
                      <Confirm
                        label="End"
                        sure={`${c.owner} can no longer call this API through the gateway until an account is connected again.${s.stopped ? ` ${keptThere(there)}` : ""}`}
                        onYes={async () => {
                          await api("POST", `/connections/${c.id}/end`);
                          await reload();
                        }}
                      />
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

/**
 * The accounts that an administrator connected for an agent itself.
 *
 * An agent's key has no person behind it, so at a service where every caller has their own
 * account it is refused until an account is connected for the agent. It never uses a person's.
 */
export function AgentConnections({ agent, slug, connections, me, query, reload }: { agent: string; slug: string; connections: Connection[]; me: Me; query: string; reload: () => Promise<void> }) {
  const came = useArrival(query);
  const { data } = useApi<Service[]>("/services");
  const { busy, error, run } = useAction();
  // An account is connected only at a service that a reviewer approved: the gateway sends nobody to an address that nobody reviewed.
  const offered = data?.filter((s) => s.identity?.mode === "user_connection" && s.live) ?? [];
  const admin = me.roles.includes("admin");
  const [choice, setChoice] = useState("");
  // Nothing to show where no service works this way and nothing is connected.
  if (!offered.length && !connections.length) return null;
  const result = came.get("result") ?? "";
  const about = offered.find((s) => s.slug === came.get("service"))?.name ?? came.get("service") ?? "the API";
  const said = result ? cameBack(result, about) : null;
  // Nobody is sent to sign in at a stopped service.
  const open = offered.filter((s) => !s.stopped && !connections.some((c) => c.service === s.slug));
  const shut = offered.filter((s) => s.stopped && !connections.some((c) => c.service === s.slug));
  const stoppedAt = (slug?: string | null) => !!data?.some((s) => s.slug === slug && s.stopped);
  const picked = choice || open[0]?.slug || "";
  return (
    <Panel
      title="Accounts at APIs"
      note="At a service where each caller uses their own account, a call with this agent's key is refused until an account is connected for the agent itself. The agent never uses the account of a person, and not the one of whoever set it up."
    >
      {said && (
        <p className={said.good ? "notice good" : "notice"} role="status">
          {said.good ? `The account at ${about} is connected for this agent.` : said.text}
        </p>
      )}
      {READING.includes(result) && came.get("service") && data && (
        <IsReadingAccount word={result} apiName={about} agent again={(meant) => connect({ service: came.get("service") ?? "", agent, ...meant })} />
      )}
      <Problem text={error} />
      {connections.length > 0 && (
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>Service</th>
                <th>Account at the API</th>
                <th>Connected</th>
                <th>Last used</th>
                {admin && <th />}
              </tr>
            </thead>
            <tbody>
              {connections.map((c) => (
                <tr key={c.id}>
                  <td>{c.service_name ?? c.service}</td>
                  <td>
                    <Account c={c} />
                  </td>
                  <td>
                    {when(c.since)}
                    <small>by {named(c.made_by)}</small>
                  </td>
                  <td>{c.used ? when(c.used) : "–"}</td>
                  {admin && (
                    <td className="end">
                      <Confirm
                        label="End"
                        sure={`This agent's calls to that service are refused until an account is connected for it again.${stoppedAt(c.service) ? ` ${keptThere("the API")}` : ""}`}
                        onYes={async () => {
                          await api("POST", `/connections/${c.id}/end`);
                          await reload();
                        }}
                      />
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {admin && me.through_provider && open.length > 0 && (
        <form
          className="pad inline"
          onSubmit={(e) => {
            e.preventDefault();
            void run(() => connect({ service: picked, agent }));
          }}
        >
          <label className="field">
            <span>Connect an account for this agent at</span>
            <select value={picked} onChange={(e) => setChoice(e.target.value)}>
              {open.map((s) => (
                <option key={s.slug} value={s.slug}>
                  {s.name}
                </option>
              ))}
            </select>
            <small>
              You sign in at the API with the account that {slug} is to use, such as a service account. Everything the agent does there is done
              as that account.
            </small>
          </label>
          <button type="submit" disabled={busy || !picked}>
            Connect
          </button>
        </form>
      )}
      {admin && shut.length > 0 && (
        <p className="note pad">
          {shut.map((s) => s.name).join(", ")} {shut.length === 1 ? "is" : "are"} stopped. No account can be connected there until{" "}
          {shut.length === 1 ? "it is" : "they are"} started again.
        </p>
      )}
      {admin && !me.through_provider && open.length > 0 && (
        <p className="note pad">
          To connect an account for this agent, sign in to the console with your company account. A session that began with an operator token has
          no person whom the record could name.
        </p>
      )}
      {!admin && open.length > 0 && !connections.length && <Empty>No account is connected for this agent. An administrator can connect one here.</Empty>}
    </Panel>
  );
}
