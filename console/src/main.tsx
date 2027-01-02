import { StrictMode, useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { Audit, Operators } from "./access";
import { AgentPage } from "./agent";
import { Agents, StopBanner, useStop } from "./agents";
import { ApprovalPage, Approvals } from "./approvals";
import { MyConnections, NoPerson } from "./connections";
import { UndoPage } from "./undo";
import { Models } from "./models";
import { type Me, type SignInOptions, api, sentFromConsole } from "./api";
import { Home } from "./overview";
import { RevisionPage, Reviews } from "./review";
import { Runs } from "./runs";
import { ServerPage, Servers } from "./servers";
import { ServicePage, Services } from "./services";
import { Notifications, SignInSettings } from "./settings";
import "./style.css";
import { Field, Problem, people, useAction, useTables } from "./ui";

/** Why a sign-in through the company's provider brought the person back here without a session. */
const NOT_SIGNED_IN: Record<string, string> = {
  "no-role": "Your company's sign-in knows you, but your account has no role in this console. Ask an administrator of the gateway to add you to a group that gives one.",
  "nothing-to-connect":
    "Your company's sign-in knows you, but no service of this gateway asks people to connect an account any more, so there is nothing for you to do here. The address you followed may be old.",
  refused: "The sign-in was not accepted. Try again. If it happens again, the gateway's log says why.",
  expired: "The sign-in took longer than ten minutes, or was started in another browser. Try again.",
  provider: "Your company's sign-in did not let you in.",
  unreachable: "Your company's sign-in could not be reached. Try again in a moment.",
};

function SignIn({ onDone }: { onDone: () => void }) {
  const [token, setToken] = useState("");
  const [options, setOptions] = useState<SignInOptions | null>(null);
  // An address that an agent gave a person leads here first, when they are not signed in yet.
  const [toConnect] = useState(() => location.hash.startsWith("#/connections"));
  const [came] = useState(() => new URLSearchParams(location.search).get("signin") ?? "");
  const { busy, error, run } = useAction();
  useEffect(() => {
    api<SignInOptions>("GET", "/session/options").then(setOptions, () => setOptions({ provider: false, issuer: null, tokens: true }));
    // The word in the address has been read. A reload does not show its sentence again.
    if (came) history.replaceState(null, "", `/${location.hash}`);
  }, [came]);
  if (!options) return null;
  const form = (
    <>
      <Field label="Operator token">
        <input type="password" autoComplete="current-password" value={token} onChange={(e) => setToken(e.target.value)} placeholder="kbo_…" required autoFocus={!options.provider} />
      </Field>
      <Problem text={error} />
      <button type="submit" className={options.provider ? "" : "primary"} disabled={busy}>
        Sign in{options.provider ? " with the token" : ""}
      </button>
    </>
  );
  return (
    <div className="signin">
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          if (await run(() => api("POST", "/session", { token }))) onDone();
        }}
      >
        <img src="/logo.svg" alt="" width="52" height="52" />
        <h1>Kronborg</h1>
        <p className="motto">Nothing passes undeclared.</p>
        {toConnect && !NOT_SIGNED_IN[came] && (
          <p className="notice" role="status">
            {options.provider
              ? "An API behind this gateway needs your own account before a call of yours can run. Sign in first, so that the gateway knows the account is yours. You then connect it at the API's own sign-in."
              : "Connecting an account needs the company's sign-in, which is not set up on this gateway. Ask an administrator of the gateway."}
          </p>
        )}
        {NOT_SIGNED_IN[came] && (
          <p className="notice bad" role="alert">
            {NOT_SIGNED_IN[came]}
          </p>
        )}
        {options.provider ? (
          <>
            <a className="button primary" href={`/api/session/start?return_to=${encodeURIComponent(`/${location.hash || "#/"}`)}`}>
              Sign in with your company account
            </a>
            <p className="note">
              You sign in at <span className="mono">{options.issuer}</span> and come back here.
            </p>
            <details>
              <summary>{options.tokens ? "Sign in with an operator token" : "Operator tokens are switched off"}</summary>
              {!options.tokens && <p className="note">Only the emergency token is still taken, for the day the company's sign-in does not work. Each use of it is in the audit log.</p>}
              {form}
            </details>
          </>
        ) : (
          <>
            <p className="note">Sign in with an operator token. The first one is printed in the gateway's log when it starts with an empty database.</p>
            {form}
          </>
        )}
      </form>
    </div>
  );
}

/** The menu: three pages of their own, then the groups. An entry with roles is for those roles and for administrators. */
const MENU: { group?: string; entries: [path: string, label: string, roles?: string[]][] }[] = [
  {
    entries: [
      ["", "Overview"],
      ["agents", "Agents"],
      ["approvals", "Approvals"],
    ],
  },
  {
    group: "Tools",
    entries: [
      ["services", "Services"],
      ["reviews", "Reviews"],
      ["servers", "MCP servers"],
    ],
  },
  {
    group: "Models",
    entries: [
      ["models/providers", "Providers"],
      ["models/routes", "Routes"],
    ],
  },
  {
    group: "Activity",
    entries: [
      ["runs", "Runs", ["auditor", "approver"]],
      ["audit", "Audit log", ["auditor"]],
    ],
  },
  {
    group: "Settings",
    entries: [
      ["operators", "Operators", ["none"]],
      ["sign-in", "Sign-in", ["none"]],
      ["notifications", "Notifications"],
    ],
  },
];

/** Addresses from before the menu had groups. Each still leads to its page, under the address that page has now. */
const MOVED: Record<string, string> = { consumers: "agents", models: "models/routes" };

function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  const [path, setPath] = useState(location.hash.slice(2));
  // On a phone the menu is folded away under a button, so that a page begins at the top of the screen.
  const [menu, setMenu] = useState(false);
  // Counts the times the names of people were read, so that the pages are drawn again with them.
  const [, setKnown] = useState(0);
  const load = useCallback(() => {
    api<Me>("GET", "/me").then(
      (m) => {
        sentFromConsole(m.console);
        setMe(m);
        // What to call the people that pages name by their subject. A page is as good without it.
        if (!m.member)
          api<{ names: Record<string, string> }>("GET", "/people").then(
            (p) => {
              people(p.names);
              setKnown((n) => n + 1);
            },
            () => undefined,
          );
      },
      () => setMe(null),
    );
  }, []);
  useEffect(() => {
    load();
    const hash = () => {
      setPath(location.hash.slice(2));
      setMenu(false);
      scrollTo(0, 0);
    };
    const out = () => setMe(null);
    addEventListener("hashchange", hash);
    addEventListener("signed-out", out);
    return () => {
      removeEventListener("hashchange", hash);
      removeEventListener("signed-out", out);
    };
  }, [load]);
  useTables();
  const waiting = useStop()?.approvals_waiting ?? 0;
  // What follows a question mark is for the page, not part of its address.
  const [route = "", query = ""] = path.split("?");
  const [section = "", id] = route.split("/");
  const moved = id ? undefined : MOVED[section];
  useEffect(() => {
    // The address bar shows where the page is now, and Back does not return to the old address.
    if (moved) location.replace(`#/${moved}`);
  }, [moved]);
  if (me === undefined) return null;
  if (me === null) return <SignIn onDone={load} />;
  const signOut = async () => {
    const out = await api<{ provider: string | null } | null>("DELETE", "/session");
    sentFromConsole(null);
    // The company's sign-in ends its own session too, where it has an address for that, and sends the browser back.
    if (out?.provider) location.assign(out.provider);
    else setMe(null);
  };
  // A person without a role in the console has one page: the accounts they connected themselves.
  if (me.member)
    return (
      <div className="shell member">
        <nav aria-label="You">
          <div className="top">
            <span className="brand">
              <img src="/logo.svg" alt="" width="28" height="28" />
              Kronborg
            </span>
          </div>
          <div id="menu" className="open">
            <footer>
              <b>
                <bdi>{me.name || me.label}</bdi>
              </b>
              {me.name && <small className="mono">{me.label}</small>}
              <button type="button" className="quiet" onClick={signOut}>
                Sign out
              </button>
              <small>Version {me.version}</small>
            </footer>
          </div>
        </nav>
        <div className="content">
          <MyConnections key={query} me={me} query={section === "connections" ? query : ""} />
        </div>
      </div>
    );

  const page = () => {
    if (section === "runs") return <Runs key={path} path={path} />;
    if (id && section === "services") return <ServicePage key={id} id={id} me={me} query={query} />;
    if (id && section === "revisions") return <RevisionPage key={id} id={id} me={me} />;
    if (id && section === "agents") return <AgentPage key={id} id={id} me={me} query={query} />;
    if (section === "connections") return me.through_provider ? <MyConnections key={query} me={me} query={query} /> : <NoPerson />;
    if (id && section === "servers") return <ServerPage key={id} slug={id} me={me} />;
    if (id && section === "approvals") return <ApprovalPage key={id} id={id} />;
    if (section === "approvals") return <Approvals />;
    if (id && section === "undo") return <UndoPage key={id} id={id} />;
    if (section === "services") return <Services />;
    if (section === "reviews") return <Reviews />;
    if (section === "servers") return <Servers />;
    // The page was called Consumers at first, and old links still lead here.
    if (section === "agents" || section === "consumers") return <Agents me={me} />;
    // Models were one page at first. Its old address shows the routes, which is what agents call.
    if (section === "models") return <Models key={id ?? "routes"} me={me} view={id === "providers" ? "providers" : "routes"} />;
    if (section === "operators") return <Operators />;
    if (section === "notifications") return <Notifications me={me} />;
    if (section === "sign-in") return <SignInSettings me={me} />;
    // A link can carry the words to search for, as in #/audit/service.credential.
    if (section === "audit") return <Audit key={id ?? ""} search={decodeURIComponent(id ?? "")} />;
    return <Home me={me} />;
  };
  const current =
    section === "revisions" ? "reviews" : section === "consumers" ? "agents" : section === "models" ? `models/${id === "providers" ? "providers" : "routes"}` : section;
  const shown = (roles?: string[]) => !roles?.length || me.roles.some((r) => r === "admin" || roles.includes(r));
  const count = waiting > 0 && (
    <span className="count" aria-label={`${waiting} waiting`}>
      {waiting}
    </span>
  );
  return (
    <div className="shell">
      <nav aria-label="Pages">
        <div className="top">
          <a className="brand" href="#/">
            <img src="/logo.svg" alt="" width="28" height="28" />
            Kronborg
          </a>
          {waiting > 0 && !menu && (
            <a className="waits" href="#/approvals">
              Approvals{count}
            </a>
          )}
          <button type="button" className="menu" aria-expanded={menu} aria-controls="menu" onClick={() => setMenu(!menu)}>
            {menu ? "Close" : "Menu"}
          </button>
        </div>
        <div id="menu" className={menu ? "open" : undefined}>
          {MENU.map(({ group, entries }) => {
            const mine = entries.filter(([, , roles]) => shown(roles));
            if (!mine.length) return null;
            return (
              <section key={group ?? "first"}>
                {group && <p className="group">{group}</p>}
                <ul aria-label={group}>
                  {mine.map(([p, l]) => (
                    <li key={p}>
                      <a href={`#/${p}`} aria-current={current === p ? "page" : undefined}>
                        {l}
                        {p === "approvals" && count}
                      </a>
                    </li>
                  ))}
                </ul>
              </section>
            );
          })}
          <footer>
            <b><bdi>{me.name || me.label.replace(/^operator:/, "")}</bdi></b>
            {me.name && <small className="mono">{me.label}</small>}
            <small>{me.roles.join(", ")}</small>
            {me.connects && (
              <a href="#/connections" aria-current={current === "connections" ? "page" : undefined}>
                My connections
              </a>
            )}
            <button type="button" className="quiet" onClick={signOut}>
              Sign out
            </button>
            <small>Version {me.version}</small>
          </footer>
        </div>
      </nav>
      <div className="content">
        <StopBanner me={me} />
        {page()}
      </div>
    </div>
  );
}

const root = document.getElementById("root");
if (root)
  createRoot(root).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
