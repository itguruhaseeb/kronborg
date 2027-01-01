import { StrictMode, useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { Audit, Operators } from "./access";
import { AgentPage } from "./agent";
import { Agents, StopBanner, useStop } from "./agents";
import { ApprovalPage, Approvals } from "./approvals";
import { UndoPage } from "./undo";
import { Models } from "./models";
import { type Me, api } from "./api";
import { Home } from "./overview";
import { RevisionPage, Reviews } from "./review";
import { Runs } from "./runs";
import { ServerPage, Servers } from "./servers";
import { ServicePage, Services } from "./services";
import { Notifications } from "./settings";
import "./style.css";
import { Field, Problem, useAction, useTableLabels } from "./ui";

function SignIn({ onDone }: { onDone: () => void }) {
  const [token, setToken] = useState("");
  const { busy, error, run } = useAction();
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
        <p className="note">Sign in with an operator token. The first one is printed in the gateway's log when it starts with an empty database.</p>
        <Field label="Operator token">
          <input type="password" autoComplete="current-password" value={token} onChange={(e) => setToken(e.target.value)} placeholder="kbo_…" required autoFocus />
        </Field>
        <Problem text={error} />
        <button type="submit" className="primary" disabled={busy}>
          Sign in
        </button>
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
  const load = useCallback(() => {
    api<Me>("GET", "/me").then(setMe, () => setMe(null));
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
  useTableLabels();
  const waiting = useStop()?.approvals_waiting ?? 0;
  const [section = "", id] = path.split("/");
  const moved = id ? undefined : MOVED[section];
  useEffect(() => {
    // The address bar shows where the page is now, and Back does not return to the old address.
    if (moved) location.replace(`#/${moved}`);
  }, [moved]);
  if (me === undefined) return null;
  if (me === null) return <SignIn onDone={load} />;

  const page = () => {
    if (section === "runs") return <Runs key={path} path={path} />;
    if (id && section === "services") return <ServicePage key={id} id={id} me={me} />;
    if (id && section === "revisions") return <RevisionPage key={id} id={id} me={me} />;
    if (id && section === "agents") return <AgentPage key={id} id={id} me={me} />;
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
            <b>{me.label.replace(/^operator:/, "")}</b>
            <small>{me.roles.join(", ")}</small>
            <button
              type="button"
              className="quiet"
              onClick={async () => {
                await api("DELETE", "/session");
                setMe(null);
              }}
            >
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
