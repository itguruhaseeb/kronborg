import { useState } from "react";
import { may } from "./agents";
import { type Me, type Notifications as Notices, type OpenSession, api } from "./api";
import { Confirm, Empty, Page, Panel, Problem, Secret, useAction, useApi, when } from "./ui";

const DOCS = "https://github.com/itguruhaseeb/kronborg/blob/main/docs/governance.md#approvals-inbox";

/** Where the gateway tells people that a call waits for them, and a way to try it. */
export function Notifications({ me }: { me: Me }) {
  const { data, error } = useApi<Notices>("/notifications");
  const [sent, setSent] = useState<{ delivered: boolean; problem: string | null } | null>(null);
  const act = useAction();
  const a = data?.approvals;
  return (
    <Page title="Notifications" note="The gateway can tell a channel or a service of yours when a call starts to wait for an approver.">
      <Problem text={error || act.error} />
      {a && !a.configured && (
        <Empty>
          <p>
            No notices are sent. Approvers see what waits under <a href="#/approvals">Approvals</a>, and its number in the menu.
          </p>
          <p>
            To send a notice as well, set <span className="mono">KRONBORG_APPROVAL_WEBHOOK_URL</span> to the address of a Slack incoming webhook or of a service of yours, and start the gateway
            again. <a href={DOCS}>What a notice holds, and how to check its signature</a>.
          </p>
        </Empty>
      )}
      {a?.configured && (
        <Panel title="Calls that wait for approval">
          <div className="pad">
            <p>
              A notice goes to <b className="mono">{a.host ?? "the address that is set"}</b> {a.format === "slack" ? "as a Slack message" : "as signed JSON"} when a call starts to
              wait. It names the agent, the tool, its risk and whether it can be undone, and links to the request. It never holds a value of the call.
            </p>
            <p className="note">
              The address and {a.signed ? "the signing secret are" : "the format are"} set where the gateway is started, with <span className="mono">KRONBORG_APPROVAL_WEBHOOK_URL</span>
              {a.signed && (
                <>
                  {" "}
                  and <span className="mono">KRONBORG_APPROVAL_WEBHOOK_SECRET</span>
                </>
              )}
              . The address is not shown here, because it can be a secret. <a href={DOCS}>What a notice holds</a>.
            </p>
            {a.refused && (
              <p className="notice bad" role="alert">
                No notice can be sent: {a.refused}.
              </p>
            )}
            {sent && (
              <p className={`notice ${sent.delivered ? "good" : "bad"}`} role="status">
                {sent.delivered ? "The test notice was delivered." : `The test notice was not delivered: ${sent.problem ?? "the receiver did not take it"}.`}
              </p>
            )}
            {may(me, "admin") ? (
              <button type="button" disabled={act.busy} onClick={() => act.run(async () => setSent(await api("POST", "/notifications/test")))}>
                {act.busy ? "Sending…" : "Send a test notice"}
              </button>
            ) : (
              <p className="note">An administrator can send a test notice from here.</p>
            )}
          </div>
        </Panel>
      )}
    </Page>
  );
}

const SIGN_IN_DOCS = "https://github.com/itguruhaseeb/kronborg/blob/main/docs/sign-in.md";

/** How people sign in to the console, whether operator tokens are still taken, and who is signed in now. */
interface TokenSetting {
  allowed: boolean;
  provider: boolean;
  through_provider: boolean;
  emergency: { id: string; name: string; hint: string; created_at: string }[];
  kept_on_at_start: boolean;
}

export function SignInSettings({ me }: { me: Me }) {
  const setting = useApi<TokenSetting>("/settings/operator-tokens");
  const [issued, setIssued] = useState<{ token: string; name: string } | null>(null);
  const sessions = useApi<OpenSession[]>("/sessions");
  const known = useApi<{ names: Record<string, string>; kept_days: number }>("/people");
  const act = useAction();
  const s = setting.data;
  const people = [...new Set((sessions.data ?? []).map((x) => x.person))];
  const set = (allowed: boolean) => act.run(async () => (await api("PUT", "/settings/operator-tokens", { allowed }), setting.reload()));
  const issue = async () => {
    setIssued(await api<{ token: string; name: string }>("POST", "/settings/operator-tokens/emergency"));
    setting.reload();
  };
  const kept = s?.emergency[0];
  // What the emergency token is and where it belongs, said wherever a person decides about it.
  const emergency = s && (
    <>
      {kept ? (
        <p>
          The emergency token is <b className="mono">{kept.name}</b> <span className="mono">({kept.hint})</span>, made {when(kept.created_at)}. It is the way in as an administrator when the
          company's sign-in does not work, and each use of it is in the <a href="#/audit/emergency.use">audit log</a>. Keep it where an administrator can get it on that day and nobody else can,
          such as your company's password vault.
        </p>
      ) : (
        <p className="notice">
          <b>There is no emergency token.</b> The first administrator's token was revoked. {s.allowed ? "Operator tokens cannot be switched off until there is one" : "Issue one now"}: it is the
          way in when the company's sign-in does not work.
        </p>
      )}
      <Confirm
        key={kept?.id ?? "none"}
        label={kept ? "Issue a new emergency token" : "Issue an emergency token"}
        sure={kept ? `A new token is shown once, and ${kept.name} stops working at once.` : "The token is shown once. Have the place ready where it will be kept."}
        onYes={issue}
      />
    </>
  );
  return (
    <Page title="Sign-in" note="People sign in to this console through your company's sign-in, with an operator token, or both.">
      <Problem text={setting.error || sessions.error || act.error} />
      {s && !s.provider && (
        <Empty>
          <p>People sign in with operator tokens. Sign-in through your company's provider is not set up.</p>
          <p>
            To set it up, register the gateway as a client at your provider and start the gateway with <span className="mono">KRONBORG_OIDC_CLIENT_ID</span> and, where the provider gave one,{" "}
            <span className="mono">KRONBORG_OIDC_CLIENT_SECRET</span>. <a href={SIGN_IN_DOCS}>The steps, provider by provider</a>.
          </p>
        </Empty>
      )}
      {s?.provider && (
        <Panel title="Your company's sign-in">
          <div className="pad">
            <p>
              People sign in at <b className="mono">{me.operator_issuer ?? me.issuers[0]}</b>. Their groups there decide their role here, and are read again at least once an hour. A session ends
              after twelve hours and the person signs in again, unless the gateway is set to another length.
            </p>
            <p className="note">
              You are signed in {me.through_provider ? "through it" : "with an operator token"}. <a href={SIGN_IN_DOCS}>How it is set up</a>.
            </p>
          </div>
        </Panel>
      )}
      {s?.provider && (
        <Panel title="Operator tokens">
          <div className="pad">
            {s.allowed ? (
              <>
                <p>
                  Operator tokens are taken. A token does not end when its holder leaves the company, so once everybody signs in through the company's sign-in, switch them off. One token keeps
                  working then: the emergency token.
                </p>
                {emergency}
                {s.kept_on_at_start ? (
                  <p className="note">
                    The gateway was started with <span className="mono">KRONBORG_OPERATOR_TOKENS_ON</span>, which takes operator tokens again at every start. To switch them off, remove that
                    setting and start the gateway again.
                  </p>
                ) : !s.through_provider ? (
                  <p className="note">
                    To switch them off, sign out and sign in with your company account as an administrator. That shows the company's sign-in works for an administrator before tokens stop
                    working.
                  </p>
                ) : !kept ? (
                  <p className="note">To switch them off, issue an emergency token first.</p>
                ) : (
                  <Confirm
                    label="Switch operator tokens off"
                    sure={`Every operator token except the emergency token “${kept.name}” stops working at once, in scripts too. If the company's sign-in fails after that, “${kept.name}” is the way in: be sure it is kept where an administrator can get it.`}
                    onYes={() => set(false)}
                  />
                )}
              </>
            ) : (
              <>
                <p>
                  <b>Operator tokens are switched off.</b> Only the emergency token is taken. Each refused use of <a href="#/audit/operator.refuse">another operator's token</a> is in the audit
                  log. Agent keys are not affected.
                </p>
                {emergency}
                <button type="button" disabled={act.busy} onClick={() => set(true)}>
                  Take operator tokens again
                </button>
              </>
            )}
          </div>
        </Panel>
      )}
      {issued && <Secret token={issued.token} what={`Emergency token ${issued.name}`} onClose={() => setIssued(null)} />}
      {s?.provider && (
        <Panel title="Signed in now" note="Through your company's sign-in. Ending a person's sessions signs them out on every replica at once; they can sign in again while their groups allow it.">
          {sessions.data?.length ? (
            <table className="sessions">
              <thead>
                <tr>
                  <th>Person</th>
                  <th>Roles</th>
                  <th>Since</th>
                  <th>Ends at the latest</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {people.map((p) => {
                  const of = (sessions.data ?? []).filter((x) => x.person === p);
                  // Sessions come newest first. One of them may have no name: show the newest name the person has.
                  const named = of.find((x) => x.name)?.name;
                  return (
                    <tr key={p}>
                      <td>
                        {named ? (
                          <>
                            <b><bdi>{named}</bdi></b> <small className="mono">{p}</small>
                          </>
                        ) : (
                          <b>{p}</b>
                        )}
                        {of.length > 1 && <small> in {of.length} browsers</small>}
                      </td>
                      <td>{of[0].roles.length ? of[0].roles.join(", ") : <small>None. This person can connect their own accounts at APIs and sees nothing else.</small>}</td>
                      <td>
                        {when(of[of.length - 1].since)}
                      </td>
                      <td>
                        {when(of[0].until)}
                      </td>
                      <td className="actions">
                        <Confirm
                          label="End sessions"
                          sure={`${p} is signed out everywhere${p === me.label ? ", and that is you" : ""}.`}
                          onYes={async () => (await api("POST", "/sessions/end", { person: p }), sessions.reload())}
                        />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          ) : (
            <p className="pad note">Nobody is signed in through the company's sign-in.</p>
          )}
        </Panel>
      )}
      {s?.provider && (
        <Panel
          title="Names kept for display"
          note={`What your company's sign-in called each person when they last signed in. Pages show it beside the subject, and nothing is decided by it. A name goes ${known.data?.kept_days ?? 90} days after the person last signed in, or here at once. A person who signs in again is known by name again.`}
        >
          {Object.keys(known.data?.names ?? {}).length ? (
            <table className="sessions">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Person</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {Object.entries(known.data?.names ?? {}).map(([p, name]) => (
                  <tr key={p}>
                    <td>
                      <bdi>{name}</bdi>
                    </td>
                    <td className="mono">{p}</td>
                    <td className="actions">
                      <Confirm
                        label="Forget the name"
                        sure={`${p} is shown without a name from now on.`}
                        onYes={async () => (await api("POST", "/people/forget", { person: p }), known.reload(), sessions.reload())}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <p className="pad note">No name is kept.</p>
          )}
        </Panel>
      )}
    </Page>
  );
}
