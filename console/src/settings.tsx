import { useState } from "react";
import { may } from "./agents";
import { type Me, type Notifications as Notices, api } from "./api";
import { Empty, Page, Panel, Problem, useAction, useApi } from "./ui";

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
