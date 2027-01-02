import { useState } from "react";
import { type ArgumentLine, type ArgumentPage, api } from "./api";
import { Badge, Page, Panel, Problem, useAction, useApi, when, named, whose } from "./ui";

/** A call whose arguments were kept, as an approver sees it. */
interface Undoable {
  id: string;
  state: "open" | "running" | "done" | "unknown" | "expired" | "erased";
  at: string;
  until: string;
  caller: string;
  agent: { id: string; slug: string; name: string } | null;
  server: string;
  tool: string;
  title: string;
  run: string | null;
  trace: string | null;
  argument_names: string[];
  undo: {
    tool: string;
    by: "restore" | "compensate";
    within: string | null;
    title?: string;
    text?: string;
    /** Where a reviewer at the gateway declared this undo for a vendor's tool: the sentence that says whose word it is. */
    declared_by?: string | null;
    /** The reviewer of that sentence, as the gateway knows them. */
    declared_label?: string | null;
    /** True where the undo goes out with the account that the caller connected at the API. */
    as_caller?: boolean;
  };
  last: {
    by: string;
    at: string;
    outcome?: "ok" | "refused" | "not_sent" | "unknown";
    status?: number;
  } | null;
  offered: boolean;
  why_not?: string;
  arguments?: ArgumentPage;
  sends?: ArgumentPage;
  /** What the call also had that the undo tool allows and does not require. Sent only if the approver adds it. */
  available?: ArgumentPage;
  missing?: { name: string; type: string; description: string }[];
  digest?: string;
  check_first?: boolean;
}
interface Ran {
  outcome: "ok" | "refused" | "not_sent" | "unknown";
  status: number | null;
  answer: string;
  recorded: boolean;
  call: Undoable;
}

const who = (label: string) => named(label, label.replace(/^(operator|consumer):/, ""));

const STATE: Record<Undoable["state"], [string, "good" | "warn" | "bad" | "plain"]> = {
  open: ["can be undone", "plain"],
  running: ["an undo is at the API", "warn"],
  done: ["undone", "good"],
  unknown: ["undo sent, end not known", "warn"],
  expired: ["time to undo is over", "plain"],
  erased: ["arguments erased", "plain"],
};

/** What an undo came to, in the words of the page and of the run's steps. */
export const UNDO_END: Record<Ran["outcome"], string> = {
  ok: "The API took the call back.",
  refused: "The API refused. Nothing was changed, and you can try again.",
  not_sent: "Nothing was sent to the API. You can try again.",
  unknown: "The end is not known: the API may have acted. Look at the API before you try again.",
};

/** The values of one call. What the server masks stays covered until the approver asks for it. */
function Values({ page, none }: { page: ArgumentPage; none: string }) {
  const [seen, setSeen] = useState<string[]>([]);
  if (page.values === 0) return <p className="note">{none}</p>;
  const line = (l: ArgumentLine) =>
    l.sensitive && !seen.includes(l.name) ? (
      <>
        <span className="covered">Covered: the server masks this kind of data.</span>{" "}
        <button type="button" className="quiet" onClick={() => setSeen([...seen, l.name])}>
          Show
        </button>
      </>
    ) : (
      <>
        <span className="mono">{l.value}</span>
        {l.sensitive && (
          <>
            {" "}
            <button type="button" className="quiet" onClick={() => setSeen(seen.filter((n) => n !== l.name))}>
              Cover
            </button>
          </>
        )}
      </>
    );
  return (
    <dl className="args">
      {page.lines.map((l) => (
        <div key={l.name}>
          <dt className="mono">{l.name}</dt>
          <dd>{line(l)}</dd>
        </div>
      ))}
    </dl>
  );
}

/** One call that can be taken back: what it was, what undoing sends, and the button. */
export function UndoPage({ id }: { id: string }) {
  const { data, error, reload } = useApi<Undoable>(`/undo/${id}?whole=true`);
  const act = useAction();
  const [typed, setTyped] = useState<Record<string, string>>({});
  const [looked, setLooked] = useState(false);
  const [add, setAdd] = useState<string[]>([]);
  const [ran, setRan] = useState<Ran | null>(null);
  const c = data;
  const back = c?.run
    ? `#/runs/${encodeURIComponent(c.caller)}/run/${encodeURIComponent(c.run)}`
    : c?.trace
      ? `#/runs/${encodeURIComponent(c.caller)}/trace/${c.trace}`
      : c
        ? `#/runs/${encodeURIComponent(c.caller)}`
        : "#/runs";
  const press = () =>
    act.run(async () => {
      const r = await api<Ran>("POST", `/undo/${id}/run`, {
        digest: c?.digest ?? "",
        typed,
        add,
        again: looked,
      });
      setRan(r);
      setLooked(false);
      await reload();
    });
  const missing = c?.missing ?? [];
  const ready = !!c?.offered && missing.every((m) => (typed[m.name] ?? "").trim()) && (!c.check_first || looked);
  const compensates = c?.undo.by === "compensate";
  return (
    <Page
      title={c ? `Undo: ${c.title || c.tool}` : "Undo a call"}
      note={c ? `${c.agent?.name ?? who(c.caller)} called ${c.tool} on server ${c.server}, ${when(c.at)}.` : undefined}
      actions={<a href={back}>{c?.run || c?.trace ? "The run" : "The calls"}</a>}
    >
      <Problem text={error} />
      {c && (
        <>
          {ran && (
            <Panel title="What the API answered">
              <div className="pad">
                <p className={ran.outcome === "ok" ? "note" : "notice"} data-undo-end={ran.outcome}>
                  {UNDO_END[ran.outcome]}
                  {ran.status ? ` HTTP ${ran.status}.` : ""}
                  {!ran.recorded && " The end could not be written to the audit log; the start is there."}
                </p>
                {ran.answer && <pre className="answer">{ran.answer}</pre>}
              </div>
            </Panel>
          )}
          <Panel title="The call">
            <div className="pad">
              <p>
                <Badge tone={STATE[c.state][1]}>{STATE[c.state][0]}</Badge>{" "}
                {c.state === "open" || c.state === "unknown" ? <small>The arguments are kept until {when(c.until)} and erased then.</small> : null}
                {c.last && c.state !== "open" && (
                  <small>
                    {" "}
                    Last undo by {who(c.last.by)}, {when(c.last.at)}.
                  </small>
                )}
              </p>
              {c.arguments ? (
                <Values page={c.arguments} none="The call had no arguments." />
              ) : (
                <p className="note">
                  Arguments: <span className="mono">{c.argument_names.join(", ") || "none"}</span>.{" "}
                  {c.state === "open" || c.state === "unknown" ? "Their values are shown only while the call can be undone." : "Their values are not kept any more."}
                </p>
              )}
            </div>
          </Panel>
          <Panel title={compensates ? "Making it good" : "Taking it back"}>
            <div className="pad">
              {c.undo.text && <p data-undo-text>{c.undo.text}</p>}
              {c.undo.declared_by && <p className="note" data-undo-declared>{whose(c.undo.declared_by, c.undo.declared_label)}</p>}
              {c.undo.as_caller && c.offered && (
                <p className="note" data-as-caller>
                  This API sees each caller as themselves. The undo goes out with the account that {c.agent?.name ?? who(c.caller)} connected there,
                  never with yours, and the record says that you did it as them.
                </p>
              )}
              {c.why_not && (
                <p className="notice" data-why-not>
                  {c.why_not}
                </p>
              )}
              {c.offered && c.sends && (
                <>
                  <h3>What is sent to the API</h3>
                  <Values page={c.sends} none={missing.length ? "Nothing from the call: what the undo needs is typed below." : "The undo takes no arguments."} />
                  {missing.map((m) => (
                    <label className="field" key={m.name}>
                      <span>
                        <span className="mono">{m.name}</span>
                        {m.type ? ` (${m.type})` : ""}
                      </span>
                      <input value={typed[m.name] ?? ""} onChange={(e) => setTyped({ ...typed, [m.name]: e.target.value })} />
                      <small>
                        {m.description ? `${m.description} ` : ""}The call's arguments do not have this. It is usually in the API's answer to the call, which the gateway does not
                        keep.
                      </small>
                    </label>
                  ))}
                  {!!c.available?.lines.length && (
                    <fieldset data-available>
                      <legend>Also in the call, and not sent unless you add it</legend>
                      {c.available.lines.map((l) => (
                        <label className="check" key={l.name}>
                          <input type="checkbox" checked={add.includes(l.name)} onChange={(e) => setAdd(e.target.checked ? [...add, l.name] : add.filter((n) => n !== l.name))} />
                          <span>
                            Send <span className="mono">{l.name}</span> too
                            <small>The undo tool allows it and does not need it. Its value is among the call's arguments above.</small>
                          </span>
                        </label>
                      ))}
                    </fieldset>
                  )}
                  {c.check_first && (
                    <label className="check">
                      <input type="checkbox" checked={looked} onChange={(e) => setLooked(e.target.checked)} />
                      <span>
                        I looked at the API, and the last undo did not take effect
                        <small>The last undo was sent and its end is not known. Sending it again can do it twice.</small>
                      </span>
                    </label>
                  )}
                  <Problem text={act.error} />
                  <p>
                    <button type="button" className={compensates ? "" : "primary"} disabled={!ready || act.busy} onClick={press}>
                      {compensates ? "Run the compensation" : "Undo the call"}
                    </button>{" "}
                    <small>This is your call, not the agent's. It is written to the audit log under your name.</small>
                  </p>
                </>
              )}
            </div>
          </Panel>
        </>
      )}
    </Page>
  );
}
