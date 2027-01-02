import { useState } from "react";
import { type Me, api } from "./api";
import { Badge, Panel, Problem, named, useAction, useApi, when } from "./ui";

type Rule = { id: string; sentence: string; tools: string[]; when: string; effect: "ask" | "refuse"; notes: string[] };
type Would = { seen: number; rules: { rule: string; ask: number; refuse: number; unevaluated: number }[] };
type RuleSet = { hash: string; rules: Rule[]; file: string; by: string; at: string; decided_by: string | null; decided_at: string | null; note: string; yours?: boolean; would?: Would };
type Rules = { server: string; two_person_review: boolean; tools: string[]; live: RuleSet | null; waiting: RuleSet | null; limits: { rules: number; milliseconds: number } };

const calls = (n: number) => `${n} ${n === 1 ? "call" : "calls"}`;

/** What a waiting rule would have done to the calls that came while it waited. */
function WouldHave({ w, id }: { w: Would; id: string }) {
  const r = w.rules.find((x) => x.rule === id);
  if (!r || r.ask + r.refuse + r.unevaluated === 0) return <>Nothing</>;
  const parts = [r.ask && `held ${calls(r.ask)}`, r.refuse && `refused ${calls(r.refuse)}`, r.unevaluated && `could not be evaluated for ${calls(r.unevaluated)}, which would have waited`];
  return <>{parts.filter(Boolean).join(", ")}</>;
}

function Table({ set }: { set: RuleSet }) {
  if (set.rules.length === 0) return <p className="note pad">No rules. Approved, this takes every rule of this server away.</p>;
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            <th>Rule</th>
            <th>Tools</th>
            <th>When</th>
            <th>Then</th>
            {set.would && <th>Would have</th>}
          </tr>
        </thead>
        <tbody>
          {set.rules.map((r) => (
            <tr key={r.id}>
              <td>
                {r.sentence}
                <small className="mono">{r.id}</small>
                {r.notes.map((n) => (
                  <small key={n}>
                    <Badge tone="warn">look</Badge> {n}
                  </small>
                ))}
              </td>
              <td className="mono">{r.tools.includes("*") ? "every tool" : r.tools.join(", ")}</td>
              <td className="mono">{r.when}</td>
              <td>{r.effect === "ask" ? <Badge tone="warn">a person is asked</Badge> : <Badge tone="bad">refused</Badge>}</td>
              {set.would && (
                <td>
                  <WouldHave w={set.would} id={r.id} />
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** What a waiting set would change against the one in effect. What would hold less comes first. */
function Against({ waiting, live }: { waiting: RuleSet; live: RuleSet }) {
  const every = (r: Rule) => r.tools.includes("*");
  const less: string[] = [];
  const unsure: string[] = [];
  const other: string[] = [];
  for (const was of live.rules) {
    const now = waiting.rules.find((r) => r.id === was.id);
    if (!now) {
      less.push(`${was.id} is taken away: "${was.sentence}" would no longer hold.`);
      continue;
    }
    const n = less.length + unsure.length;
    if (was.effect === "refuse" && now.effect === "ask") less.push(`${was.id} would ask a person where it refuses now.`);
    const gone = was.tools.filter((t) => t !== "*" && !now.tools.includes(t));
    if (!every(now) && (every(was) || gone.length > 0)) less.push(`${was.id} would be about fewer tools${gone.length > 0 ? `: no longer ${gone.join(", ")}` : ""}.`);
    if (was.when !== now.when) unsure.push(`${was.id} has another condition, which may hold less. In effect now: ${was.when}`);
    if (less.length + unsure.length === n && (was.sentence !== now.sentence || was.effect !== now.effect || was.tools.join() !== now.tools.join())) other.push(`${was.id} is changed and holds no less.`);
  }
  for (const r of waiting.rules) if (!live.rules.some((l) => l.id === r.id)) other.push(`${r.id} is new.`);
  const same = less.length + unsure.length + other.length === 0;
  return (
    <div data-rules-against>
      <p>
        <strong>Against the rules in effect{less.length > 0 ? ", this would hold less" : ""}:</strong>
        {same ? " the same rules in another order." : ""}
      </p>
      {!same && (
        <ul>
          {less.map((t) => (
            <li key={t} data-holds-less>
              <Badge tone="bad">holds less</Badge> <bdi>{t}</bdi>
            </li>
          ))}
          {unsure.map((t) => (
            <li key={t} data-may-hold-less>
              <Badge tone="warn">look</Badge> <bdi className="mono">{t}</bdi>
            </li>
          ))}
          {other.map((t) => (
            <li key={t}>
              <bdi>{t}</bdi>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** The rules on the arguments of a server's calls: the set in effect, the one that waits, and a place to propose another. */
export function ServerRules({ slug, me }: { slug: string; me: Me }) {
  const { data, error, reload } = useApi<Rules>(`/servers/${slug}/policies`);
  const act = useAction();
  const [text, setText] = useState<string | null>(null);
  if (!data) return error ? <Problem text={error} /> : null;
  const { live, waiting } = data;
  const admin = me.roles.includes("admin");
  const decides = admin || me.roles.includes("reviewer");
  const own = !!waiting?.yours && data.two_person_review;
  const sample = `rules:\n  - id: refunds-over-100\n    sentence: Refunds over 100 need a person\n    tools: [${data.tools[0] ?? "a_tool_of_this_server"}]\n    when: args.body.amount > 100\n    effect: ask\n`;
  const decide = (what: "approve" | "reject") =>
    act.run(async () => {
      await api("POST", `/servers/${slug}/policies/${what}`, { hash: waiting?.hash, note: "" });
      await reload();
    });
  const propose = () =>
    act.run(async () => {
      await api("PUT", `/servers/${slug}/policies`, { file: text });
      setText(null);
      await reload();
    });
  return (
    <Panel
      title="Rules on arguments"
      note="A rule makes a call wait for a person or refuses it, by what its arguments say. Rules only narrow: nothing here lets a call through that risk, access or confirmation hold."
      actions={
        admin &&
        text === null && (
          <button type="button" onClick={() => setText((waiting ?? live)?.file ?? sample)}>
            {live || waiting ? "Change the rules" : "Write rules"}
          </button>
        )
      }
    >
      {waiting && (
        <div className="notice hold" role="status" data-rules-waiting>
          <p>
            <strong>{waiting.rules.length === 0 ? "Taking the rules away waits for a decision." : "A set of rules waits for a decision."}</strong> {waiting.yours ? "You" : <bdi>{named(waiting.by)}</bdi>}{" "}
            proposed it on {when(waiting.at)}. Nothing of it is in effect. Since then it has looked at {calls(waiting.would?.seen ?? 0)} and decided none of them: the table says what
            it would have done. Approved, it replaces {live ? "the rules in effect" : "nothing, as no rules are in effect"}.
          </p>
          {live && <Against waiting={waiting} live={live} />}
          <Table set={waiting} />
          <p className="mono">Set {waiting.hash.slice(0, 12)}</p>
          <Problem text={text === null ? act.error : ""} />
          {decides && (
            <div className="actions">
              <button type="button" className="primary" disabled={act.busy || own} onClick={() => void decide("approve")}>
                Approve these rules
              </button>
              <button type="button" disabled={act.busy} onClick={() => void decide("reject")}>
                {waiting.yours ? "Take it away" : "Turn it down"}
              </button>
              {own && <small>Two-person review is on, so someone else approves what you proposed.</small>}
            </div>
          )}
        </div>
      )}
      {live ? (
        <>
          <Table set={live} />
          <p className="note pad">
            {`In effect since ${when(live.decided_at ?? live.at)}, proposed by ${named(live.by)}${live.decided_by ? `, approved by ${named(live.decided_by)}` : ""}. `}
            <span className="mono">Set {live.hash.slice(0, 12)}</span>
          </p>
        </>
      ) : (
        !waiting && text === null && <p className="note pad">No rules. Calls are held by risk, access and confirmation alone.</p>
      )}
      {text !== null && (
        <div className="pad">
          <label className="field">
            <span>The rules, as a file</span>
            <textarea className="mono" rows={Math.min(24, Math.max(8, text.split("\n").length + 1))} value={text} spellCheck={false} onChange={(e) => setText(e.target.value)} />
            <small>
              In a condition, args are the call's arguments and tool is the tool's name. A tool made from an API has its request body under args.body. A rule that cannot be evaluated for a
              call makes that call wait for a person. What you propose decides nothing until it is approved, and counts meanwhile what it would have done.
            </small>
          </label>
          <Problem text={act.error} />
          <p className="actions">
            <button type="button" className="primary" disabled={act.busy} onClick={() => void propose()}>
              Propose
            </button>
            <button type="button" disabled={act.busy} onClick={() => setText(null)}>
              Cancel
            </button>
          </p>
        </div>
      )}
    </Panel>
  );
}
