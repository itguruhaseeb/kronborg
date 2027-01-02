import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { ApiError, api, type Risk } from "./api";

/** On a phone a table is always a list of blocks. The style sheet uses the same width for the menu. */
const PHONE = "(max-width: 760px)";
/** Tables that have a form between a table and a list of blocks: a row on two lines, in fixed shares of the width. */
const TWO_LINES = "table.runs, table.audit, table.stepped";

const set = (e: Element, name: string, value: string | null) => {
  if (value === null) e.removeAttribute(name);
  else if (e.getAttribute(name) !== value) e.setAttribute(name, value);
};

/** The width that an element has for what is in it. */
function room(e: Element) {
  const s = getComputedStyle(e);
  return e.clientWidth - parseFloat(s.paddingLeft) - parseFloat(s.paddingRight);
}

/** Every cell gets the heading of its column as `data-label`. The roles are written out because a table that is not displayed as one can lose them. */
function label(table: HTMLTableElement) {
  set(table, "role", "table");
  for (const part of table.querySelectorAll(":scope > thead, :scope > tbody")) set(part, "role", "rowgroup");
  const heads = [...table.querySelectorAll(":scope > thead > tr > th")];
  for (const h of heads) set(h, "role", "columnheader");
  for (const row of table.querySelectorAll(":scope > thead > tr, :scope > tbody > tr")) {
    set(row, "role", "row");
    if (row.parentElement?.tagName === "THEAD") continue;
    let column = 0;
    for (const cell of row.children) {
      const span = cell instanceof HTMLTableCellElement ? cell.colSpan : 1;
      set(cell, "role", "cell");
      // A cell across several columns has no one heading.
      set(cell, "data-label", span === 1 ? (heads[column]?.textContent?.trim() || null) : null);
      column += span;
    }
  }
}

/** An address, an id of sixteen or more hexadecimal digits, or more than forty characters without a space or a hyphen. */
const LONG = /:\/\/|[0-9a-f]{16}|[^\s-]{41}/i;

/**
 * Marks what may be broken anywhere: an address, an id, a digest. Nobody reads those as a word, and
 * kept whole they would ask for more room than a name does. Everything else in a table is a name
 * or a word, and is kept whole.
 */
function mark(table: HTMLTableElement) {
  const long = new Set<Element>();
  const walker = document.createTreeWalker(table, NodeFilter.SHOW_TEXT);
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    if (n.parentElement && LONG.test((n as Text).data)) long.add(n.parentElement);
  }
  for (const e of table.querySelectorAll("[data-any]")) if (!long.has(e)) e.removeAttribute("data-any");
  for (const e of long) set(e, "data-any", "");
}

/**
 * True when the table, as it is laid out now with every word kept whole, is no wider than its place
 * and nothing in a cell is wider than the room of that cell. The room is what the padding leaves: a
 * word that reaches into the padding does not scroll the cell yet, and is broken all the same once
 * words may break again.
 */
function fitsNow(table: HTMLTableElement) {
  if (table.getBoundingClientRect().width > room(table.parentElement!) + 1) return false;
  const inside = document.createRange();
  for (const cell of table.querySelectorAll<HTMLElement>(":scope > * > tr > :not([colspan])")) {
    if (cell.scrollWidth > cell.clientWidth + 1) return false;
    if (!cell.firstChild) continue;
    inside.selectNodeContents(cell);
    const holds = inside.getBoundingClientRect();
    if (holds.width === 0) continue;
    const box = cell.getBoundingClientRect();
    const s = getComputedStyle(cell);
    const left = box.left + parseFloat(s.borderLeftWidth) + parseFloat(s.paddingLeft);
    const right = box.right - parseFloat(s.borderRightWidth) - parseFloat(s.paddingRight);
    if (holds.right > right + 1 || holds.left < left - 1) return false;
  }
  return true;
}

/**
 * Gives a table the first form that fits where it stands: a table, then rows on two lines where the
 * style sheet has that form for it, then a list of blocks, which fits any width. `data-form` says
 * which, and the style sheet does the rest. A table of a few short columns says that it fits
 * (class `fits`) and is left alone.
 */
function shape(table: HTMLTableElement) {
  if (!table.parentElement || table.classList.contains("fits")) return;
  const forms = matchMedia(PHONE).matches ? ["blocks"] : table.matches(TWO_LINES) ? ["table", "lines", "blocks"] : ["table", "blocks"];
  for (const form of forms) {
    set(table, "data-form", form);
    if (form === "blocks") break;
    // While this is set the style sheet breaks no word, so that what does not fit shows as too wide.
    table.setAttribute("data-probe", "");
    const fits = fitsNow(table);
    table.removeAttribute("data-probe");
    if (fits) break;
  }
  widen(table);
}

/**
 * In a list of blocks the values of a row stand side by side, each in its share of the width. A
 * value that is wider than its share (a date or a badge in one piece, with larger text on a narrow
 * screen) gets the whole width of the row instead of lying on its neighbour.
 */
function widen(table: HTMLTableElement) {
  const cells = [...table.querySelectorAll<HTMLElement>(":scope > tbody > tr > td")];
  for (const cell of cells) cell.removeAttribute("data-wide");
  if (table.getAttribute("data-form") !== "blocks") return;
  for (const cell of cells.filter((c) => c.scrollWidth > c.clientWidth + 1)) cell.setAttribute("data-wide", "");
}

/**
 * Looks after every table on every page, now and whenever a page or the width of a table's place
 * changes.
 *
 * How wide a table has to be depends on what is in it, on the typeface and on the size of the text,
 * and none of them is known to a style sheet that asks for the width of the window. So the form is
 * chosen here, by measuring: a table where it fits and a list of blocks where it does not, one
 * block for each row, in which every value stands under the heading of its column. A style sheet
 * cannot read a heading from another row, so the headings are copied into the cells here too.
 */
export function useTables() {
  useEffect(() => {
    const widths = new WeakMap<Element, number>();
    const sized = new ResizeObserver((entries) => {
      for (const e of entries) {
        // The height of a place follows the form of its table. Only a new width asks for a new form.
        const width = Math.round(e.contentRect.width);
        if (widths.get(e.target) === width) continue;
        widths.set(e.target, width);
        for (const table of e.target.querySelectorAll<HTMLTableElement>(":scope > table")) shape(table);
      }
    });
    const all = () => {
      for (const table of document.querySelectorAll("table")) {
        label(table);
        mark(table);
        shape(table);
        const place = table.parentElement;
        if (!place) continue;
        widths.set(place, Math.round(room(place)));
        sized.observe(place);
      }
    };
    all();
    // Attributes are not watched, so what is set above does not call this again.
    const watch = new MutationObserver(all);
    watch.observe(document.body, { childList: true, subtree: true, characterData: true });
    // A typeface that arrives late changes every width.
    document.fonts?.addEventListener?.("loadingdone", all);
    return () => {
      watch.disconnect();
      sized.disconnect();
      document.fonts?.removeEventListener?.("loadingdone", all);
    };
  }, []);
}

/** Loads a resource and reloads it on demand. */
export function useApi<T>(path: string | null) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState("");
  const latest = useRef(0);
  const reload = useCallback(async () => {
    if (!path) return;
    const n = ++latest.current;
    try {
      const v = await api<T>("GET", path);
      if (n === latest.current) {
        setData(v);
        setError("");
      }
    } catch (e) {
      if (n !== latest.current) return;
      if (e instanceof ApiError && e.status === 401) window.dispatchEvent(new Event("signed-out"));
      setError((e as Error).message);
    }
  }, [path]);
  useEffect(() => {
    setData(null);
    void reload();
  }, [reload]);
  return { data, error, reload };
}

/** Runs an action, tracking progress and showing its error next to the control. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const run = async (f: () => Promise<unknown>) => {
    setBusy(true);
    setError("");
    try {
      await f();
      return true;
    } catch (e) {
      setError((e as Error).message);
      return false;
    } finally {
      setBusy(false);
    }
  };
  return { busy, error, run };
}

export const go = (path: string) => {
  location.hash = path;
};

export function Problem({ text }: { text: string }) {
  return text ? (
    <p className="problem" role="alert">
      {text}
    </p>
  ) : null;
}

export function Page({ title, note, actions, children }: { title: ReactNode; note?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  return (
    <main>
      <header className="page">
        <div>
          <h1>{title}</h1>
          {note && <p className="note">{note}</p>}
        </div>
        {actions && <div className="actions">{actions}</div>}
      </header>
      {children}
    </main>
  );
}

export function Panel({ title, note, actions, children }: { title?: ReactNode; note?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  return (
    <section className="panel">
      {(title || actions) && (
        <header>
          <div>
            {title && <h2>{title}</h2>}
            {note && <p className="note">{note}</p>}
          </div>
          {actions && <div className="actions">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
      {hint && <small>{hint}</small>}
    </label>
  );
}

/**
 * A value to read or copy, laid out as a field. It is not a label: a label gives all of its text,
 * the hint too, to a button inside as that button's name.
 */
export function Shown({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <div className="field">
      <span>{label}</span>
      {children}
      {hint && <small>{hint}</small>}
    </div>
  );
}

const ICON: Record<string, string> = { good: "✓", warn: "!", bad: "✕", plain: "•" };

export function Badge({ tone = "plain", children }: { tone?: "good" | "warn" | "bad" | "plain"; children: ReactNode }) {
  return (
    <span className={`badge ${tone}`}>
      <i aria-hidden="true">{ICON[tone]}</i>
      {children}
    </span>
  );
}

export const riskTone = { read: "plain", write: "warn", destructive: "bad" } as const;
export const RiskBadge = ({ risk }: { risk: Risk }) => <Badge tone={riskTone[risk]}>{risk}</Badge>;

const statusTone: Record<string, "good" | "warn" | "bad" | "plain"> = { live: "good", pending: "warn", rejected: "bad", superseded: "plain" };
export const StatusBadge = ({ status }: { status: string }) => <Badge tone={statusTone[status] ?? "plain"}>{status}</Badge>;

export function Modal({ title, onClose, children, wide }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    d?.showModal();
    // A dialog opens with the focus on its first control, which is the button that closes it.
    // Typing is to start at once, so the first field takes the focus when there is one.
    // Without moving what is shown: a dialog that is longer than the screen is read from its top.
    d?.querySelector<HTMLElement>("input:not([type='checkbox']), select, textarea")?.focus({ preventScroll: true });
    return () => d?.close();
  }, []);
  return (
    <dialog ref={ref} className={wide ? "wide" : ""} onCancel={onClose} aria-label={title}>
      <header>
        <h2>{title}</h2>
        <button type="button" className="quiet" onClick={onClose} aria-label="Close">
          ✕
        </button>
      </header>
      {children}
    </dialog>
  );
}

/** A destructive button that asks once more, in place. */
export function Confirm({ label, sure, onYes }: { label: string; sure: string; onYes: () => Promise<unknown> }) {
  const [asking, setAsking] = useState(false);
  const { busy, error, run } = useAction();
  if (!asking)
    return (
      <button type="button" className="danger" onClick={() => setAsking(true)}>
        {label}
      </button>
    );
  return (
    <span className="confirm">
      <span>{error || sure}</span>
      <button type="button" className="danger solid" disabled={busy} onClick={() => run(onYes)}>
        {label}
      </button>
      <button type="button" className="quiet" onClick={() => setAsking(false)}>
        Cancel
      </button>
    </span>
  );
}

export function Copy({ text, label = "Copy" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="quiet"
      onClick={async () => {
        await navigator.clipboard.writeText(text);
        setDone(true);
        setTimeout(() => setDone(false), 1500);
      }}
    >
      {done ? "Copied" : label}
    </button>
  );
}

export function Secret({ token, what, onClose }: { token: string; what: string; onClose: () => void }) {
  return (
    <Modal title={what} onClose={onClose}>
      <p>Copy this now. The gateway keeps only a hash, so it cannot show the token again.</p>
      <pre className="token" data-secret>
        {token}
      </pre>
      <footer>
        <Copy text={token} label="Copy token" />
        <button type="button" className="primary" onClick={onClose}>
          Done
        </button>
      </footer>
    </Modal>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}

/** What the company's sign-in called each person when they last signed in, by the label the gateway knows them by. */
let names: Record<string, string> = {};
export const people = (known: Record<string, string>) => {
  names = known;
};
/**
 * A person as a page shows them: the name they signed in with, and beside it what the page showed before.
 * Where no name is known, that alone. The name is for reading; everything goes by the label.
 */
export const named = (label: string | null | undefined, shown?: string) => {
  const was = shown ?? label ?? "";
  const name = names[label ?? ""];
  return name && name !== was ? `${name} (${was})` : was;
};

/**
 * The same for a column where people stand beside the gateway's own labels, such as the actor of
 * an audit record: the label first and the name after it. A name that was made to look like a label
 * then cannot be read as another actor, whatever characters it uses.
 */
export const labelled = (label: string | null | undefined, shown?: string) => {
  const was = shown ?? label ?? "";
  const name = names[label ?? ""];
  return name && name !== was ? `${was} (${name})` : was;
};
/**
 * A reviewer as a page shows them: what the gateway knows them by, without the word that says how they
 * signed in, and before it the name they signed in with where one is kept. The gateway's own sentences
 * never hold the name, so a forgotten name is gone from every page at once.
 */
export const reviewer = (label: string) => {
  const by = label.replace(/^(operator|user):/, "");
  const name = names[label];
  return name && name !== by ? `${name} (${by})` : by;
};
/** A sentence of the gateway that ends by saying whose word it is: the same with that reviewer's name. */
export const whose = (text: string, label?: string | null) => {
  if (!label) return text;
  const by = label.replace(/^(operator|user):/, "");
  return text.endsWith(`: ${by}.`) ? `${text.slice(0, text.length - by.length - 1)}${reviewer(label)}.` : text;
};

export const list = (s: string) =>
  s
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter(Boolean);

export const when = (iso: string | null | undefined) =>
  iso ? new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "never";

export const num = (n: number) => n.toLocaleString();
/** A number with its noun: "1 call", "2 calls". */
export const count = (n: number, one: string, more = `${one}s`) => `${num(n)} ${n === 1 ? one : more}`;
export const slugify = (s: string) =>
  s
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40);
