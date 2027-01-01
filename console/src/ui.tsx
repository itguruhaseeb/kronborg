import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { ApiError, api, type Risk } from "./api";

/**
 * Gives every cell of every table the heading of its column, as `data-label`.
 *
 * A table does not fit a phone, so the style sheet shows each row there as a block of its own,
 * with the heading above each value. A style sheet cannot read a heading from another row, so the
 * headings are copied here: for every table on every page, now and whenever a page changes. The
 * roles are written out because a table that is not displayed as one can lose them.
 */
export function useTableLabels() {
  useEffect(() => {
    const set = (e: Element, name: string, value: string) => {
      if (!value) e.removeAttribute(name);
      else if (e.getAttribute(name) !== value) e.setAttribute(name, value);
    };
    const label = () => {
      for (const table of document.querySelectorAll("table")) {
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
            set(cell, "data-label", span === 1 ? (heads[column]?.textContent?.trim() ?? "") : "");
            column += span;
          }
        }
      }
    };
    label();
    // Attributes are not watched, so what is set above does not call this again.
    const watch = new MutationObserver(label);
    watch.observe(document.body, { childList: true, subtree: true, characterData: true });
    return () => watch.disconnect();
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
    d?.querySelector<HTMLElement>("input:not([type='checkbox']), select, textarea")?.focus();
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
