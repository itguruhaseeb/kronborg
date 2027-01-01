import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { Overview } from "./api";
import { num } from "./ui";

const SERIES = [
  { key: "ok", label: "Completed", color: "var(--series-1)" },
  { key: "stopped", label: "Stopped by the gateway", color: "var(--series-2)" },
  { key: "failed", label: "Failed upstream", color: "var(--series-3)" },
] as const;
type Key = (typeof SERIES)[number]["key"];

const STOPPED = ["denied", "unknown_tool", "invalid_arguments", "rate_limited", "quota_exceeded", "quota_unavailable", "declined", "paused", "key_revoked"];
/** A call that waits for a person, or that a person refused, never reached the API: the gateway stopped it. */
const asked = (outcome: string) => outcome.startsWith("confirmation_") || outcome.startsWith("approval_") || outcome === "waiting_for_approval";
const group = (outcome: string): Key => (outcome === "ok" ? "ok" : STOPPED.includes(outcome) || asked(outcome) ? "stopped" : "failed");

const nice = (n: number) => {
  const p = 10 ** Math.floor(Math.log10(Math.max(n, 1)));
  return [1, 2, 5, 10].map((m) => m * p).find((v) => v >= n) ?? n;
};

export function CallsChart({ hours }: { hours: Overview["hours"] }) {
  const [hover, setHover] = useState<number | null>(null);
  const [table, setTable] = useState(false);
  // Drawn at the real width, so text keeps its size on a phone.
  const plot = useRef<HTMLDivElement>(null);
  const [W, setW] = useState(720);
  // Measured before the first paint, so a narrow screen never shows the chart at the default width.
  useLayoutEffect(() => {
    if (plot.current) setW(Math.max(plot.current.clientWidth, 260));
  }, [table]);
  useEffect(() => {
    if (!plot.current) return;
    const o = new ResizeObserver(([e]) => e && setW(Math.max(e.contentRect.width, 260)));
    o.observe(plot.current);
    return () => o.disconnect();
  }, [table]);
  const start = Math.floor(Date.now() / 3_600_000) - 23;
  const rows = Array.from({ length: 24 }, (_, i) => {
    const at = new Date((start + i) * 3_600_000);
    return { at, id: at.toISOString().slice(0, 13), ok: 0, stopped: 0, failed: 0, total: 0 };
  });
  for (const h of hours) {
    const r = rows.find((x) => x.id === h.hour);
    if (r) {
      r[group(h.outcome)] += h.calls;
      r.total += h.calls;
    }
  }
  const top = Math.max(nice(Math.max(...rows.map((r) => r.total))), 4);
  const [H, L, B] = [220, 48, 24];
  const band = (W - L) / 24;
  const bar = Math.min(24, band * 0.7);
  const every = W < 560 ? 6 : 3;
  const y = (v: number) => (H - B) * (1 - v / top) + 6;
  const clock = (d: Date) => d.toLocaleTimeString(undefined, { hour: "numeric" });
  const h = hover === null ? null : rows[hover];

  return (
    <figure className="chart">
      <figcaption>
        <ul className="legend">
          {SERIES.map((s) => (
            <li key={s.key}>
              <i style={{ background: s.color }} />
              {s.label}
            </li>
          ))}
        </ul>
        <button type="button" className="quiet" onClick={() => setTable(!table)}>
          {table ? "Show chart" : "Show table"}
        </button>
      </figcaption>
      {table ? (
        <div className="scroll">
          <table className="fits">
            <thead>
              <tr>
                <th>Hour</th>
                {SERIES.map((s) => (
                  <th key={s.key} className="n">
                    {s.label}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id}>
                  <td className="nowrap">{clock(r.at)}</td>
                  {SERIES.map((s) => (
                    <td key={s.key} className="n">
                      {num(r[s.key])}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="plot" ref={plot}>
          <svg width={W} height={H + 8} role="img" aria-label="Tool calls per hour over the last 24 hours">
            {[0, 0.5, 1].map((f) => (
              <g key={f}>
                <line x1={L} x2={W} y1={y(top * f)} y2={y(top * f)} className={f ? "grid" : "base"} />
                <text x={L - 8} y={y(top * f) + 4} textAnchor="end">
                  {num(top * f)}
                </text>
              </g>
            ))}
            {rows.map(
              (r, i) =>
                (23 - i) % every === 0 && (
                  <text key={r.id} x={i === 23 ? W : L + (i + 0.5) * band} y={H + 2} textAnchor={i === 23 ? "end" : "middle"}>
                    {clock(r.at)}
                  </text>
                ),
            )}
            {rows.map((r, i) => {
              let sum = 0;
              const x = L + i * band + (band - bar) / 2;
              const last = SERIES.filter((s) => r[s.key]).at(-1)?.key;
              return (
                <g key={r.id} opacity={hover === null || hover === i ? 1 : 0.45}>
                  {SERIES.map((s) => {
                    if (!r[s.key]) return null;
                    const bottom = y(sum) - (sum ? 2 : 0);
                    sum += r[s.key];
                    const t = Math.min(y(sum), bottom - 1);
                    const c = s.key === last ? Math.min(4, bottom - t) : 0;
                    return (
                      <path
                        key={s.key}
                        fill={s.color}
                        d={`M${x},${bottom}V${t + c}q0,${-c} ${c},${-c}h${bar - 2 * c}q${c},0 ${c},${c}V${bottom}z`}
                      />
                    );
                  })}
                  {/* The hit target is the whole column, which is easier to point at than the bar. */}
                  <rect
                    x={L + i * band}
                    y={0}
                    width={band}
                    height={H}
                    fill="transparent"
                    onMouseEnter={() => setHover(i)}
                    onMouseLeave={() => setHover(null)}
                  />
                </g>
              );
            })}
          </svg>
          {h && hover !== null && (
            <div className="tip" style={{ left: `${((L + (hover + 0.5) * band) / W) * 100}%` }} data-side={hover > 16 ? "left" : "right"}>
              <b>{clock(h.at)}</b>
              {SERIES.map((s) => (
                <span key={s.key}>
                  <i style={{ background: s.color }} />
                  {s.label}
                  <em>{num(h[s.key])}</em>
                </span>
              ))}
            </div>
          )}
        </div>
      )}
    </figure>
  );
}
