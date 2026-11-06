"use client";

// Small SVG chart kit following the dataviz method: categorical colours by fixed slot, 2px lines,
// recessive grid, one y-axis, crosshair + tooltip on time series, per-mark tooltips on bars,
// legend for >= 2 series, text in ink colours (never the series colour).

import { useEffect, useMemo, useRef, useState } from "react";

function useWidth<T extends HTMLElement>(): [React.RefObject<T | null>, number] {
  const ref = useRef<T>(null);
  const [width, setWidth] = useState(600);
  useEffect(() => {
    if (!ref.current) return;
    const ro = new ResizeObserver(([e]) => setWidth(Math.max(120, e.contentRect.width)));
    ro.observe(ref.current);
    return () => ro.disconnect();
  }, []);
  return [ref, width];
}

function niceMax(v: number): number {
  if (v <= 0) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  const n = v / p;
  return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 2.5 ? 2.5 : n <= 5 ? 5 : 10) * p;
}

export type Series = { key: string; label: string; color: string; values: (number | null)[] };

export function TimeSeriesChart({
  times, series, height = 220, formatY, formatX, ariaLabel,
}: {
  times: number[];
  series: Series[];
  height?: number;
  formatY: (v: number) => string;
  formatX: (t: number) => string;
  ariaLabel: string;
}) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const pad = { l: 56, r: 12, t: 8, b: 24 };
  const w = width - pad.l - pad.r;
  const h = height - pad.t - pad.b;
  const max = useMemo(
    () => niceMax(Math.max(0, ...series.flatMap((s) => s.values.filter((v): v is number => v !== null)))),
    [series],
  );
  const n = times.length;
  const x = (i: number) => pad.l + (n <= 1 ? 0 : (i / (n - 1)) * w);
  const y = (v: number) => pad.t + h - (v / max) * h;
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((f) => f * max);
  const xticks = n > 1 ? [0, Math.floor((n - 1) / 2), n - 1] : [];

  const path = (vals: (number | null)[]) => {
    let d = "";
    let pen = false;
    vals.forEach((v, i) => {
      if (v === null) { pen = false; return; }
      d += `${pen ? "L" : "M"}${x(i).toFixed(1)},${y(v).toFixed(1)}`;
      pen = true;
    });
    return d;
  };

  const onMove = (e: React.MouseEvent<SVGRectElement>) => {
    const box = (e.target as SVGRectElement).getBoundingClientRect();
    const rel = (e.clientX - box.left) / box.width;
    setHover(Math.max(0, Math.min(n - 1, Math.round(rel * (n - 1)))));
  };

  return (
    <div className="chart" ref={ref}>
      {series.length > 1 && (
        <div className="legend">
          {series.map((s) => <span key={s.key}><i style={{ background: s.color }} />{s.label}</span>)}
        </div>
      )}
      {n === 0 ? (
        <div className="unavailable" style={{ height, display: "grid", placeItems: "center" }}>Sin datos todavía</div>
      ) : (
        <svg height={height} role="img" aria-label={ariaLabel}>
          {ticks.map((t) => (
            <g key={t}>
              <line x1={pad.l} x2={pad.l + w} y1={y(t)} y2={y(t)} stroke="var(--grid)" strokeWidth={1} />
              <text x={pad.l - 8} y={y(t) + 4} textAnchor="end" fontSize={11} fill="var(--text-muted)" className="tabular">{formatY(t)}</text>
            </g>
          ))}
          <line x1={pad.l} x2={pad.l + w} y1={pad.t + h} y2={pad.t + h} stroke="var(--axis)" />
          {xticks.map((i) => (
            <text key={i} x={x(i)} y={height - 6} textAnchor={i === 0 ? "start" : i === n - 1 ? "end" : "middle"} fontSize={11} fill="var(--text-muted)">
              {formatX(times[i])}
            </text>
          ))}
          {series.map((s) => (
            <path key={s.key} d={path(s.values)} fill="none" stroke={s.color} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
          ))}
          {hover !== null && (
            <g>
              <line x1={x(hover)} x2={x(hover)} y1={pad.t} y2={pad.t + h} stroke="var(--text-muted)" strokeDasharray="3 3" />
              {series.map((s) => s.values[hover] !== null && (
                <circle key={s.key} cx={x(hover)} cy={y(s.values[hover] as number)} r={4.5} fill={s.color} stroke="var(--panel)" strokeWidth={2} />
              ))}
            </g>
          )}
          <rect x={pad.l} y={pad.t} width={w} height={h} fill="transparent" onMouseMove={onMove} onMouseLeave={() => setHover(null)} />
        </svg>
      )}
      {hover !== null && n > 0 && (
        <div className="tooltip" style={{ left: Math.min(x(hover) + 12, width - 170), top: 24 }}>
          <div className="t-title">{formatX(times[hover])}</div>
          {series.map((s) => (
            <div key={s.key}>
              <i style={{ display: "inline-block", width: 8, height: 8, borderRadius: 2, background: s.color, marginRight: 6 }} />
              {s.label}: <b className="tabular">{s.values[hover] === null ? "—" : formatY(s.values[hover] as number)}</b>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export function Sparkline({ values, color, height = 40, label }: { values: (number | null)[]; color: string; height?: number; label: string }) {
  // Drawn in a 0..100 x-space stretched to the container: it can never overflow its card.
  const nums = values.filter((v): v is number => v !== null);
  const max = Math.max(1, ...nums);
  const n = values.length;
  let d = "";
  let pen = false;
  values.forEach((v, i) => {
    if (v === null) { pen = false; return; }
    const px = n <= 1 ? 0 : (i / (n - 1)) * 100;
    const py = height - 2 - (v / max) * (height - 4);
    d += `${pen ? "L" : "M"}${px.toFixed(2)},${py.toFixed(1)}`;
    pen = true;
  });
  return (
    <svg viewBox={`0 0 100 ${height}`} preserveAspectRatio="none" height={height} role="img" aria-label={label} style={{ width: "100%", display: "block" }}>
      <title>{label}</title>
      <path d={d} fill="none" stroke={color} strokeWidth={2} strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
    </svg>
  );
}
export function BarList({ rows, color, format, ariaLabel, labelWidth = 120 }: {
  rows: { label: string; value: number; detail?: string }[];
  color: string;
  format: (v: number) => string;
  ariaLabel: string;
  labelWidth?: number;
}) {
  const [hover, setHover] = useState<number | null>(null);
  const max = Math.max(1, ...rows.map((r) => r.value));
  if (!rows.length) return <div className="unavailable">Sin datos en la ventana actual</div>;
  return (
    <div role="list" aria-label={ariaLabel}>
      {rows.map((r, i) => (
        <div key={r.label} className="barlist-row" style={{ gridTemplateColumns: `${labelWidth}px 1fr 56px` }} title={r.label} role="listitem" onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)}>
          <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{r.label}</span>
          <div className="barlist-track">
            <div className="barlist-fill" style={{ width: `${(r.value / max) * 100}%`, background: color }} />
          </div>
          <span className="tabular" style={{ textAlign: "right" }}>{format(r.value)}</span>
          {hover === i && r.detail && <div className="tooltip" style={{ left: 130, top: -30 }}>{r.detail}</div>}
        </div>
      ))}
    </div>
  );
}

export type Status = "good" | "warning" | "serious" | "critical" | "neutral";
const ICON: Record<Status, string> = { good: "✓", warning: "!", serious: "!", critical: "✕", neutral: "•" };

export function StatusBadge({ status, label }: { status: Status; label: string }) {
  return <span className={`badge ${status}`}><span aria-hidden>{ICON[status]}</span>{label}</span>;
}

export function Meter({ label, value, threshold, unit = "%" }: { label: string; value: number | null | undefined; threshold: number; unit?: string }) {
  const over = value !== null && value !== undefined && value >= threshold;
  const status: Status = value === null || value === undefined ? "neutral" : over ? "critical" : value >= threshold * 0.8 ? "warning" : "good";
  const color = { good: "var(--good)", warning: "var(--warning)", serious: "var(--serious)", critical: "var(--critical)", neutral: "var(--axis)" }[status];
  const shown = value === null || value === undefined ? "—" : `${Math.round(value)}${unit}`;
  return (
    <div style={{ display: "grid", gap: 6 }}>
      <div className="row" style={{ justifyContent: "space-between" }}>
        <span className="muted">{label}</span>
        <span className="row" style={{ gap: 6 }}>
          <b className="tabular">{shown}</b>
          {over && <StatusBadge status="critical" label="sobre umbral" />}
        </span>
      </div>
      <div className="meter" role="meter" aria-label={label} aria-valuenow={value ?? undefined} aria-valuemin={0} aria-valuemax={unit === "%" ? 100 : undefined}>
        <span style={{ width: `${Math.min(100, value ?? 0)}%`, background: color }} />
      </div>
    </div>
  );
}
