"use client";

import { useId } from "react";

export type Nic = { name: string; up: boolean; state?: string };

const STATE: Record<string, string> = { connected: "conectada", no_cable: "sin cable", off: "apagada, pulsa ↻", faulty: "averiada o mal colocada" };
export const nicLabel = (n: Nic) => `${n.name} · ${STATE[n.state ?? ""] ?? (n.up ? "conectada" : "apagada o sin cable")}`;

/** Network card list with a button that looks for cables again. */
export function NicSelect({ label, value, nics, onChange, onRefresh, refreshing, empty = "Elige una tarjeta…", required = false, disabled = false }: {
  label: string; value: string; nics: Nic[]; onChange: (name: string) => void; onRefresh: () => void; refreshing: boolean; empty?: string; required?: boolean; disabled?: boolean;
}) {
  const id = useId();
  return (
    <div className="field" style={{ gridTemplateColumns: "minmax(0, 1fr)", minWidth: 0 }}>
      <label htmlFor={id}>{label}</label>
      <span style={{ display: "flex", gap: 6 }}>
        <select id={id} style={{ flex: 1, minWidth: 0 }} value={value} required={required} disabled={disabled} onChange={(e) => onChange(e.target.value)}>
          <option value="">{empty}</option>
          {nics.map((n) => <option key={n.name} value={n.name}>{nicLabel(n)}</option>)}
          {value && !nics.some((n) => n.name === value) && <option value={value}>{value}</option>}
        </select>
        <button type="button" className="btn" title="Actualizar: detectar qué tarjetas tienen cable" aria-label="Actualizar tarjetas" aria-busy={refreshing} disabled={refreshing || disabled} onClick={onRefresh}>
          <svg className={refreshing ? "spin" : undefined} width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" style={{ display: "block" }}>
            <path d="M21 12a9 9 0 1 1-2.64-6.36L21 8" /><path d="M21 3v5h-5" />
          </svg>
        </button>
      </span>
    </div>
  );
}
