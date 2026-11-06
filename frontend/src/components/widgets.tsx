"use client";

import { mbps, time } from "@/lib/format";
import type { EventItem, Overview, Wan } from "@/lib/types";
import { Status, StatusBadge } from "./charts";

export const SEVERITY: Record<EventItem["severity"], { status: Status; label: string }> = {
  critical: { status: "critical", label: "Crítica" },
  high: { status: "serious", label: "Alta" },
  warning: { status: "warning", label: "Advertencia" },
  info: { status: "neutral", label: "Info" },
};

export const STATUS_LABEL: Record<string, { status: "good" | "warning" | "critical" | "neutral" | "serious"; label: string }> = {
  authorized: { status: "good", label: "Autorizado" },
  unknown: { status: "warning", label: "Desconocido" },
  unregistered: { status: "warning", label: "Sin registrar" },
  blocked: { status: "critical", label: "Bloqueado" },
  quarantined: { status: "serious", label: "Cuarentena" },
};
export function wanStatus(w: Wan): { status: Status; label: string } {
  if (!w.enabled) return { status: "neutral", label: "Deshabilitada" };
  if (w.state === "down") return { status: "critical", label: "Offline" };
  if (w.state === "unknown") return { status: "warning", label: "Comprobando" };
  return { status: "good", label: w.active ? "Online · activa" : "Online" };
}

export function EventsTable({ events, compact = false }: { events: EventItem[]; compact?: boolean }) {
  if (!events.length) return <div className="unavailable">Sin eventos registrados</div>;
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>Hora</th><th>Severidad</th>{!compact && <th>Tipo</th>}<th>Descripción</th>{!compact && <th>Equipo / IP</th>}</tr></thead>
        <tbody>
          {events.map((e) => (
            <tr key={e.id}>
              <td className="tabular">{time(e.timestamp)}</td>
              <td><StatusBadge {...SEVERITY[e.severity]} /></td>
              {!compact && <td>{e.type}</td>}
              <td className="primary">{e.description}</td>
              {!compact && <td>{e.device || e.ip || "—"}</td>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Internet -> WANs -> firewall -> LANs, with live state. Pure SVG scaled to its panel; sizes are
 *  in viewBox units chosen so text stays legible at the panel's typical ~400 px width. */
export function NetworkMap({ overview }: { overview: Overview }) {
  const wans = overview.wans;
  const lans = overview.network;
  const W = 480;
  const H = Math.max(220, Math.max(wans.length, lans.length) * 74 + 20);
  const wy = (i: number) => (H / (wans.length + 1)) * (i + 1);
  const ly = (i: number) => (H / (lans.length + 1)) * (i + 1);
  const cy = H / 2;
  const color = (w: Wan) => (w.state === "down" ? "var(--critical)" : w.state === "unknown" ? "var(--warning)" : "var(--good)");
  return (
    <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Mapa de red: Internet, WAN, firewall y LAN" style={{ width: "100%", height: "auto", display: "block" }}>
      <circle cx={28} cy={cy} r={24} fill="var(--panel-2)" stroke="var(--series-1)" strokeWidth={2} />
      <text x={28} y={cy + 7} textAnchor="middle" fontSize={20}>🌐</text>
      <text x={28} y={cy + 42} textAnchor="middle" fontSize={11} fill="var(--text-secondary)">Internet</text>
      {wans.map((w, i) => (
        <g key={w.id}>
          <path d={`M52,${cy} C70,${cy} 70,${wy(i)} 90,${wy(i)} M198,${wy(i)} C215,${wy(i)} 215,${cy} 232,${cy}`}
            fill="none" stroke={color(w)} strokeWidth={2} strokeDasharray={w.state === "down" ? "5 4" : undefined} />
          <rect x={90} y={wy(i) - 26} width={108} height={52} rx={8} fill="var(--panel-2)" stroke={color(w)} strokeOpacity={0.6} />
          <text x={100} y={wy(i) - 6} fontSize={14} fontWeight={600} fill="var(--text-primary)">{w.name}</text>
          <text x={100} y={wy(i) + 14} fontSize={13} fill="var(--text-secondary)" className="tabular">
            {w.state === "down" ? "✕ Offline" : `${mbps(w.download_bps)} Mbps`}
          </text>
        </g>
      ))}
      <rect x={232} y={cy - 34} width={64} height={68} rx={9} fill="var(--panel-2)" stroke="var(--series-2)" strokeWidth={2} />
      <text x={264} y={cy + 4} textAnchor="middle" fontSize={22}>⛨</text>
      <text x={264} y={cy + 24} textAnchor="middle" fontSize={10} fill="var(--text-secondary)">Firewall</text>
      {lans.map((l, i) => (
        <g key={l.name}>
          <path d={`M296,${cy} C316,${cy} 316,${ly(i)} 336,${ly(i)}`} fill="none" stroke="var(--series-1)" strokeWidth={2} />
          <rect x={336} y={ly(i) - 30} width={142} height={60} rx={8} fill="var(--panel-2)" stroke="var(--border)" />
          <text x={346} y={ly(i) - 10} fontSize={14} fontWeight={600} fill="var(--text-primary)">{l.vlan_id ? `VLAN ${l.vlan_id}` : l.interface}</text>
          <text x={346} y={ly(i) + 7} fontSize={12} fill="var(--text-secondary)">{l.name}</text>
          <text x={346} y={ly(i) + 23} fontSize={12} fill="var(--text-muted)" className="tabular">{l.online}/{l.devices} online</text>
        </g>
      ))}
    </svg>
  );
}