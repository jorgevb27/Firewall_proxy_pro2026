"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { StatusBadge } from "@/components/charts";
import { Shell } from "@/components/Shell";
import { STATUS_LABEL } from "@/components/widgets";
import { api } from "@/lib/api";
import { bps, bytes } from "@/lib/format";
import { useLive } from "@/lib/live";
import type { DeviceRow } from "@/lib/types";


function Monitoring() {
  const params = useSearchParams();
  const { overview } = useLive();
  const [rows, setRows] = useState<DeviceRow[]>([]);
  const [q, setQ] = useState(params.get("q") ?? "");
  const [filter, setFilter] = useState<"all" | "online" | "offline">("all");

  useEffect(() => {
    const qs = new URLSearchParams();
    if (q) qs.set("q", q);
    if (filter !== "all") qs.set("online", String(filter === "online"));
    api<DeviceRow[]>(`/api/monitoring/devices?${qs}`).then(setRows).catch(() => setRows([]));
  }, [q, filter, overview?.generated_at]); // refreshed on every live snapshot

  const online = rows.filter((r) => r.online).length;
  return (
    <div className="panel">
      <h2>Monitoreo en tiempo real <span className="muted" style={{ fontWeight: 400 }}>{online} online de {rows.length}</span></h2>
      <div className="row" style={{ marginBottom: 12 }}>
        <input placeholder="Filtrar por IP, MAC o nombre" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filtrar equipos" />
        <select value={filter} onChange={(e) => setFilter(e.target.value as typeof filter)} aria-label="Estado de conexión">
          <option value="all">Todos</option><option value="online">Online</option><option value="offline">Offline</option>
        </select>
      </div>
      <div className="table-wrap">
        <table>
          <thead><tr><th>Equipo</th><th>IP</th><th>MAC</th><th>Estado</th><th>Conexión</th><th>Descarga</th><th>Subida</th><th>Total</th><th>Conexiones</th></tr></thead>
          <tbody>
            {rows.map((d) => {
              const s = STATUS_LABEL[d.status] ?? { status: "neutral" as const, label: d.status };
              return (
                <tr key={`${d.id}-${d.ip}`}>
                  <td className="primary">{d.id ? <Link href={`/devices/detail/?id=${d.id}`}>{d.hostname || d.mac}</Link> : "—"}</td>
                  <td className="tabular">{d.ip ?? "—"}</td>
                  <td className="tabular">{d.mac ?? "—"}</td>
                  <td><StatusBadge {...s} /></td>
                  <td>{d.online ? <StatusBadge status="good" label="Online" /> : <StatusBadge status="neutral" label="Offline" />}</td>
                  <td className="tabular">{bps(d.down_bps)}</td>
                  <td className="tabular">{bps(d.up_bps)}</td>
                  <td className="tabular">{bytes(d.down_bytes + d.up_bytes)}</td>
                  <td className="tabular">{d.connections}</td>
                </tr>
              );
            })}
            {!rows.length && <tr><td colSpan={9} className="unavailable">Sin equipos</td></tr>}
          </tbody>
        </table>
      </div>
      <p className="muted" style={{ fontSize: 12 }}>Online = tráfico en los últimos minutos o entrada ARP alcanzable. Bytes medidos en el borde de la LAN (incluye tráfico vía proxy).</p>
    </div>
  );
}

export default function Page() {
  return <Shell><Suspense><Monitoring /></Suspense></Shell>;
}
