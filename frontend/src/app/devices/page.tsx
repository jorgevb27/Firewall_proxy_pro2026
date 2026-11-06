"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { StatusBadge } from "@/components/charts";
import { configChanged } from "@/components/PendingBar";
import { Shell } from "@/components/Shell";
import { api, ApiError } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { STATUS_LABEL } from "@/components/widgets";

type Device = { id: number; mac: string; ip: string | null; last_ip: string | null; hostname: string; status: string; last_seen: string | null; vendor: string };

function Devices() {
  const [rows, setRows] = useState<Device[]>([]);
  const [status, setStatus] = useState("");
  const [msg, setMsg] = useState<string | null>(null);

  const load = useCallback(() => {
    api<Device[]>(`/api/devices${status ? `?status=${status}` : ""}`).then(setRows).catch(() => setRows([]));
  }, [status]);
  useEffect(load, [load]);

  const act = async (id: number, action: string) => {
    try {
      await api(`/api/devices/${id}/${action}`, { method: "POST" });
      configChanged();
      load();
    } catch (e) {
      setMsg(e instanceof ApiError ? String(e.detail) : String(e));
    }
  };

  const discover = async () => {
    try {
      const r = await api<{ neighbors: number; events: unknown[] }>("/api/devices/discover", { method: "POST" });
      setMsg(`${r.neighbors} vecinos ARP leídos, ${r.events.length} eventos.`);
      load();
    } catch (e) {
      setMsg(e instanceof ApiError ? String(e.detail) : String(e));
    }
  };

  return (
    <div className="panel">
      <h2>Inventario de equipos</h2>
      <div className="row" style={{ marginBottom: 12 }}>
        <select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Filtrar por estado">
          <option value="">Todos</option><option value="unknown">Desconocidos</option><option value="authorized">Autorizados</option>
          <option value="blocked">Bloqueados</option><option value="quarantined">En cuarentena</option>
        </select>
        <button className="btn" onClick={discover}>Descubrir (ARP)</button>
        {msg && <span className="muted">{msg}</span>}
      </div>
      <div className="table-wrap">
        <table>
          <thead><tr><th>Equipo</th><th>MAC</th><th>IP reservada</th><th>Última IP</th><th>Estado</th><th>Última vez</th><th>Acciones</th></tr></thead>
          <tbody>
            {rows.map((d) => (
              <tr key={d.id}>
                <td className="primary"><Link href={`/devices/detail/?id=${d.id}`}>{d.hostname || "(sin nombre)"}</Link></td>
                <td className="tabular">{d.mac}</td><td className="tabular">{d.ip ?? "—"}</td><td className="tabular">{d.last_ip ?? "—"}</td>
                <td><StatusBadge {...(STATUS_LABEL[d.status] ?? { status: "neutral", label: d.status })} /></td>
                <td>{dateTime(d.last_seen)}</td>
                <td className="row">
                  {d.status !== "authorized" && <button className="btn" onClick={() => act(d.id, "authorize")}>Autorizar</button>}
                  {d.status !== "blocked" && <button className="btn danger" onClick={() => act(d.id, "block")}>Bloquear</button>}
                </td>
              </tr>
            ))}
            {!rows.length && <tr><td colSpan={7} className="unavailable">Sin equipos</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export default function Page() {
  return <Shell><Devices /></Shell>;
}
