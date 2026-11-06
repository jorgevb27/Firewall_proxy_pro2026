"use client";

import { useEffect, useState } from "react";
import { BarList, StatusBadge } from "@/components/charts";
import { Shell } from "@/components/Shell";
import { api, ApiError } from "@/lib/api";
import { bytes, num, time } from "@/lib/format";

type Rec = {
  timestamp: string; client_ip: string; client_mac: string | null; hostname: string | null; domain: string | null;
  server_ip: string | null; server_port: number | null; protocol: string | null; application: string | null; confidence: string | null;
  bytes_received: number | null; action: string | null; rule: string | null; source: string; evidence: string;
};
type Usage = { applications: { application: string; hits: number; bytes: number; devices: number }[]; top_domains: { domain: string; hits: number }[] };

function Navigation() {
  const [rows, setRows] = useState<Rec[]>([]);
  const [usage, setUsage] = useState<Usage | null>(null);
  const [f, setF] = useState({ ip: "", domain: "", source: "", action: "" });
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const qs = new URLSearchParams(Object.entries(f).filter(([, v]) => v));
    api<Rec[]>(`/api/navigation?${qs}`).then((r) => { setRows(r); setError(null); })
      .catch((e) => setError(e instanceof ApiError ? String(e.detail) : String(e)));
    api<Usage>("/api/applications/usage?minutes=60").then(setUsage).catch(() => setUsage(null));
  }, [f]);

  return (
    <>
      <div className="grid cols-2-1">
        <div className="panel">
          <h2>Aplicaciones (última hora)</h2>
          <BarList ariaLabel="Aplicaciones por peticiones" color="var(--series-1)" format={num}
            rows={(usage?.applications ?? []).map((a) => ({ label: a.application, value: a.hits, detail: `${bytes(a.bytes)} · ${a.devices} equipos` }))} />
        </div>
        <div className="panel">
          <h2>Dominios más visitados</h2>
          <BarList ariaLabel="Dominios por peticiones" color="var(--series-1)" format={num}
            rows={(usage?.top_domains ?? []).slice(0, 10).map((d) => ({ label: d.domain, value: d.hits }))} />
        </div>
      </div>
      <div className="panel">
        <h2>Control de navegación</h2>
        <div className="row" style={{ marginBottom: 12 }}>
          <input placeholder="IP" value={f.ip} onChange={(e) => setF({ ...f, ip: e.target.value })} aria-label="IP" />
          <input placeholder="Dominio contiene" value={f.domain} onChange={(e) => setF({ ...f, domain: e.target.value })} aria-label="Dominio" />
          <select value={f.source} onChange={(e) => setF({ ...f, source: e.target.value })} aria-label="Origen">
            <option value="">Proxy y DNS</option><option value="proxy">Proxy (observado)</option><option value="dns">DNS (inferido)</option>
          </select>
          <select value={f.action} onChange={(e) => setF({ ...f, action: e.target.value })} aria-label="Acción">
            <option value="">Todas</option><option value="allow">Permitidas</option><option value="deny">Denegadas (proxy)</option><option value="blocked">Bloqueadas (DNS)</option>
          </select>
        </div>
        {error && <p className="error">{error}</p>}
        <div className="table-wrap">
          <table>
            <thead><tr><th>Hora</th><th>Equipo</th><th>IP / MAC</th><th>Dominio</th><th>Destino</th><th>Aplicación</th><th>Bytes</th><th>Acción</th><th>Regla</th><th>Evidencia</th></tr></thead>
            <tbody>
              {rows.map((r, i) => (
                <tr key={i}>
                  <td className="tabular">{time(r.timestamp)}</td>
                  <td className="primary">{r.hostname ?? "—"}</td>
                  <td className="tabular">{r.client_ip}<br /><span className="muted">{r.client_mac ?? ""}</span></td>
                  <td className="primary">{r.domain ?? "—"}</td>
                  <td className="tabular">{r.server_ip ? `${r.server_ip}:${r.server_port ?? ""}` : "—"}</td>
                  <td>{r.application ? `${r.application} (${r.confidence})` : "—"}</td>
                  <td className="tabular">{r.bytes_received === null ? "—" : bytes(r.bytes_received)}</td>
                  <td>{r.action === "deny" || r.action === "blocked" ? <StatusBadge status="critical" label="Bloqueado" /> : <StatusBadge status="good" label="Permitido" />}</td>
                  <td>{r.rule ?? "—"}</td>
                  <td className="muted">{r.evidence}</td>
                </tr>
              ))}
              {!rows.length && <tr><td colSpan={10} className="unavailable">Sin registros (requiere proxy o DNS activos)</td></tr>}
            </tbody>
          </table>
        </div>
        <p className="muted" style={{ fontSize: 12 }}>OBSERVADO = visto por el proxy (Host/SNI). INFERIDO = solo consulta DNS, no prueba una conexión. Contenido HTTPS y archivos de apps cifradas no son inspeccionables.</p>
      </div>
    </>
  );
}

export default function Page() {
  return <Shell><Navigation /></Shell>;
}
