"use client";

import { useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useState } from "react";
import { StatusBadge } from "@/components/charts";
import { configChanged } from "@/components/PendingBar";
import { Shell } from "@/components/Shell";
import { SEVERITY } from "@/components/widgets";
import { api, ApiError } from "@/lib/api";
import { bps, bytes, dateTime, time } from "@/lib/format";
import { useLive } from "@/lib/live";
import { STATUS_LABEL } from "@/components/widgets";

type Detail = {
  device: { id: number; mac: string; ip: string | null; last_ip: string | null; hostname: string; user_name: string; vlan_id: number | null;
    interface: string | null; status: string; vendor: string; first_seen: string; last_seen: string | null;
    down_kbps: number | null; up_kbps: number | null };
  live: null | { online: boolean; down_bps: number; up_bps: number; down_bytes: number; up_bytes: number; connections: number;
    top_destinations: { dst: string; dport: number | null; proto: string; count: number }[];
    navigation: { timestamp: string; domain: string | null; application: string | null; action: string | null; evidence: string; source: string }[] };
  live_error: string | null;
  events: { timestamp: string; type: string; severity: "info" | "warning" | "high" | "critical"; description: string }[];
  history: { kind: string; ip: string | null; observed_at: string }[];
};

function DeviceDetail() {
  const id = useSearchParams().get("id");
  const { overview } = useLive();
  const [d, setD] = useState<Detail | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [site, setSite] = useState("");
  const [limit, setLimit] = useState<{ down: string; up: string } | null>(null);

  const load = useCallback(() => {
    if (id) api<Detail>(`/api/monitoring/devices/${id}`).then(setD).catch(() => setD(null));
  }, [id]);
  useEffect(load, [load, overview?.generated_at]);

  const post = async (path: string, json?: unknown, done?: string) => {
    try {
      const r = await api<{ warning?: string }>(path, { method: "POST", json });
      setMsg(r?.warning ?? done ?? "Cambio guardado: aplícalo desde la barra superior.");
      configChanged();
      load();
    } catch (e) {
      setMsg(e instanceof ApiError ? String(typeof e.detail === "string" ? e.detail : JSON.stringify(e.detail)) : String(e));
    }
  };

  if (!d) return <div className="panel">Cargando…</div>;
  const dev = d.device;
  const s = STATUS_LABEL[dev.status] ?? { status: "neutral" as const, label: dev.status };
  return (
    <>
      <div className="panel">
        <h2>{dev.hostname || dev.mac} <StatusBadge {...s} /></h2>
        <div className="grid cols-4">
          <div><div className="muted">IP</div><div className="tabular">{dev.ip ?? dev.last_ip ?? "—"}</div></div>
          <div><div className="muted">MAC</div><div className="tabular">{dev.mac}</div></div>
          <div><div className="muted">Usuario</div><div>{dev.user_name || "—"}</div></div>
          <div><div className="muted">VLAN / interfaz</div><div>{dev.vlan_id ?? "—"} / {dev.interface ?? "—"}</div></div>
          <div><div className="muted">Conexión</div><div>{d.live?.online ? <StatusBadge status="good" label="Online" /> : <StatusBadge status="neutral" label="Offline" />}</div></div>
          <div><div className="muted">Descarga / subida</div><div className="tabular">{bps(d.live?.down_bps)} / {bps(d.live?.up_bps)}</div></div>
          <div><div className="muted">Total transferido</div><div className="tabular">{bytes((d.live?.down_bytes ?? 0) + (d.live?.up_bytes ?? 0))}</div></div>
          <div><div className="muted">Conexiones</div><div className="tabular">{d.live?.connections ?? "—"}</div></div>
        </div>
        {d.live_error && <p className="error">Datos en vivo no disponibles: {d.live_error}</p>}
      </div>

      <div className="panel">
        <h2>Acciones</h2>
        <div className="row">
          <button className="btn" onClick={() => post(`/api/devices/${dev.id}/authorize`)}>Autorizar / desbloquear</button>
          <button className="btn danger" onClick={() => post(`/api/devices/${dev.id}/block`)}>Bloquear Internet</button>
          <button className="btn danger" onClick={() => post(`/api/devices/${dev.id}/quarantine`)}>Cuarentena</button>
          <button className="btn danger" title="Inmediato, sin aplicar cambios; caduca en 4 h" onClick={() => post("/api/security/isolate", { device_id: dev.id, ttl_minutes: 240, reason: "aislamiento manual desde el dashboard" }, "Equipo aislado ahora mismo en el gateway (4 h). Restáuralo desde Security Center.")}>AISLAR EQUIPO</button>
          <select aria-label="Cambiar WAN" defaultValue="" onChange={(e) => e.target.value && post(`/api/devices/${dev.id}/wan`, { wan_id: e.target.value === "none" ? null : Number(e.target.value) })}>
            <option value="" disabled>Cambiar WAN…</option>
            <option value="none">Según política general</option>
            {overview?.wans.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}
          </select>
          <input placeholder="dominio o aplicación" value={site} onChange={(e) => setSite(e.target.value)} aria-label="Dominio o aplicación a bloquear" />
          <button className="btn" disabled={!site} onClick={() => post(`/api/devices/${dev.id}/block-site`, site.includes(".") ? { domain: site } : { application: site })}>Bloquear sitio/app</button>
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <span className="muted">
            Velocidad: {dev.down_kbps || dev.up_kbps
              ? `limitada a ${dev.down_kbps ? `${(dev.down_kbps / 1000).toFixed(1)} Mbps bajada` : "bajada libre"} / ${dev.up_kbps ? `${(dev.up_kbps / 1000).toFixed(1)} Mbps subida` : "subida libre"}`
              : "sin límite"}
          </span>
          {limit === null ? (
            <button className="btn" onClick={() => setLimit({ down: dev.down_kbps ? String(dev.down_kbps / 1000) : "", up: dev.up_kbps ? String(dev.up_kbps / 1000) : "" })}>Limitar velocidad</button>
          ) : (
            <>
              <label className="muted">Bajada (Mbps) <input type="number" min={0.064} step={0.1} style={{ width: 90 }} value={limit.down} onChange={(e) => setLimit({ ...limit, down: e.target.value })} /></label>
              <label className="muted">Subida (Mbps) <input type="number" min={0.064} step={0.1} style={{ width: 90 }} value={limit.up} onChange={(e) => setLimit({ ...limit, up: e.target.value })} /></label>
              <button className="btn primary" onClick={() => {
                const kbps = (v: string) => (v.trim() === "" || Number(v) === 0 ? null : Math.round(Number(v) * 1000));
                post(`/api/devices/${dev.id}/limit`, { down_kbps: kbps(limit.down), up_kbps: kbps(limit.up) });
                setLimit(null);
              }}>Guardar</button>
              {(dev.down_kbps || dev.up_kbps) && <button className="btn" onClick={() => { post(`/api/devices/${dev.id}/limit`, { down_kbps: null, up_kbps: null }); setLimit(null); }}>Quitar límite</button>}
              <button className="btn" onClick={() => setLimit(null)}>Cancelar</button>
            </>
          )}
        </div>
        {msg && <p className="muted">{msg}</p>}
      </div>

      <div className="grid cols-2-1">
        <div className="panel">
          <h2>Navegación reciente</h2>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Hora</th><th>Dominio</th><th>Aplicación</th><th>Acción</th><th>Evidencia</th></tr></thead>
              <tbody>
                {(d.live?.navigation ?? []).map((n, i) => (
                  <tr key={i}><td className="tabular">{time(n.timestamp)}</td><td className="primary">{n.domain ?? "—"}</td><td>{n.application ?? "—"}</td>
                    <td>{n.action === "deny" || n.action === "blocked" ? <StatusBadge status="critical" label="Bloqueado" /> : <StatusBadge status="good" label="Permitido" />}</td>
                    <td className="muted">{n.evidence} · {n.source}</td></tr>
                ))}
                {!d.live?.navigation?.length && <tr><td colSpan={5} className="unavailable">Sin navegación observada</td></tr>}
              </tbody>
            </table>
          </div>
        </div>
        <div className="panel">
          <h2>Conexiones principales</h2>
          <table>
            <thead><tr><th>Destino</th><th>Puerto</th><th>N.º</th></tr></thead>
            <tbody>
              {(d.live?.top_destinations ?? []).map((t, i) => <tr key={i}><td className="tabular primary">{t.dst}</td><td className="tabular">{t.proto}/{t.dport ?? "—"}</td><td className="tabular">{t.count}</td></tr>)}
              {!d.live?.top_destinations?.length && <tr><td colSpan={3} className="unavailable">Sin conexiones activas</td></tr>}
            </tbody>
          </table>
        </div>
      </div>

      <div className="grid cols-2-1">
        <div className="panel">
          <h2>Eventos del equipo</h2>
          <table><tbody>
            {d.events.map((e, i) => <tr key={i}><td className="tabular">{dateTime(e.timestamp)}</td><td><StatusBadge {...SEVERITY[e.severity]} /></td><td className="primary">{e.description}</td></tr>)}
            {!d.events.length && <tr><td className="unavailable">Sin eventos</td></tr>}
          </tbody></table>
        </div>
        <div className="panel">
          <h2>Historial</h2>
          <p className="muted">Primera conexión: {dateTime(dev.first_seen)}<br />Última: {dateTime(dev.last_seen)}</p>
          <table><tbody>
            {d.history.map((h, i) => <tr key={i}><td className="tabular">{dateTime(h.observed_at)}</td><td>{h.kind}</td><td className="tabular">{h.ip}</td></tr>)}
          </tbody></table>
        </div>
      </div>
    </>
  );
}

export default function Page() {
  return <Shell><Suspense><DeviceDetail /></Suspense></Shell>;
}
