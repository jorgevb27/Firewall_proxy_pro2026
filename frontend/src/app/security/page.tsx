"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { BarList, StatusBadge } from "@/components/charts";
import { Shell } from "@/components/Shell";
import { SEVERITY } from "@/components/widgets";
import { configChanged } from "@/components/PendingBar";
import { api, ApiError } from "@/lib/api";
import { dateTime, num, time } from "@/lib/format";
import { useLive } from "@/lib/live";

type DynEntry = { ip: string; expires: number; reason: string; source: string; device?: { id: number; hostname: string } | null };
type SecOverview = {
  by_severity: { critical: number; high: number; warning: number; info: number };
  by_state: Record<string, number>;
  ids_alerts: number;
  lateral_movement: number;
  port_scans: number;
  top_signatures: { signature: string; count: number }[];
  agent: null | {
    ids_mode: "off" | "ids" | "ips";
    suricata_active: boolean;
    rules: { rule_count: number | null; last_success: number | null; error: string | null; rules_file_age_hours: number | null };
    dynamic: { isolated: DynEntry[]; blocked: DynEntry[] };
  };
  agent_error: string | null;
};
type Policy = { name: string; min_severity: string; event_types: string[]; actions: string[]; ttl_minutes: number };
type ResponseEntry = { at: number; event_type: string; severity: string; device: string | null; remote: string | null; reason: string; policies: string[]; actions: string[]; mode: string };
const ACTION_LABEL: Record<string, string> = {
  log: "registrar", alert: "alertar", block_remote: "bloquear IP", isolate_device: "aislar equipo", add_ioc: "añadir IOC",
  isolated: "aislado", blocked_remote: "IP bloqueada", ioc_added: "IOC añadido",
};
const actionText = (a: string) => a.startsWith("would_") ? `(simulado) ${ACTION_LABEL[a.slice(6)] ?? a.slice(6)}` : ACTION_LABEL[a] ?? a;
type Incident = {
  id: string; timestamp: string; type: string; severity: "info" | "warning" | "high" | "critical";
  ip: string | null; device: string | null; description: string; status: string;
};

const STATES: { value: string; label: string }[] = [
  { value: "new", label: "Nuevo" },
  { value: "investigating", label: "Investigando" },
  { value: "contained", label: "Contenido" },
  { value: "resolved", label: "Resuelto" },
  { value: "ignored", label: "Ignorado" },
];

function minutesLeft(expires: number): string {
  const m = Math.max(0, Math.round((expires * 1000 - Date.now()) / 60000));
  return m >= 60 ? `${Math.floor(m / 60)} h ${m % 60} min` : `${m} min`;
}

function SecurityCenter() {
  const { events } = useLive();
  const [o, setO] = useState<SecOverview | null>(null);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [filter, setFilter] = useState("");
  const [blockIp, setBlockIp] = useState("");
  const [settings, setSettings] = useState<({ response_mode: string; response: Policy[] } & Record<string, unknown>) | null>(null);
  const [responses, setResponses] = useState<ResponseEntry[]>([]);
  const [msg, setMsg] = useState<string | null>(null);

  const load = useCallback(() => {
    api<SecOverview>("/api/security/overview").then(setO).catch(() => setO(null));
    api<Incident[]>(`/api/security/incidents${filter ? `?state=${filter}` : ""}`).then(setIncidents).catch(() => setIncidents([]));
    api<{ response_mode: string; response: Policy[] } & Record<string, unknown>>("/api/security/settings").then(setSettings).catch(() => setSettings(null));
    api<ResponseEntry[]>("/api/security/responses").then(setResponses).catch(() => setResponses([]));
  }, [filter]);
  useEffect(load, [load, events.length]); // new live events refresh the view

  const act = async (path: string, json?: unknown, done?: string) => {
    try {
      await api(path, { method: "POST", json });
      setMsg(done ?? null);
      load();
    } catch (e) {
      setMsg(e instanceof ApiError ? String(typeof e.detail === "string" ? e.detail : JSON.stringify(e.detail)) : String(e));
    }
  };

  const setState = async (id: string, status: string) => {
    try {
      await api(`/api/security/incidents/${id}`, { method: "PATCH", json: { status } });
      load();
    } catch (e) {
      setMsg(e instanceof ApiError ? String(e.detail) : String(e));
    }
  };

  if (!o) return <div className="panel">Cargando…</div>;
  const a = o.agent;
  const rulesAge = a?.rules.rules_file_age_hours;
  const ids = !a ? { status: "warning" as const, label: "Agente sin respuesta" }
    : a.ids_mode === "off" ? { status: "neutral" as const, label: "Desactivado" }
    : a.suricata_active ? { status: "good" as const, label: a.ids_mode === "ips" ? "IPS en línea" : "IDS activo" }
    : { status: "critical" as const, label: "Suricata detenido" };

  return (
    <>
      <section className="grid cols-4">
        <div className="panel">
          <div className="stat-label">Alertas de seguridad (24 h)</div>
          <div className="stat-value tabular">{o.by_severity.critical}<small>críticas</small></div>
          <div className="stat-foot">{o.by_severity.high} altas · {o.by_severity.warning} advertencias</div>
        </div>
        <div className="panel">
          <div className="stat-label">IDS / IPS</div>
          <div style={{ margin: "8px 0" }}><StatusBadge {...ids} /></div>
          <div className="stat-foot">
            {a?.rules.rule_count ? `${num(a.rules.rule_count)} firmas` : "Firmas sin descargar"}
            {rulesAge !== null && rulesAge !== undefined ? ` · actualizadas hace ${rulesAge < 48 ? `${Math.round(rulesAge)} h` : `${Math.round(rulesAge / 24)} días`}` : ""}
          </div>
          {a?.rules.error && <div className="error" style={{ fontSize: 12 }}>Última actualización falló: {a.rules.error.slice(0, 120)}</div>}
          {a && a.ids_mode !== "off" && <button className="btn" style={{ marginTop: 8 }} onClick={() => act("/api/security/rules/update", undefined, "Actualización de firmas ejecutada.")}>Actualizar firmas</button>}
        </div>
        <div className="panel">
          <div className="stat-label">Equipos aislados</div>
          <div className="stat-value tabular">{a?.dynamic.isolated.length ?? "—"}</div>
          <div className="stat-foot">{o.lateral_movement} movimientos laterales · {o.port_scans} escaneos (24 h)</div>
        </div>
        <div className="panel">
          <div className="stat-label">IP bloqueadas</div>
          <div className="stat-value tabular">{a?.dynamic.blocked.length ?? "—"}</div>
          <div className="stat-foot">{o.ids_alerts} alertas IDS (24 h)</div>
        </div>
      </section>

      {o.agent_error && <div className="pending" role="alert"><span>El agente no responde: no se pueden mostrar ni cambiar aislamientos ({o.agent_error}).</span></div>}
      {msg && <div className="pending" role="status"><span>{msg}</span><button className="btn" onClick={() => setMsg(null)}>Cerrar</button></div>}

      <section className="grid cols-3">
        <div className="panel">
          <h2>Equipos aislados</h2>
          <table>
            <thead><tr><th>Equipo</th><th>Motivo</th><th>Restante</th><th /></tr></thead>
            <tbody>
              {(a?.dynamic.isolated ?? []).map((e) => (
                <tr key={e.ip}>
                  <td className="primary">{e.device ? <Link href={`/devices/detail/?id=${e.device.id}`}>{e.device.hostname || e.ip}</Link> : e.ip}<br /><span className="muted tabular">{e.ip} · {e.source}</span></td>
                  <td>{e.reason}</td>
                  <td className="tabular">{minutesLeft(e.expires)}</td>
                  <td><button className="btn" onClick={() => act("/api/security/release", { kind: "isolated", ip: e.ip }, `Equipo ${e.ip} restaurado.`)}>Restaurar</button></td>
                </tr>
              ))}
              {!a?.dynamic.isolated.length && <tr><td colSpan={4} className="unavailable">Ningún equipo aislado</td></tr>}
            </tbody>
          </table>
        </div>
        <div className="panel">
          <h2>IP bloqueadas</h2>
          <form className="row" style={{ marginBottom: 10 }} onSubmit={(e) => { e.preventDefault(); act("/api/security/block", { ip: blockIp, ttl_minutes: 1440, reason: "bloqueo manual" }, `IP ${blockIp} bloqueada 24 h.`); setBlockIp(""); }}>
            <input placeholder="IP externa" value={blockIp} onChange={(e) => setBlockIp(e.target.value)} aria-label="IP a bloquear" pattern="^\d{1,3}(\.\d{1,3}){3}$" required />
            <button className="btn danger">Bloquear 24 h</button>
          </form>
          <table>
            <thead><tr><th>IP</th><th>Motivo</th><th>Restante</th><th /></tr></thead>
            <tbody>
              {(a?.dynamic.blocked ?? []).map((e) => (
                <tr key={e.ip}>
                  <td className="primary tabular">{e.ip}<br /><span className="muted">{e.source}</span></td>
                  <td>{e.reason}</td>
                  <td className="tabular">{minutesLeft(e.expires)}</td>
                  <td><button className="btn" onClick={() => act("/api/security/release", { kind: "blocked", ip: e.ip }, `IP ${e.ip} desbloqueada.`)}>Desbloquear</button></td>
                </tr>
              ))}
              {!a?.dynamic.blocked.length && <tr><td colSpan={4} className="unavailable">Ninguna IP bloqueada</td></tr>}
            </tbody>
          </table>
        </div>
        <div className="panel">
          <h2>Firmas más frecuentes (24 h)</h2>
          <BarList ariaLabel="Firmas IDS más frecuentes" color="var(--series-1)" format={num} labelWidth={220}
            rows={o.top_signatures.map((s) => ({ label: s.signature, value: s.count }))} />
        </div>
      </section>

      <section className="grid cols-2-1">
        <div className="panel">
          <h2>Respuesta automática
            <span className="row" style={{ fontWeight: 400 }}>
              {settings && (settings.response_mode === "simulate"
                ? <StatusBadge status="warning" label="Modo simulación" /> : <StatusBadge status="good" label="Aplicando" />)}
              {settings && (
                <button className="btn" onClick={async () => {
                  const next = settings.response_mode === "simulate" ? "enforce" : "simulate";
                  if (next === "enforce" && !window.confirm("Las políticas pasarán a aislar equipos y bloquear IPs de verdad. ¿Continuar?")) return;
                  try {
                    await api("/api/security/settings", { method: "PUT", json: { ...settings, response_mode: next } });
                    configChanged();
                    setMsg(next === "enforce" ? "Respuesta automática activada: aplica los cambios para que el gateway la use." : "Vuelta a modo simulación (aplica los cambios).");
                    load();
                  } catch (e) {
                    setMsg(e instanceof ApiError ? String(e.detail) : String(e));
                  }
                }}>{settings.response_mode === "simulate" ? "Activar respuesta" : "Volver a simular"}</button>
              )}
              <button className="btn" onClick={() => act("/api/security/response/recommended?simulate=true", undefined,
                "Playbook recomendado cargado en modo simulación: aplica los cambios y revisa las respuestas antes de activarlo.")}>Cargar playbook recomendado</button>
            </span>
          </h2>
          <table>
            <thead><tr><th>Política</th><th>Desde</th><th>Eventos</th><th>Acciones</th><th>Duración</th></tr></thead>
            <tbody>
              {(settings?.response ?? []).map((p, i) => (
                <tr key={i}>
                  <td className="primary">{p.name || `política ${i + 1}`}</td>
                  <td><StatusBadge {...(SEVERITY[p.min_severity as keyof typeof SEVERITY] ?? SEVERITY.info)} /></td>
                  <td className="muted">{p.event_types.length ? p.event_types.join(", ") : "todos"}</td>
                  <td>{p.actions.map(actionText).join(", ")}</td>
                  <td className="tabular">{p.ttl_minutes >= 60 ? `${Math.round(p.ttl_minutes / 60)} h` : `${p.ttl_minutes} min`}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="panel">
          <h2>Últimas respuestas</h2>
          <table><tbody>
            {responses.slice(0, 12).map((r, i) => (
              <tr key={i}><td className="tabular">{time(new Date(r.at * 1000).toISOString())}</td>
                <td><span className="primary">{r.event_type}</span> {r.device ? `· ${r.device}` : ""}<br /><span className="muted">{r.actions.map(actionText).join(", ") || "sin acciones"}</span></td></tr>
            ))}
            {!responses.length && <tr><td className="unavailable">Sin respuestas automáticas</td></tr>}
          </tbody></table>
        </div>
      </section>

      <section className="panel">
        <h2>Incidentes</h2>
        <div className="row" style={{ marginBottom: 12 }}>
          <select value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="Estado del incidente">
            <option value="">Todos los estados</option>
            {STATES.map((s) => <option key={s.value} value={s.value}>{s.label} ({o.by_state[s.value] ?? 0})</option>)}
          </select>
        </div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Fecha</th><th>Severidad</th><th>Tipo</th><th>Descripción</th><th>IP</th><th>Estado</th></tr></thead>
            <tbody>
              {incidents.map((i) => (
                <tr key={i.id}>
                  <td className="tabular">{dateTime(i.timestamp)}</td>
                  <td><StatusBadge {...SEVERITY[i.severity]} /></td>
                  <td>{i.type}</td>
                  <td className="primary">{i.description}</td>
                  <td className="tabular">{i.ip ?? "—"}</td>
                  <td>
                    <select value={i.status} onChange={(e) => setState(i.id, e.target.value)} aria-label={`Estado de ${i.description}`}>
                      {STATES.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
                    </select>
                  </td>
                </tr>
              ))}
              {!incidents.length && <tr><td colSpan={6} className="unavailable">Sin incidentes</td></tr>}
            </tbody>
          </table>
        </div>
        <p className="muted" style={{ fontSize: 12 }}>Última actualización {time(new Date().toISOString())}. Los aislamientos y bloqueos se aplican al instante en el gateway (sin "Aplicar cambios") y caducan solos.</p>
      </section>
    </>
  );
}

export default function Page() {
  return <Shell><SecurityCenter /></Shell>;
}
