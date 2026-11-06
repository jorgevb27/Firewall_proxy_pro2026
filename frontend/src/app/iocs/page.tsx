"use client";

import { useCallback, useEffect, useState } from "react";
import { StatusBadge } from "@/components/charts";
import { configChanged } from "@/components/PendingBar";
import { Shell } from "@/components/Shell";
import { SEVERITY } from "@/components/widgets";
import { api, ApiError } from "@/lib/api";
import { dateTime } from "@/lib/format";

type Ioc = {
  id: number; type: string; value: string; action: "block" | "alert" | "monitor"; severity: "info" | "warning" | "high" | "critical";
  description: string; source: string; expires_at: string | null; enabled: boolean;
};
type RuntimeIoc = { type: string; value: string; expires: number; reason: string; created: number };

const TYPES = ["ip", "domain", "url", "sha256", "sha1", "md5", "certificate", "filename"];
const ACTION = {
  block: { status: "critical" as const, label: "Bloquear" },
  alert: { status: "serious" as const, label: "Alertar" },
  monitor: { status: "neutral" as const, label: "Investigar" },
};

function errText(e: unknown): string {
  if (e instanceof ApiError) return typeof e.detail === "string" ? e.detail : JSON.stringify(e.detail);
  return String(e);
}

function Iocs() {
  const [rows, setRows] = useState<Ioc[]>([]);
  const [runtime, setRuntime] = useState<RuntimeIoc[]>([]);
  const [form, setForm] = useState({ type: "domain", value: "", action: "block", severity: "high", description: "", expires_days: "" });
  const [feed, setFeed] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [filter, setFilter] = useState("");

  const load = useCallback(() => {
    api<Ioc[]>("/api/iocs").then(setRows).catch((e) => setMsg(errText(e)));
    api<RuntimeIoc[]>("/api/iocs/runtime").then(setRuntime).catch(() => setRuntime([]));
  }, []);
  useEffect(load, [load]);

  const add = async (e: React.FormEvent) => {
    e.preventDefault();
    const expires = form.expires_days ? new Date(Date.now() + Number(form.expires_days) * 86400000).toISOString() : null;
    try {
      await api("/api/iocs", { method: "POST", json: { type: form.type, value: form.value, action: form.action, severity: form.severity,
        description: form.description, expires_at: expires, source: "manual" } });
      setForm({ ...form, value: "", description: "" });
      setMsg("IOC añadido: aplícalo desde la barra superior.");
      configChanged();
      load();
    } catch (err) {
      setMsg(errText(err));
    }
  };

  const importFeed = async () => {
    try {
      const r = await api<{ added: number; duplicates: number; rejected: number }>("/api/iocs/import",
        { method: "POST", json: { text: feed, action: form.action, severity: form.severity, source: "feed" } });
      setMsg(`Importados ${r.added} · duplicados ${r.duplicates} · líneas no válidas ${r.rejected}`);
      setFeed("");
      configChanged();
      load();
    } catch (err) {
      setMsg(errText(err));
    }
  };

  const remove = async (id: number) => {
    await api(`/api/iocs/${id}`, { method: "DELETE" }).catch((e) => setMsg(errText(e)));
    configChanged();
    load();
  };

  const promote = async (r: RuntimeIoc) => {
    try {
      await api("/api/iocs/runtime/promote", { method: "POST", json: { type: r.type, value: r.value, description: r.reason } });
      setMsg("IOC automático convertido en permanente (aplica los cambios).");
      configChanged();
      load();
    } catch (err) {
      setMsg(errText(err));
    }
  };

  const shown = rows.filter((r) => !filter || r.value.includes(filter.toLowerCase()) || r.description.toLowerCase().includes(filter.toLowerCase()));
  const expired = (r: Ioc) => r.expires_at !== null && new Date(r.expires_at).getTime() < Date.now();

  return (
    <>
      {msg && <div className="pending" role="status"><span>{msg}</span><button className="btn" onClick={() => setMsg(null)}>Cerrar</button></div>}
      <section className="grid cols-2-1">
        <form className="panel" onSubmit={add}>
          <h2>Nuevo indicador</h2>
          <div className="row">
            <select value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value })} aria-label="Tipo">{TYPES.map((t) => <option key={t}>{t}</option>)}</select>
            <input style={{ flex: 1, minWidth: 240 }} placeholder="valor (IP/CIDR, dominio, URL, hash, huella SHA-1, nombre)" value={form.value}
              onChange={(e) => setForm({ ...form, value: e.target.value })} aria-label="Valor" required />
          </div>
          <div className="row" style={{ marginTop: 8 }}>
            <select value={form.action} onChange={(e) => setForm({ ...form, action: e.target.value })} aria-label="Acción">
              <option value="block">Bloquear</option><option value="alert">Alertar</option><option value="monitor">Investigar</option>
            </select>
            <select value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })} aria-label="Severidad">
              <option value="critical">Crítica</option><option value="high">Alta</option><option value="warning">Advertencia</option><option value="info">Info</option>
            </select>
            <input placeholder="caduca en días (vacío = nunca)" type="number" min={1} value={form.expires_days} onChange={(e) => setForm({ ...form, expires_days: e.target.value })} aria-label="Caducidad" />
            <input placeholder="descripción" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} aria-label="Descripción" />
            <button className="btn primary">Añadir</button>
          </div>
        </form>
        <div className="panel">
          <h2>Importar feed</h2>
          <textarea value={feed} onChange={(e) => setFeed(e.target.value)} rows={5} placeholder="un indicador por línea; tipo detectado automáticamente"
            style={{ width: "100%", background: "var(--panel-2)", color: "var(--text-primary)", border: "1px solid var(--border)", borderRadius: 8, padding: 8 }} aria-label="Feed" />
          <button className="btn" style={{ marginTop: 8 }} disabled={!feed.trim()} onClick={importFeed}>Importar con la acción y severidad elegidas</button>
        </div>
      </section>

      <section className="panel">
        <h2>Indicadores de compromiso <input placeholder="filtrar" value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="Filtrar" style={{ fontWeight: 400 }} /></h2>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Tipo</th><th>Valor</th><th>Acción</th><th>Severidad</th><th>Origen</th><th>Caduca</th><th>Descripción</th><th /></tr></thead>
            <tbody>
              {shown.map((r) => (
                <tr key={r.id} style={{ opacity: expired(r) || !r.enabled ? 0.5 : 1 }}>
                  <td>{r.type}</td>
                  <td className="primary tabular" style={{ wordBreak: "break-all" }}>{r.value}</td>
                  <td><StatusBadge {...ACTION[r.action]} /></td>
                  <td><StatusBadge {...SEVERITY[r.severity]} /></td>
                  <td>{r.source}</td>
                  <td>{r.expires_at ? (expired(r) ? "caducado" : dateTime(r.expires_at)) : "nunca"}</td>
                  <td className="muted">{r.description}</td>
                  <td><button className="btn danger" onClick={() => remove(r.id)}>Eliminar</button></td>
                </tr>
              ))}
              {!shown.length && <tr><td colSpan={8} className="unavailable">Sin indicadores</td></tr>}
            </tbody>
          </table>
        </div>
        <p className="muted" style={{ fontSize: 12 }}>
          Dónde actúa cada tipo: IP → firewall · dominio → DNS y proxy · URL → proxy (HTTP o HTTPS inspeccionado) · hash y nombre → antivirus ·
          certificado → IDS/IPS. Todos los tipos de red generan además alertas del IDS.
        </p>
      </section>

      <section className="panel">
        <h2>IOC automáticos (respuesta automática)</h2>
        <table>
          <thead><tr><th>Tipo</th><th>Valor</th><th>Motivo</th><th>Caduca</th><th /></tr></thead>
          <tbody>
            {runtime.map((r) => (
              <tr key={`${r.type}:${r.value}`}>
                <td>{r.type}</td><td className="primary tabular" style={{ wordBreak: "break-all" }}>{r.value}</td><td>{r.reason}</td>
                <td>{dateTime(new Date(r.expires * 1000).toISOString())}</td>
                <td className="row"><button className="btn" onClick={() => promote(r)}>Hacer permanente</button>
                  <button className="btn danger" onClick={() => api(`/api/iocs/runtime/${r.type}/${encodeURIComponent(r.value)}`, { method: "DELETE" }).then(load).catch((e) => setMsg(errText(e)))}>Quitar</button></td>
              </tr>
            ))}
            {!runtime.length && <tr><td colSpan={5} className="unavailable">Ninguno</td></tr>}
          </tbody>
        </table>
      </section>
    </>
  );
}

export default function Page() {
  return <Shell><Iocs /></Shell>;
}
