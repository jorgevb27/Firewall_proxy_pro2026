"use client";

import { useCallback, useEffect, useState } from "react";
import { BarList, StatusBadge } from "@/components/charts";
import { Shell } from "@/components/Shell";
import { SEVERITY } from "@/components/widgets";
import { api, ApiError, download } from "@/lib/api";
import { dateTime } from "@/lib/format";

type Column = { key: string; label: string; type: "text" | "number" | "datetime" | "severity" | "hash" };
type Section = {
  id: string; title: string; available: boolean; reason: string | null; columns: Column[]; rows: Record<string, unknown>[];
  note: string | null; chart: { label: string; value: string } | null;
};
type Report = {
  id: number; name: string; generated_at: string; period: { type: string; from: string; to: string; timezone: string };
  filter: Record<string, unknown>; events_considered: number; truncated: boolean; sections: Section[];
};
type ReportItem = { id: number; name: string; created_at: string; created_by: string; period_from: string; period_to: string; filter: Record<string, unknown>; unavailable: string[] };
type Schedule = { id: number; enabled: boolean; name: string; period: "daily" | "weekly" | "monthly"; hour: number; timezone: string; format: "pdf" | "csv" | "json"; channel_ids: number[]; filter: Record<string, unknown>; last_run?: string | null };
type Channel = { id: number; name: string; kind: string };

const PERIOD: Record<string, string> = { daily: "Diario (ayer)", weekly: "Semanal (últimos 7 días)", monthly: "Mensual (mes anterior)", custom: "Personalizado" };
const SECTIONS: [string, string][] = [
  ["summary", "Resumen"], ["threats", "Amenazas"], ["malware", "Malware y ransomware"], ["devices", "Por equipo"], ["users", "Por usuario"],
  ["vlans", "Por VLAN"], ["wans", "Por WAN"], ["applications", "Aplicaciones"], ["domains", "Dominios"], ["categories", "Categorías"],
];
const FILTERS: [string, string, string][] = [
  ["ip", "IP", "192.168.10.35"], ["mac", "MAC", "aa:bb:cc:dd:ee:ff"], ["user", "Usuario", "maria"], ["vlan_id", "VLAN", "10"],
  ["wan", "WAN", "fibra"], ["application", "Aplicación", "youtube"], ["domain", "Dominio", "youtube.com"], ["category", "Categoría", "video"],
  ["threat", "Amenaza (firma, SID, hash)", "log4j"],
];
const FILTER_LABEL = Object.fromEntries(FILTERS.map(([k, l]) => [k, l]));

function errText(e: unknown): string {
  if (e instanceof ApiError) return typeof e.detail === "string" ? e.detail : JSON.stringify(e.detail);
  return String(e);
}

const nf = new Intl.NumberFormat("es-ES", { maximumFractionDigits: 2 });

function cell(v: unknown, c: Column): React.ReactNode {
  if (v === null || v === undefined || v === "") return <span className="muted">—</span>;
  if (c.type === "number" && typeof v === "number") return nf.format(v);
  if (c.type === "datetime") return dateTime(String(v));
  if (c.type === "severity" && String(v) in SEVERITY) return <StatusBadge {...SEVERITY[v as keyof typeof SEVERITY]} />;
  if (c.type === "hash") return <span title={String(v)} className="tabular">{String(v).slice(0, 16)}…</span>;
  return String(v);
}

function SectionView({ s, reportId }: { s: Section; reportId: number }) {
  if (!s.available) return <div className="unavailable">No disponible: {s.reason}</div>;
  const chartRows = s.chart ? s.rows
    .map((r) => ({ label: String(r[s.chart!.label] ?? "—"), value: Number(r[s.chart!.value]) }))
    .filter((r) => Number.isFinite(r.value) && r.value > 0).slice(0, 10) : [];
  const valueCol = s.columns.find((c) => c.key === s.chart?.value);
  const labelCol = s.columns.find((c) => c.key === s.chart?.label);
  return (
    <>
      {s.note && <p className="muted" style={{ fontSize: 12, marginTop: 0 }}>{s.note}</p>}
      {chartRows.length >= 2 && (
        <div style={{ marginBottom: 12, maxWidth: 760 }}>
          <div className="muted" style={{ fontSize: 12, marginBottom: 4 }}>{valueCol?.label} por {labelCol?.label.toLowerCase()} (top {chartRows.length})</div>
          <BarList ariaLabel={`${valueCol?.label} por ${labelCol?.label}`} color="var(--series-1)" rows={chartRows} format={(v) => nf.format(v)} labelWidth={200} />
        </div>
      )}
      <div className="table-wrap">
        <table>
          <thead><tr>{s.columns.map((c) => <th key={c.key} className={c.type === "number" ? "num" : ""}>{c.label}</th>)}</tr></thead>
          <tbody>
            {s.rows.slice(0, 500).map((r, i) => (
              <tr key={i}>{s.columns.map((c, j) => <td key={c.key} className={`${c.type === "number" ? "num tabular" : ""} ${j === 0 ? "primary" : ""}`}>{cell(r[c.key], c)}</td>)}</tr>
            ))}
            {!s.rows.length && <tr><td colSpan={s.columns.length} className="unavailable">Sin datos en el periodo</td></tr>}
          </tbody>
        </table>
      </div>
      <div className="row" style={{ marginTop: 8 }}>
        <button className="btn" onClick={() => download(`/api/reports/${reportId}/export?format=csv&section=${s.id}`, `${s.id}.csv`)}>CSV de esta sección</button>
        {s.rows.length > 500 && <span className="muted" style={{ fontSize: 12 }}>Se muestran 500 de {s.rows.length} filas; la exportación contiene todas.</span>}
      </div>
    </>
  );
}

function Reports() {
  const [form, setForm] = useState({ name: "Reporte", period: "daily", date_from: "", date_to: "", timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC" });
  const [filter, setFilter] = useState<Record<string, string>>({});
  const [sections, setSections] = useState<string[]>(SECTIONS.map(([k]) => k));
  const [report, setReport] = useState<Report | null>(null);
  const [tab, setTab] = useState("summary");
  const [items, setItems] = useState<ReportItem[]>([]);
  const [schedules, setSchedules] = useState<Schedule[]>([]);
  const [channels, setChannels] = useState<Channel[]>([]);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    api<ReportItem[]>("/api/reports").then(setItems).catch((e) => setMsg(errText(e)));
    api<Schedule[]>("/api/reports/schedules").then(setSchedules).catch(() => setSchedules([]));
    api<Channel[]>("/api/notifications/channels").then(setChannels).catch(() => setChannels([]));
  }, []);
  useEffect(load, [load]);

  const open = (r: Report) => {
    setReport(r);
    setTab(r.sections[0]?.id ?? "summary");
  };

  useEffect(() => {  // /reports/?id=N&tab=devices opens a stored report (links from notifications, bookmarks)
    const q = new URLSearchParams(window.location.search);
    const id = q.get("id");
    if (id && /^\d+$/.test(id)) {
      api<Report>(`/api/reports/${id}`).then((r) => { open(r); if (q.get("tab")) setTab(q.get("tab")!); }).catch((e) => setMsg(errText(e)));
    }
  }, []);

  const generate = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    const f: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(filter)) if (v.trim()) f[k] = k === "vlan_id" ? Number(v) : v.trim();
    try {
      const body: Record<string, unknown> = { name: form.name, period: form.period, timezone: form.timezone, filter: f, sections };
      if (form.period === "custom") Object.assign(body, { date_from: form.date_from, date_to: form.date_to });
      open(await api<Report>("/api/reports", { method: "POST", json: body }));
      load();
    } catch (x) {
      setMsg(errText(x));
    }
    setBusy(false);
  };

  const saveSchedules = async (list: Schedule[]) => {
    try {
      setSchedules(await api<Schedule[]>("/api/reports/schedules", { method: "PUT", json: list.map(({ last_run: _, ...s }) => s) }));
      setMsg("Programación guardada.");
    } catch (x) {
      setMsg(errText(x));
    }
  };
  const editSchedule = (i: number, patch: Partial<Schedule>) => setSchedules(schedules.map((s, j) => (j === i ? { ...s, ...patch } : s)));
  const addSchedule = () => setSchedules([...schedules, {
    id: Math.max(0, ...schedules.map((s) => s.id)) + 1, enabled: true, name: "Reporte semanal", period: "weekly", hour: 7,
    timezone: form.timezone, format: "pdf", channel_ids: [], filter: {},
  }]);
  const runNow = async (s: Schedule) => {
    try {
      const r = await api<{ report_id: number; queued_to: number[] }>(`/api/reports/schedules/${s.id}/run`, { method: "POST" });
      setMsg(`Reporte ${r.report_id} generado y enviado a ${r.queued_to.length} canal(es). Revisa el historial de Notificaciones.`);
      load();
    } catch (x) {
      setMsg(errText(x));
    }
  };

  const current = report?.sections.find((s) => s.id === tab);

  return (
    <>
      {msg && <div className="pending" role="status"><span>{msg}</span><button className="btn" onClick={() => setMsg(null)}>Cerrar</button></div>}
      <section className="grid cols-2-1">
        <form className="panel" onSubmit={generate}>
          <h2>Generar reporte</h2>
          <div className="row">
            <label className="field"><span>Nombre</span><input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required maxLength={128} /></label>
            <label className="field"><span>Periodo</span>
              <select value={form.period} onChange={(e) => setForm({ ...form, period: e.target.value })}>
                {Object.entries(PERIOD).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
              </select></label>
            {form.period === "custom" && <>
              <label className="field"><span>Desde</span><input type="datetime-local" required value={form.date_from} onChange={(e) => setForm({ ...form, date_from: e.target.value })} /></label>
              <label className="field"><span>Hasta</span><input type="datetime-local" required value={form.date_to} onChange={(e) => setForm({ ...form, date_to: e.target.value })} /></label>
            </>}
            <label className="field"><span>Zona horaria</span><input value={form.timezone} onChange={(e) => setForm({ ...form, timezone: e.target.value })} /></label>
          </div>
          <div className="row">
            {FILTERS.map(([k, label, ph]) => (
              <label key={k} className="field" style={{ width: 150 }}><span>{label}</span>
                <input value={filter[k] ?? ""} placeholder={ph} onChange={(e) => setFilter({ ...filter, [k]: e.target.value })} /></label>
            ))}
          </div>
          <fieldset className="cats">
            <legend>Secciones</legend>
            {SECTIONS.map(([k, label]) => (
              <label key={k} className="check"><input type="checkbox" checked={sections.includes(k)}
                onChange={(e) => setSections(e.target.checked ? [...sections, k] : sections.filter((x) => x !== k))} />{label}</label>
            ))}
          </fieldset>
          <div className="row" style={{ marginTop: 10 }}>
            <button className="btn primary" disabled={busy || !sections.length}>{busy ? "Generando…" : "Generar"}</button>
            <span className="muted" style={{ fontSize: 12 }}>Eventos: base de datos · tráfico y WAN: Prometheus · navegación: Loki</span>
          </div>
        </form>
        <div className="panel">
          <h2>Reportes generados</h2>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Reporte</th><th>Periodo</th><th /></tr></thead>
              <tbody>
                {items.map((r) => (
                  <tr key={r.id}>
                    <td className="primary">{r.name}<div className="muted" style={{ fontSize: 12 }}>{r.created_by.startsWith("schedule:") ? "programado" : r.created_by} · {dateTime(r.created_at)}</div></td>
                    <td className="tabular" style={{ fontSize: 12 }}>{dateTime(r.period_from)}<br />{dateTime(r.period_to)}</td>
                    <td className="row" style={{ justifyContent: "flex-end" }}>
                      <button className="btn" onClick={() => api<Report>(`/api/reports/${r.id}`).then(open).catch((e) => setMsg(errText(e)))}>Ver</button>
                      <button className="btn danger" aria-label={`Eliminar ${r.name}`} onClick={() => api(`/api/reports/${r.id}`, { method: "DELETE" }).then(load).catch((e) => setMsg(errText(e)))}>✕</button>
                    </td>
                  </tr>
                ))}
                {!items.length && <tr><td colSpan={3} className="unavailable">Ninguno todavía</td></tr>}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      {report && (
        <section className="panel">
          <h2>
            <span>{report.name} <span className="muted" style={{ fontWeight: 400, fontSize: 13 }}>
              {dateTime(report.period.from)} — {dateTime(report.period.to)} · {report.events_considered.toLocaleString("es-ES")} eventos</span></span>
            <span className="row">
              {(["pdf", "csv", "json"] as const).map((fmt) => (
                <button key={fmt} className="btn" onClick={() => download(`/api/reports/${report.id}/export?format=${fmt}`, `reporte.${fmt}`).catch((e) => setMsg(errText(e)))}>{fmt.toUpperCase()}</button>
              ))}
            </span>
          </h2>
          {Object.keys(report.filter).length > 0 && (
            <p className="muted" style={{ fontSize: 12, marginTop: 0 }}>Filtro: {Object.entries(report.filter).map(([k, v]) => `${FILTER_LABEL[k] ?? k} = ${v}`).join(" · ")}</p>
          )}
          {report.truncated && <p className="error">El periodo supera el máximo de eventos procesados: los totales son parciales.</p>}
          <div className="section-tabs" role="tablist">
            {report.sections.map((s) => (
              <button key={s.id} role="tab" aria-selected={tab === s.id} className={`btn ${tab === s.id ? "active" : ""}`} onClick={() => setTab(s.id)}>
                {s.title}{!s.available && " ⚠"}
              </button>
            ))}
          </div>
          {current && <SectionView s={current} reportId={report.id} />}
        </section>
      )}

      <section className="panel">
        <h2>Reportes programados <button className="btn" onClick={addSchedule}>Añadir</button></h2>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Activo</th><th>Nombre</th><th>Periodo</th><th>Hora</th><th>Zona</th><th>Formato</th><th>Enviar a</th><th>Último envío</th><th /></tr></thead>
            <tbody>
              {schedules.map((s, i) => (
                <tr key={s.id}>
                  <td><input type="checkbox" aria-label="Activo" checked={s.enabled} onChange={(e) => editSchedule(i, { enabled: e.target.checked })} /></td>
                  <td><input value={s.name} aria-label="Nombre" onChange={(e) => editSchedule(i, { name: e.target.value })} /></td>
                  <td><select value={s.period} aria-label="Periodo" onChange={(e) => editSchedule(i, { period: e.target.value as Schedule["period"] })}>
                    <option value="daily">Diario</option><option value="weekly">Semanal (lunes)</option><option value="monthly">Mensual (día 1)</option></select></td>
                  <td><input type="number" min={0} max={23} style={{ width: 64 }} aria-label="Hora" value={s.hour} onChange={(e) => editSchedule(i, { hour: Number(e.target.value) })} /></td>
                  <td><input value={s.timezone} style={{ width: 170 }} aria-label="Zona horaria" onChange={(e) => editSchedule(i, { timezone: e.target.value })} /></td>
                  <td><select value={s.format} aria-label="Formato" onChange={(e) => editSchedule(i, { format: e.target.value as Schedule["format"] })}>
                    <option value="pdf">PDF</option><option value="csv">CSV</option><option value="json">JSON</option></select></td>
                  <td>{channels.length ? channels.map((c) => (
                    <label key={c.id} className="check" style={{ marginRight: 10 }}><input type="checkbox" checked={s.channel_ids.includes(c.id)}
                      onChange={(e) => editSchedule(i, { channel_ids: e.target.checked ? [...s.channel_ids, c.id] : s.channel_ids.filter((x) => x !== c.id) })} />{c.name}</label>
                  )) : <span className="muted">sin canales</span>}</td>
                  <td className="tabular">{s.last_run ?? "—"}</td>
                  <td className="row" style={{ justifyContent: "flex-end" }}>
                    <button className="btn" onClick={() => runNow(s)} disabled={!s.channel_ids.length}>Enviar ahora</button>
                    <button className="btn danger" aria-label={`Quitar ${s.name}`} onClick={() => setSchedules(schedules.filter((_, j) => j !== i))}>✕</button>
                  </td>
                </tr>
              ))}
              {!schedules.length && <tr><td colSpan={9} className="unavailable">Sin reportes programados</td></tr>}
            </tbody>
          </table>
        </div>
        <div className="row" style={{ marginTop: 8 }}>
          <button className="btn primary" onClick={() => saveSchedules(schedules)}>Guardar programación</button>
          <span className="muted" style={{ fontSize: 12 }}>Email y Telegram reciben el archivo adjunto; el webhook recibe el JSON; WhatsApp, un resumen (la API no adjunta archivos sin subirlos a Meta).</span>
        </div>
      </section>
    </>
  );
}

export default function Page() {
  return <Shell><Reports /></Shell>;
}
