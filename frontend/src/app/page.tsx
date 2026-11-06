"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { BarList, Meter, Sparkline, StatusBadge, TimeSeriesChart } from "@/components/charts";
import { Shell } from "@/components/Shell";
import { EventsTable, NetworkMap, wanStatus } from "@/components/widgets";
import { api } from "@/lib/api";
import { bps, bytes, mbps, num, pct, time } from "@/lib/format";
import { useLive } from "@/lib/live";
import type { DeviceRow, HistoryPoint, Overview } from "@/lib/types";

type Thresholds = { cpu_pct: number; memory_pct: number; disk_pct: number; temperature_c: number };

function useHistory(overview: Overview | null) {
  const [points, setPoints] = useState<HistoryPoint[]>([]);
  useEffect(() => {
    api<HistoryPoint[]>("/api/monitoring/history?minutes=30").then(setPoints).catch(() => setPoints([]));
  }, []);
  useEffect(() => {
    if (!overview?.live.available || overview.traffic.download_bps === null) return;
    const t = overview.live.fetched_at ?? Date.now() / 1000;
    setPoints((prev) => {
      if (prev.length && prev[prev.length - 1].t >= t) return prev;
      const wans = Object.fromEntries(overview.wans.map((w) => [w.name, { down_bps: w.download_bps, up_bps: w.upload_bps, latency_ms: w.latency_ms }]));
      const point: HistoryPoint = {
        t, down_bps: overview.traffic.download_bps ?? 0, up_bps: overview.traffic.upload_bps ?? 0,
        cpu_pct: overview.system?.cpu_pct ?? null, memory_pct: overview.system?.memory_pct ?? null,
        connections: overview.connections?.total ?? 0, wans,
      };
      return [...prev, point].filter((p) => p.t >= t - 1800);
    });
  }, [overview]);
  return points;
}

function Stat({ icon, label, value, unit, foot }: { icon: string; label: string; value: React.ReactNode; unit?: string; foot: React.ReactNode }) {
  return (
    <div className="panel stat">
      <div className="stat-icon" aria-hidden>{icon}</div>
      <div>
        <div className="stat-label">{label}</div>
        <div className="stat-value tabular">{value}{unit && <small>{unit}</small>}</div>
        <div className="stat-foot">{foot}</div>
      </div>
    </div>
  );
}

function Dashboard() {
  const { overview: o, events } = useLive();
  const history = useHistory(o);
  const [limits, setLimits] = useState<Thresholds>({ cpu_pct: 90, memory_pct: 90, disk_pct: 90, temperature_c: 80 });
  const [top, setTop] = useState<DeviceRow[]>([]);
  const [qfiles, setQfiles] = useState<{ sha256: string; filename: string | null; client_ip: string | null; signature: string | null; verdict: string }[]>([]);
  useEffect(() => {
    api<typeof qfiles>("/api/quarantine").then((r) => setQfiles(r.slice(0, 7))).catch(() => setQfiles([]));
  }, [events.length]);
  useEffect(() => {
    api<Thresholds>("/api/monitoring/settings").then(setLimits).catch(() => {});
  }, []);
  useEffect(() => {
    api<DeviceRow[]>("/api/monitoring/devices?online=true").then((r) => setTop(r.slice(0, 8))).catch(() => {});
  }, [o?.generated_at]);

  const times = useMemo(() => history.map((p) => p.t), [history]);
  if (!o) return <div className="panel">Cargando…</div>;
  const alerts = events.filter((e) => e.severity === "critical" || e.severity === "high").slice(0, 7);
  const cats = Object.entries(o.connections?.by_category ?? {}).sort((a, b) => b[1] - a[1]);
  const totalConns = o.connections?.total ?? 0;

  return (
    <>
      {!o.live.available && (
        <div className="pending" role="alert">
          <span>El agente del gateway no responde: los datos en vivo no están disponibles ({o.live.error ?? "sin datos"}). El firewall sigue funcionando con la última configuración aplicada.</span>
        </div>
      )}
      <section className="grid cols-5" aria-label="Resumen">
        <Stat icon="▭" label="Equipos en la red" value={num(o.devices.online)} unit="online"
          foot={`${o.devices.offline} offline · ${o.devices.blocked} bloqueados · ${o.devices.unknown} desconocidos`} />
        <Stat icon="⇆" label="WAN" value={o.wan_summary.active} unit="activas"
          foot={`${o.wan_summary.down} caída${o.wan_summary.down === 1 ? "" : "s"} · ${bps(o.wan_summary.download_bps)} total`} />
        <Stat icon="⛨" label="Seguridad (24 h)" value={<Link href="/security/">{o.security.critical}</Link>} unit="críticas"
          foot={`${o.security.high} altas · ${o.security.warning} advertencias`} />
        {o.antivirus.available ? (
          <Stat icon="☣" label="Antivirus" value={<Link href="/antivirus/">{o.antivirus.malicious ?? 0}</Link>} unit="maliciosos"
            foot={`${o.antivirus.quarantined ?? 0} en cuarentena · ${o.antivirus.blocked ?? 0} bloqueados · ${o.antivirus.detections_24h} detecciones 24 h`} />
        ) : (
          <div className="panel stat">
            <div className="stat-icon" aria-hidden>☣</div>
            <div><div className="stat-label">Antivirus</div><div className="unavailable" style={{ marginTop: 8 }}>{o.antivirus.reason ?? "Motor no disponible"}</div></div>
          </div>
        )}
        <Stat icon="▮" label="Tráfico LAN" value={mbps(o.traffic.download_bps)} unit="Mbps"
          foot={`Descarga ${bps(o.traffic.download_bps)} · Subida ${bps(o.traffic.upload_bps)}`} />
      </section>

      <section className="grid cols-3">
        <div className="panel">
          <h2>Estado de las WAN</h2>
          <div className="grid" style={{ gridTemplateColumns: `repeat(${Math.max(1, Math.min(3, o.wans.length))}, minmax(0,1fr))`, gap: 10 }}>
            {o.wans.map((w) => {
              const s = wanStatus(w);
              return (
                <div key={w.id} className="panel" style={{ background: "var(--panel-2)", padding: 10 }}>
                  <div style={{ fontWeight: 600, marginBottom: 6 }}>{w.name}</div>
                  <StatusBadge {...s} />
                  <div className="stat-value tabular" style={{ fontSize: 18, marginTop: 6, whiteSpace: "nowrap" }}>{bps(w.download_bps)}</div>
                  <div className="muted tabular" style={{ fontSize: 12 }}>Latencia: {w.latency_ms === null ? "—" : `${w.latency_ms.toFixed(0)} ms`}</div>
                  <div className="muted tabular" style={{ fontSize: 12 }}>Pérdida: {pct(w.loss_pct)}</div>
                  <Sparkline values={history.map((p) => p.wans[w.name]?.down_bps ?? null)} color="var(--series-1)" label={`Descarga de ${w.name}, últimos 30 minutos`} />
                </div>
              );
            })}
            {!o.wans.length && <div className="unavailable">Sin WAN configuradas</div>}
          </div>
        </div>
        <div className="panel"><h2>Mapa de red</h2><NetworkMap overview={o} /></div>
        <div className="panel">
          <h2>Uso de recursos del sistema</h2>
          <div className="grid" style={{ gap: 12 }}>
            <Meter label="CPU" value={o.system?.cpu_pct} threshold={limits.cpu_pct} />
            <Meter label="RAM" value={o.system?.memory_pct} threshold={limits.memory_pct} />
            <Meter label="Disco" value={o.system?.disk_pct} threshold={limits.disk_pct} />
            <Meter label="Temperatura" value={o.system?.temperature_c} threshold={limits.temperature_c} unit=" °C" />
            <TimeSeriesChart times={times} height={110} ariaLabel="Uso de CPU, últimos 30 minutos"
              series={[{ key: "cpu", label: "CPU", color: "var(--series-1)", values: history.map((p) => p.cpu_pct) }]}
              formatY={(v) => `${Math.round(v)}%`} formatX={(t) => time(t, false)} />
          </div>
        </div>
      </section>

      <section className="grid cols-4">
        <div className="panel">
          <h2>Tráfico en tiempo real</h2>
          <TimeSeriesChart times={times} ariaLabel="Tráfico de la LAN, últimos 30 minutos"
            series={[
              { key: "down", label: "Descarga", color: "var(--series-1)", values: history.map((p) => p.down_bps) },
              { key: "up", label: "Subida", color: "var(--series-2)", values: history.map((p) => p.up_bps) },
            ]}
            formatY={(v) => bps(v)} formatX={(t) => time(t, false)} />
        </div>
        <div className="panel">
          <h2>Principales aplicaciones <Link href="/navigation/">Ver navegación</Link></h2>
          <BarList ariaLabel="Aplicaciones por peticiones en la última hora" color="var(--series-1)" format={num}
            rows={o.top_applications.map((a) => ({ label: a.application, value: a.hits, detail: `${num(a.hits)} peticiones · ${bytes(a.bytes)} · ${a.devices} equipos` }))} />
          <p className="muted" style={{ fontSize: 11, marginBottom: 0 }}>Última hora, proxy y DNS.</p>
        </div>
        <div className="panel">
          <h2>Tipos de conexiones</h2>
          <div className="stat-value tabular" style={{ fontSize: 24 }}>{num(totalConns)} <small>conexiones</small></div>
          <BarList ariaLabel="Conexiones por tipo" color="var(--series-1)" format={(v) => `${Math.round((100 * v) / Math.max(1, totalConns))}%`}
            rows={cats.map(([k, v]) => ({ label: k, value: v, detail: `${num(v)} conexiones` }))} />
        </div>
        <div className="panel">
          <h2>Categorías de navegación</h2>
          <BarList ariaLabel="Categorías de navegación" color="var(--series-1)" format={(v) => `${v}%`}
            rows={o.navigation_categories.map((c) => ({ label: c.category, value: c.pct, detail: `${num(c.hits)} peticiones` }))} />
        </div>
      </section>

      <section className="grid cols-3">
        <div className="panel"><h2>Últimos eventos <Link href="/events/">Ver todos</Link></h2><EventsTable events={events.slice(0, 8)} compact /></div>
        <div className="panel">
          <h2>Archivos en cuarentena <Link href="/quarantine/">Ver todos</Link></h2>
          <table>
            <thead><tr><th>Archivo</th><th>Equipo</th><th>Amenaza</th></tr></thead>
            <tbody>
              {qfiles.map((f) => (
                <tr key={f.sha256}><td className="primary">{f.filename ?? "(sin nombre)"}</td><td className="tabular">{f.client_ip ?? "—"}</td>
                  <td style={{ color: "#f07070" }}>{f.signature ?? f.verdict}</td></tr>
              ))}
              {!qfiles.length && <tr><td colSpan={3} className="unavailable">Sin archivos en cuarentena</td></tr>}
            </tbody>
          </table>
        </div>
        <div className="panel">
          <h2>Alertas críticas <Link href="/events/">Ver todas</Link></h2>
          {alerts.length ? <EventsTable events={alerts} compact /> : <div className="unavailable">Sin alertas altas o críticas</div>}
        </div>
      </section>

      <section className="panel">
        <h2>Equipos con más tráfico ahora <Link href="/monitoring/">Monitoreo</Link></h2>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Equipo</th><th>IP</th><th>Descarga</th><th>Subida</th><th>Conexiones</th></tr></thead>
            <tbody>
              {top.map((d) => (
                <tr key={d.ip ?? d.mac}>
                  <td className="primary">{d.id ? <Link href={`/devices/detail/?id=${d.id}`}>{d.hostname || d.mac}</Link> : <span>sin registrar</span>}</td>
                  <td className="tabular">{d.ip}</td><td className="tabular">{bps(d.down_bps)}</td><td className="tabular">{bps(d.up_bps)}</td><td className="tabular">{d.connections}</td>
                </tr>
              ))}
              {!top.length && <tr><td colSpan={5} className="unavailable">Sin equipos con tráfico</td></tr>}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}

export default function Page() {
  return <Shell><Dashboard /></Shell>;
}
