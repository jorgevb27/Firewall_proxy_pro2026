"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { StatusBadge } from "@/components/charts";
import { configChanged } from "@/components/PendingBar";
import { Shell } from "@/components/Shell";
import { STATUS_LABEL } from "@/components/widgets";
import { api } from "@/lib/api";
import { cidrRange, errText, toIp, toList } from "@/lib/forms";
import { dateTime } from "@/lib/format";

type Lan = { id: number; name: string; interface: string; network: string; gateway: string };
type Scope = { lan: string; start: string; end: string; lease_hours: number; dns: string[] };
type Settings = { enabled: boolean; scopes: Scope[] };
type Row = { on: boolean; start: string; end: string; lease_hours: number; dns: string };
type Lease = { expires: number; mac: string; ip: string; hostname: string; device_id: number | null; status: string; name: string; reserved_ip: string | null };
type Device = { id: number; mac: string; ip: string | null; hostname: string; status: string };

const ipNum = (ip: string): number | null => cidrRange(`${ip}/32`)?.ip ?? null;

/** Upper part of the network, leaving the lower addresses for equipment with a fixed IP. */
function suggest(l: Lan): Row {
  const r = cidrRange(l.network);
  const gw = ipNum(l.gateway) ?? 0;
  let start = 0;
  let end = 0;
  if (r) {
    const size = r.last - r.first + 1;
    start = size >= 256 ? r.first + 100 : r.first + Math.floor(size / 2);
    end = size >= 256 ? r.first + 200 : r.last - 1;
    if (gw >= start && gw <= end) {
      if (gw - start > end - gw) end = gw - 1;
      else start = gw + 1;
    }
  }
  return { on: false, start: toIp(start), end: toIp(end), lease_hours: 12, dns: "" };
}

function Dhcp() {
  const [lans, setLans] = useState<Lan[] | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [rows, setRows] = useState<Record<string, Row>>({});
  const [live, setLive] = useState<{ active: boolean; leases: Lease[] } | null>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [form, setForm] = useState({ mac: "", ip: "", hostname: "" });
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadLive = useCallback(() => {
    api<{ active: boolean; leases: Lease[] }>("/api/dhcp/leases").then(setLive).catch(() => setLive(null));
    api<Device[]>("/api/devices").then((d) => setDevices(d.filter((x) => x.ip && x.status !== "unknown"))).catch(() => {});
  }, []);
  useEffect(() => {
    Promise.all([api<Lan[]>("/api/lans"), api<Settings>("/api/dhcp/settings")]).then(([l, s]) => {
      setLans(l);
      setEnabled(s.enabled);
      setRows(Object.fromEntries(l.map((lan) => {
        const c = s.scopes.find((x) => x.lan === lan.name);
        return [lan.name, c ? { on: true, start: c.start, end: c.end, lease_hours: c.lease_hours, dns: c.dns.join(", ") } : suggest(lan)];
      })));
    }).catch((e) => setMsg(errText(e)));
    loadLive();
    const t = setInterval(loadLive, 15000);
    return () => clearInterval(t);
  }, [loadLive]);

  const run = async (done: string, fn: () => Promise<unknown>) => {
    setBusy(true);
    setMsg(null);
    try {
      await fn();
      setMsg(`${done} Pulsa «Aplicar cambios» para que entre en funcionamiento.`);
      configChanged();
      loadLive();
    } catch (e) {
      setMsg(errText(e));
    } finally {
      setBusy(false);
    }
  };

  const save = () => run(enabled ? "Servidor DHCP guardado." : "Servidor DHCP desactivado.", async () => {
    const scopes: Scope[] = [];
    for (const lan of lans ?? []) {
      const r = rows[lan.name];
      if (!r?.on) continue;
      const net = cidrRange(lan.network);
      const a = ipNum(r.start);
      const b = ipNum(r.end);
      const gw = ipNum(lan.gateway);
      if (!net || a === null || b === null || gw === null) throw new Error(`${lan.name}: escribe la primera y la última IP del rango.`);
      if (a <= net.first || b >= net.last) throw new Error(`${lan.name}: el rango debe estar dentro de ${lan.network}.`);
      if (a > b) throw new Error(`${lan.name}: la primera IP es mayor que la última.`);
      if (gw >= a && gw <= b) throw new Error(`${lan.name}: el rango no puede incluir la IP del firewall (${lan.gateway}).`);
      scopes.push({ lan: lan.name, start: r.start.trim(), end: r.end.trim(), lease_hours: r.lease_hours, dns: toList(r.dns) });
    }
    if (enabled && !scopes.length) throw new Error("Marca al menos una red en la que repartir IP.");
    await api("/api/dhcp/settings", { method: "PUT", json: { enabled, scopes } });
  });

  const reserve = (mac: string, ip: string, hostname: string) =>
    run("Equipo autorizado con IP reservada.", async () => {
      await api("/api/dhcp/reserve", { method: "POST", json: { mac, ip, hostname } });
      setForm({ mac: "", ip: "", hostname: "" });
    });

  const set = (name: string, patch: Partial<Row>) => setRows({ ...rows, [name]: { ...rows[name], ...patch } });

  return (
    <>
      {msg && <div className="pending" role="status"><span>{msg}</span><button className="btn" onClick={() => setMsg(null)}>Cerrar</button></div>}
      <section className="panel">
        <h2>Servidor DHCP {live && <StatusBadge status={live.active ? "good" : "neutral"} label={live.active ? "En marcha" : "Parado"} />}</h2>
        {lans && !lans.length && <p>Primero define la red interna en <Link className="link" href="/setup/">Configurar red</Link>.</p>}
        {!!lans?.length && <>
          <label className="check"><input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />Habilitar el servidor DHCP</label>
          {lans.map((l) => { const r = rows[l.name]; return r && (
            <fieldset key={l.id} style={{ border: "1px solid var(--border)", borderRadius: 8, margin: "12px 0", padding: "8px 12px" }}>
              <legend><label className="check"><input type="checkbox" checked={r.on} onChange={(e) => set(l.name, { on: e.target.checked })} />Repartir IP en {l.name} ({l.interface}, {l.network})</label></legend>
              <div className="grid cols-4">
                <label className="field">Primera IP<input value={r.start} disabled={!r.on} onChange={(e) => set(l.name, { start: e.target.value })} /></label>
                <label className="field">Última IP<input value={r.end} disabled={!r.on} onChange={(e) => set(l.name, { end: e.target.value })} /></label>
                <label className="field">Duración (horas)<input type="number" min={1} max={720} value={r.lease_hours} disabled={!r.on} onChange={(e) => set(l.name, { lease_hours: Number(e.target.value) })} /></label>
                <label className="field">DNS (vacío = automático)<input value={r.dns} placeholder="automático" disabled={!r.on} onChange={(e) => set(l.name, { dns: e.target.value })} /></label>
              </div>
            </fieldset>); })}
          <button className="btn primary" disabled={busy} onClick={save}>Guardar DHCP</button>
          <p className="muted">Los equipos reciben la IP del firewall como puerta de enlace. DNS automático: el del firewall si está habilitado; si no, 1.1.1.1 y 8.8.8.8. Apaga cualquier otro servidor DHCP de esa red.</p>
        </>}
      </section>

      <section className="panel">
        <h2>IP entregadas</h2>
        <div className="table-wrap"><table>
          <thead><tr><th>IP</th><th>Equipo</th><th>MAC</th><th>Estado</th><th>Caduca</th><th /></tr></thead>
          <tbody>
            {live?.leases.map((l) => <tr key={l.mac + l.ip}>
              <td className="primary tabular">{l.ip}</td><td>{l.name || l.hostname || "(sin nombre)"}</td><td className="tabular">{l.mac}</td>
              <td><StatusBadge {...(STATUS_LABEL[l.status] ?? { status: "neutral", label: l.status })} /></td>
              <td>{l.expires ? dateTime(new Date(l.expires * 1000).toISOString()) : "nunca"}</td>
              <td>{["unregistered", "unknown"].includes(l.status) && <button className="btn" disabled={busy} onClick={() => reserve(l.mac, l.ip, l.name || l.hostname)}>Autorizar y reservar IP</button>}</td></tr>)}
            {!live?.leases.length && <tr><td colSpan={6} className="unavailable">{live ? "Todavía no se ha entregado ninguna IP" : "El agente no responde"}</td></tr>}
          </tbody>
        </table></div>
        <p className="muted">Los equipos nuevos reciben IP pero no tienen Internet hasta que los autorices y apliques los cambios.</p>
      </section>

      <section className="panel">
        <h2>IP reservadas</h2>
        <form className="row" style={{ marginBottom: 12 }} onSubmit={(e) => { e.preventDefault(); void reserve(form.mac, form.ip.trim(), form.hostname); }}>
          <input placeholder="MAC aa:bb:cc:dd:ee:ff" aria-label="MAC" value={form.mac} onChange={(e) => setForm({ ...form, mac: e.target.value })} required />
          <input placeholder="IP" aria-label="IP reservada" value={form.ip} onChange={(e) => setForm({ ...form, ip: e.target.value })} required />
          <input placeholder="nombre" aria-label="Nombre" maxLength={64} value={form.hostname} onChange={(e) => setForm({ ...form, hostname: e.target.value })} />
          <button className="btn primary" disabled={busy}>Autorizar y reservar</button>
        </form>
        <div className="table-wrap"><table>
          <thead><tr><th>IP</th><th>Equipo</th><th>MAC</th><th>Estado</th></tr></thead>
          <tbody>
            {devices.map((d) => <tr key={d.id}><td className="primary tabular">{d.ip}</td><td><Link className="link" href={`/devices/detail/?id=${d.id}`}>{d.hostname || "(sin nombre)"}</Link></td>
              <td className="tabular">{d.mac}</td><td><StatusBadge {...(STATUS_LABEL[d.status] ?? { status: "neutral", label: d.status })} /></td></tr>)}
            {!devices.length && <tr><td colSpan={4} className="unavailable">Sin reservas</td></tr>}
          </tbody>
        </table></div>
      </section>
    </>
  );
}

export default function Page() {
  return <Shell><Dhcp /></Shell>;
}
