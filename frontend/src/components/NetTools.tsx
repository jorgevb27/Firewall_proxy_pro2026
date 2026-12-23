"use client";

import { useState } from "react";
import { StatusBadge } from "@/components/charts";
import { type Nic, NicSelect } from "@/components/NicSelect";
import { api } from "@/lib/api";
import { errText } from "@/lib/forms";

type Connection = { ok: boolean; summary: string; steps: { name: string; ok: boolean; detail: string }[] };
type Speed = { ok: boolean; interface: string | null; error: string | null; download_mbps: number | null; upload_mbps: number | null; latency_ms: number | null };
type Ping = { ok: boolean; error: string | null; sent?: number; received?: number; loss_pct?: number; latency_ms?: number | null; output: string };
type Tool = "connection" | "speed" | "ping";

const mbps = (v: number | null) => (v === null ? "—" : `${v.toFixed(v < 10 ? 1 : 0)} Mbps`);

/** Internet tests run by the gateway itself (not by this browser), through the chosen card. */
export function NetTools({ nics, onRefresh, refreshing }: { nics: Nic[]; onRefresh: () => void; refreshing: boolean }) {
  const [iface, setIface] = useState("");
  const [host, setHost] = useState("8.8.8.8");
  const [running, setRunning] = useState<Tool | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [connection, setConnection] = useState<Connection | null>(null);
  const [speed, setSpeed] = useState<Speed | null>(null);
  const [ping, setPing] = useState<Ping | null>(null);

  const clear = () => { setError(null); setConnection(null); setSpeed(null); setPing(null); };
  const run = async <T,>(tool: Tool, show: (r: T) => void, extra: object = {}) => {
    clear();
    setRunning(tool);
    try {
      show(await api<T>(`/api/system/nettools/${tool}`, { method: "POST", json: { interface: iface || null, ...extra } }));
    } catch (e) {
      setError(errText(e));
    } finally {
      setRunning(null);
    }
  };

  return (
    <section className="panel">
      <h2>Probar Internet</h2>
      <div className="grid cols-3">
        <NicSelect label="Probar por la tarjeta" empty="Automática (la salida actual)" value={iface} nics={nics} disabled={running !== null}
          onChange={(v) => { setIface(v); clear(); }} onRefresh={onRefresh} refreshing={refreshing} />
      </div>
      <div className="row">
        <button className="btn primary" disabled={running !== null} onClick={() => run("connection", setConnection)}>{running === "connection" ? "Probando…" : "Probar conexión"}</button>
        <button className="btn" disabled={running !== null} onClick={() => run("speed", setSpeed)}>{running === "speed" ? "Midiendo, unos 15 segundos…" : "Test de velocidad"}</button>
      </div>
      <form className="row" style={{ marginTop: 12, alignItems: "flex-end" }} onSubmit={(e) => { e.preventDefault(); void run("ping", setPing, { host: host.trim() }); }}>
        <label className="field">Hacer ping a<input value={host} onChange={(e) => setHost(e.target.value)} placeholder="8.8.8.8 o google.com" pattern="\s*[A-Za-z0-9]([A-Za-z0-9.\-]*[A-Za-z0-9])?\s*" title="Una IP o un nombre, por ejemplo 8.8.8.8 o google.com" maxLength={253} required /></label>
        <button className="btn" disabled={running !== null}>{running === "ping" ? "Enviando…" : "Hacer ping"}</button>
      </form>
      <p className="muted">Lo prueba el firewall, no este navegador, y no cambia la configuración. El test de velocidad usa el servicio de Cloudflare y puede gastar hasta 800 MB en una línea rápida.</p>

      <div aria-live="polite">
        {error && <p className="error">{error}</p>}
        {connection && <>
          <p><StatusBadge status={connection.ok ? "good" : "critical"} label={connection.summary} /></p>
          <div className="table-wrap"><table><tbody>
            {connection.steps.map((s) => <tr key={s.name}><td className="primary">{s.name}</td>
              <td><StatusBadge status={s.ok ? "good" : "critical"} label={s.ok ? "Bien" : "Falla"} /></td><td>{s.detail}</td></tr>)}
          </tbody></table></div>
        </>}
        {speed && (speed.error
          ? <p><StatusBadge status="critical" label={speed.error} /></p>
          : <div className="table-wrap"><table>
              <thead><tr><th>Tarjeta</th><th>Descarga</th><th>Subida</th><th>Latencia</th></tr></thead>
              <tbody><tr><td className="primary">{speed.interface}</td><td className="primary tabular">{mbps(speed.download_mbps)}</td><td className="primary tabular">{mbps(speed.upload_mbps)}</td>
                <td className="tabular">{speed.latency_ms === null ? "—" : `${speed.latency_ms.toFixed(0)} ms`}</td></tr></tbody>
            </table></div>)}
        {ping && <>
          <p><StatusBadge status={!ping.ok ? "critical" : ping.loss_pct ? "warning" : "good"}
            label={ping.error ?? `Responde: ${ping.received} de ${ping.sent}, ${ping.latency_ms?.toFixed(0) ?? "—"} ms de media`} /></p>
          {ping.output && <pre style={{ overflow: "auto", maxHeight: 260, fontSize: 12 }}>{ping.output}</pre>}
        </>}
      </div>
    </section>
  );
}
