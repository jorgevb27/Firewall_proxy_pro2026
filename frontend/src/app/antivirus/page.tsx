"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { AntivirusSettings } from "@/components/AntivirusSettings";
import { Status, StatusBadge } from "@/components/charts";
import { Shell } from "@/components/Shell";
import { api, API_BASE, ApiError, getToken } from "@/lib/api";
import { bytes, num, time } from "@/lib/format";
import { useLive } from "@/lib/live";

type AvStatus = {
  enabled: boolean;
  engine: { available: boolean; version?: string; db_version?: string; db_date?: string; error?: string };
  gateway: { scanned: number; blocked: number; malicious: number; suspicious: number; not_inspectable: number };
  quarantined: number;
  tls_inspection: boolean;
  icap_listening: boolean;
};
type SandboxJob = {
  id: string; sha256: string; filename: string | null; client_ip: string | null; status: string; verdict: string | null; score: number | null;
  signatures: { name: string; description: string }[]; behavior: { processes?: string[]; commands?: string[] }; network_hosts: string[];
  error: string | null; created: number; ransomware?: boolean;
};
type Scan = {
  sha256: string; filename: string | null; true_type: string; size: number; verdict: string; action: string;
  signature: string | null; reasons: string[]; source: string; client_ip: string | null; url: string | null; scanned_at: number;
};

const VERDICT: Record<string, { status: Status; label: string }> = {
  CLEAN: { status: "good", label: "Limpio" },
  MALICIOUS: { status: "critical", label: "Malicioso" },
  SUSPICIOUS: { status: "serious", label: "Sospechoso" },
  NOT_INSPECTABLE: { status: "neutral", label: "No inspeccionable" },
  UNKNOWN: { status: "neutral", label: "Desconocido" },
  ERROR: { status: "warning", label: "Error" },
};

function Antivirus() {
  const { events } = useLive();
  const [st, setSt] = useState<AvStatus | null>(null);
  const [scans, setScans] = useState<Scan[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<Scan | null>(null);
  const [busy, setBusy] = useState(false);
  const [jobs, setJobs] = useState<SandboxJob[]>([]);
  const file = useRef<HTMLInputElement>(null);

  const load = useCallback(() => {
    api<AvStatus>("/api/antivirus/status").then((s) => { setSt(s); setError(null); })
      .catch((e) => setError(e instanceof ApiError ? String(e.detail) : String(e)));
    api<{ recent: Scan[] }>("/api/antivirus/scans?limit=100").then((r) => setScans(r.recent)).catch(() => setScans([]));
    api<SandboxJob[]>("/api/sandbox/jobs").then(setJobs).catch(() => setJobs([]));
  }, []);
  useEffect(load, [load, events.length]);

  const analyze = async () => {
    const f = file.current?.files?.[0];
    if (!f) return;
    setBusy(true);
    setResult(null);
    try {
      const res = await fetch(`${API_BASE}/api/antivirus/scan?filename=${encodeURIComponent(f.name)}`, {
        method: "POST", body: f, headers: { Authorization: `Bearer ${getToken()}`, "Content-Type": "application/octet-stream" },
      });
      const data = await res.json();
      if (!res.ok) throw new Error(typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail));
      setResult(data);
      load();
    } catch (e) {
      setError(String(e instanceof Error ? e.message : e));
    } finally {
      setBusy(false);
    }
  };

  const engine: { status: Status; label: string } = !st ? { status: "warning", label: "Sin datos" }
    : !st.enabled ? { status: "neutral", label: "Desactivado" }
    : st.engine.available ? { status: "good", label: "ClamAV operativo" } : { status: "critical", label: "ClamAV no responde" };

  return (
    <>
      {error && <div className="pending" role="alert"><span>{error}</span></div>}
      <section className="grid cols-4">
        <div className="panel">
          <div className="stat-label">Motor antivirus</div>
          <div style={{ margin: "8px 0" }}><StatusBadge {...engine} /></div>
          <div className="stat-foot">{st?.engine.version ?? ""}{st?.engine.db_version ? ` · firmas ${st.engine.db_version}` : ""}</div>
          <div className="stat-foot">{st?.engine.db_date ? `Actualizadas: ${st.engine.db_date}` : st?.engine.error ?? ""}</div>
        </div>
        <div className="panel">
          <div className="stat-label">Archivos analizados</div>
          <div className="stat-value tabular">{num(st?.gateway.scanned ?? 0)}</div>
          <div className="stat-foot">desde el arranque del agente · {num(st?.gateway.not_inspectable ?? 0)} no inspeccionables</div>
        </div>
        <div className="panel">
          <div className="stat-label">Bloqueados</div>
          <div className="stat-value tabular">{num(st?.gateway.blocked ?? 0)}</div>
          <div className="stat-foot">{num(st?.gateway.malicious ?? 0)} maliciosos · {num(st?.gateway.suspicious ?? 0)} sospechosos</div>
        </div>
        <div className="panel">
          <div className="stat-label">Inspección HTTPS</div>
          <div style={{ margin: "8px 0" }}>{st?.tls_inspection ? <StatusBadge status="good" label="Activa" /> : <StatusBadge status="neutral" label="Solo HTTP en claro" />}</div>
          {st?.tls_inspection
            ? <a className="link" href={`${API_BASE}/api/antivirus/ca.crt`}>Descargar certificado CA para los equipos</a>
            : <div className="stat-foot">Sin inspección TLS las descargas HTTPS no son inspeccionables.</div>}
        </div>
      </section>

      <AntivirusSettings />

      <section className="panel">
        <h2>Analizar archivo</h2>
        <div className="row">
          <input ref={file} type="file" aria-label="Archivo a analizar" />
          <button className="btn primary" disabled={busy} onClick={analyze}>{busy ? "Analizando…" : "Analizar"}</button>
        </div>
        {result && (
          <div style={{ marginTop: 12 }}>
            <StatusBadge {...(VERDICT[result.verdict] ?? VERDICT.UNKNOWN)} /> <b>{result.filename}</b> · {result.true_type} · {bytes(result.size)}
            {result.signature && <> · <b>{result.signature}</b></>}
            <div className="muted tabular" style={{ fontSize: 12, marginTop: 4 }}>SHA-256 {result.sha256}</div>
            {result.reasons.length > 0 && <ul className="muted">{result.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>}
            {result.action === "block" && <p className="muted">El archivo quedó en cuarentena.</p>}
          </div>
        )}
      </section>

      <section className="panel">
        <h2>Sandbox (análisis de comportamiento)</h2>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Enviado</th><th>Archivo</th><th>Equipo</th><th>Estado</th><th>Puntuación</th><th>Comportamiento</th></tr></thead>
            <tbody>
              {jobs.map((j) => (
                <tr key={j.id}>
                  <td className="tabular">{time(j.created)}</td>
                  <td className="primary">{j.filename ?? j.sha256.slice(0, 16)}</td>
                  <td className="tabular">{j.client_ip ?? "—"}</td>
                  <td>{j.verdict ? <StatusBadge {...(VERDICT[j.verdict] ?? VERDICT.UNKNOWN)} />
                    : j.status === "failed" ? <StatusBadge status="warning" label="Error" /> : <StatusBadge status="neutral" label={j.status === "queued" ? "En cola" : "Analizando"} />}</td>
                  <td className="tabular">{j.score ?? "—"}{j.ransomware ? " · ransomware" : ""}</td>
                  <td className="muted">{j.error ?? [...(j.signatures ?? []).slice(0, 3).map((s) => s.name), ...(j.behavior?.commands ?? []).slice(0, 1)].join("; ")}</td>
                </tr>
              ))}
              {!jobs.length && <tr><td colSpan={6} className="unavailable">Sin análisis en sandbox (requiere un sandbox CAPE configurado)</td></tr>}
            </tbody>
          </table>
        </div>
      </section>

      <section className="panel">
        <h2>Últimos análisis</h2>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Hora</th><th>Archivo</th><th>Tipo real</th><th>Origen</th><th>Equipo</th><th>Resultado</th><th>Acción</th><th>Detalle</th></tr></thead>
            <tbody>
              {scans.map((s, i) => (
                <tr key={`${s.sha256}-${i}`}>
                  <td className="tabular">{time(s.scanned_at)}</td>
                  <td className="primary">{s.filename ?? "—"}<br /><span className="muted" style={{ fontSize: 11 }}>{bytes(s.size)}</span></td>
                  <td>{s.true_type}</td>
                  <td>{{ web: "Descarga web", lan: "Red local (SMB/HTTP)", manual: "Manual" }[s.source] ?? s.source}</td>
                  <td className="tabular">{s.client_ip ?? "—"}</td>
                  <td><StatusBadge {...(VERDICT[s.verdict] ?? VERDICT.UNKNOWN)} /></td>
                  <td>{s.action === "block" ? <StatusBadge status="critical" label="Bloqueado" /> : <StatusBadge status="good" label="Entregado" />}</td>
                  <td className="muted">{s.signature ?? s.reasons.slice(0, 2).join("; ")}</td>
                </tr>
              ))}
              {!scans.length && <tr><td colSpan={8} className="unavailable">Sin análisis todavía</td></tr>}
            </tbody>
          </table>
        </div>
        <p className="muted" style={{ fontSize: 12 }}>Se analizan las descargas que atraviesan el proxy (HTTP, o HTTPS con inspección activa) y los archivos en claro entre equipos por SMB/HTTP. Lo cifrado extremo a extremo (WhatsApp, HTTPS sin inspección) es NO INSPECCIONABLE.</p>
      </section>
    </>
  );
}

export default function Page() {
  return <Shell><Antivirus /></Shell>;
}
