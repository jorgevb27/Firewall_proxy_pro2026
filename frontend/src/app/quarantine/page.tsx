"use client";

import Link from "next/link";
import { Fragment, useCallback, useEffect, useState } from "react";
import { Status, StatusBadge } from "@/components/charts";
import { Shell } from "@/components/Shell";
import { api, ApiError } from "@/lib/api";
import { bytes, dateTime } from "@/lib/format";
import { useLive } from "@/lib/live";

type QFile = {
  sha256: string; sha1?: string; md5?: string; filename: string | null; true_type: string; size: number; verdict: string;
  signature: string | null; reasons: string[]; source: string; client_ip: string | null; url: string | null;
  quarantined_at: number; first_quarantined_at?: number; occurrences: number; status: string; engines?: { engine: string; verdict: string; signature: string | null }[];
};

const VERDICT: Record<string, { status: Status; label: string }> = {
  MALICIOUS: { status: "critical", label: "Malicioso" },
  SUSPICIOUS: { status: "serious", label: "Sospechoso" },
  NOT_INSPECTABLE: { status: "neutral", label: "No inspeccionable" },
  CLEAN: { status: "good", label: "Limpio" },
};

function Quarantine() {
  const { events } = useLive();
  const [files, setFiles] = useState<QFile[]>([]);
  const [open, setOpen] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const load = useCallback(() => {
    api<QFile[]>("/api/quarantine").then(setFiles).catch((e) => setMsg(e instanceof ApiError ? String(e.detail) : String(e)));
  }, []);
  useEffect(load, [load, events.length]);

  const act = async (sha: string, kind: "release" | "delete") => {
    const question = kind === "release"
      ? "Liberar permite que este archivo (mismo SHA-256) vuelva a descargarse sin bloqueo. ¿Continuar?"
      : "Eliminar borra la copia en cuarentena de forma definitiva. ¿Continuar?";
    if (!window.confirm(question)) return;
    try {
      await api(kind === "release" ? `/api/quarantine/${sha}/release` : `/api/quarantine/${sha}`, { method: kind === "release" ? "POST" : "DELETE" });
      setMsg(kind === "release" ? "Archivo liberado (hash permitido)." : "Archivo eliminado de la cuarentena.");
      load();
    } catch (e) {
      setMsg(e instanceof ApiError ? (e.status === 403 ? "No tienes permisos para esta acción." : String(e.detail)) : String(e));
    }
  };

  return (
    <div className="panel">
      <h2>Centro de cuarentena <Link href="/security/">Equipos aislados</Link></h2>
      {msg && <div className="pending" role="status" style={{ marginBottom: 12 }}><span>{msg}</span><button className="btn" onClick={() => setMsg(null)}>Cerrar</button></div>}
      <div className="table-wrap">
        <table>
          <thead><tr><th>Fecha</th><th>Archivo</th><th>Equipo</th><th>Amenaza</th><th>Resultado</th><th>Estado</th><th /></tr></thead>
          <tbody>
            {files.map((f) => (
              <Fragment key={f.sha256}>
                <tr>
                  <td className="tabular">{dateTime(new Date(f.quarantined_at * 1000).toISOString())}</td>
                  <td className="primary"><button className="link" style={{ background: "none", border: 0, padding: 0 }} onClick={() => setOpen(open === f.sha256 ? null : f.sha256)}>{f.filename ?? "(sin nombre)"}</button>
                    <br /><span className="muted" style={{ fontSize: 11 }}>{f.true_type} · {bytes(f.size)}{f.occurrences > 1 ? ` · visto ${f.occurrences} veces` : ""}</span></td>
                  <td className="tabular">{f.client_ip ?? "—"}</td>
                  <td>{f.signature ?? f.reasons?.[0] ?? "—"}</td>
                  <td><StatusBadge {...(VERDICT[f.verdict] ?? { status: "neutral", label: f.verdict })} /></td>
                  <td>{f.status === "released" ? <StatusBadge status="warning" label="Liberado" /> : <StatusBadge status="critical" label="En cuarentena" />}</td>
                  <td className="row">
                    {f.status !== "released" && <button className="btn" onClick={() => act(f.sha256, "release")}>Liberar</button>}
                    <button className="btn" onClick={() => api(`/api/quarantine/${f.sha256}/sandbox`, { method: "POST" })
                      .then(() => setMsg("Enviado al sandbox. El resultado aparecerá en Antivirus › Sandbox."))
                      .catch((e) => setMsg(e instanceof ApiError ? String(e.detail) : String(e)))}>Sandbox</button>
                    <button className="btn danger" onClick={() => act(f.sha256, "delete")}>Eliminar</button>
                  </td>
                </tr>
                {open === f.sha256 && (
                  <tr>
                    <td colSpan={7}>
                      <div className="grid cols-2-1">
                        <div className="tabular" style={{ fontSize: 12 }}>
                          <div>SHA-256: {f.sha256}</div>{f.sha1 && <div className="muted">SHA-1: {f.sha1}</div>}{f.md5 && <div className="muted">MD5 (auxiliar): {f.md5}</div>}
                          <div>Origen: {f.source}{f.url ? ` · ${f.url}` : ""}</div>
                          <ul>{(f.reasons ?? []).map((r, i) => <li key={i}>{r}</li>)}</ul>
                        </div>
                        <div style={{ fontSize: 12 }}>
                          <b>Motores</b>
                          <ul>{(f.engines ?? []).map((e, i) => <li key={i}>{e.engine}: {e.verdict}{e.signature ? ` (${e.signature})` : ""}</li>)}</ul>
                        </div>
                      </div>
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
            {!files.length && <tr><td colSpan={7} className="unavailable">Sin archivos en cuarentena</td></tr>}
          </tbody>
        </table>
      </div>
      <p className="muted" style={{ fontSize: 12 }}>Los archivos se guardan comprimidos en el gateway, sin su nombre ni extensión y con acceso solo de root: no pueden ejecutarse por accidente. Liberar y eliminar requieren el permiso de respuesta de seguridad y quedan auditados.</p>
    </div>
  );
}

export default function Page() {
  return <Shell><Quarantine /></Shell>;
}
