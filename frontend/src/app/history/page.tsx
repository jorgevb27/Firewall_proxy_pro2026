"use client";

import { useCallback, useEffect, useState } from "react";
import { type Status, StatusBadge } from "@/components/charts";
import { awaitingConfirmation, configChanged, trackApply } from "@/components/PendingBar";
import { Shell } from "@/components/Shell";
import { api } from "@/lib/api";
import { errText } from "@/lib/forms";

type Version = { version: number; author: string; comment: string; status: string; created_at: string; result?: { error?: string | null; unchanged?: boolean } | null };

const STATUS: Record<string, { label: string; status: Status }> = {
  applied: { label: "Aplicada", status: "neutral" }, pending: { label: "Aplicándose", status: "warning" },
  failed: { label: "Falló", status: "critical" }, rolled_back: { label: "Revertida", status: "warning" },
};
const comment = (v: Version) => (v.comment === "dashboard" ? "Desde el panel" : v.comment.replace(/^rollback to v/, "Se volvió a la versión "));

function History() {
  const [versions, setVersions] = useState<Version[] | null>(null);
  const [running, setRunning] = useState<number | null>(null);
  const [diff, setDiff] = useState<{ title: string; text: string } | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    api<Version[]>("/api/config/versions?limit=100").then(setVersions).catch((e) => setMsg(errText(e)));
    api<{ applied_version: number | null }>("/api/config/status").then((s) => setRunning(s.applied_version)).catch(() => {});
  }, []);
  useEffect(() => {
    load();
    window.addEventListener("fwpro:config-changed", load);
    const t = setInterval(load, 15000); // an unconfirmed version reverts on its own
    return () => { window.removeEventListener("fwpro:config-changed", load); clearInterval(t); };
  }, [load]);

  const compare = async (from: number, to: number) => {
    setBusy(true);
    try {
      const text = await api<string | null>(`/api/config/versions/${from}/diff/${to}`);
      setDiff({ title: `Cambios de la versión ${from} a la ${to}`, text: text || "No hay diferencias." });
    } catch (e) {
      setMsg(errText(e));
    } finally {
      setBusy(false);
    }
  };
  const restore = async (v: number) => {
    if (awaitingConfirmation()) { setMsg("Hay una versión esperando confirmación: confírmala o espera a que se revierta."); return; }
    if (!window.confirm(`¿Volver a la versión ${v}? Se aplicará ahora mismo y se perderán los cambios que no hayas aplicado. Tendrás 120 segundos para confirmar.`)) return;
    setBusy(true);
    setMsg(null);
    try {
      const r = await api<Version>(`/api/config/versions/${v}/rollback`, { method: "POST", json: { confirm_timeout_s: 120 } });
      if (r.status !== "applied") setMsg(`No se pudo volver a la versión ${v}: ${r.result?.error ?? r.status}`);
      else if (r.result?.unchanged) setMsg(`La versión ${v} es igual a la que está en uso: no hacía falta cambiar nada.`);
      else trackApply(r.version);
    } catch (e) {
      setMsg(`No se pudo volver a la versión ${v}: ${errText(e)}`);
    } finally {
      setBusy(false);
      configChanged();
    }
  };

  return (
    <>
      {msg && <div className="pending" role="status"><span>{msg}</span><button className="btn" onClick={() => setMsg(null)}>Cerrar</button></div>}
      <section className="panel">
        <h2>Historial de configuraciones</h2>
        <p className="muted">Cada vez que aplicas cambios se guarda una versión. Si algo deja de funcionar, vuelve a una anterior. Los equipos y sus permisos no cambian al volver atrás.</p>
        <div className="table-wrap"><table>
          <thead><tr><th>Versión</th><th>Fecha</th><th>Usuario</th><th>Origen</th><th>Estado</th><th /></tr></thead>
          <tbody>
            {versions?.map((v, i) => {
              const s: { label: string; status: Status } = v.version === running ? { label: "En uso", status: "good" } : STATUS[v.status] ?? { label: v.status, status: "neutral" };
              const previous = versions[i + 1]?.version;
              return <tr key={v.version}><td className="primary tabular">{v.version}</td><td>{new Date(v.created_at).toLocaleString("es")}</td><td>{v.author}</td><td className="muted">{comment(v)}</td><td><StatusBadge status={s.status} label={s.label} /></td>
                <td className="row">{previous !== undefined && <button className="btn" disabled={busy} onClick={() => compare(previous, v.version)}>Ver cambios</button>}
                  {v.version !== running && <button className="btn" disabled={busy || v.status === "pending"} onClick={() => restore(v.version)}>Volver a esta</button>}</td></tr>;
            })}
            {versions && !versions.length && <tr><td colSpan={6} className="unavailable">Todavía no se ha aplicado ninguna configuración</td></tr>}
          </tbody>
        </table></div>
      </section>
      {diff && <section className="panel">
        <h2>{diff.title} <button className="btn" onClick={() => setDiff(null)}>Cerrar</button></h2>
        <pre style={{ overflow: "auto", maxHeight: 480, fontSize: 12 }}>{diff.text.split("\n").map((l, i) =>
          <div key={i} style={{ color: l.startsWith("+") ? "var(--good)" : l.startsWith("-") ? "#f07070" : undefined }}>{l || " "}</div>)}</pre>
        <p className="muted">En verde lo añadido, en rojo lo quitado.</p>
      </section>}
    </>
  );
}

export default function Page() {
  return <Shell><History /></Shell>;
}
