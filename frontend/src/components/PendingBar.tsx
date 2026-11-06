"use client";

// Changes made in the dashboard edit the candidate configuration; this bar shows when it differs
// from what the gateway runs and drives the safe apply flow: apply with auto-revert, then confirm.

import { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "@/lib/api";

type Status = { pending: boolean; applied_version: number | null; error: string | null };

export const configChanged = () => window.dispatchEvent(new Event("fwpro:config-changed"));

export function PendingBar() {
  const [status, setStatus] = useState<Status | null>(null);
  const [awaiting, setAwaiting] = useState<{ version: number; deadline: number } | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [now, setNow] = useState(Date.now());

  const load = useCallback(() => {
    api<Status>("/api/config/status").then(setStatus).catch(() => setStatus(null));
  }, []);

  useEffect(() => {
    load();
    window.addEventListener("fwpro:config-changed", load);
    return () => window.removeEventListener("fwpro:config-changed", load);
  }, [load]);

  useEffect(() => {
    if (!awaiting) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [awaiting]);

  const apply = async () => {
    setBusy(true);
    setMessage(null);
    try {
      const v = await api<{ version: number; status: string; result: { error?: string } | null }>("/api/config/apply", {
        method: "POST", json: { comment: "dashboard", confirm_timeout_s: 120 },
      });
      if (v.status === "applied") setAwaiting({ version: v.version, deadline: Date.now() + 120000 });
      else setMessage(`La versión ${v.version} no se aplicó: ${v.result?.error ?? v.status}`);
    } catch (e) {
      const detail = e instanceof ApiError ? (e.detail as { errors?: string[] })?.errors?.join("; ") ?? e.message : String(e);
      setMessage(`No se pudo aplicar: ${detail}`);
    } finally {
      setBusy(false);
      load();
    }
  };

  const confirm = async () => {
    setBusy(true);
    try {
      await api("/api/config/confirm", { method: "POST" });
      setAwaiting(null);
      setMessage("Configuración confirmada.");
    } catch (e) {
      setMessage(`No se pudo confirmar: ${e instanceof Error ? e.message : e}`);
    } finally {
      setBusy(false);
      load();
    }
  };

  if (awaiting) {
    const left = Math.max(0, Math.round((awaiting.deadline - now) / 1000));
    return (
      <div className="pending" role="status">
        <span>Versión {awaiting.version} aplicada. Si sigues teniendo acceso, confírmala. Se revertirá sola en <b className="tabular">{left}s</b>.</span>
        <button className="btn primary" disabled={busy || left === 0} onClick={confirm}>Confirmar</button>
      </div>
    );
  }
  if (message) {
    return (
      <div className="pending" role="status">
        <span>{message}</span>
        <button className="btn" onClick={() => setMessage(null)}>Cerrar</button>
      </div>
    );
  }
  if (!status?.pending) return null;
  return (
    <div className="pending" role="status">
      <span>Hay cambios sin aplicar en la configuración{status.applied_version ? ` (en ejecución: v${status.applied_version})` : ""}.</span>
      <button className="btn primary" disabled={busy} onClick={apply}>{busy ? "Aplicando…" : "Aplicar cambios"}</button>
    </div>
  );
}
