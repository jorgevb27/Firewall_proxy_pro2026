"use client";

// Changes made in the dashboard edit the candidate configuration; this bar shows when it differs
// from what the gateway runs and drives the safe apply flow: apply with auto-revert, then confirm.

import { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "@/lib/api";

type Status = { pending: boolean; applied_version: number | null; error: string | null };

export const configChanged = () => window.dispatchEvent(new Event("fwpro:config-changed"));

// Every page mounts its own bar: the unconfirmed apply is kept here so that changing page does not
// lose the "Confirmar" button (the gateway would then revert on its own).
type Awaiting = { version: number; deadline: number };
const AWAIT_KEY = "fwpro.awaiting";
function readAwaiting(): Awaiting | null {
  try {
    const a = JSON.parse(sessionStorage.getItem(AWAIT_KEY) ?? "null") as Awaiting | null;
    return a && a.deadline > Date.now() ? a : null;
  } catch {
    return null;
  }
}
function storeAwaiting(a: Awaiting | null): void {
  try {
    if (a) sessionStorage.setItem(AWAIT_KEY, JSON.stringify(a));
    else sessionStorage.removeItem(AWAIT_KEY);
  } catch {
    /* storage unavailable */
  }
}

export const awaitingConfirmation = () => readAwaiting() !== null;
/** Another screen applied a version (e.g. a rollback): show the "Confirmar" countdown for it. */
export function trackApply(version: number): void {
  storeAwaiting({ version, deadline: Date.now() + 120000 });
  window.dispatchEvent(new Event("fwpro:awaiting"));
}

/** The most common first-time error, said as the step that is missing. */
const explain = (error: string) => error.replace(
  "no LAN/MGMT/DMZ interface defined: management access would be impossible",
  "falta la red interna (LAN). Añádela en Configurar red, apartado 2, aunque su tarjeta todavía no tenga cable, y vuelve a aplicar",
);

export function PendingBar() {
  const [status, setStatus] = useState<Status | null>(null);
  const [awaiting, setAwaiting] = useState<Awaiting | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [now, setNow] = useState(Date.now());

  const load = useCallback(() => {
    api<Status>("/api/config/status").then(setStatus).catch(() => setStatus(null));
  }, []);

  const track = (a: Awaiting | null) => { storeAwaiting(a); setNow(Date.now()); setAwaiting(a); };

  useEffect(() => {
    setAwaiting(readAwaiting());
    load();
    const sync = () => { setMessage(null); setNow(Date.now()); setAwaiting(readAwaiting()); load(); };
    window.addEventListener("fwpro:config-changed", load);
    window.addEventListener("fwpro:awaiting", sync);
    return () => {
      window.removeEventListener("fwpro:config-changed", load);
      window.removeEventListener("fwpro:awaiting", sync);
    };
  }, [load]);

  useEffect(() => {
    if (!awaiting) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [awaiting]);

  useEffect(() => {
    if (!awaiting || busy || now < awaiting.deadline) return;
    storeAwaiting(null);
    setAwaiting(null);
    setMessage(`La versión ${awaiting.version} no se confirmó a tiempo: el gateway ha vuelto a la configuración anterior.`);
    configChanged();
  }, [awaiting, busy, now]);

  const apply = async () => {
    setBusy(true);
    setMessage(null);
    try {
      const v = await api<{ version: number; status: string; result: { error?: string } | null }>("/api/config/apply", {
        method: "POST", json: { comment: "dashboard", confirm_timeout_s: 120 },
      });
      if (v.status === "applied") track({ version: v.version, deadline: Date.now() + 120000 });
      else setMessage(`La versión ${v.version} no se aplicó: ${v.result?.error ?? v.status}`);
    } catch (e) {
      const detail = e instanceof ApiError ? (e.detail as { errors?: string[] })?.errors?.join("; ") ?? e.message : String(e);
      setMessage(`No se pudo aplicar: ${explain(detail)}`);
    } finally {
      setBusy(false);
      configChanged();  // refreshes this bar and any screen that shows what is running
    }
  };

  const confirm = async () => {
    setBusy(true);
    try {
      await api("/api/config/confirm", { method: "POST" });
      track(null);
      setMessage("Configuración confirmada.");
    } catch (e) {
      setMessage(`No se pudo confirmar: ${e instanceof Error ? e.message : e}`);
    } finally {
      setBusy(false);
      configChanged();  // refreshes this bar and any screen that shows what is running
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
        <button className="btn" onClick={() => { setMessage(null); load(); }}>Cerrar</button>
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
