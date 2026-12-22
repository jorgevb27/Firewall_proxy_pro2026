"use client";

import { useState } from "react";
import { configChanged } from "@/components/PendingBar";
import { errText } from "./forms";

/** Save/delete helper of the configuration screens: busy flag, result message and pending-changes refresh. */
export function useRun(reload: () => void) {
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const run = async (done: string, fn: () => Promise<unknown>): Promise<boolean> => {
    setBusy(true);
    setMsg(null);
    try {
      const text = await fn();
      setMsg(`${typeof text === "string" ? text : done} Pulsa «Aplicar cambios» para que entre en funcionamiento.`);
      return true;
    } catch (e) {
      const used = / is in use: (.*)$/.exec(errText(e))?.[1];
      setMsg(used === undefined ? errText(e) : `No se puede: todavía se usa en ${used.replace(/firewall rule/g, "la regla del firewall")
        .replace(/proxy rule/g, "la regla de navegación").replace("DNS settings", "el bloqueo por DNS")}. Quítalo de ahí primero.`);
      return false;
    } finally {
      setBusy(false);
      configChanged();
      reload();
    }
  };
  const banner = msg && (
    <div className="pending" role="status"><span>{msg}</span><button type="button" className="btn" onClick={() => setMsg(null)}>Cerrar</button></div>
  );
  return { run, busy, setMsg, banner };
}

export const area = { background: "var(--panel-2)", color: "var(--text-primary)", border: "1px solid var(--border)", borderRadius: 8, padding: 8 };
export const NAME = { pattern: "[A-Za-z0-9][A-Za-z0-9_\\-]{0,31}", title: "Letras sin acento, números, - y _ (sin espacios)", required: true };

export function without<T extends { id: number }>(row: T): Omit<T, "id"> {
  const { id: _id, ...rest } = row;
  return rest;
}
