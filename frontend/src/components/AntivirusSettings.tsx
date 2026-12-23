"use client";

import { useEffect, useState } from "react";
import { configChanged } from "@/components/PendingBar";
import { api } from "@/lib/api";
import { errText } from "@/lib/forms";

type Settings = {
  enabled: boolean; scan_web_downloads: boolean; scan_lan_files: boolean; fail_open: boolean; max_scan_mb: number;
  block_macros: boolean; block_double_extension: boolean; block_executables: boolean; block_encrypted_archives: boolean;
} & Record<string, unknown>;
type Option = "scan_web_downloads" | "scan_lan_files" | "block_macros" | "block_double_extension" | "block_executables" | "block_encrypted_archives";

const OPTIONS: [Option, string][] = [
  ["scan_web_downloads", "Analizar descargas web sin cifrar (necesita el proxy)"],
  ["scan_lan_files", "Analizar archivos sin cifrar que pasan por el firewall (necesita el IDS)"],
  ["block_macros", "Bloquear documentos de Office con macros"],
  ["block_double_extension", "Bloquear doble extensión, como factura.pdf.exe"],
  ["block_executables", "Bloquear todos los programas (.exe, .msi…)"],
  ["block_encrypted_archives", "Bloquear comprimidos con contraseña"],
];
const CLAMD_LIMIT_MB = 25; // StreamMaxLength of the packaged clamd: larger files would fail to scan

/** Switch and main options of the antivirus. Like every setting, they take effect with «Aplicar cambios». */
export function AntivirusSettings() {
  const [saved, setSaved] = useState<Settings | null>(null);
  const [form, setForm] = useState<Settings | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api<Settings>("/api/antivirus/settings").then((s) => { setSaved(s); setForm(s); }).catch((e) => setMsg(errText(e)));
  }, []);

  const save = async (enabled: boolean) => {
    if (!form) return;
    setBusy(true);
    setMsg(null);
    try {
      const next = await api<Settings>("/api/antivirus/settings", { method: "PUT", json: { ...form, enabled, max_scan_mb: Math.min(form.max_scan_mb, CLAMD_LIMIT_MB) } });
      setMsg(`${enabled === saved?.enabled ? "Opciones guardadas." : enabled ? "Antivirus preparado para activarse." : "Antivirus preparado para desactivarse."} Pulsa «Aplicar cambios» para que tenga efecto.`);
      setSaved(next);
      setForm(next);
      configChanged();
    } catch (e) {
      setMsg(errText(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="panel">
      <h2>Activar y configurar</h2>
      {msg && <p role="status">{msg}</p>}
      {form && saved && <>
        <div className="grid cols-3">
          {OPTIONS.map(([key, label]) => (
            <label className="check" key={key}><input type="checkbox" checked={form[key]} onChange={(e) => setForm({ ...form, [key]: e.target.checked })} />{label}</label>
          ))}
        </div>
        <label className="field" style={{ maxWidth: 420, marginTop: 12 }}>Si el antivirus falla
          <select value={form.fail_open ? "open" : "closed"} onChange={(e) => setForm({ ...form, fail_open: e.target.value === "open" })}>
            <option value="open">Entregar el archivo sin analizar (no corta la navegación)</option>
            <option value="closed">Bloquear las descargas hasta que vuelva</option>
          </select></label>
        <div className="row">
          {saved.enabled ? <>
            <button className="btn primary" disabled={busy} onClick={() => save(true)}>Guardar opciones</button>
            <button className="btn danger" disabled={busy} onClick={() => save(false)}>Desactivar antivirus</button>
          </> : <button className="btn primary" disabled={busy} onClick={() => save(true)}>Activar antivirus</button>}
        </div>
        <p className="muted">Analiza archivos de hasta {CLAMD_LIMIT_MB} MB. Las descargas por HTTPS, que son la mayoría, no se pueden revisar aquí: mantén también el antivirus de cada equipo.</p>
      </>}
    </section>
  );
}
