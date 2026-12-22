"use client";

import { useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import { StatusBadge } from "@/components/charts";
import { Shell } from "@/components/Shell";
import { api, ApiError, ENROLL_FLAG, getToken, setToken } from "@/lib/api";

type MfaStatus = { enabled: boolean; required: boolean; recovery_codes_left: number };
type Setup = { secret: string; uri: string; qr_svg: string };

function errText(e: unknown): string {
  if (e instanceof ApiError) return typeof e.detail === "string" ? e.detail : JSON.stringify(e.detail);
  return String(e);
}

function RecoveryCodes({ codes }: { codes: string[] }) {
  return (
    <div className="panel" style={{ borderColor: "var(--warning)" }}>
      <h2>Códigos de recuperación</h2>
      <p className="muted" style={{ marginTop: 0 }}>
        Guárdalos fuera de este equipo (gestor de contraseñas o papel). Cada uno sirve una sola vez si pierdes el teléfono.
        No se volverán a mostrar.
      </p>
      <div className="tabular" style={{ display: "grid", gridTemplateColumns: "repeat(2, max-content)", gap: "6px 32px", fontSize: 16 }}>
        {codes.map((c) => <span key={c}>{c}</span>)}
      </div>
      <button className="btn" style={{ marginTop: 12 }} onClick={() => navigator.clipboard?.writeText(codes.join("\n"))}>Copiar</button>
    </div>
  );
}

function PasswordForm({ onDone }: { onDone: (msg: string) => void }) {
  const empty = { current: "", next: "", repeat: "" };
  const [f, setF] = useState(empty);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (f.next.length < 12) { setError("La contraseña nueva debe tener al menos 12 caracteres."); return; }
    if (f.next !== f.repeat) { setError("Las dos contraseñas nuevas no coinciden."); return; }
    setBusy(true);
    setError(null);
    try {
      const r = await api<{ access_token: string }>("/api/auth/password", { method: "POST", json: { current_password: f.current, new_password: f.next } });
      setToken(r.access_token);  // the change ends every other session
      setF(empty);
      onDone("Contraseña cambiada. Las demás sesiones se han cerrado.");
    } catch (x) {
      const status = x instanceof ApiError ? x.status : 0;
      setError(status === 401 ? "La contraseña actual no es correcta."
        : status === 409 ? "La contraseña nueva debe ser distinta de la actual."
        : status === 423 ? "Demasiados intentos fallidos: espera unos minutos." : errText(x));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="panel" onSubmit={submit}>
      <h2>Cambiar contraseña</h2>
      <div className="grid cols-3">
        <label className="field">Contraseña actual<input type="password" autoComplete="current-password" value={f.current} onChange={(e) => setF({ ...f, current: e.target.value })} required /></label>
        <label className="field">Contraseña nueva (mínimo 12 caracteres)<input type="password" autoComplete="new-password" value={f.next} onChange={(e) => setF({ ...f, next: e.target.value })} required /></label>
        <label className="field">Repetir contraseña nueva<input type="password" autoComplete="new-password" value={f.repeat} onChange={(e) => setF({ ...f, repeat: e.target.value })} required /></label>
      </div>
      {error && <p className="error" role="alert">{error}</p>}
      <button className="btn primary" disabled={busy}>{busy ? "Cambiando…" : "Cambiar contraseña"}</button>
    </form>
  );
}

function Account({ enrolling }: { enrolling: boolean }) {
  const router = useRouter();
  const [st, setSt] = useState<MfaStatus | null>(null);
  const [setup, setSetup] = useState<Setup | null>(null);
  const [code, setCode] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null);
  const [disable, setDisable] = useState({ password: "", code: "" });
  const [msg, setMsg] = useState<string | null>(null);

  const load = useCallback(() => {
    api<MfaStatus>("/api/auth/mfa").then(setSt).catch((e) => {
      if (e instanceof ApiError && e.status === 401) { setToken(null); router.replace("/login/"); }
      else setMsg(errText(e));
    });
  }, [router]);
  useEffect(load, [load]);

  const start = async () => {
    try { setSetup(await api<Setup>("/api/auth/mfa/setup", { method: "POST" })); setMsg(null); } catch (e) { setMsg(errText(e)); }
  };

  const enable = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const r = await api<{ recovery_codes: string[]; session: { access_token: string } }>("/api/auth/mfa/enable", { method: "POST", json: { code } });
      setToken(r.session.access_token);  // enabling MFA ends every other session, this one included
      try { sessionStorage.removeItem(ENROLL_FLAG); } catch { /* storage unavailable */ }
      setCodes(r.recovery_codes);
      setSetup(null);
      setCode("");
      setMsg("Verificación en dos pasos activada. Las demás sesiones se han cerrado.");
      load();
    } catch (x) {
      setMsg(errText(x));
    }
  };

  const off = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api("/api/auth/mfa/disable", { method: "POST", json: disable });
      setToken(null);
      router.replace("/login/");
    } catch (x) {
      setMsg(errText(x));
    }
  };

  const regenerate = async () => {
    const c = window.prompt("Código actual de la aplicación de autenticación:");
    if (!c) return;
    try { setCodes((await api<{ recovery_codes: string[] }>("/api/auth/mfa/recovery-codes", { method: "POST", json: { code: c } })).recovery_codes); load(); }
    catch (x) { setMsg(errText(x)); }
  };

  const logoutAll = async () => {
    await api("/api/auth/logout-all", { method: "POST" }).catch(() => undefined);
    setToken(null);
    router.replace("/login/");
  };

  return (
    <>
      {msg && <div className="pending" role="status"><span>{msg}</span><button className="btn" onClick={() => setMsg(null)}>Cerrar</button></div>}
      {enrolling && !codes && (
        <div className="pending" role="alert"><span>La política de seguridad exige verificación en dos pasos para tu rol. Actívala para continuar.</span></div>
      )}
      {codes && <RecoveryCodes codes={codes} />}
      {codes && enrolling && <button className="btn primary" onClick={() => router.replace("/")}>Ir al dashboard</button>}
      {!enrolling && <PasswordForm onDone={setMsg} />}
      <section className="grid cols-2-1">
        <div className="panel">
          <h2>Verificación en dos pasos (MFA)
            {st && (st.enabled ? <StatusBadge status="good" label="Activada" /> : <StatusBadge status={st.required ? "critical" : "warning"} label={st.required ? "Obligatoria" : "Desactivada"} />)}
          </h2>
          {st && !st.enabled && !setup && (
            <>
              <p className="muted">Protege la cuenta con un código temporal (TOTP) de una aplicación de autenticación: Google o Microsoft
                Authenticator, Aegis, FreeOTP…</p>
              <button className="btn primary" onClick={start}>Configurar</button>
            </>
          )}
          {setup && (
            <form onSubmit={enable} style={{ display: "grid", gridTemplateColumns: "auto 1fr", gap: 16, alignItems: "start" }}>
              <div style={{ background: "#fff", padding: 6, borderRadius: 8, lineHeight: 0 }} aria-label="Código QR"
                dangerouslySetInnerHTML={{ __html: setup.qr_svg }} />
              <div>
                <p style={{ marginTop: 0 }}>1. Escanea el código QR con la aplicación.</p>
                <p className="muted">¿Sin cámara? Introduce esta clave manualmente: <span className="tabular primary" style={{ wordBreak: "break-all" }}>{setup.secret}</span></p>
                <p>2. Escribe el código de 6 dígitos que muestra:</p>
                <div className="row">
                  <input autoFocus inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)}
                    style={{ letterSpacing: 4, width: 140 }} required minLength={6} maxLength={6} aria-label="Código" />
                  <button className="btn primary">Activar</button>
                </div>
              </div>
            </form>
          )}
          {st?.enabled && (
            <>
              <p className="muted">Códigos de recuperación sin usar: <b className="tabular">{st.recovery_codes_left}</b> de 10.</p>
              <div className="row">
                <button className="btn" onClick={regenerate}>Generar códigos nuevos</button>
              </div>
              {!st.required && (
                <form onSubmit={off} className="row" style={{ marginTop: 16 }}>
                  <input type="password" placeholder="contraseña" autoComplete="current-password" value={disable.password}
                    onChange={(e) => setDisable({ ...disable, password: e.target.value })} required aria-label="Contraseña" />
                  <input inputMode="numeric" placeholder="código" value={disable.code} onChange={(e) => setDisable({ ...disable, code: e.target.value })}
                    required minLength={6} aria-label="Código" style={{ width: 120 }} />
                  <button className="btn danger">Desactivar MFA</button>
                </form>
              )}
            </>
          )}
        </div>
        {!enrolling && (
          <div className="panel">
            <h2>Sesiones</h2>
            <p className="muted">Cierra la sesión en todos los navegadores y dispositivos (por ejemplo, si perdiste un portátil).</p>
            <button className="btn danger" onClick={logoutAll}>Cerrar todas las sesiones</button>
          </div>
        )}
      </section>
    </>
  );
}

export default function Page() {
  const [enrolling, setEnrolling] = useState<boolean | null>(null);
  useEffect(() => {
    let flag = false;
    try { flag = sessionStorage.getItem(ENROLL_FLAG) === "1"; } catch { /* storage unavailable */ }
    if (!getToken()) window.location.replace("/login/");
    setEnrolling(flag);
  }, []);
  if (enrolling === null) return null;
  // An enrollment session cannot use the rest of the API: render without the dashboard shell.
  return enrolling ? <div className="content" style={{ maxWidth: 980, margin: "40px auto" }}><Account enrolling /></div>
    : <Shell><Account enrolling={false} /></Shell>;
}
