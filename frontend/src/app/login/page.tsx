"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { api, ApiError, ENROLL_FLAG, setToken } from "@/lib/api";

type LoginResponse = { access_token?: string; mfa_required?: boolean; mfa_token?: string; enroll_required?: boolean; enroll_token?: string };

export default function LoginPage() {
  const router = useRouter();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const done = (r: LoginResponse) => {
    if (r.access_token) {
      setToken(r.access_token);
      try { sessionStorage.removeItem(ENROLL_FLAG); } catch { /* storage unavailable */ }
      router.replace("/");
    } else if (r.mfa_required && r.mfa_token) {
      setMfaToken(r.mfa_token);
    } else if (r.enroll_required && r.enroll_token) {
      // The security policy requires MFA for this role: a session limited to enrolling it.
      setToken(r.enroll_token);
      try { sessionStorage.setItem(ENROLL_FLAG, "1"); } catch { /* storage unavailable */ }
      router.replace("/account/");
    }
  };

  const fail = (err: unknown, mfa: boolean) => {
    if (err instanceof ApiError && err.status === 423) setError("Cuenta bloqueada temporalmente por intentos fallidos.");
    else if (err instanceof ApiError && err.status === 429) setError("Demasiados intentos desde esta dirección: espera un minuto.");
    else setError(mfa ? "Código incorrecto o caducado." : "Usuario o contraseña incorrectos.");
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (mfaToken) done(await api<LoginResponse>("/api/auth/mfa/verify", { method: "POST", json: { mfa_token: mfaToken, code } }));
      else done(await api<LoginResponse>("/api/auth/login", { method: "POST", json: { username, password } }));
    } catch (err) {
      fail(err, mfaToken !== null);
      if (err instanceof ApiError && err.status === 401 && mfaToken && String(err.detail).includes("expired")) setMfaToken(null);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="login">
      <form className="panel" onSubmit={submit}>
        <div className="brand"><div className="brand-mark">⛨</div><div><div className="brand-name">Sistema <span>PRO</span></div><div className="brand-sub">Network Security &amp; Management</div></div></div>
        {mfaToken === null ? <>
          <label className="muted">Usuario<input autoFocus autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} style={{ width: "100%", marginTop: 4 }} required /></label>
          <label className="muted">Contraseña<input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} style={{ width: "100%", marginTop: 4 }} required /></label>
        </> : <>
          <p className="muted" style={{ margin: 0 }}>Verificación en dos pasos: introduce el código de 6 dígitos de tu aplicación de autenticación, o un código de recuperación.</p>
          <label className="muted">Código<input autoFocus inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)}
            style={{ width: "100%", marginTop: 4, letterSpacing: 4 }} required minLength={6} maxLength={16} /></label>
        </>}
        {error && <div className="error" role="alert">{error}</div>}
        <button className="btn primary" disabled={busy}>{busy ? "Verificando…" : mfaToken ? "Verificar" : "Entrar"}</button>
        {mfaToken && <button type="button" className="btn" onClick={() => { setMfaToken(null); setCode(""); setError(null); }}>Volver</button>}
      </form>
    </div>
  );
}
