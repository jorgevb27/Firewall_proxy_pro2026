"use client";

import { useCallback, useEffect, useState } from "react";
import { Status, StatusBadge } from "@/components/charts";
import { Shell } from "@/components/Shell";
import { api, ApiError } from "@/lib/api";
import { dateTime } from "@/lib/format";

type Policy = {
  mfa_required_roles: string[]; event_retention_days: number; notification_retention_days: number;
  report_retention_days: number; audit_retention_days: number; users_without_mfa: string[];
};
type UserRow = { id: number; username: string; full_name: string; role: string; is_active: boolean; mfa_enabled: boolean };
type Vip = { interface: string; address: string; present: boolean };
type NodeStatus = {
  enabled?: boolean; node?: string; role?: "master" | "backup" | "split"; keepalived_state?: string; keepalived?: boolean;
  vips?: Vip[]; conntrackd?: { ok: boolean; stats: string } | null; version?: number; error?: string;
};
type Ha = { local: NodeStatus; peer: NodeStatus | null; sync: { state: string; local_version?: number; peer_version?: number; error?: string | null; checked_at?: number } };

const ROLES: [string, string][] = [
  ["superadmin", "Superadmin"], ["admin", "Admin"], ["network_admin", "Admin de red"], ["security_admin", "Admin de seguridad"],
  ["auditor", "Auditor"], ["monitor", "Monitor"], ["read_only", "Solo lectura"],
];
const ROLE = Object.fromEntries(ROLES);
const HA_ROLE: Record<string, { status: Status; label: string }> = {
  master: { status: "good", label: "Activo" }, backup: { status: "neutral", label: "Pasivo" }, split: { status: "critical", label: "Inconsistente" },
};
const SYNC: Record<string, { status: Status; label: string }> = {
  in_sync: { status: "good", label: "Sincronizada" }, disabled: { status: "neutral", label: "Sin nodo secundario" },
  pending: { status: "neutral", label: "Pendiente" }, waiting_confirmation: { status: "warning", label: "Esperando confirmación" },
  peer_unavailable: { status: "critical", label: "Secundario inaccesible" }, peer_rejected: { status: "critical", label: "Rechazada por el secundario" },
  local_unavailable: { status: "critical", label: "Agente local inaccesible" }, nothing_applied: { status: "neutral", label: "Nada aplicado" },
  error: { status: "critical", label: "Error" },
};

function errText(e: unknown): string {
  if (e instanceof ApiError) return typeof e.detail === "string" ? e.detail : JSON.stringify(e.detail);
  return String(e);
}

function NodeCard({ title, n }: { title: string; n: NodeStatus | null }) {
  if (n === null) return <div className="panel"><h2>{title}</h2><div className="unavailable">No configurado (FWPRO_PEER_AGENT_URL)</div></div>;
  if (n.error) return <div className="panel"><h2>{title} <StatusBadge status="critical" label="Sin respuesta" /></h2><div className="muted" style={{ fontSize: 12 }}>{n.error}</div></div>;
  if (!n.enabled) return <div className="panel"><h2>{title} <StatusBadge status="neutral" label="HA desactivada" /></h2>
    <div className="unavailable">Nodo único. La alta disponibilidad se activa en la configuración (ha.enabled) e instalando el segundo nodo.</div></div>;
  return (
    <div className="panel">
      <h2>{title}: {n.node === "primary" ? "primario" : "secundario"} {n.role && <StatusBadge {...HA_ROLE[n.role]} />}</h2>
      <table>
        <tbody>
          <tr><td>keepalived (VRRP)</td><td>{n.keepalived ? <StatusBadge status="good" label="Activo" /> : <StatusBadge status="critical" label="Parado" />} <span className="muted">{n.keepalived_state}</span></td></tr>
          <tr><td>Réplica de sesiones (conntrackd)</td><td>{n.conntrackd == null ? <span className="muted">desactivada</span> : n.conntrackd.ok ? <StatusBadge status="good" label="Activa" /> : <StatusBadge status="critical" label="Sin respuesta" />}</td></tr>
          <tr><td>Configuración aplicada</td><td className="tabular">v{n.version}</td></tr>
          {(n.vips ?? []).map((v) => (
            <tr key={v.address}><td className="tabular">{v.address} <span className="muted">({v.interface})</span></td>
              <td>{v.present ? <StatusBadge status="good" label="En este nodo" /> : <StatusBadge status="neutral" label="En el otro nodo" />}</td></tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function System() {
  const [policy, setPolicy] = useState<Policy | null>(null);
  const [users, setUsers] = useState<UserRow[]>([]);
  const [ha, setHa] = useState<Ha | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const load = useCallback(() => {
    api<Policy>("/api/system/security-policy").then(setPolicy).catch((e) => setMsg(errText(e)));
    api<UserRow[]>("/api/users").then(setUsers).catch(() => setUsers([]));
    api<Ha>("/api/system/ha").then(setHa).catch(() => setHa(null));
  }, []);
  useEffect(load, [load]);

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!policy) return;
    const { users_without_mfa: _, ...body } = policy;
    try { setPolicy(await api<Policy>("/api/system/security-policy", { method: "PUT", json: body })); setMsg("Política guardada."); }
    catch (x) { setMsg(errText(x)); }
  };

  const resetMfa = async (u: UserRow) => {
    if (!window.confirm(`¿Quitar el MFA de ${u.username}? Deberá configurarlo de nuevo.`)) return;
    try { await api(`/api/users/${u.id}/mfa/reset`, { method: "POST" }); setMsg(`MFA de ${u.username} eliminado y sus sesiones cerradas.`); load(); }
    catch (x) { setMsg(errText(x)); }
  };

  const retention = async () => {
    try {
      const r = await api<{ deleted: Record<string, number> }>("/api/system/retention/run", { method: "POST" });
      setMsg("Purga ejecutada: " + Object.entries(r.deleted).map(([k, v]) => `${k} ${v}`).join(" · "));
    } catch (x) { setMsg(errText(x)); }
  };

  const syncNow = async () => {
    try { const r = await api<Ha["sync"]>("/api/system/ha/sync", { method: "POST" }); setMsg(`Sincronización: ${SYNC[r.state]?.label ?? r.state}`); load(); }
    catch (x) { setMsg(errText(x)); }
  };

  const days = (k: keyof Policy, label: string) => policy && (
    <label className="field"><span>{label}</span>
      <input type="number" min={0} max={3650} value={policy[k] as number} onChange={(e) => setPolicy({ ...policy, [k]: Number(e.target.value) })} /></label>
  );

  return (
    <>
      {msg && <div className="pending" role="status"><span>{msg}</span><button className="btn" onClick={() => setMsg(null)}>Cerrar</button></div>}
      <section className="grid cols-2-1">
        <div className="panel">
          <h2>Alta disponibilidad
            {ha && <span className="row">{<StatusBadge {...(SYNC[ha.sync.state] ?? { status: "neutral", label: ha.sync.state })} />}
              {ha.peer !== null && <button className="btn" onClick={syncNow}>Sincronizar ahora</button>}</span>}
          </h2>
          {ha?.sync.error && <p className="error" style={{ fontSize: 12 }}>{ha.sync.error}</p>}
          {ha && ha.sync.local_version !== undefined && (
            <p className="muted" style={{ fontSize: 12, marginTop: 0 }}>
              Configuración: este nodo v{ha.sync.local_version} · secundario {ha.sync.peer_version !== undefined && ha.sync.peer_version !== null ? `v${ha.sync.peer_version}` : "—"}
              {ha.sync.checked_at ? ` · comprobado ${dateTime(new Date(ha.sync.checked_at * 1000).toISOString())}` : ""}
            </p>
          )}
          <div className="grid" style={{ gridTemplateColumns: "1fr 1fr" }}>
            <NodeCard title="Este nodo" n={ha?.local ?? null} />
            <NodeCard title="Otro nodo" n={ha?.peer ?? null} />
          </div>
          <p className="muted" style={{ fontSize: 12 }}>
            Activo/pasivo con VRRP: las IP de puerta de enlace de cada LAN (y las IP públicas estáticas configuradas) pasan al nodo que
            sobrevive en ~3 s; las sesiones establecidas continúan gracias a la réplica de la tabla de conexiones. El plano de control
            (dashboard, base de datos) corre en el primario: si cae, el secundario sigue filtrando con la última configuración.
          </p>
        </div>
        {policy && (
          <form className="panel" onSubmit={save}>
            <h2>Política de seguridad</h2>
            <fieldset className="cats">
              <legend>MFA obligatorio para</legend>
              {ROLES.map(([k, label]) => (
                <label key={k} className="check"><input type="checkbox" checked={policy.mfa_required_roles.includes(k)}
                  onChange={(e) => setPolicy({ ...policy, mfa_required_roles: e.target.checked ? [...policy.mfa_required_roles, k] : policy.mfa_required_roles.filter((x) => x !== k) })} />{label}</label>
              ))}
            </fieldset>
            {policy.users_without_mfa.length > 0 && (
              <p className="muted" style={{ fontSize: 12 }}>Sin MFA todavía (deberán activarlo al entrar): {policy.users_without_mfa.join(", ")}</p>
            )}
            <h2 style={{ marginTop: 16 }}>Retención de datos (días, 0 = siempre)</h2>
            {days("event_retention_days", "Eventos")}
            {days("notification_retention_days", "Historial de notificaciones")}
            {days("report_retention_days", "Reportes generados")}
            {days("audit_retention_days", "Auditoría")}
            <div className="row">
              <button className="btn primary">Guardar</button>
              <button type="button" className="btn" onClick={retention}>Purgar ahora</button>
            </div>
            <p className="muted" style={{ fontSize: 12 }}>La purga corre sola cada hora. La navegación y las métricas tienen su propia retención en Loki y Prometheus (90 días).</p>
          </form>
        )}
      </section>

      <section className="panel">
        <h2>Usuarios</h2>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Usuario</th><th>Nombre</th><th>Rol</th><th>Estado</th><th>MFA</th><th /></tr></thead>
            <tbody>
              {users.map((u) => {
                const required = policy?.mfa_required_roles.includes(u.role);
                return (
                  <tr key={u.id}>
                    <td className="primary">{u.username}</td><td>{u.full_name}</td><td>{ROLE[u.role] ?? u.role}</td>
                    <td>{u.is_active ? <StatusBadge status="good" label="Activo" /> : <StatusBadge status="neutral" label="Deshabilitado" />}</td>
                    <td>{u.mfa_enabled ? <StatusBadge status="good" label="Activado" /> : <StatusBadge status={required ? "critical" : "warning"} label={required ? "Falta (obligatorio)" : "Sin MFA"} />}</td>
                    <td>{u.mfa_enabled && <button className="btn" onClick={() => resetMfa(u)}>Restablecer MFA</button>}</td>
                  </tr>
                );
              })}
              {!users.length && <tr><td colSpan={6} className="unavailable">Solo el superadmin gestiona usuarios</td></tr>}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}

export default function Page() {
  return <Shell><System /></Shell>;
}
