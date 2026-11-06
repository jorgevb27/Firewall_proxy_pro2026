"use client";

import { useCallback, useEffect, useState } from "react";
import { StatusBadge } from "@/components/charts";
import { Shell } from "@/components/Shell";
import { SEVERITY } from "@/components/widgets";
import { api, ApiError } from "@/lib/api";
import { dateTime } from "@/lib/format";

type Kind = "telegram" | "whatsapp" | "email" | "webhook";
type Sev = "info" | "warning" | "high" | "critical";
type Channel = {
  id: number; name: string; kind: Kind; enabled: boolean; min_severity: Sev; categories: string[];
  params: Record<string, unknown>; has_secret: boolean;
};
type Policy = { cooldown_minutes: number; rate_limit_per_hour: number; digest_minutes: number; critical_bypasses_rate_limit: boolean; timezone: string };
type Sent = {
  id: number; created_at: string; channel: string; kind: string; category: string; severity: Sev; title: string; body: string;
  status: "sent" | "failed"; attempts: number; error: string;
};
type Stats = { queue: number; dropped: number; channels: Record<string, { sent: number; summarised: number; digested: number; cooldowns: number; digest_pending: number }> };

const KIND_LABEL: Record<Kind, string> = { telegram: "Telegram", whatsapp: "WhatsApp", email: "Email", webhook: "Webhook" };
const SECRET_LABEL: Record<Kind, string> = {
  telegram: "Token del bot (BotFather)", whatsapp: "Token de acceso (Meta)", email: "Contraseña SMTP", webhook: "Secreto HMAC (opcional)",
};
const KIND_LIMITS: Record<Kind, string> = {
  telegram: "Bot API oficial. Crea el bot con @BotFather, escríbele desde el chat o grupo y usa su chat_id (o @canal).",
  whatsapp: "WhatsApp Business Cloud API (Meta). Fuera de la ventana de 24 h de atención, Meta solo entrega plantillas aprobadas: define una plantilla con dos parámetros (título y detalle). Sin plantilla, los avisos pueden no llegar.",
  email: "SMTP con STARTTLS o SSL. Los reportes programados llegan como adjunto.",
  webhook: "POST JSON. Con secreto, cada llamada lleva X-Fwpro-Signature (HMAC-SHA256 de timestamp.cuerpo) y X-Fwpro-Timestamp.",
};
const KIND_KEY: Record<string, string> = { event: "Evento", summary: "Resumen", digest: "Digest", test: "Prueba", report: "Reporte" };

const EMPTY_PARAMS: Record<Kind, Record<string, unknown>> = {
  telegram: { chat_id: "" },
  whatsapp: { phone_number_id: "", to: [], template: "", language: "es", api_version: "v21.0" },
  email: { host: "", port: 587, security: "starttls", username: "", from_addr: "", to: [] },
  webhook: { url: "" },
};

function errText(e: unknown): string {
  if (e instanceof ApiError) return typeof e.detail === "string" ? e.detail : JSON.stringify(e.detail);
  return String(e);
}

type Form = { id: number | null; name: string; kind: Kind; enabled: boolean; min_severity: Sev; categories: string[]; params: Record<string, unknown>; secret: string };

function ChannelForm({ initial, categories, onSaved, onCancel }: {
  initial: Form; categories: { id: string; label: string }[]; onSaved: (m: string) => void; onCancel: () => void;
}) {
  const [f, setF] = useState<Form>(initial);
  const [err, setErr] = useState<string | null>(null);
  const p = f.params;
  const set = (k: string, v: unknown) => setF({ ...f, params: { ...p, [k]: v } });
  const list = (k: string) => ((p[k] as string[]) ?? []).join(", ");
  const setList = (k: string, v: string) => set(k, v.split(/[,\s]+/).filter(Boolean));
  const field = (k: string, label: string, props: React.InputHTMLAttributes<HTMLInputElement> = {}) => (
    <label className="field"><span>{label}</span>
      <input value={String(p[k] ?? "")} onChange={(e) => set(k, props.type === "number" ? Number(e.target.value) : e.target.value)} {...props} /></label>
  );

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    const body = { name: f.name, kind: f.kind, enabled: f.enabled, min_severity: f.min_severity, categories: f.categories, params: f.params,
      secret: f.secret === "" && f.id !== null ? null : f.secret };
    try {
      if (f.id === null) await api("/api/notifications/channels", { method: "POST", json: body });
      else await api(`/api/notifications/channels/${f.id}`, { method: "PUT", json: body });
      onSaved(`Canal "${f.name}" guardado. Usa "Probar" para verificarlo.`);
    } catch (x) {
      setErr(errText(x));
    }
  };

  return (
    <form className="panel" onSubmit={save}>
      <h2>{f.id === null ? "Nuevo canal" : `Editar canal: ${initial.name}`}</h2>
      <div className="row">
        <label className="field"><span>Nombre</span><input required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></label>
        <label className="field"><span>Tipo</span>
          <select value={f.kind} disabled={f.id !== null} onChange={(e) => { const k = e.target.value as Kind; setF({ ...f, kind: k, params: EMPTY_PARAMS[k] }); }}>
            {(Object.keys(KIND_LABEL) as Kind[]).map((k) => <option key={k} value={k}>{KIND_LABEL[k]}</option>)}
          </select></label>
        <label className="field"><span>Severidad mínima</span>
          <select value={f.min_severity} onChange={(e) => setF({ ...f, min_severity: e.target.value as Sev })}>
            <option value="critical">Crítica</option><option value="high">Alta</option><option value="warning">Advertencia</option><option value="info">Info</option>
          </select></label>
        <label className="field check"><input type="checkbox" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} /><span>Activo</span></label>
      </div>
      <p className="muted" style={{ fontSize: 12 }}>{KIND_LIMITS[f.kind]}</p>
      <div className="row">
        {f.kind === "telegram" && field("chat_id", "chat_id", { required: true, placeholder: "-1001234567890 o @canal" })}
        {f.kind === "whatsapp" && <>
          {field("phone_number_id", "Phone number ID", { required: true })}
          <label className="field"><span>Destinatarios (E.164)</span><input required value={list("to")} placeholder="5491122334455, ..." onChange={(e) => setList("to", e.target.value)} /></label>
          {field("template", "Plantilla aprobada", { placeholder: "fwpro_alerta" })}
          {field("language", "Idioma")}
        </>}
        {f.kind === "email" && <>
          {field("host", "Servidor SMTP", { required: true })}
          {field("port", "Puerto", { type: "number", min: 1, max: 65535 })}
          <label className="field"><span>Seguridad</span>
            <select value={String(p.security)} onChange={(e) => set("security", e.target.value)}>
              <option value="starttls">STARTTLS</option><option value="ssl">SSL/TLS</option><option value="none">Ninguna (solo red interna)</option>
            </select></label>
          {field("username", "Usuario")}
          {field("from_addr", "Remitente", { required: true, type: "email" })}
          <label className="field"><span>Destinatarios</span><input required value={list("to")} placeholder="soc@empresa.com, ..." onChange={(e) => setList("to", e.target.value)} /></label>
        </>}
        {f.kind === "webhook" && field("url", "URL", { required: true, type: "url", placeholder: "https://...", style: { minWidth: 360 } })}
        <label className="field"><span>{SECRET_LABEL[f.kind]}</span>
          <input type="password" autoComplete="new-password" value={f.secret} onChange={(e) => setF({ ...f, secret: e.target.value })}
            placeholder={f.id !== null && initial.secret === "" ? "guardado (vacío = sin cambios)" : ""} /></label>
      </div>
      <fieldset className="cats">
        <legend>Eventos a notificar</legend>
        {categories.map((c) => (
          <label key={c.id} className="check"><input type="checkbox" checked={f.categories.includes(c.id)}
            onChange={(e) => setF({ ...f, categories: e.target.checked ? [...f.categories, c.id] : f.categories.filter((x) => x !== c.id) })} />{c.label}</label>
        ))}
      </fieldset>
      {err && <p className="error" role="alert">{err}</p>}
      <div className="row" style={{ marginTop: 8 }}>
        <button className="btn primary">Guardar</button>
        <button type="button" className="btn" onClick={onCancel}>Cancelar</button>
      </div>
    </form>
  );
}

function Notifications() {
  const [channels, setChannels] = useState<Channel[]>([]);
  const [categories, setCategories] = useState<{ id: string; label: string }[]>([]);
  const [policy, setPolicy] = useState<Policy | null>(null);
  const [history, setHistory] = useState<Sent[]>([]);
  const [stats, setStats] = useState<Stats | null>(null);
  const [editing, setEditing] = useState<Form | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [testing, setTesting] = useState<number | null>(null);

  const load = useCallback(() => {
    api<Channel[]>("/api/notifications/channels").then(setChannels).catch((e) => setMsg(errText(e)));
    api<{ id: string; label: string }[]>("/api/notifications/categories").then(setCategories).catch(() => undefined);
    api<Policy>("/api/notifications/policy").then(setPolicy).catch(() => undefined);
    api<Sent[]>("/api/notifications?limit=100").then(setHistory).catch(() => setHistory([]));
    api<Stats>("/api/notifications/status").then(setStats).catch(() => setStats(null));
  }, []);
  useEffect(load, [load]);

  const test = async (c: Channel) => {
    setTesting(c.id);
    try {
      const r = await api<{ ok: boolean; error: string | null }>(`/api/notifications/channels/${c.id}/test`, { method: "POST" });
      setMsg(r.ok ? `Prueba enviada por "${c.name}".` : `Falló la prueba de "${c.name}": ${r.error}`);
    } catch (e) {
      setMsg(errText(e));
    }
    setTesting(null);
    load();
  };

  const remove = async (c: Channel) => {
    if (!window.confirm(`¿Eliminar el canal "${c.name}"?`)) return;
    await api(`/api/notifications/channels/${c.id}`, { method: "DELETE" }).catch((e) => setMsg(errText(e)));
    load();
  };

  const savePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      setPolicy(await api<Policy>("/api/notifications/policy", { method: "PUT", json: policy }));
      setMsg("Política anti-spam guardada.");
    } catch (x) {
      setMsg(errText(x));
    }
  };

  const newForm = (): Form => ({ id: null, name: "", kind: "telegram", enabled: true, min_severity: "high",
    categories: categories.filter((c) => c.id !== "system").map((c) => c.id), params: EMPTY_PARAMS.telegram, secret: "" });
  const editForm = (c: Channel): Form => ({ id: c.id, name: c.name, kind: c.kind, enabled: c.enabled, min_severity: c.min_severity,
    categories: c.categories, params: c.params, secret: "" });

  return (
    <>
      {msg && <div className="pending" role="status"><span>{msg}</span><button className="btn" onClick={() => setMsg(null)}>Cerrar</button></div>}
      <section className="grid cols-2-1">
        <div className="panel">
          <h2>Canales <button className="btn primary" style={{ marginLeft: "auto" }} onClick={() => setEditing(newForm())}>Añadir canal</button></h2>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Canal</th><th>Tipo</th><th>Desde</th><th>Eventos</th><th>Estado</th><th className="num">Enviados</th><th className="num">Resumidos</th><th /></tr></thead>
              <tbody>
                {channels.map((c) => {
                  const s = stats?.channels[String(c.id)];
                  return (
                    <tr key={c.id}>
                      <td className="primary">{c.name}{!c.has_secret && (c.kind === "telegram" || c.kind === "whatsapp") && <span className="muted"> · sin token</span>}</td>
                      <td>{KIND_LABEL[c.kind]}</td>
                      <td><StatusBadge {...SEVERITY[c.min_severity]} /></td>
                      <td title={c.categories.map((x) => categories.find((k) => k.id === x)?.label ?? x).join(", ")}>{c.categories.length} de {categories.length}</td>
                      <td>{c.enabled ? <StatusBadge status="good" label="Activo" /> : <StatusBadge status="neutral" label="Pausado" />}</td>
                      <td className="num tabular">{s?.sent ?? 0}</td>
                      <td className="num tabular" title={s ? `${s.digested} retenidos para el digest` : ""}>{s ? s.summarised + s.digested : 0}</td>
                      <td className="row" style={{ justifyContent: "flex-end" }}>
                        <button className="btn" disabled={testing === c.id} onClick={() => test(c)}>{testing === c.id ? "Enviando…" : "Probar"}</button>
                        <button className="btn" onClick={() => setEditing(editForm(c))}>Editar</button>
                        <button className="btn danger" onClick={() => remove(c)}>Eliminar</button>
                      </td>
                    </tr>
                  );
                })}
                {!channels.length && <tr><td colSpan={8} className="unavailable">Sin canales: los eventos solo se ven en el dashboard</td></tr>}
              </tbody>
            </table>
          </div>
          {stats && (stats.queue > 0 || stats.dropped > 0) && (
            <p className="muted" style={{ fontSize: 12 }}>En cola: {stats.queue} · descartados por cola llena: {stats.dropped}</p>
          )}
          <p className="muted" style={{ fontSize: 12 }}>
            El dashboard recibe siempre todos los eventos en tiempo real. Las credenciales se guardan cifradas y no se vuelven a mostrar.
            Si un servicio externo no responde, el firewall sigue funcionando: el aviso se reintenta y queda como fallido en el historial.
          </p>
        </div>
        {policy && (
          <form className="panel" onSubmit={savePolicy}>
            <h2>Anti-spam</h2>
            <label className="field"><span>Cooldown por tipo de evento y equipo (min)</span>
              <input type="number" min={0} max={1440} value={policy.cooldown_minutes} onChange={(e) => setPolicy({ ...policy, cooldown_minutes: Number(e.target.value) })} /></label>
            <label className="field"><span>Límite de mensajes por hora y canal</span>
              <input type="number" min={1} max={3600} value={policy.rate_limit_per_hour} onChange={(e) => setPolicy({ ...policy, rate_limit_per_hour: Number(e.target.value) })} /></label>
            <label className="field"><span>Digest de lo retenido cada (min)</span>
              <input type="number" min={1} max={1440} value={policy.digest_minutes} onChange={(e) => setPolicy({ ...policy, digest_minutes: Number(e.target.value) })} /></label>
            <label className="field"><span>Zona horaria de los mensajes</span>
              <input value={policy.timezone} onChange={(e) => setPolicy({ ...policy, timezone: e.target.value })} placeholder="America/Argentina/Buenos_Aires" /></label>
            <label className="check"><input type="checkbox" checked={policy.critical_bypasses_rate_limit}
              onChange={(e) => setPolicy({ ...policy, critical_bypasses_rate_limit: e.target.checked })} />Los eventos críticos ignoran el límite por hora</label>
            <p className="muted" style={{ fontSize: 12 }}>
              El primer evento de cada tipo se envía al instante; las repeticiones durante el cooldown se agrupan en un único resumen
              («Se detectaron 1.248 eventos más… desde PC-CONTABILIDAD-03»). Un evento más grave que el anterior se envía siempre.
            </p>
            <button className="btn primary">Guardar política</button>
          </form>
        )}
      </section>

      {editing && <ChannelForm key={editing.id ?? "new"} initial={editing} categories={categories}
        onSaved={(m) => { setEditing(null); setMsg(m); load(); }} onCancel={() => setEditing(null)} />}

      <section className="panel">
        <h2>Historial de envíos</h2>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Fecha</th><th>Canal</th><th>Tipo</th><th>Severidad</th><th>Mensaje</th><th>Estado</th></tr></thead>
            <tbody>
              {history.map((n) => (
                <tr key={n.id}>
                  <td className="tabular">{dateTime(n.created_at)}</td>
                  <td>{n.channel}</td>
                  <td>{KIND_KEY[n.kind] ?? n.kind}</td>
                  <td><StatusBadge {...SEVERITY[n.severity]} /></td>
                  <td title={n.body}><span className="primary">{n.title}</span><div className="muted" style={{ fontSize: 12, whiteSpace: "pre-line" }}>{n.body.split("\n").slice(0, 2).join("\n")}</div></td>
                  <td>{n.status === "sent" ? <StatusBadge status="good" label={n.attempts > 1 ? `Enviado (${n.attempts} intentos)` : "Enviado"} />
                    : <span title={n.error}><StatusBadge status="critical" label="Fallido" /><div className="muted" style={{ fontSize: 12 }}>{n.error.slice(0, 80)}</div></span>}</td>
                </tr>
              ))}
              {!history.length && <tr><td colSpan={6} className="unavailable">Todavía no se envió ninguna notificación</td></tr>}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}

export default function Page() {
  return <Shell><Notifications /></Shell>;
}
