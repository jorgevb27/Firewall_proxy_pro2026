"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { StatusBadge } from "@/components/charts";
import { configChanged } from "@/components/PendingBar";
import { Shell } from "@/components/Shell";
import { api } from "@/lib/api";
import { errText, plain, toList, toNetwork } from "@/lib/forms";

type Proxy = { enabled: boolean; explicit_port: number; transparent_http: boolean; https_sni_filter: boolean; default_action: string } & Record<string, unknown>;
type Dns = { enabled: boolean; upstream: string[]; redirect_lan_dns: boolean; block_doh: boolean; blocked_domains: string[] } & Record<string, unknown>;
type Sec = { ids_mode: string; ips_fail_open: boolean; response_mode: string } & Record<string, unknown>;
type Rule = { id: number; order: number; action: string; domains: string[]; applications: string[]; domain_lists: string[]; src_networks: string[]; src_groups: string[]; schedule: string | null; enabled: boolean; comment: string };
type App = { id: number; name: string };
type Named = { groups: App[]; schedules: App[]; lists: App[] };

const area = { background: "var(--panel-2)", color: "var(--text-primary)", border: "1px solid var(--border)", borderRadius: 8, padding: 8 };
const EMPTY_RULE = { action: "deny", domains: "", application: "", list: "", networks: "", group: "", schedule: "", comment: "" };

function Services() {
  const [proxy, setProxy] = useState<Proxy | null>(null);
  const [dns, setDns] = useState<Dns | null>(null);
  const [upstream, setUpstream] = useState("");
  const [blocked, setBlocked] = useState("");
  const [sec, setSec] = useState<Sec | null>(null);
  const [rules, setRules] = useState<Rule[]>([]);
  const [apps, setApps] = useState<App[]>([]);
  const [named, setNamed] = useState<Named>({ groups: [], schedules: [], lists: [] });
  const [rule, setRule] = useState(EMPTY_RULE);
  const [ready, setReady] = useState(true);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const fail = (e: unknown) => setMsg(errText(e));
  const loadRules = useCallback(() => { api<Rule[]>("/api/proxy/rules").then(setRules).catch(fail); }, []);
  useEffect(() => {
    api<Proxy>("/api/proxy/settings").then(setProxy).catch(fail);
    api<Dns>("/api/dns/settings").then((d) => { setDns(d); setUpstream(d.upstream.join("\n")); setBlocked(d.blocked_domains.join("\n")); }).catch(fail);
    api<Sec>("/api/security/settings").then(setSec).catch(fail);
    api<App[]>("/api/applications").then(setApps).catch(() => {});
    Promise.all([api<App[]>("/api/acl/groups"), api<App[]>("/api/acl/schedules"), api<App[]>("/api/domain-lists")])
      .then(([groups, schedules, lists]) => setNamed({ groups, schedules, lists })).catch(() => {});
    api<unknown[]>("/api/lans").then((l) => setReady(l.length > 0)).catch(() => {});
    loadRules();
  }, [loadRules]);

  const run = async (done: string, fn: () => Promise<unknown>) => {
    setBusy(true);
    setMsg(null);
    try {
      await fn();
      setMsg(`${done} Pulsa «Aplicar cambios» para que entre en funcionamiento.`);
      configChanged();
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
      loadRules();
    }
  };

  const addRule = (e: React.FormEvent) => {
    e.preventDefault();
    const domains = toList(rule.domains);
    if (!domains.length && !rule.application && !rule.list) { setMsg("Escribe al menos un dominio o elige una aplicación o una lista."); return; }
    void run("Regla añadida.", async () => {
      await api("/api/proxy/rules", { method: "POST", json: {
        order: rules.reduce((m, r) => Math.max(m, r.order), 90) + 10, action: rule.action, domains,
        applications: rule.application ? [rule.application] : [], src_networks: toList(rule.networks).map(toNetwork),
        src_groups: rule.group ? [rule.group] : [], domain_lists: rule.list ? [rule.list] : [], schedule: rule.schedule || null, comment: plain(rule.comment) } });
      setRule(EMPTY_RULE);
    });
  };

  const badge = (on: boolean) => <StatusBadge status={on ? "good" : "neutral"} label={on ? "Habilitado" : "Desactivado"} />;
  const target = (r: Rule) => [...r.domains, ...r.applications.map((a) => `app: ${a}`), ...r.domain_lists.map((l) => `lista: ${l}`)].join(", ") || "cualquier sitio";
  const source = (r: Rule) => [...r.src_networks, ...r.src_groups.map((g) => `grupo: ${g}`)].join(", ") || "toda la red";

  return (
    <>
      {msg && <div className="pending" role="status"><span>{msg}</span><button className="btn" onClick={() => setMsg(null)}>Cerrar</button></div>}
      {!ready && <div className="pending" role="status"><span>Primero define la red interna en <Link className="link" href="/setup/">Configurar red</Link>: sin ella el proxy no se puede aplicar.</span></div>}

      {proxy && <section className="panel">
        <h2>Proxy web (Squid) {badge(proxy.enabled)}</h2>
        <div className="row" style={{ marginBottom: 12 }}>
          <label className="check"><input type="checkbox" checked={proxy.enabled} onChange={(e) => setProxy({ ...proxy, enabled: e.target.checked })} />Habilitar Squid</label>
          <label className="check"><input type="checkbox" checked={proxy.transparent_http} onChange={(e) => setProxy({ ...proxy, transparent_http: e.target.checked })} />Filtrar HTTP sin configurar los equipos</label>
          <label className="check"><input type="checkbox" checked={proxy.https_sni_filter} onChange={(e) => setProxy({ ...proxy, https_sni_filter: e.target.checked })} />Filtrar HTTPS por nombre de sitio (sin descifrar)</label>
        </div>
        <div className="grid cols-3">
          <label className="field">Si ninguna regla coincide<select value={proxy.default_action} onChange={(e) => setProxy({ ...proxy, default_action: e.target.value })}><option value="allow">Permitir</option><option value="deny">Bloquear</option></select></label>
          <label className="field">Puerto del proxy<input type="number" min={1} max={65535} value={proxy.explicit_port} onChange={(e) => setProxy({ ...proxy, explicit_port: Number(e.target.value) })} /></label>
        </div>
        <button className="btn primary" disabled={busy} onClick={() => run("Proxy guardado.", () => api("/api/proxy/settings", { method: "PUT", json: proxy }))}>Guardar proxy</button>
        <p className="muted">Casi todas las webs usan HTTPS: activa ese filtro para que las reglas les afecten.</p>
      </section>}

      <section className="panel">
        <h2>Reglas de navegación</h2>
        <form onSubmit={addRule}>
          <div className="grid cols-4">
            <label className="field">Acción<select value={rule.action} onChange={(e) => setRule({ ...rule, action: e.target.value })}><option value="deny">Bloquear</option><option value="allow">Permitir</option></select></label>
            <label className="field">Dominios<textarea rows={2} style={area} placeholder="facebook.com" value={rule.domains} onChange={(e) => setRule({ ...rule, domains: e.target.value })} /></label>
            <label className="field">Aplicación<select value={rule.application} onChange={(e) => setRule({ ...rule, application: e.target.value })}><option value="">Ninguna</option>{apps.map((a) => <option key={a.id}>{a.name}</option>)}</select></label>
            <label className="field">Lista de dominios<select value={rule.list} onChange={(e) => setRule({ ...rule, list: e.target.value })}><option value="">Ninguna</option>{named.lists.map((a) => <option key={a.id}>{a.name}</option>)}</select></label>
            <label className="field">Grupo<select value={rule.group} onChange={(e) => setRule({ ...rule, group: e.target.value })}><option value="">Toda la red</option>{named.groups.map((a) => <option key={a.id}>{a.name}</option>)}</select></label>
            <label className="field">Horario<select value={rule.schedule} onChange={(e) => setRule({ ...rule, schedule: e.target.value })}><option value="">Siempre</option>{named.schedules.map((a) => <option key={a.id}>{a.name}</option>)}</select></label>
            <label className="field">Solo para estas IP (vacío = todas)<input placeholder="192.168.10.50/32" value={rule.networks} onChange={(e) => setRule({ ...rule, networks: e.target.value })} /></label>
          </div>
          <div className="row"><input placeholder="comentario" maxLength={64} value={rule.comment} onChange={(e) => setRule({ ...rule, comment: e.target.value })} aria-label="Comentario" /><button className="btn primary" disabled={busy}>Añadir regla</button></div>
        </form>
        <div className="table-wrap"><table>
          <thead><tr><th>Orden</th><th>Acción</th><th>Destino</th><th>Origen</th><th>Horario</th><th>Comentario</th><th /></tr></thead>
          <tbody>
            {[...rules].sort((a, b) => a.order - b.order || a.id - b.id).map((r) => <tr key={r.id} style={{ opacity: r.enabled ? 1 : 0.5 }}>
              <td className="tabular">{r.order}</td><td><StatusBadge status={r.action === "deny" ? "critical" : "good"} label={r.action === "deny" ? "Bloquear" : "Permitir"} /></td>
              <td className="primary">{target(r)}</td><td>{source(r)}</td><td>{r.schedule ?? "siempre"}</td><td className="muted">{r.comment}</td>
              <td className="row">
                <button className="btn" disabled={busy} onClick={() => { const { id, ...spec } = r; void run("Regla cambiada.", () => api(`/api/proxy/rules/${id}`, { method: "PUT", json: { ...spec, enabled: !r.enabled } })); }}>{r.enabled ? "Desactivar" : "Activar"}</button>
                <button className="btn danger" disabled={busy} onClick={() => { if (window.confirm("¿Eliminar esta regla?")) void run("Regla eliminada.", () => api(`/api/proxy/rules/${r.id}`, { method: "DELETE" })); }}>Eliminar</button></td></tr>)}
            {!rules.length && <tr><td colSpan={7} className="unavailable">Sin reglas</td></tr>}
          </tbody>
        </table></div>
        <p className="muted">Se aplica la primera regla que coincide, por orden. Necesitan el proxy habilitado. Si rellenas varios destinos (dominios, aplicación, lista) basta con que coincida uno. Crea antes los <Link className="link" href="/groups/">grupos y horarios</Link> y las <Link className="link" href="/lists/">listas de dominios</Link>.</p>
      </section>

      {dns && <section className="panel">
        <h2>DNS (Unbound) {badge(dns.enabled)}</h2>
        <div className="row" style={{ marginBottom: 12 }}>
          <label className="check"><input type="checkbox" checked={dns.enabled} onChange={(e) => setDns({ ...dns, enabled: e.target.checked })} />Habilitar DNS del firewall</label>
          <label className="check"><input type="checkbox" checked={dns.redirect_lan_dns} onChange={(e) => setDns({ ...dns, redirect_lan_dns: e.target.checked })} />Obligar a los equipos a usarlo</label>
          <label className="check"><input type="checkbox" checked={dns.block_doh} onChange={(e) => setDns({ ...dns, block_doh: e.target.checked })} />Bloquear DNS cifrado (DoH)</label>
        </div>
        <div className="grid cols-3">
          <label className="field">Dominios bloqueados para toda la red<textarea rows={4} style={area} value={blocked} onChange={(e) => setBlocked(e.target.value)} /></label>
          <label className="field">Servidores DNS externos (vacío = resolver directamente)<textarea rows={4} style={area} placeholder="1.1.1.1" value={upstream} onChange={(e) => setUpstream(e.target.value)} /></label>
        </div>
        <button className="btn primary" disabled={busy} onClick={() => run("DNS guardado.", () => api("/api/dns/settings", { method: "PUT", json: { ...dns, upstream: toList(upstream), blocked_domains: toList(blocked) } }))}>Guardar DNS</button>
      </section>}

      {sec && <section className="panel">
        <h2>Detección de intrusos (Suricata) {badge(sec.ids_mode !== "off")}</h2>
        <div className="grid cols-3">
          <label className="field">Modo<select value={sec.ids_mode} onChange={(e) => setSec({ ...sec, ids_mode: e.target.value })}>
            <option value="off">Desactivado</option><option value="ids">IDS: detecta y avisa (recomendado para empezar)</option><option value="ips">IPS: detecta y bloquea</option></select></label>
          <label className="field">Respuesta automática<select value={sec.response_mode} onChange={(e) => setSec({ ...sec, response_mode: e.target.value })}>
            <option value="simulate">Simular (solo registra)</option><option value="enforce">Ejecutar las políticas</option></select></label>
          {sec.ids_mode === "ips" && <div><label className="check"><input type="checkbox" checked={sec.ips_fail_open} onChange={(e) => setSec({ ...sec, ips_fail_open: e.target.checked })} />Si Suricata se detiene, dejar pasar el tráfico</label></div>}
        </div>
        <button className="btn primary" disabled={busy} onClick={() => {
          if (sec.ids_mode === "ips" && !window.confirm("El modo IPS puede cortar tráfico legítimo. ¿Continuar?")) return;
          // Only these fields: Security Center may have changed the rest meanwhile.
          void run("Suricata guardado.", async () => setSec(await api<Sec>("/api/security/settings", { method: "PUT", json: {
            ...(await api<Sec>("/api/security/settings")), ids_mode: sec.ids_mode, response_mode: sec.response_mode, ips_fail_open: sec.ips_fail_open } })));
        }}>Guardar Suricata</button>
        <p className="muted">Alertas, firmas y equipos aislados: <Link className="link" href="/security/">Security Center</Link>.</p>
      </section>}
    </>
  );
}

export default function Page() {
  return <Shell><Services /></Shell>;
}
