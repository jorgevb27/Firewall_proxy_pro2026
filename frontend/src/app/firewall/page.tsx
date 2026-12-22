"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { type Status, StatusBadge } from "@/components/charts";
import { Shell } from "@/components/Shell";
import { api } from "@/lib/api";
import { errText, plain, toList, toNetwork } from "@/lib/forms";
import { useRun, without } from "@/lib/useRun";

type Rule = {
  id: number; chain: string; order: number; action: string; enabled: boolean; log: boolean; comment: string;
  in_interface: string | null; out_interface: string | null; src: string | null; dst: string | null; src_mac: string | null;
  src_group: string | null; dst_group: string | null; schedule: string | null; protocol: string; dst_ports: string[]; applications: string[];
};
type Named = { id: number; name: string };
type App = Named & { networks: string[]; ports: unknown[] };
type Net = Named & { interface: string };
type Dev = { id: number; mac: string; ip: string | null; hostname: string };

const ACTIONS: Record<string, { label: string; status: Status }> = {
  drop: { label: "Bloquear", status: "critical" }, reject: { label: "Rechazar", status: "critical" }, accept: { label: "Permitir", status: "good" },
  log: { label: "Solo registrar", status: "neutral" }, quarantine: { label: "Cuarentena 1 h", status: "warning" },
};
const CHAINS: Record<string, string> = { forward: "Pasa por el firewall", input: "Va al propio firewall", output: "Sale del propio firewall" };
const EMPTY = {
  id: 0, chain: "forward", order: "", action: "drop", log: false, enabled: true, comment: "", in_interface: "", out_interface: "", src: "", dst: "",
  src_mac: "", src_group: "", dst_group: "", schedule: "", protocol: "any", ports: "", application: "",
};

function Firewall() {
  const [rules, setRules] = useState<Rule[]>([]);
  const [groups, setGroups] = useState<Named[]>([]);
  const [schedules, setSchedules] = useState<Named[]>([]);
  const [apps, setApps] = useState<App[]>([]);
  const [lans, setLans] = useState<Net[]>([]);
  const [wans, setWans] = useState<Net[]>([]);
  const [devices, setDevices] = useState<Dev[]>([]);
  const [form, setForm] = useState(EMPTY);
  const load = useCallback(() => { api<Rule[]>("/api/firewall/rules").then(setRules).catch((e) => setMsg(errText(e))); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const { run, busy, setMsg, banner } = useRun(load);
  useEffect(() => {
    load();
    api<Named[]>("/api/acl/groups").then(setGroups).catch(() => {});
    api<Named[]>("/api/acl/schedules").then(setSchedules).catch(() => {});
    // The firewall only sees IPs: applications known only by their domains are blocked in the web rules.
    api<App[]>("/api/applications").then((a) => setApps(a.filter((x) => x.networks.length || x.ports.length))).catch(() => {});
    api<Net[]>("/api/lans").then(setLans).catch(() => {});
    api<Net[]>("/api/wans").then(setWans).catch(() => {});
    api<Dev[]>("/api/devices").then(setDevices).catch(() => {});
  }, [load]);

  const sorted = [...rules].sort((a, b) => a.order - b.order || a.id - b.id);
  const set = (patch: Partial<typeof EMPTY>) => setForm({ ...form, ...patch });
  const ifName = (name: string) => {
    const lan = lans.find((l) => l.interface === name);
    const wan = wans.find((w) => w.interface === name);
    return lan ? `red ${lan.name}` : wan ? `Internet (${wan.name})` : name;
  };
  const devName = (mac: string) => { const d = devices.find((x) => x.mac === mac); return d?.hostname || d?.ip || mac; };

  const save = (e: React.FormEvent) => {
    e.preventDefault();
    void run(form.id ? "Regla guardada." : "Regla añadida.", async () => {
      const ports = toList(form.ports);
      const l4 = form.protocol === "tcp" || form.protocol === "udp";
      if (ports.length && !l4) throw new Error("Para indicar puertos elige TCP o UDP.");
      if (form.application && (form.dst.trim() || form.protocol !== "any")) throw new Error("Con una aplicación no se puede indicar además IP de destino, protocolo ni puertos.");
      const input = form.chain === "input";
      const json = {
        chain: form.chain, action: form.action, log: form.log, enabled: form.enabled, comment: plain(form.comment),
        order: form.order === "" ? rules.reduce((m, r) => Math.max(m, r.order), 0) + 10 : Number(form.order),
        in_interface: form.in_interface || null, out_interface: input ? null : form.out_interface || null,
        src: form.src.trim() ? toNetwork(form.src) : null, dst: form.dst.trim() ? toNetwork(form.dst) : null, src_mac: form.src_mac || null,
        src_group: form.src_group || null, dst_group: input ? null : form.dst_group || null, schedule: form.schedule || null,
        protocol: form.protocol, dst_ports: ports, applications: form.application ? [form.application] : [],
      };
      const old = rules.find((r) => r.id === form.id);
      // A rule created through the API may name several applications; the form edits only the first.
      if (old && old.applications.length > 1 && form.application === old.applications[0]) json.applications = old.applications;
      const anything = !(json.in_interface || json.out_interface || json.src || json.dst || json.src_mac || json.src_group || json.dst_group || ports.length || json.applications.length || form.protocol !== "any");
      if (anything && form.action !== "log" && !window.confirm("Esta regla afecta a TODO el tráfico. ¿Continuar?")) throw new Error("No se ha guardado la regla.");
      await api(old ? `/api/firewall/rules/${old.id}` : "/api/firewall/rules", { method: old ? "PUT" : "POST", json });
      setForm(EMPTY);
    });
  };
  const edit = (r: Rule) => {
    setForm({ id: r.id, chain: r.chain, order: String(r.order), action: r.action, log: r.log, enabled: r.enabled, comment: r.comment, in_interface: r.in_interface ?? "",
      out_interface: r.out_interface ?? "", src: r.src ?? "", dst: r.dst ?? "", src_mac: r.src_mac ?? "", src_group: r.src_group ?? "", dst_group: r.dst_group ?? "",
      schedule: r.schedule ?? "", protocol: r.protocol, ports: r.dst_ports.join(", "), application: r.applications[0] ?? "" });
    window.scrollTo({ top: 0 });
  };
  /** Swap with the neighbour. Everything is renumbered only if two rules share the same order. */
  const move = (index: number, delta: number) => run("Orden cambiado.", async () => {
    const next = [...sorted];
    [next[index], next[index + delta]] = [next[index + delta], next[index]];
    const orders = sorted.map((r) => r.order);
    const target = new Set(orders).size === orders.length ? orders : orders.map((_, i) => (i + 1) * 10);
    for (const [i, r] of next.entries()) {
      if (r.order !== target[i]) await api(`/api/firewall/rules/${r.id}`, { method: "PUT", json: { ...without(r), order: target[i] } });
    }
  });

  const source = (r: Rule) => [r.in_interface && ifName(r.in_interface), r.src_group && `grupo ${r.src_group}`, r.src_mac && devName(r.src_mac), r.src].filter(Boolean).join(" + ") || "cualquiera";
  const target = (r: Rule) => [r.out_interface && ifName(r.out_interface), r.dst_group && `grupo ${r.dst_group}`, r.dst].filter(Boolean).join(" + ") || (r.chain === "input" ? "el firewall" : "cualquiera");
  const service = (r: Rule) => r.applications.length ? `app: ${r.applications.join(", ")}` : r.protocol === "any" ? "todo" : `${r.protocol.toUpperCase()} ${r.dst_ports.join(", ")}`;
  const nets = [...lans.map((l) => l.interface), ...wans.map((w) => w.interface)].filter((x, i, a) => a.indexOf(x) === i);
  const netOptions = (current: string) => <>
    <option value="">Cualquiera</option>{nets.map((n) => <option key={n} value={n}>{ifName(n)}</option>)}
    {current && !nets.includes(current) && <option value={current}>{current}</option>}</>;
  const names = (list: Named[], none: string) => <><option value="">{none}</option>{list.map((x) => <option key={x.id}>{x.name}</option>)}</>;

  return (
    <>
      {banner}
      <section className="panel">
        <h2>{form.id ? `Editar regla ${form.id}` : "Nueva regla"}</h2>
        <form onSubmit={save}>
          <div className="grid cols-4">
            <label className="field">Acción<select value={form.action} onChange={(e) => set({ action: e.target.value })}>
              <option value="drop">Bloquear (sin avisar)</option><option value="reject">Rechazar (avisa al equipo)</option><option value="accept">Permitir</option>
              <option value="log">Solo registrar</option><option value="quarantine">Bloquear y poner en cuarentena 1 h</option></select></label>
            <label className="field">Tráfico<select value={form.chain} onChange={(e) => set({ chain: e.target.value })}>
              {Object.entries(CHAINS).filter(([k]) => k !== "output" || form.chain === "output").map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>
            <label className="field">Horario<select value={form.schedule} onChange={(e) => set({ schedule: e.target.value })}>{names(schedules, "Siempre")}</select></label>
            <label className="field">Orden (vacío = al final)<input type="number" value={form.order} onChange={(e) => set({ order: e.target.value })} /></label>

            <label className="field">Desde la red<select value={form.in_interface} onChange={(e) => set({ in_interface: e.target.value })}>{netOptions(form.in_interface)}</select></label>
            <label className="field">Desde el grupo<select value={form.src_group} onChange={(e) => set({ src_group: e.target.value })}>{names(groups, "Cualquiera")}</select></label>
            <label className="field">Desde el equipo<select value={form.src_mac} onChange={(e) => set({ src_mac: e.target.value })}><option value="">Cualquiera</option>
              {devices.map((d) => <option key={d.id} value={d.mac}>{d.hostname || d.mac}{d.ip ? ` · ${d.ip}` : ""}</option>)}
              {form.src_mac && !devices.some((d) => d.mac === form.src_mac) && <option value={form.src_mac}>{form.src_mac}</option>}</select></label>
            <label className="field">Desde la IP o red<input placeholder="192.168.10.50" value={form.src} onChange={(e) => set({ src: e.target.value })} /></label>

            {form.chain !== "input" && <>
              <label className="field">Hacia la red<select value={form.out_interface} onChange={(e) => set({ out_interface: e.target.value })}>{netOptions(form.out_interface)}</select></label>
              <label className="field">Hacia el grupo<select value={form.dst_group} onChange={(e) => set({ dst_group: e.target.value })}>{names(groups, "Cualquiera")}</select></label></>}
            <label className="field">Hacia la IP o red<input placeholder="8.8.8.8" value={form.dst} onChange={(e) => set({ dst: e.target.value })} /></label>
            <label className="field">Aplicación<select value={form.application} onChange={(e) => set({ application: e.target.value })}>{names(apps, "Ninguna")}</select></label>

            <label className="field">Protocolo<select value={form.protocol} onChange={(e) => set({ protocol: e.target.value })}>
              <option value="any">Todos</option><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP (ping)</option></select></label>
            <label className="field">Puertos de destino<input placeholder="22, 3389, 5000-5100" value={form.ports} onChange={(e) => set({ ports: e.target.value })} /></label>
            <label className="field">Comentario<input maxLength={64} value={form.comment} onChange={(e) => set({ comment: e.target.value })} /></label>
          </div>
          <div className="row">
            <label className="check"><input type="checkbox" checked={form.enabled} onChange={(e) => set({ enabled: e.target.checked })} />Activa</label>
            <label className="check"><input type="checkbox" checked={form.log} onChange={(e) => set({ log: e.target.checked })} />Registrar cada vez que actúe</label>
            <button className="btn primary" disabled={busy}>{form.id ? "Guardar regla" : "Añadir regla"}</button>
            {form.id > 0 && <button type="button" className="btn" onClick={() => setForm(EMPTY)}>Cancelar</button>}
          </div>
        </form>
        <p className="muted">Deben cumplirse todos los campos que rellenes. Un bloqueo corta las conexiones nuevas, no las que ya estaban abiertas.</p>
      </section>

      <section className="panel">
        <h2>Reglas</h2>
        <div className="table-wrap"><table>
          <thead><tr><th>Orden</th><th>Acción</th><th>Tráfico</th><th>Desde</th><th>Hacia</th><th>Servicio</th><th>Horario</th><th>Comentario</th><th /></tr></thead>
          <tbody>
            {sorted.map((r, i) => <tr key={r.id} style={{ opacity: r.enabled ? 1 : 0.5 }}>
              <td className="tabular">{r.order}</td><td><StatusBadge status={ACTIONS[r.action]?.status ?? "neutral"} label={ACTIONS[r.action]?.label ?? r.action} /></td>
              <td>{CHAINS[r.chain] ?? r.chain}</td><td className="primary">{source(r)}</td><td className="primary">{target(r)}</td><td>{service(r)}</td><td>{r.schedule ?? "siempre"}</td><td className="muted">{r.comment}</td>
              <td className="row">
                <button className="btn" disabled={busy || i === 0} onClick={() => move(i, -1)} aria-label={`Subir regla ${r.id}`}>↑</button>
                <button className="btn" disabled={busy || i === sorted.length - 1} onClick={() => move(i, 1)} aria-label={`Bajar regla ${r.id}`}>↓</button>
                <button className="btn" disabled={busy} onClick={() => edit(r)}>Editar</button>
                <button className="btn" disabled={busy} onClick={() => run("Regla cambiada.", () => api(`/api/firewall/rules/${r.id}`, { method: "PUT", json: { ...without(r), enabled: !r.enabled } }))}>{r.enabled ? "Desactivar" : "Activar"}</button>
                <button className="btn danger" disabled={busy} onClick={() => { if (window.confirm("¿Eliminar esta regla?")) void run("Regla eliminada.", () => api(`/api/firewall/rules/${r.id}`, { method: "DELETE" })); }}>Eliminar</button></td></tr>)}
            {!sorted.length && <tr><td colSpan={9} className="unavailable">Sin reglas propias: se aplica el comportamiento normal</td></tr>}
          </tbody>
        </table></div>
        <p className="muted">Se aplica la primera regla que coincide, de arriba abajo. Sin reglas, los equipos autorizados salen a Internet y las redes internas no se ven entre sí. El acceso de administración al panel nunca se puede bloquear desde aquí.</p>
        <p className="muted">Para bloquear páginas web usa <Link className="link" href="/services/">Proxy, DNS e IDS</Link>: con el proxy filtrando sin configurar los equipos, la navegación pasa por él y no por estas reglas.</p>
      </section>
    </>
  );
}

export default function Page() {
  return <Shell><Firewall /></Shell>;
}
