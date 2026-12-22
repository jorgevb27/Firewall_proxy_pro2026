"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { Shell } from "@/components/Shell";
import { api } from "@/lib/api";
import { cidrRange, errText, overlaps, plain, toIp, toList, toNetwork } from "@/lib/forms";
import { NAME, useRun, without } from "@/lib/useRun";

type Vlan = { id: number; vlan_id: number; parent: string; name: string; description: string };
type Iface = { id: number; name: string; role: string };
type Lan = { id: number; name: string; interface: string; network: string; gateway: string };
type Wan = { id: number; name: string; interface: string; address: string | null };
type Static = { id: number; destination: string; gateway: string | null; interface: string | null; metric: number };
type Pbr = { id: number; order: number; in_interface: string | null; src: string | null; dst: string | null; src_mac: string | null; protocol: string; dst_ports: string[]; wan_id: number; fallback: boolean; enabled: boolean; comment: string };
type Rule = { id: number; in_interface: string | null; out_interface: string | null };
type Dhcp = { scopes: { lan: string }[] };

const EMPTY_VLAN = { tag: "", parent: "", name: "", address: "" };
const EMPTY_STATIC = { destination: "", gateway: "", iface: "", metric: "100" };
const EMPTY_PBR = { in_interface: "", src: "", dst: "", protocol: "any", ports: "", wan: "", fallback: true, comment: "" };

function RoutesPage() {
  const [vlans, setVlans] = useState<Vlan[]>([]);
  const [ifaces, setIfaces] = useState<Iface[]>([]);
  const [lans, setLans] = useState<Lan[]>([]);
  const [wans, setWans] = useState<Wan[]>([]);
  const [statics, setStatics] = useState<Static[]>([]);
  const [pbr, setPbr] = useState<Pbr[]>([]);
  const [nics, setNics] = useState<{ name: string; up: boolean }[]>([]);
  const [vlan, setVlan] = useState(EMPTY_VLAN);
  const [route, setRoute] = useState(EMPTY_STATIC);
  const [rule, setRule] = useState(EMPTY_PBR);
  const load = useCallback(() => {
    Promise.all([api<Vlan[]>("/api/vlans"), api<Iface[]>("/api/interfaces"), api<Lan[]>("/api/lans"), api<Wan[]>("/api/wans"), api<Static[]>("/api/routes/static"), api<Pbr[]>("/api/routes/pbr")])
      .then(([v, i, l, w, s, p]) => { setVlans(v); setIfaces(i); setLans(l); setWans(w); setStatics(s); setPbr(p); }).catch((e) => setMsg(errText(e)));
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const { run, busy, setMsg, banner } = useRun(load);
  useEffect(() => { load(); api<{ name: string; up: boolean }[]>("/api/system/interfaces").then(setNics).catch(() => {}); }, [load]);

  const ifName = (n: string) => { const l = lans.find((x) => x.interface === n); const w = wans.find((x) => x.interface === n); return l ? `red ${l.name}` : w ? `Internet (${w.name})` : n; };
  // VLANs already created by the firewall also show up as cards: they cannot carry another VLAN.
  const parents = nics.filter((n) => !vlans.some((v) => v.name === n.name));

  const addVlan = (e: React.FormEvent) => {
    e.preventDefault();
    void run("VLAN creada con su red interna.", async () => {
      const tag = Number(vlan.tag);
      const iface = `vlan${tag}`;
      const range = cidrRange(vlan.address);
      const prefix = vlan.address.trim().split("/")[1];
      if (!range || Number(prefix) > 30 || range.ip === range.first || range.ip === range.last) throw new Error("Escribe la IP del firewall en la VLAN con máscara, por ejemplo 192.168.20.1/24.");
      if (wans.some((w) => w.interface === vlan.parent)) throw new Error(`${vlan.parent} se usa para Internet (WAN): elige la tarjeta que va al switch.`);
      if (vlans.some((v) => v.name === iface) || ifaces.some((i) => i.name === iface)) throw new Error(`La VLAN ${tag} ya existe.`);
      if (lans.some((l) => l.name === vlan.name)) throw new Error(`Ya hay una red llamada ${vlan.name}.`);
      const network = `${toIp(range.first)}/${prefix}`;
      const clash = [...lans.map((l) => ({ name: l.name, net: l.network })), ...wans.filter((w) => w.address).map((w) => ({ name: w.name, net: w.address as string }))].find((x) => overlaps(x.net, network));
      if (clash) throw new Error(`Ese rango de IP ya lo usa ${clash.name}.`);
      await api("/api/vlans", { method: "POST", json: { vlan_id: tag, parent: vlan.parent, name: iface } });
      await api("/api/interfaces", { method: "POST", json: { name: iface, role: "lan" } });
      await api("/api/lans", { method: "POST", json: { name: vlan.name, interface: iface, network, gateway: toIp(range.ip), vlan_id: tag } });
      setVlan(EMPTY_VLAN);
    });
  };
  const removeVlan = (v: Vlan) => {
    const nets = lans.filter((l) => l.interface === v.name);
    if (!window.confirm(`¿Eliminar la VLAN ${v.vlan_id}${nets.length ? ` y su red ${nets.map((n) => n.name).join(", ")}` : ""}?`)) return;
    void run("VLAN eliminada.", async () => {
      const [dhcp, rules] = await Promise.all([api<Dhcp>("/api/dhcp/settings"), api<Rule[]>("/api/firewall/rules")]);
      const used = [
        ...nets.filter((n) => dhcp.scopes.some((s) => s.lan === n.name)).map(() => "el servidor DHCP"),
        ...rules.filter((r) => r.in_interface === v.name || r.out_interface === v.name).map((r) => `la regla del firewall ${r.id}`),
        ...pbr.filter((r) => r.in_interface === v.name).map(() => "una regla de salida a Internet"),
        ...statics.filter((r) => r.interface === v.name).map((r) => `la ruta a ${r.destination}`),
      ];
      if (used.length) throw new Error(`No se puede: todavía se usa en ${[...new Set(used)].join(", ")}. Quítala de ahí primero.`);
      for (const n of nets) await api(`/api/lans/${n.id}`, { method: "DELETE" });
      const i = ifaces.find((x) => x.name === v.name);
      if (i) await api(`/api/interfaces/${i.id}`, { method: "DELETE" });
      await api(`/api/vlans/${v.id}`, { method: "DELETE" });
    });
  };
  const addStatic = (e: React.FormEvent) => {
    e.preventDefault();
    void run("Ruta añadida.", async () => {
      const destination = toNetwork(route.destination);
      if (destination.endsWith("/0")) throw new Error("La salida a Internet se define en Configurar red, no como ruta.");
      if (!route.gateway.trim() && !route.iface) throw new Error("Indica el router por el que se llega o la red de salida.");
      await api("/api/routes/static", { method: "POST", json: { destination, gateway: route.gateway.trim() || null, interface: route.iface || null, metric: Number(route.metric) } });
      setRoute(EMPTY_STATIC);
    });
  };
  const addPbr = (e: React.FormEvent) => {
    e.preventDefault();
    void run("Regla añadida.", async () => {
      const ports = toList(rule.ports);
      if (ports.length && rule.protocol === "any") throw new Error("Para indicar puertos elige TCP o UDP.");
      if (!rule.in_interface && !rule.src.trim() && !rule.dst.trim() && rule.protocol === "any") throw new Error("Indica al menos una red, IP o puerto: si no, afectaría a todo el tráfico.");
      await api("/api/routes/pbr", { method: "POST", json: {
        order: pbr.reduce((m, r) => Math.max(m, r.order), 0) + 10, in_interface: rule.in_interface || null, src: rule.src.trim() ? toNetwork(rule.src) : null, dst: rule.dst.trim() ? toNetwork(rule.dst) : null,
        protocol: rule.protocol, dst_ports: ports, wan_id: Number(rule.wan), fallback: rule.fallback, comment: plain(rule.comment) } });
      setRule(EMPTY_PBR);
    });
  };
  const remove = (path: string, text: string) => { if (window.confirm(text)) void run("Eliminado.", () => api(path, { method: "DELETE" })); };
  const declared = ifaces.map((i) => <option key={i.id} value={i.name}>{ifName(i.name)}</option>);

  return (
    <>
      {banner}
      <section className="panel">
        <h2>VLAN</h2>
        <form onSubmit={addVlan}>
          <div className="grid cols-4">
            <label className="field">Número de VLAN<input type="number" min={1} max={4094} required placeholder="20" value={vlan.tag} onChange={(e) => setVlan({ ...vlan, tag: e.target.value })} /></label>
            <label className="field">Tarjeta conectada al switch<select required value={vlan.parent} onChange={(e) => setVlan({ ...vlan, parent: e.target.value })}><option value="">Elige una tarjeta…</option>{parents.map((n) => <option key={n.name} value={n.name}>{n.name} · {n.up ? "conectada" : "apagada o sin cable"}</option>)}</select></label>
            <label className="field">Nombre de la red<input {...NAME} placeholder="invitados" value={vlan.name} onChange={(e) => setVlan({ ...vlan, name: e.target.value })} /></label>
            <label className="field">IP del firewall en la VLAN<input required placeholder="192.168.20.1/24" value={vlan.address} onChange={(e) => setVlan({ ...vlan, address: e.target.value })} /></label>
          </div>
          <button className="btn primary" disabled={busy}>Crear VLAN</button>
        </form>
        <p className="muted">El puerto del switch debe estar en modo «trunk» con esa VLAN etiquetada. Para repartir IP en ella, actívala en <Link className="link" href="/dhcp/">Servidor DHCP</Link>.</p>
        <div className="table-wrap"><table>
          <thead><tr><th>VLAN</th><th>Tarjeta</th><th>Red</th><th>Rango</th><th>IP del firewall</th><th /></tr></thead>
          <tbody>
            {vlans.map((v) => { const l = lans.find((x) => x.interface === v.name); return <tr key={v.id}><td className="primary">{v.vlan_id}</td><td>{v.parent}</td><td>{l?.name ?? "sin red"}</td><td className="tabular">{l?.network ?? "—"}</td><td className="tabular">{l?.gateway ?? "—"}</td>
              <td><button className="btn danger" disabled={busy} onClick={() => removeVlan(v)}>Eliminar</button></td></tr>; })}
            {!vlans.length && <tr><td colSpan={6} className="unavailable">Sin VLAN</td></tr>}
          </tbody>
        </table></div>
      </section>

      <section className="panel">
        <h2>Rutas estáticas</h2>
        <form onSubmit={addStatic}>
          <div className="grid cols-4">
            <label className="field">Red de destino<input required placeholder="10.50.0.0/16" value={route.destination} onChange={(e) => setRoute({ ...route, destination: e.target.value })} /></label>
            <label className="field">A través del router<input placeholder="192.168.10.254" value={route.gateway} onChange={(e) => setRoute({ ...route, gateway: e.target.value })} /></label>
            <label className="field">Red de salida<select value={route.iface} onChange={(e) => setRoute({ ...route, iface: e.target.value })}><option value="">Automática</option>{declared}</select></label>
            <label className="field">Prioridad (menor = preferida)<input type="number" min={0} max={65535} required value={route.metric} onChange={(e) => setRoute({ ...route, metric: e.target.value })} /></label>
          </div>
          <button className="btn primary" disabled={busy}>Añadir ruta</button>
        </form>
        <p className="muted">Solo hacen falta para llegar a redes que están detrás de otro router.</p>
        <div className="table-wrap"><table>
          <thead><tr><th>Destino</th><th>Router</th><th>Salida</th><th>Prioridad</th><th /></tr></thead>
          <tbody>
            {statics.map((r) => <tr key={r.id}><td className="primary tabular">{r.destination}</td><td className="tabular">{r.gateway ?? "—"}</td><td>{r.interface ? ifName(r.interface) : "automática"}</td><td className="tabular">{r.metric}</td>
              <td><button className="btn danger" disabled={busy} onClick={() => remove(`/api/routes/static/${r.id}`, `¿Eliminar la ruta a ${r.destination}?`)}>Eliminar</button></td></tr>)}
            {!statics.length && <tr><td colSpan={5} className="unavailable">Sin rutas estáticas</td></tr>}
          </tbody>
        </table></div>
      </section>

      <section className="panel">
        <h2>Elegir por qué Internet sale cada tráfico</h2>
        {wans.length < 2 ? <p className="muted">Solo tiene sentido con dos o más conexiones a Internet. Ahora hay {wans.length}: añádelas en <Link className="link" href="/setup/">Configurar red</Link>.</p> :
          <form onSubmit={addPbr}>
            <div className="grid cols-4">
              <label className="field">Desde la red<select value={rule.in_interface} onChange={(e) => setRule({ ...rule, in_interface: e.target.value })}><option value="">Cualquiera</option>{lans.map((l) => <option key={l.id} value={l.interface}>{l.name}</option>)}</select></label>
              <label className="field">Desde la IP o red<input placeholder="192.168.10.50" value={rule.src} onChange={(e) => setRule({ ...rule, src: e.target.value })} /></label>
              <label className="field">Hacia la IP o red<input value={rule.dst} onChange={(e) => setRule({ ...rule, dst: e.target.value })} /></label>
              <label className="field">Sale por<select required value={rule.wan} onChange={(e) => setRule({ ...rule, wan: e.target.value })}><option value="">Elige…</option>{wans.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}</select></label>
              <label className="field">Protocolo<select value={rule.protocol} onChange={(e) => setRule({ ...rule, protocol: e.target.value })}><option value="any">Todos</option><option value="tcp">TCP</option><option value="udp">UDP</option></select></label>
              <label className="field">Puertos de destino<input placeholder="443" value={rule.ports} onChange={(e) => setRule({ ...rule, ports: e.target.value })} /></label>
              <label className="field">Comentario<input maxLength={64} value={rule.comment} onChange={(e) => setRule({ ...rule, comment: e.target.value })} /></label>
            </div>
            <div className="row"><label className="check"><input type="checkbox" checked={rule.fallback} onChange={(e) => setRule({ ...rule, fallback: e.target.checked })} />Si esa conexión cae, usar otra</label>
              <button className="btn primary" disabled={busy}>Añadir regla de salida</button></div>
          </form>}
        {pbr.length > 0 && <div className="table-wrap" style={{ marginTop: 12 }}><table>
          <thead><tr><th>Orden</th><th>Desde</th><th>Hacia</th><th>Servicio</th><th>Sale por</th><th>Si cae</th><th>Comentario</th><th /></tr></thead>
          <tbody>
            {[...pbr].sort((a, b) => a.order - b.order || a.id - b.id).map((r) => <tr key={r.id} style={{ opacity: r.enabled ? 1 : 0.5 }}><td className="tabular">{r.order}</td>
              <td className="primary">{[r.in_interface && ifName(r.in_interface), r.src_mac, r.src].filter(Boolean).join(" + ") || "cualquiera"}</td><td className="tabular">{r.dst ?? "cualquiera"}</td><td>{r.protocol === "any" ? "todo" : `${r.protocol.toUpperCase()} ${r.dst_ports.join(", ")}`}</td>
              <td>{wans.find((w) => w.id === r.wan_id)?.name ?? `WAN ${r.wan_id} (no existe)`}</td><td>{r.fallback ? "usa otra" : "se corta"}</td><td className="muted">{r.comment}</td>
              <td className="row"><button className="btn" disabled={busy} onClick={() => run("Regla cambiada.", () => api(`/api/routes/pbr/${r.id}`, { method: "PUT", json: { ...without(r), enabled: !r.enabled } }))}>{r.enabled ? "Desactivar" : "Activar"}</button>
                <button className="btn danger" disabled={busy} onClick={() => remove(`/api/routes/pbr/${r.id}`, "¿Eliminar esta regla?")}>Eliminar</button></td></tr>)}
          </tbody>
        </table></div>}
      </section>
    </>
  );
}

export default function Page() {
  return <Shell><RoutesPage /></Shell>;
}
