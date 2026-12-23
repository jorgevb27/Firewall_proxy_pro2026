"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { StatusBadge } from "@/components/charts";
import { NetTools } from "@/components/NetTools";
import { type Nic, NicSelect } from "@/components/NicSelect";
import { configChanged } from "@/components/PendingBar";
import { Shell } from "@/components/Shell";
import { api } from "@/lib/api";
import { cidrRange, errText, overlaps, toIp, toList } from "@/lib/forms";

type Iface = { id: number; name: string; role: string; description: string };
type Wan = { id: number; name: string; interface: string; gateway: string; address: string | null; manage_address: boolean; enabled: boolean } & Record<string, unknown>;
type Lan = { id: number; name: string; interface: string; network: string; gateway: string } & Record<string, unknown>;
type Nat = { id: number; wan_id: number | null };
type Firewall = { deny_unknown_devices: boolean; device_binding: string; management_cidrs: string[] } & Record<string, unknown>;
type Preview = { version: number; valid: boolean; errors: string[]; nftables: string | null; routing: string | null };
type Device = { id: number; status: string };

const EMPTY_WAN = { id: 0, name: "internet", interface: "", manual: true, address: "", gateway: "", enabled: true };
const EMPTY_LAN = { id: 0, name: "red-interna", interface: "", address: "" };

function without<T extends { id: number }>(row: T): Omit<T, "id"> {
  const { id: _id, ...rest } = row;
  return rest;
}

function Setup() {
  const [nics, setNics] = useState<Nic[]>([]);
  const [ifaces, setIfaces] = useState<Iface[]>([]);
  const [wans, setWans] = useState<Wan[]>([]);
  const [lans, setLans] = useState<Lan[]>([]);
  const [fw, setFw] = useState<Firewall | null>(null);
  const [mgmt, setMgmt] = useState("");
  const [authorized, setAuthorized] = useState(0);
  const [wan, setWan] = useState(EMPTY_WAN);
  const [lan, setLan] = useState(EMPTY_LAN);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [detecting, setDetecting] = useState(false);

  const load = useCallback(async () => {
    try {
      const [i, w, l, f] = await Promise.all([
        api<Iface[]>("/api/interfaces"), api<Wan[]>("/api/wans"), api<Lan[]>("/api/lans"), api<Firewall>("/api/firewall/settings"),
      ]);
      setIfaces(i); setWans(w); setLans(l); setFw(f); setMgmt(f.management_cidrs.join("\n"));
    } catch (e) {
      setMsg(errText(e));
    }
    api<Nic[]>("/api/system/interfaces").then(setNics).catch((e) => setMsg(`No se pudieron leer las tarjetas de red: ${errText(e)}`));
    api<Device[]>("/api/devices?status=authorized").then((d) => setAuthorized(d.length)).catch(() => {});
  }, []);
  useEffect(() => { void load(); }, [load]);

  const detect = async () => {
    setDetecting(true);
    try {
      setNics(await api<Nic[]>("/api/system/interfaces/detect", { method: "POST" }));
    } catch (e) {
      setMsg(`No se pudieron actualizar las tarjetas: ${errText(e)}`);
    } finally {
      setDetecting(false);
    }
  };

  const run = async (fn: () => Promise<string>) => {
    setBusy(true);
    setMsg(null);
    try {
      setMsg(await fn());
    } catch (e) {
      setMsg(errText(e));
    } finally {
      setBusy(false);
      setPreview(null);
      configChanged();
      void load();
    }
  };

  /** WAN/LAN need their card declared with a role: the form does it, so there is one step less. */
  const declare = async (name: string, role: "wan" | "lan") => {
    const current = ifaces.find((i) => i.name === name);
    if (!current) await api("/api/interfaces", { method: "POST", json: { name, role } });
    else if (current.role !== role && !(role === "lan" && current.role !== "wan")) {
      await api(`/api/interfaces/${current.id}`, { method: "PUT", json: { ...without(current), role } });
    }
  };
  const undeclare = async (name: string) => {
    const current = ifaces.find((i) => i.name === name);
    if (current) await api(`/api/interfaces/${current.id}`, { method: "DELETE" });
  };

  const saveWan = (e: React.FormEvent) => {
    e.preventDefault();
    void run(async () => {
      if (lans.some((l) => l.interface === wan.interface)) throw new Error(`${wan.interface} ya se usa como red interna (LAN).`);
      if (wans.some((w) => w.interface === wan.interface && w.id !== wan.id)) throw new Error(`${wan.interface} ya se usa en otra WAN.`);
      const address = wan.address.trim();
      if (address && !cidrRange(address)) throw new Error("La IP de la WAN debe llevar máscara, por ejemplo 192.168.1.2/24.");
      if (wan.manual) {
        const range = cidrRange(address);
        if (!range) throw new Error("Escribe la IP manual con máscara, por ejemplo 192.168.1.2/24.");
        const prefix = Number(address.split("/")[1]);
        if (prefix < 31 && (range.ip === range.first || range.ip === range.last)) throw new Error("Esa IP es la de la red o la de difusión: elige otra, por ejemplo 192.168.1.2/24.");
        if (toIp(range.ip) === wan.gateway.trim()) throw new Error("La IP de la tarjeta y la del router no pueden ser la misma.");
        if (!overlaps(`${wan.gateway.trim()}/32`, address)) throw new Error("El router no está en la misma red que esa IP: revisa la IP, la máscara y el router.");
      }
      const clash = address ? lans.find((l) => overlaps(address, l.network)) : undefined;
      if (clash) throw new Error(`La WAN y la red interna ${clash.name} usan el mismo rango de IP.`);
      const old = wans.find((w) => w.id === wan.id);
      const json = { ...(old ? without(old) : {}), name: wan.name, interface: wan.interface, gateway: wan.gateway.trim(), address: address || null, manage_address: wan.manual, enabled: wan.enabled };
      await declare(wan.interface, "wan");
      await api(old ? `/api/wans/${old.id}` : "/api/wans", { method: old ? "PUT" : "POST", json });
      if (old && old.interface !== wan.interface) await undeclare(old.interface);
      setWan(EMPTY_WAN);
      return "Conexión a Internet guardada. Todavía no está aplicada.";
    });
  };

  const saveLan = (e: React.FormEvent) => {
    e.preventDefault();
    void run(async () => {
      const range = cidrRange(lan.address);
      const prefix = lan.address.trim().split("/")[1];
      if (!range) throw new Error("Escribe la IP del firewall con máscara, por ejemplo 192.168.10.1/24.");
      if (Number(prefix) > 30 || range.ip === range.first || range.ip === range.last) throw new Error("Esa IP no puede usarse para un equipo: prueba con la primera de la red, por ejemplo 192.168.10.1/24.");
      if (wans.some((w) => w.interface === lan.interface)) throw new Error(`${lan.interface} ya se usa para Internet (WAN).`);
      const network = `${toIp(range.first)}/${prefix}`;
      const clash = wans.find((w) => w.address && overlaps(w.address, network));
      if (clash) throw new Error(`La red interna no puede usar el mismo rango de IP que la WAN ${clash.name}.`);
      const old = lans.find((l) => l.id === lan.id);
      const json = { ...(old ? without(old) : {}), name: lan.name, interface: lan.interface, network, gateway: toIp(range.ip) };
      await declare(lan.interface, "lan");
      await api(old ? `/api/lans/${old.id}` : "/api/lans", { method: old ? "PUT" : "POST", json });
      if (old && old.interface !== lan.interface && !lans.some((l) => l.id !== old.id && l.interface === old.interface)) await undeclare(old.interface);
      setLan(EMPTY_LAN);
      return "Red interna guardada. Todavía no está aplicada.";
    });
  };

  const removeWan = (w: Wan) => {
    if (!window.confirm(`¿Eliminar la conexión a Internet ${w.name}?`)) return;
    void run(async () => {
      const nat = (await api<Nat[]>("/api/nat")).filter((n) => n.wan_id === w.id); // would point to a missing WAN
      await api(`/api/wans/${w.id}`, { method: "DELETE" });
      for (const n of nat) await api(`/api/nat/${n.id}`, { method: "DELETE" });
      await undeclare(w.interface);
      return "Conexión a Internet eliminada, junto con sus reglas NAT.";
    });
  };
  const removeLan = (l: Lan) => {
    if (!window.confirm(`¿Eliminar la red interna ${l.name}?`)) return;
    void run(async () => {
      await api(`/api/lans/${l.id}`, { method: "DELETE" });
      if (!lans.some((x) => x.id !== l.id && x.interface === l.interface)) await undeclare(l.interface);
      return "Red interna eliminada.";
    });
  };

  const saveFw = () => run(async () => {
    const management_cidrs = toList(mgmt);
    if (!management_cidrs.length) throw new Error("Indica al menos una red de administración: sin ella perderías el acceso.");
    await api("/api/firewall/settings", { method: "PUT", json: { ...fw, management_cidrs } });
    return "Acceso guardado. Todavía no está aplicado.";
  });

  const review = async () => {
    setBusy(true);
    try {
      setPreview(await api<Preview>("/api/config/preview"));
    } catch (e) {
      setMsg(errText(e));
    } finally {
      setBusy(false);
    }
  };

  const steps = [
    { ok: wans.length > 0, label: "Internet (WAN)" }, { ok: lans.length > 0, label: "Red interna (LAN)" },
    { ok: authorized > 0, label: "Equipos autorizados" },
  ];

  return (
    <>
      {msg && <div className="pending" role="status"><span>{msg}</span><button className="btn" onClick={() => setMsg(null)}>Cerrar</button></div>}
      <section className="panel">
        <h2>Puesta en marcha</h2>
        <div className="row">{steps.map((s) => <span key={s.label} className="row">{s.label} <StatusBadge status={s.ok ? "good" : "warning"} label={s.ok ? "Listo" : "Falta"} /></span>)}</div>
        <p className="muted">Orden: 1) Internet · 2) red interna · 3) <Link className="link" href="/dhcp/">Servidor DHCP</Link> si quieres repartir IP · 4) revisar y «Aplicar cambios» arriba y «Confirmar» antes de 120 s · 5) autorizar en <Link className="link" href="/devices/">Equipos</Link> y aplicar otra vez · 6) <Link className="link" href="/services/">Proxy, DNS e IDS</Link>.</p>
      </section>

      <section className="panel">
        <h2>1. Internet (WAN)</h2>
        <form onSubmit={saveWan}>
          <div className="grid cols-4">
            <label className="field">Nombre<input value={wan.name} onChange={(e) => setWan({ ...wan, name: e.target.value })} pattern="[A-Za-z0-9][A-Za-z0-9_\-]{0,31}" title="Letras, números, - y _ (sin espacios)" required /></label>
            <NicSelect label="Tarjeta conectada al router" required value={wan.interface} nics={nics} onChange={(v) => setWan({ ...wan, interface: v })} onRefresh={detect} refreshing={detecting} />
            <label className="field">Cómo tiene la IP<select value={wan.manual ? "manual" : "system"} onChange={(e) => setWan({ ...wan, manual: e.target.value === "manual" })}>
              <option value="manual">IP manual: la pone este panel</option><option value="system">La que ya tiene en Ubuntu (DHCP o fija)</option></select></label>
            <label className="field">{wan.manual ? "IP manual de esta tarjeta" : "IP actual (vacío si es DHCP)"}<input required={wan.manual} value={wan.address} placeholder="192.168.1.2/24" onChange={(e) => setWan({ ...wan, address: e.target.value })} /></label>
            <label className="field">IP del router (puerta de enlace)<input value={wan.gateway} placeholder="192.168.1.1" onChange={(e) => setWan({ ...wan, gateway: e.target.value })} required /></label>
          </div>
          <div className="row">
            <label className="check"><input type="checkbox" checked={wan.enabled} onChange={(e) => setWan({ ...wan, enabled: e.target.checked })} />Habilitada</label>
            <button className="btn primary" disabled={busy}>{wan.id ? "Guardar cambios" : "Añadir WAN"}</button>
            {wan.id > 0 && <button type="button" className="btn" onClick={() => setWan(EMPTY_WAN)}>Cancelar</button>}
          </div>
        </form>
        <p className="muted">{wan.manual
          ? "Al aplicar, la tarjeta recibe esa IP y la conserva al reiniciar. Usa una que esté libre en la red del router. Si no confirmas antes de 120 s, se quita."
          : "El panel no toca la IP: la tarjeta ya debe tenerla en Ubuntu. Escríbela aquí, o déjala vacía si la recibe por DHCP."}</p>
        <div className="table-wrap"><table>
          <thead><tr><th>Nombre</th><th>Tarjeta</th><th>IP</th><th>Router</th><th>Estado</th><th /></tr></thead>
          <tbody>
            {wans.map((w) => <tr key={w.id}>
              <td className="primary">{w.name}</td><td>{w.interface}</td><td className="tabular">{w.address ?? "DHCP"}{w.manage_address ? " · manual" : " · de Ubuntu"}</td><td className="tabular">{w.gateway}</td><td>{w.enabled ? "Habilitada" : "Deshabilitada"}</td>
              <td className="row"><button className="btn" disabled={busy} onClick={() => setWan({ id: w.id, name: w.name, interface: w.interface, manual: w.manage_address, address: w.address ?? "", gateway: w.gateway, enabled: w.enabled })}>Editar</button>
                <button className="btn danger" disabled={busy} onClick={() => removeWan(w)}>Eliminar</button></td></tr>)}
            {!wans.length && <tr><td colSpan={6} className="unavailable">Sin conexión a Internet definida</td></tr>}
          </tbody>
        </table></div>
      </section>

      <NetTools nics={nics} onRefresh={detect} refreshing={detecting} />

      <section className="panel">
        <h2>2. Red interna (LAN)</h2>
        <form onSubmit={saveLan}>
          <div className="grid cols-3">
            <label className="field">Nombre<input value={lan.name} onChange={(e) => setLan({ ...lan, name: e.target.value })} pattern="[A-Za-z0-9][A-Za-z0-9_\-]{0,31}" title="Letras, números, - y _ (sin espacios)" required /></label>
            <NicSelect label="Tarjeta conectada al switch" required value={lan.interface} nics={nics} onChange={(v) => setLan({ ...lan, interface: v })} onRefresh={detect} refreshing={detecting} />
            <label className="field">IP del firewall en esta red<input value={lan.address} placeholder="192.168.10.1/24" onChange={(e) => setLan({ ...lan, address: e.target.value })} required /></label>
          </div>
          <div className="row">
            <button className="btn primary" disabled={busy}>{lan.id ? "Guardar cambios" : "Añadir LAN"}</button>
            {lan.id > 0 && <button type="button" className="btn" onClick={() => setLan(EMPTY_LAN)}>Cancelar</button>}
          </div>
        </form>
        <p className="muted">Los equipos usarán esa IP como puerta de enlace. Para que reciban su IP automáticamente, activa el <Link className="link" href="/dhcp/">Servidor DHCP</Link>.</p>
        <div className="table-wrap"><table>
          <thead><tr><th>Nombre</th><th>Tarjeta</th><th>Red</th><th>IP del firewall</th><th /></tr></thead>
          <tbody>
            {lans.map((l) => <tr key={l.id}>
              <td className="primary">{l.name}</td><td>{l.interface}</td><td className="tabular">{l.network}</td><td className="tabular">{l.gateway}</td>
              <td className="row"><button className="btn" disabled={busy} onClick={() => setLan({ id: l.id, name: l.name, interface: l.interface, address: `${l.gateway}/${l.network.split("/")[1]}` })}>Editar</button>
                <button className="btn danger" disabled={busy} onClick={() => removeLan(l)}>Eliminar</button></td></tr>)}
            {!lans.length && <tr><td colSpan={5} className="unavailable">Sin red interna definida</td></tr>}
          </tbody>
        </table></div>
      </section>

      {fw && <section className="panel">
        <h2>Acceso y equipos desconocidos</h2>
        <div className="grid cols-3">
          <label className="field">Redes que pueden administrar el firewall (una por línea)
            <textarea rows={3} value={mgmt} onChange={(e) => setMgmt(e.target.value)} style={{ background: "var(--panel-2)", color: "var(--text-primary)", border: "1px solid var(--border)", borderRadius: 8, padding: 8 }} /></label>
          <label className="field">Cómo se reconoce un equipo autorizado
            <select value={fw.device_binding} onChange={(e) => setFw({ ...fw, device_binding: e.target.value })}>
              <option value="ip_mac">Por IP y MAC (IP fija o reservada, más seguro)</option><option value="mac">Por MAC (si las IP cambian)</option><option value="ip">Por IP</option>
            </select></label>
          <div><label className="check"><input type="checkbox" checked={fw.deny_unknown_devices} onChange={(e) => setFw({ ...fw, deny_unknown_devices: e.target.checked })} />Dejar sin Internet a los equipos no autorizados</label></div>
        </div>
        <p className="muted">Si quitas de la lista la red desde la que estás conectado, perderás el acceso a este panel.</p>
        <button className="btn primary" disabled={busy} onClick={saveFw}>Guardar acceso</button>
      </section>}

      <section className="panel">
        <h2>Revisar antes de aplicar</h2>
        <button className="btn" disabled={busy} onClick={review}>Comprobar configuración</button>
        {preview && <div style={{ marginTop: 12 }}>
          <StatusBadge status={preview.valid ? "good" : "critical"} label={preview.valid ? "Correcta: ya puedes aplicar" : "Hay errores"} />
          <ul className="error">{preview.errors.map((x) => <li key={x}>{x}</li>)}</ul>
          {preview.valid && <details><summary>Ver reglas y rutas que se cargarán</summary>
            <pre style={{ overflow: "auto", maxHeight: 420, fontSize: 12 }}>{preview.nftables}{"\n\n# Rutas\n"}{preview.routing}</pre></details>}
        </div>}
      </section>
    </>
  );
}

export default function Page() {
  return <Shell><Setup /></Shell>;
}
