"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { Shell } from "@/components/Shell";
import { api } from "@/lib/api";
import { errText, toList, toNetwork } from "@/lib/forms";
import { area, NAME, useRun } from "@/lib/useRun";

type Group = { id: number; name: string; networks: string[]; device_macs: string[]; description: string };
type Sched = { id: number; name: string; days: string[]; start: string; end: string };
type Dev = { id: number; mac: string; ip: string | null; hostname: string };

const DAYS: [string, string][] = [["Monday", "Lun"], ["Tuesday", "Mar"], ["Wednesday", "Mié"], ["Thursday", "Jue"], ["Friday", "Vie"], ["Saturday", "Sáb"], ["Sunday", "Dom"]];
const EMPTY_GROUP = { id: 0, name: "", networks: "", macs: [] as string[], description: "" };
const EMPTY_SCHED = { id: 0, name: "", days: DAYS.slice(0, 5).map(([d]) => d), start: "08:00", end: "18:00" };
const toggle = (list: string[], x: string) => (list.includes(x) ? list.filter((y) => y !== x) : [...list, x]);

function Groups() {
  const [groups, setGroups] = useState<Group[]>([]);
  const [scheds, setScheds] = useState<Sched[]>([]);
  const [devices, setDevices] = useState<Dev[]>([]);
  const [filter, setFilter] = useState("");
  const [group, setGroup] = useState(EMPTY_GROUP);
  const [sched, setSched] = useState(EMPTY_SCHED);
  const load = useCallback(() => {
    api<Group[]>("/api/acl/groups").then(setGroups).catch((e) => setMsg(errText(e)));
    api<Sched[]>("/api/acl/schedules").then(setScheds).catch(() => {});
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const { run, busy, setMsg, banner } = useRun(load);
  useEffect(() => { load(); api<Dev[]>("/api/devices").then(setDevices).catch(() => {}); }, [load]);

  const saveGroup = (e: React.FormEvent) => {
    e.preventDefault();
    void run("Grupo guardado.", async () => {
      const networks = toList(group.networks).map(toNetwork);
      if (!networks.length && !group.macs.length) throw new Error("Elige al menos un equipo o escribe una IP o red.");
      await api(group.id ? `/api/acl/groups/${group.id}` : "/api/acl/groups", { method: group.id ? "PUT" : "POST",
        json: { name: group.name, networks, device_macs: group.macs, description: group.description } });
      setGroup(EMPTY_GROUP);
    });
  };
  const saveSched = (e: React.FormEvent) => {
    e.preventDefault();
    void run("Horario guardado.", async () => {
      if (!sched.days.length) throw new Error("Elige al menos un día.");
      if (sched.end <= sched.start) throw new Error("La hora final debe ser posterior a la inicial. Para un horario nocturno crea dos: uno hasta las 23:59 y otro desde las 00:00.");
      await api(sched.id ? `/api/acl/schedules/${sched.id}` : "/api/acl/schedules", { method: sched.id ? "PUT" : "POST",
        json: { name: sched.name, days: DAYS.map(([d]) => d).filter((d) => sched.days.includes(d)), start: sched.start, end: sched.end } });
      setSched(EMPTY_SCHED);
    });
  };
  const remove = (kind: "groups" | "schedules", id: number, name: string) => {
    if (window.confirm(`¿Eliminar ${name}?`)) void run("Eliminado.", () => api(`/api/acl/${kind}/${id}`, { method: "DELETE" }));
  };
  const devLabel = (mac: string) => { const d = devices.find((x) => x.mac === mac); return d ? d.hostname || d.ip || mac : mac; };
  // Members that are no longer in the inventory stay visible, so that they can be removed.
  const choices: Dev[] = [...devices, ...group.macs.filter((m) => !devices.some((d) => d.mac === m)).map((m) => ({ id: -1, mac: m, ip: null, hostname: "" }))];
  const shown = choices.filter((d) => `${d.hostname} ${d.ip ?? ""} ${d.mac}`.toLowerCase().includes(filter.toLowerCase()));

  return (
    <>
      {banner}
      <section className="panel">
        <h2>Grupos de equipos</h2>
        <form onSubmit={saveGroup}>
          <div className="grid cols-3">
            <div>
              <label className="field">Nombre del grupo<input {...NAME} readOnly={group.id > 0} placeholder="ventas" value={group.name} onChange={(e) => setGroup({ ...group, name: e.target.value })} /></label>
              <label className="field">Descripción<input maxLength={500} value={group.description} onChange={(e) => setGroup({ ...group, description: e.target.value })} /></label>
            </div>
            <div className="field">Equipos
              <input placeholder="Buscar equipo…" value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="Buscar equipo" />
              <div style={{ maxHeight: 160, overflow: "auto", display: "grid", gap: 4 }}>
                {shown.map((d) => <label key={d.mac} className="check"><input type="checkbox" checked={group.macs.includes(d.mac)} onChange={() => setGroup({ ...group, macs: toggle(group.macs, d.mac) })} />
                  {d.hostname || d.mac} <span className="muted">{d.ip ?? "sin IP reservada"}</span></label>)}
                {!shown.length && <span>{devices.length ? "Ninguno coincide" : "Todavía no hay equipos en el inventario"}</span>}
              </div></div>
            <label className="field">IP o redes (una por línea)<textarea rows={5} style={area} placeholder={"192.168.10.50\n192.168.10.64/26"} value={group.networks} onChange={(e) => setGroup({ ...group, networks: e.target.value })} /></label>
          </div>
          <div className="row"><button className="btn primary" disabled={busy}>{group.id ? "Guardar grupo" : "Crear grupo"}</button>
            {group.id > 0 && <button type="button" className="btn" onClick={() => setGroup(EMPTY_GROUP)}>Cancelar</button>}</div>
        </form>
        <p className="muted">Un equipo sin IP reservada no cuenta en el grupo hasta que se le asigne una en <Link className="link" href="/devices/">Equipos</Link> o <Link className="link" href="/dhcp/">Servidor DHCP</Link>.</p>
        <div className="table-wrap"><table>
          <thead><tr><th>Grupo</th><th>Equipos</th><th>IP y redes</th><th>Descripción</th><th /></tr></thead>
          <tbody>
            {groups.map((g) => <tr key={g.id}><td className="primary">{g.name}</td><td>{g.device_macs.map(devLabel).join(", ") || "—"}</td><td className="tabular">{g.networks.join(", ") || "—"}</td><td className="muted">{g.description}</td>
              <td className="row"><button className="btn" disabled={busy} onClick={() => setGroup({ id: g.id, name: g.name, networks: g.networks.join("\n"), macs: g.device_macs, description: g.description })}>Editar</button>
                <button className="btn danger" disabled={busy} onClick={() => remove("groups", g.id, g.name)}>Eliminar</button></td></tr>)}
            {!groups.length && <tr><td colSpan={5} className="unavailable">Sin grupos</td></tr>}
          </tbody>
        </table></div>
      </section>

      <section className="panel">
        <h2>Horarios</h2>
        <form onSubmit={saveSched}>
          <div className="grid cols-3">
            <label className="field">Nombre del horario<input {...NAME} readOnly={sched.id > 0} placeholder="laboral" value={sched.name} onChange={(e) => setSched({ ...sched, name: e.target.value })} /></label>
            <label className="field">Desde<input type="time" required value={sched.start} onChange={(e) => setSched({ ...sched, start: e.target.value })} /></label>
            <label className="field">Hasta<input type="time" required value={sched.end} onChange={(e) => setSched({ ...sched, end: e.target.value })} /></label>
          </div>
          <div className="row">{DAYS.map(([d, label]) => <label key={d} className="check"><input type="checkbox" checked={sched.days.includes(d)} onChange={() => setSched({ ...sched, days: toggle(sched.days, d) })} />{label}</label>)}
            <button className="btn primary" disabled={busy}>{sched.id ? "Guardar horario" : "Crear horario"}</button>
            {sched.id > 0 && <button type="button" className="btn" onClick={() => setSched(EMPTY_SCHED)}>Cancelar</button>}</div>
        </form>
        <div className="table-wrap" style={{ marginTop: 12 }}><table>
          <thead><tr><th>Horario</th><th>Días</th><th>Horas</th><th /></tr></thead>
          <tbody>
            {scheds.map((s) => <tr key={s.id}><td className="primary">{s.name}</td><td>{DAYS.filter(([d]) => s.days.includes(d)).map(([, l]) => l).join(", ")}</td><td className="tabular">{s.start} – {s.end}</td>
              <td className="row"><button className="btn" disabled={busy} onClick={() => setSched(s)}>Editar</button>
                <button className="btn danger" disabled={busy} onClick={() => remove("schedules", s.id, s.name)}>Eliminar</button></td></tr>)}
            {!scheds.length && <tr><td colSpan={4} className="unavailable">Sin horarios</td></tr>}
          </tbody>
        </table></div>
        <p className="muted">Un grupo o un horario no hace nada por sí solo: úsalo en <Link className="link" href="/firewall/">Reglas del firewall</Link> o en las reglas de navegación de <Link className="link" href="/services/">Proxy, DNS e IDS</Link>. Las horas son las del reloj del servidor.</p>
      </section>
    </>
  );
}

export default function Page() {
  return <Shell><Groups /></Shell>;
}
