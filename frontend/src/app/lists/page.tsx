"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { StatusBadge } from "@/components/charts";
import { Shell } from "@/components/Shell";
import { api } from "@/lib/api";
import { errText } from "@/lib/forms";
import { dateTime } from "@/lib/format";
import { area, NAME, useRun, without } from "@/lib/useRun";

type List = { id: number; name: string; description: string; domains: string[] };
type Feed = { url: string; updated_at?: string | null; error?: string | null };
type Dns = { enabled: boolean; blocked_domain_lists: string[] } & Record<string, unknown>;

const EMPTY = { id: 0, name: "", description: "", text: "" };

function Lists() {
  const [lists, setLists] = useState<List[]>([]);
  const [dns, setDns] = useState<Dns | null>(null);
  const [feeds, setFeeds] = useState<Record<string, Feed>>({});
  const [form, setForm] = useState(EMPTY);
  const load = useCallback(() => {
    api<List[]>("/api/domain-lists").then(setLists).catch((e) => setMsg(errText(e)));
    api<Dns>("/api/dns/settings").then(setDns).catch(() => {});
    api<Record<string, Feed>>("/api/domain-lists/feeds").then(setFeeds).catch(() => {});
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const { run, busy, setMsg, banner } = useRun(load);
  useEffect(() => { load(); }, [load]);

  const save = (e: React.FormEvent) => {
    e.preventDefault();
    void run("Lista guardada.", async () => {
      if (!form.text.trim()) throw new Error("Escribe al menos un dominio.");
      let id = form.id;
      const old = lists.find((l) => l.id === id);
      if (!old) id = (await api<List>("/api/domain-lists", { method: "POST", json: { name: form.name, description: form.description } })).id;
      else if (old.description !== form.description) await api(`/api/domain-lists/${id}`, { method: "PUT", json: { ...without(old), description: form.description } });
      const r = await api<{ domains: number; rejected_lines: number }>(`/api/domain-lists/${id}/import`, { method: "POST", json: { text: form.text, mode: "replace" } });
      setForm(EMPTY);
      return `Lista guardada con ${r.domains} dominios${r.rejected_lines ? `; ${r.rejected_lines} líneas no eran válidas y se han ignorado` : ""}.`;
    });
  };
  const readFile = async (file: File | undefined) => {
    if (!file) return;
    if (file.size > 20_000_000) { setMsg("El archivo supera 20 MB."); return; }
    const text = await file.text();
    setForm((f) => ({ ...f, text: f.text.trim() ? `${f.text.trimEnd()}\n${text}` : text }));
  };
  const toggleDns = (l: List, on: boolean) => run(on ? "La lista se bloqueará en toda la red." : "La lista ya no se bloqueará en toda la red.", async () => {
    const current = await api<Dns>("/api/dns/settings"); // another screen may have changed the rest
    const rest = current.blocked_domain_lists.filter((n) => n !== l.name);
    await api("/api/dns/settings", { method: "PUT", json: { ...current, blocked_domain_lists: on ? [...rest, l.name] : rest } });
  });

  return (
    <>
      {banner}
      <section className="panel">
        <h2>{form.id ? `Editar lista ${form.name}` : "Nueva lista de dominios"}</h2>
        <form onSubmit={save}>
          <div className="grid cols-3">
            <div>
              <label className="field">Nombre<input {...NAME} readOnly={form.id > 0} placeholder="redes-sociales" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></label>
              <label className="field">Descripción<input maxLength={500} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></label>
              <label className="field">Añadir desde un archivo de texto<input type="file" accept=".txt,.csv,.hosts,text/plain" onChange={(e) => { void readFile(e.target.files?.[0]); e.target.value = ""; }} /></label>
            </div>
            <label className="field" style={{ gridColumn: "span 2" }}>Dominios (uno por línea)<textarea rows={9} style={area} placeholder={"facebook.com\ninstagram.com"} value={form.text} onChange={(e) => setForm({ ...form, text: e.target.value })} /></label>
          </div>
          <div className="row"><button className="btn primary" disabled={busy}>{form.id ? "Guardar lista" : "Crear lista"}</button>
            {form.id > 0 && <button type="button" className="btn" onClick={() => setForm(EMPTY)}>Cancelar</button>}</div>
        </form>
        <p className="muted">Cada dominio incluye sus subdominios. También acepta listas descargadas en formato «hosts» o de bloqueadores de anuncios.</p>
      </section>

      <section className="panel">
        <h2>Listas {dns && <StatusBadge status={dns.enabled ? "good" : "warning"} label={dns.enabled ? "DNS habilitado" : "DNS desactivado"} />}</h2>
        <div className="table-wrap"><table>
          <thead><tr><th>Lista</th><th>Dominios</th><th>Descripción</th><th>Bloquear en toda la red</th><th /></tr></thead>
          <tbody>
            {lists.map((l) => <tr key={l.id}><td className="primary">{l.name}</td><td className="tabular" title={l.domains.slice(0, 20).join("\n")}>{l.domains.length}</td><td className="muted">{l.description}{feeds[l.name] && <><br />Se actualiza sola cada día. Última vez: {feeds[l.name].updated_at ? dateTime(feeds[l.name].updated_at) : "todavía ninguna"}.
              {feeds[l.name].error && <> <StatusBadge status="warning" label="Falló la última actualización" /> {feeds[l.name].error}. Se mantiene la lista anterior.</>}</>}</td>
              <td><label className="check"><input type="checkbox" disabled={busy || !dns} checked={dns?.blocked_domain_lists.includes(l.name) ?? false} onChange={(e) => void toggleDns(l, e.target.checked)} aria-label={`Bloquear ${l.name} en toda la red`} />{dns?.blocked_domain_lists.includes(l.name) ? "Sí" : "No"}</label></td>
              <td className="row"><button className="btn" disabled={busy} onClick={() => { setForm({ id: l.id, name: l.name, description: l.description, text: l.domains.join("\n") }); window.scrollTo({ top: 0 }); }}>Editar</button>
                <button className="btn danger" disabled={busy} onClick={() => { if (window.confirm(`¿Eliminar la lista ${l.name}?`)) void run("Lista eliminada.", () => api(`/api/domain-lists/${l.id}`, { method: "DELETE" })); }}>Eliminar</button></td></tr>)}
            {!lists.length && <tr><td colSpan={5} className="unavailable">Sin listas</td></tr>}
          </tbody>
        </table></div>
        {Object.keys(feeds).length > 0 && <p className="muted">Si una lista automática bloquea una página buena, añade su dominio a la lista «permitidos» y aplica los cambios: se desbloquea en unos minutos y no vuelve a entrar.</p>}
        <p className="muted">«Bloquear en toda la red» usa el DNS del firewall, que debe estar habilitado. Para bloquear solo a un grupo o en un horario, usa la lista en una regla de navegación. Ambas cosas están en <Link className="link" href="/services/">Proxy, DNS e IDS</Link>.</p>
      </section>
    </>
  );
}

export default function Page() {
  return <Shell><Lists /></Shell>;
}
