"use client";

import { useEffect, useState } from "react";
import { Shell } from "@/components/Shell";
import { EventsTable } from "@/components/widgets";
import { api } from "@/lib/api";
import { useLive } from "@/lib/live";
import type { EventItem } from "@/lib/types";

function Events() {
  const { events: liveEvents } = useLive();
  const [rows, setRows] = useState<EventItem[]>([]);
  const [type, setType] = useState("");
  const [severity, setSeverity] = useState("");

  useEffect(() => {
    const qs = new URLSearchParams();
    if (type) qs.set("type", type);
    if (severity) qs.set("severity", severity);
    qs.set("limit", "300");
    api<EventItem[]>(`/api/events?${qs}`).then(setRows).catch(() => setRows([]));
  }, [type, severity, liveEvents.length]); // new live events refresh the list

  return (
    <div className="panel">
      <h2>Eventos</h2>
      <div className="row" style={{ marginBottom: 12 }}>
        <select value={type} onChange={(e) => setType(e.target.value)} aria-label="Tipo">
          <option value="">Todos los tipos</option><option value="wan.">WAN</option><option value="device.">Equipos</option>
          <option value="config.">Configuración</option><option value="system.">Sistema</option><option value="service.">Servicios</option><option value="auth.">Autenticación</option>
        </select>
        <select value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Severidad">
          <option value="">Todas</option><option value="critical">Crítica</option><option value="high">Alta</option><option value="warning">Advertencia</option><option value="info">Info</option>
        </select>
      </div>
      <EventsTable events={rows} />
    </div>
  );
}

export default function Page() {
  return <Shell><Events /></Shell>;
}
