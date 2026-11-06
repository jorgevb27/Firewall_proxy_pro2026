"use client";

import { useEffect, useState } from "react";
import { StatusBadge, TimeSeriesChart } from "@/components/charts";
import { Shell } from "@/components/Shell";
import { wanStatus } from "@/components/widgets";
import { api, ApiError } from "@/lib/api";
import { bps, pct, time } from "@/lib/format";
import { useLive } from "@/lib/live";
import type { HistoryPoint } from "@/lib/types";

function WanPage() {
  const { overview } = useLive();
  const [history, setHistory] = useState<HistoryPoint[]>([]);
  const [msg, setMsg] = useState<string | null>(null);
  useEffect(() => {
    api<HistoryPoint[]>("/api/monitoring/history?minutes=60").then(setHistory).catch(() => setHistory([]));
  }, [overview?.generated_at]);

  const force = async (id: number) => {
    try {
      await api("/api/wans/active", { method: "POST", json: { wan_id: id } });
      setMsg("WAN activa cambiada por el agente (sin esperar a un apply).");
    } catch (e) {
      setMsg(e instanceof ApiError ? String(e.detail) : String(e));
    }
  };

  const times = history.map((p) => p.t);
  return (
    <>
      <div className="grid cols-3">
        {overview?.wans.map((w) => (
          <div className="panel" key={w.id}>
            <h2>{w.name} <StatusBadge {...wanStatus(w)} /></h2>
            <table><tbody>
              <tr><td>Interfaz</td><td className="primary">{w.interface}</td></tr>
              <tr><td>Descarga / subida</td><td className="primary tabular">{bps(w.download_bps)} / {bps(w.upload_bps)}</td></tr>
              <tr><td>Latencia</td><td className="primary tabular">{w.latency_ms === null ? "—" : `${w.latency_ms.toFixed(1)} ms`}</td></tr>
              <tr><td>Pérdida</td><td className="primary tabular">{pct(w.loss_pct)}</td></tr>
              <tr><td>Jitter</td><td className="primary tabular">{w.jitter_ms === null || w.jitter_ms === undefined ? "—" : `${w.jitter_ms.toFixed(1)} ms`}</td></tr>
              <tr><td>Conexiones</td><td className="primary tabular">{w.connections ?? "—"}</td></tr>
            </tbody></table>
            {!w.active && w.state !== "down" && <button className="btn" style={{ marginTop: 10 }} onClick={() => force(w.id)}>Usar como WAN activa</button>}
          </div>
        ))}
      </div>
      {msg && <div className="pending"><span>{msg}</span></div>}
      {overview?.wans.map((w) => (
        <div className="panel" key={`h-${w.id}`}>
          <h2>{w.name}: tráfico, última hora</h2>
          <TimeSeriesChart times={times} height={180} ariaLabel={`Tráfico de ${w.name}`}
            series={[
              { key: "down", label: "Descarga", color: "var(--series-1)", values: history.map((p) => p.wans[w.name]?.down_bps ?? null) },
              { key: "up", label: "Subida", color: "var(--series-2)", values: history.map((p) => p.wans[w.name]?.up_bps ?? null) },
            ]}
            formatY={bps} formatX={(t) => time(t, false)} />
        </div>
      ))}
    </>
  );
}

export default function Page() {
  return <Shell><WanPage /></Shell>;
}
