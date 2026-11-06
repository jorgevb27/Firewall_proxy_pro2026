export function bps(v: number | null | undefined): string {
  if (v === null || v === undefined) return "—";
  if (v >= 1e9) return `${(v / 1e9).toFixed(2)} Gbps`;
  if (v >= 1e6) return `${(v / 1e6).toFixed(v >= 1e8 ? 0 : 1)} Mbps`;
  if (v >= 1e3) return `${(v / 1e3).toFixed(0)} kbps`;
  return `${Math.round(v)} bps`;
}

export function mbps(v: number | null | undefined): string {
  return v === null || v === undefined ? "—" : (v / 1e6).toFixed(v >= 1e8 ? 0 : 1);
}

export function bytes(v: number | null | undefined): string {
  if (v === null || v === undefined) return "—";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let n = v;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return `${n.toFixed(i ? 1 : 0)} ${units[i]}`;
}

export function pct(v: number | null | undefined): string {
  return v === null || v === undefined ? "—" : `${Math.round(v)}%`;
}

export function time(v: string | number | null | undefined, seconds = true): string {
  if (v === null || v === undefined) return "—";
  const d = typeof v === "number" ? new Date(v * 1000) : new Date(v);
  return d.toLocaleTimeString("es", { hour: "2-digit", minute: "2-digit", second: seconds ? "2-digit" : undefined });
}

export function dateTime(v: string | null | undefined): string {
  if (!v) return "—";
  return new Date(v).toLocaleString("es", { dateStyle: "short", timeStyle: "medium" });
}

export function num(v: number | null | undefined): string {
  return v === null || v === undefined ? "—" : v.toLocaleString("es");
}
