import { ApiError } from "./api";

type FieldError = { loc?: (string | number)[]; msg?: string };

export function errText(e: unknown): string {
  if (!(e instanceof ApiError)) return e instanceof Error ? e.message : String(e);
  if (Array.isArray(e.detail)) {
    return (e.detail as FieldError[]).map((d) => `${(d.loc ?? []).filter((x) => x !== "body").join(".")}: ${d.msg ?? ""}`).join(" · ");
  }
  return e.message;
}

/** Split a textarea (one item per line, commas or spaces also accepted). */
export const toList = (text: string): string[] => [...new Set(text.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean))];

/** "192.168.10.1/24" -> numeric range of its network, or null if it is not valid IPv4 CIDR. */
export function cidrRange(cidr: string): { first: number; last: number; ip: number } | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(cidr.trim());
  if (!m) return null;
  const o = m.slice(1, 5).map(Number);
  const prefix = Number(m[5]);
  if (o.some((x) => x > 255) || prefix < 1 || prefix > 32) return null;
  const ip = o.reduce((acc, x) => acc * 256 + x, 0);
  const size = 2 ** (32 - prefix);
  const first = Math.floor(ip / size) * size;
  return { first, last: first + size - 1, ip };
}

export const toIp = (n: number): string => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join(".");

export function overlaps(a: string, b: string): boolean {
  const x = cidrRange(a);
  const y = cidrRange(b);
  return !!x && !!y && x.first <= y.last && y.first <= x.last;
}
