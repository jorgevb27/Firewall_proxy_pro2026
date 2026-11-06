export type Wan = {
  id: number;
  name: string;
  interface: string;
  enabled: boolean;
  state: "up" | "down" | "unknown";
  active: boolean;
  link_up?: boolean | null;
  download_bps: number | null;
  upload_bps: number | null;
  latency_ms: number | null;
  loss_pct: number | null;
  jitter_ms?: number | null;
  connections?: number;
  bandwidth_down_mbps?: number;
};

export type EventItem = {
  id: string;
  timestamp: string;
  type: string;
  severity: "info" | "warning" | "high" | "critical";
  device?: string | null;
  ip?: string | null;
  description: string;
  action?: string | null;
  status?: string;
};

export type Overview = {
  generated_at: string;
  live: { available: boolean; fetched_at: number | null; error: string | null };
  devices: { total: number; online: number; offline: number; blocked: number; quarantined: number; unknown: number };
  wans: Wan[];
  wan_summary: { active: number; down: number; download_bps: number };
  traffic: { download_bps: number | null; upload_bps: number | null };
  security: { critical: number; high: number; warning: number; source: string; ids_available: boolean; ids_phase: number };
  antivirus: { available: boolean; reason?: string; engine?: { db_version?: string; db_date?: string }; scanned?: number; blocked?: number; malicious?: number; quarantined?: number; detections_24h: number };
  system: {
    cpu_pct: number | null; memory_pct: number | null; disk_pct: number | null; temperature_c: number | null;
    load1?: number | null; uptime_s?: number | null; conntrack_count?: number | null; conntrack_pct?: number | null;
  } | null;
  services: Record<string, boolean> | null;
  connections: { total: number; by_category: Record<string, number> } | null;
  top_applications: { application: string; hits: number; bytes: number; devices: number; blocked: number }[];
  navigation_categories: { category: string; hits: number; pct: number }[];
  network: { name: string; interface: string; network: string; vlan_id: number | null; devices: number; online: number }[];
  recent_events: EventItem[];
};

export type HistoryPoint = {
  t: number;
  down_bps: number;
  up_bps: number;
  cpu_pct: number | null;
  memory_pct: number | null;
  connections: number;
  wans: Record<string, { down_bps: number | null; up_bps: number | null; latency_ms: number | null }>;
};

export type DeviceRow = {
  id: number | null;
  mac: string | null;
  ip: string | null;
  hostname: string;
  user_name: string;
  vlan_id: number | null;
  interface: string | null;
  status: string;
  online: boolean;
  down_bps: number;
  up_bps: number;
  down_bytes: number;
  up_bytes: number;
  connections: number;
  last_seen: string | null;
};
