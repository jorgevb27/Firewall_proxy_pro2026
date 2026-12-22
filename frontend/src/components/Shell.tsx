"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { api, getToken, setToken } from "@/lib/api";
import { LiveProvider, useLive } from "@/lib/live";
import { PendingBar } from "./PendingBar";

const NAV: { href: string; label: string; icon: string; phase?: number }[] = [
  { href: "/", label: "Dashboard", icon: "⌂" },
  { href: "/setup/", label: "Configurar red", icon: "⚒" },
  { href: "/dhcp/", label: "Servidor DHCP", icon: "⇄" },
  { href: "/services/", label: "Proxy, DNS e IDS", icon: "⛭" },
  { href: "/firewall/", label: "Reglas del firewall", icon: "⛔" },
  { href: "/groups/", label: "Grupos y horarios", icon: "⚇" },
  { href: "/lists/", label: "Listas de dominios", icon: "☰" },
  { href: "/routes/", label: "VLAN y rutas", icon: "⑂" },
  { href: "/history/", label: "Historial y volver atrás", icon: "↺" },
  { href: "/monitoring/", label: "Monitoreo en tiempo real", icon: "◉" },
  { href: "/devices/", label: "Equipos", icon: "▭" },
  { href: "/wan/", label: "Multi-WAN", icon: "⇆" },
  { href: "/navigation/", label: "Navegación", icon: "◎" },
  { href: "/events/", label: "Eventos", icon: "≡" },
  { href: "/security/", label: "Security Center", icon: "⛨" },
  { href: "/antivirus/", label: "Antivirus y archivos", icon: "☣" },
  { href: "/quarantine/", label: "Cuarentena", icon: "⚠" },
  { href: "/iocs/", label: "Indicadores (IOC)", icon: "⌖" },
  { href: "/notifications/", label: "Notificaciones", icon: "✉" },
  { href: "/reports/", label: "Reportes", icon: "▤" },
  { href: "/system/", label: "Sistema y HA", icon: "⚙" },
  { href: "/account/", label: "Mi cuenta", icon: "☺" },
];

function TopBar() {
  const { connected, overview, lastUpdate } = useLive();
  const [me, setMe] = useState<{ username: string; role: string } | null>(null);
  const router = useRouter();
  const [q, setQ] = useState("");
  useEffect(() => {
    api<{ username: string; role: string }>("/api/auth/me").then(setMe).catch(() => {});
  }, []);
  const stale = lastUpdate !== null && Date.now() - lastUpdate > 30000;
  const ok = connected && overview?.live.available && !stale;
  const critical = (overview?.security.critical ?? 0) + (overview?.security.high ?? 0);
  return (
    <header className="topbar">
      <form style={{ flex: 1 }} onSubmit={(e) => { e.preventDefault(); router.push(`/monitoring/?q=${encodeURIComponent(q)}`); }}>
        <input className="search" placeholder="Buscar equipos, IP, MAC…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Buscar" />
      </form>
      <Link href="/events/" className="top-status" title="Eventos críticos y altos (24 h)">
        <span aria-hidden>🔔</span><b className="tabular">{critical}</b>
      </Link>
      <span className="top-status">
        <span className="dot" style={{ background: ok ? "var(--good)" : "var(--warning)" }} />
        {ok ? "Sistema operativo" : !connected ? "Sin conexión en vivo" : !overview?.live.available ? "Agente sin respuesta" : "Datos desactualizados"}
      </span>
      <span className="top-status">
        {me ? <Link href="/account/" title="Mi cuenta (MFA, sesiones)"><b style={{ color: "var(--text-primary)" }}>{me.username}</b>&nbsp;·&nbsp;{me.role}</Link> : null}
        <button className="btn" onClick={() => { setToken(null); router.push("/login/"); }}>Salir</button>
      </span>
    </header>
  );
}

export function Shell({ children }: { children: React.ReactNode }) {
  const path = usePathname();
  const router = useRouter();
  const [ready, setReady] = useState(false);
  useEffect(() => {
    if (!getToken()) router.replace("/login/");
    else setReady(true);
  }, [router]);
  if (!ready) return null;
  return (
    <LiveProvider>
      <div className="shell">
        <nav className="sidebar" aria-label="Navegación principal">
          <div className="brand">
            <div className="brand-mark">⛨</div>
            <div><div className="brand-name">Sistema <span>PRO</span></div><div className="brand-sub">Network Security &amp; Management</div></div>
          </div>
          {NAV.map((n) =>
            n.phase ? (
              <span key={n.href} className="nav-item disabled" title={`Disponible en la fase ${n.phase}`}>
                <span>{n.icon}&nbsp;&nbsp;{n.label}</span><span className="nav-badge">Fase {n.phase}</span>
              </span>
            ) : (
              <Link key={n.href} href={n.href} className={`nav-item ${path === n.href || (n.href !== "/" && path.startsWith(n.href)) ? "active" : ""}`}>
                <span>{n.icon}&nbsp;&nbsp;{n.label}</span>
              </Link>
            ),
          )}
        </nav>
        <div className="main">
          <TopBar />
          <main className="content">
            <PendingBar />
            {children}
          </main>
        </div>
      </div>
    </LiveProvider>
  );
}
