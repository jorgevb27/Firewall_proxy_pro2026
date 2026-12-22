"""DEVELOPMENT ONLY - UI preview server. Not part of the fwpro package and never deployed.

Runs the real API (SQLite) with a *demo* agent that produces synthetic metrics, and serves the
built dashboard (frontend/out) on the same origin, so the UI can be developed and screenshotted
without a Linux gateway. Every number shown in this mode is synthetic.

    python -m tests.devserver            # http://127.0.0.1:8090/dev-login
"""

from __future__ import annotations

import math
import random
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import uvicorn
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import SecretStr

from fwpro.api.app import create_app
from fwpro.backup.builder import restore_config
from fwpro.core.config import Settings
from fwpro.core.events import Event, Severity
from fwpro.database.models import Base, Device, User
from fwpro.database.session import make_engine, make_session_factory
from fwpro.monitoring.events import store_event
from fwpro.security.passwords import hash_password
from tests.factories import phase2_state

PASSWORD = "demo-password-123"
FRONT = Path(__file__).resolve().parents[2] / "frontend" / "out"


class DemoAgent:
    """Synthetic data for UI work. Shapes mimic the real agent API."""

    def __init__(self) -> None:
        self.t0 = time.time()
        self.devices = [f"192.168.10.{i}" for i in range(20, 60)] + [f"192.168.30.{i}" for i in range(10, 30)]

    def _wave(self, base, amp, period, t):
        return max(0.0, base + amp * math.sin(t / period) + random.uniform(-amp, amp) * 0.3)

    def interfaces(self) -> list[dict]:
        return [{"name": n, "up": n != "wan3"} for n in ("lan0", "wan1", "wan2", "wan3")]

    def dhcp_leases(self) -> dict:
        t = int(time.time()) + 30000
        return {"active": True, "leases": [
            {"expires": t, "mac": "aa:bb:cc:00:00:14", "ip": "192.168.10.20", "hostname": "PC-VENTAS-14"},
            {"expires": t, "mac": "aa:bb:cc:00:02:01", "ip": "192.168.10.150", "hostname": "movil-nuevo"}]}

    def metrics_current(self) -> dict:
        t = time.time()
        down1, down2 = self._wave(110e6, 30e6, 60, t), self._wave(70e6, 20e6, 45, t)
        return {
            "timestamp": t,
            "wans": [
                {"id": 1, "name": "principal", "interface": "wan1", "enabled": True, "state": "up", "active": True,
                 "download_bps": down1, "upload_bps": down1 / 5, "latency_ms": 12 + random.random() * 3, "loss_pct": 0.0, "jitter_ms": 1.2, "connections": 812},
                {"id": 2, "name": "secundaria", "interface": "wan2", "enabled": True, "state": "up", "active": False,
                 "download_bps": down2, "upload_bps": down2 / 5, "latency_ms": 18 + random.random() * 4, "loss_pct": 0.0, "jitter_ms": 2.1, "connections": 436},
                {"id": 3, "name": "respaldo", "interface": "wan3", "enabled": True, "state": "down", "active": False,
                 "download_bps": 0, "upload_bps": 0, "latency_ms": None, "loss_pct": 100.0, "jitter_ms": None, "connections": 0},
            ],
            "lan_down_bps": down1 + down2, "lan_up_bps": (down1 + down2) / 3.2,
            "system": {"cpu_pct": self._wave(32, 8, 30, t), "memory_pct": 48.0, "disk_pct": 62.0, "temperature_c": 54.0,
                       "conntrack_count": 1248, "conntrack_pct": 0.2},
            "connections": {"total": 1248, "by_category": {"HTTPS": 676, "HTTP": 231, "DNS": 101, "QUIC": 79, "Otros": 161}},
            "services": {"firewall": True, "proxy": True, "dns": True},
        }

    def metrics_history(self, minutes: int = 30) -> list[dict]:
        now = time.time()
        out = []
        for i in range(minutes * 12, 0, -1):
            t = now - i * 5
            d1, d2 = self._wave(110e6, 30e6, 60, t), self._wave(70e6, 20e6, 45, t)
            out.append({"t": t, "down_bps": d1 + d2, "up_bps": (d1 + d2) / 3.2, "cpu_pct": self._wave(32, 8, 30, t),
                        "memory_pct": 48.0, "connections": 1248,
                        "wans": {"principal": {"down_bps": d1, "up_bps": d1 / 5, "latency_ms": 12},
                                 "secundaria": {"down_bps": d2, "up_bps": d2 / 5, "latency_ms": 18},
                                 "respaldo": {"down_bps": None, "up_bps": None, "latency_ms": None}}})
        return out

    def metrics_devices(self) -> list[dict]:
        rnd = random.Random(int(time.time() / 5))
        return [{"ip": ip, "online": i % 9 != 0, "down_bps": rnd.uniform(0, 8e6) if i % 9 else 0, "up_bps": rnd.uniform(0, 2e6) if i % 9 else 0,
                 "down_bytes": i * 10_000_000, "up_bytes": i * 2_000_000, "connections": rnd.randint(2, 40)} for i, ip in enumerate(self.devices)]

    def metrics_device(self, ip: str) -> dict:
        return {"ip": ip, "online": True, "down_bps": 3.2e6, "up_bps": 0.6e6, "down_bytes": 2e9, "up_bytes": 3e8, "connections": 23,
                "top_destinations": [{"dst": "142.250.0.10", "dport": 443, "proto": "tcp", "count": 9}],
                "navigation": [{"timestamp": datetime.now(timezone.utc).isoformat(), "domain": "www.youtube.com", "application": "youtube",
                                "action": "allow", "evidence": "OBSERVED", "source": "proxy"}]}

    def navigation_usage(self, minutes: int = 60) -> dict:
        apps = [("youtube", 2850), ("whatsapp", 1820), ("teams", 1240), ("netflix", 870), ("instagram", 610), ("google-drive", 590), ("unknown", 2020)]
        return {"applications": [{"application": a, "hits": h, "bytes": h * 90_000, "devices": h // 60, "blocked": 0} for a, h in apps],
                "top_domains": [{"domain": "www.youtube.com", "hits": 1900}, {"domain": "web.whatsapp.com", "hits": 1200}],
                "top_devices": []}

    def navigation(self, params: dict) -> list[dict]:
        now = datetime.now(timezone.utc)
        return [{"timestamp": (now - timedelta(seconds=7 * i)).isoformat(), "client_ip": self.devices[i % 40], "client_mac": None,
                 "domain": d, "server_ip": "142.250.0.10", "server_port": 443, "protocol": "https", "application": a, "confidence": "HIGH",
                 "bytes_received": 15_000 * (i + 1), "action": act, "rule": r, "source": "proxy", "evidence": "OBSERVED"}
                for i, (d, a, act, r) in enumerate([("www.youtube.com", "youtube", "allow", "default"), ("www.facebook.com", "facebook", "deny", "2"),
                                                    ("teams.microsoft.com", "teams", "allow", "1")] * 6)]

    def security_status(self) -> dict:
        now = time.time()
        return {"ids_mode": "ids", "suricata_active": True, "alerts_seen": 37,
                "rules": {"rule_count": 48213, "last_success": now - 7200, "error": None, "rules_file_age_hours": 2.0},
                "dynamic": {"isolated": [{"ip": "192.168.10.35", "expires": now + 9000, "reason": "IDS sid 2027865: ET MALWARE Ransomware CnC", "source": "auto"}],
                            "blocked": [{"ip": "45.33.32.156", "expires": now + 3000, "reason": "IDS sid 2027865", "source": "auto"}]}}

    def antivirus_status(self) -> dict:
        return {"enabled": True, "engine": {"engine": "clamav", "available": True, "version": "ClamAV 1.0.7", "db_version": "27442",
                                            "db_date": "Fri Oct 31 06:12:40 2026"},
                "gateway": {"scanned": 4812, "blocked": 7, "malicious": 3, "suspicious": 4, "not_inspectable": 51},
                "quarantined": len(self._q), "tls_inspection": False, "icap_listening": True}

    _q = [
        {"sha256": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "filename": "factura.exe", "true_type": "pe", "size": 248320,
         "verdict": "MALICIOUS", "signature": "Win.Ransomware.Generic", "reasons": ["clamav: Win.Ransomware.Generic"], "source": "web",
         "client_ip": "192.168.10.35", "url": "http://descargas.example/factura.exe", "quarantined_at": time.time() - 600, "occurrences": 1, "status": "quarantined",
         "engines": [{"engine": "clamav", "verdict": "MALICIOUS", "signature": "Win.Ransomware.Generic"}]},
        {"sha256": "b" * 64, "filename": "archivo.pdf.exe", "true_type": "pe", "size": 81920, "verdict": "SUSPICIOUS", "signature": None,
         "reasons": ["doble extensión: .pdf.exe", "ejecutable"], "source": "lan", "client_ip": "192.168.10.44", "url": "smb://192.168.20.5/archivo.pdf.exe",
         "quarantined_at": time.time() - 3600, "occurrences": 2, "status": "quarantined", "engines": [{"engine": "clamav", "verdict": "CLEAN", "signature": None}]},
        {"sha256": "c" * 64, "filename": "documento.doc", "true_type": "ole", "size": 51200, "verdict": "SUSPICIOUS", "signature": None,
         "reasons": ["documento Office con macros VBA"], "source": "web", "client_ip": "192.168.10.22", "url": "http://mail.example/documento.doc",
         "quarantined_at": time.time() - 7200, "occurrences": 1, "status": "quarantined", "engines": [{"engine": "clamav", "verdict": "CLEAN", "signature": None}]},
    ]

    def quarantine(self) -> list[dict]:
        return self._q

    def antivirus_scans(self, limit: int = 200) -> dict:
        return {"counters": {}, "recent": [{**q, "action": "block", "scanned_at": q["quarantined_at"]} for q in self._q] + [
            {"sha256": "d" * 64, "filename": "informe-trimestral.pdf", "true_type": "pdf", "size": 1048576, "verdict": "CLEAN", "action": "allow",
             "signature": None, "reasons": [], "source": "web", "client_ip": "192.168.10.30", "url": None, "scanned_at": time.time() - 120}]}

    def responses(self) -> list[dict]:
        now = time.time()
        return [{"at": now - 600, "event_type": "file.malware", "severity": "critical", "device": "192.168.10.35", "remote": "45.33.32.156",
                 "reason": "malware Win.Ransomware.Generic en factura.exe", "policies": ["Ransomware: aislar + bloquear + IOC"],
                 "actions": ["would_blocked_remote", "would_ioc_added", "would_isolated", "alert"], "mode": "simulate"},
                {"at": now - 3600, "event_type": "security.port_scan", "severity": "warning", "device": "192.168.30.14", "remote": None,
                 "reason": "escaneo de puertos", "policies": ["Archivo sospechoso: alertar"], "actions": ["alert"], "mode": "simulate"}]

    def sandbox_jobs(self) -> list[dict]:
        now = time.time()
        return [{"id": "a1", "sha256": "b" * 64, "filename": "archivo.pdf.exe", "client_ip": "192.168.10.44", "status": "done", "verdict": "MALICIOUS",
                 "score": 8.7, "ransomware": True, "signatures": [{"name": "ransomware_files", "description": ""}, {"name": "deletes_shadow_copies", "description": ""}],
                 "behavior": {"commands": ["vssadmin delete shadows /all /quiet"]}, "network_hosts": ["45.33.32.156"], "error": None, "created": now - 2400},
                {"id": "a2", "sha256": "c" * 64, "filename": "documento.doc", "client_ip": "192.168.10.22", "status": "running", "verdict": None,
                 "score": None, "signatures": [], "behavior": {}, "network_hosts": [], "error": None, "created": now - 300}]

    def runtime_iocs(self) -> list[dict]:
        return [{"type": "sha256", "value": "b" * 64, "expires": time.time() + 86400 * 7, "reason": "sandbox: archivo.pdf.exe", "created": time.time() - 2400}]

    def status(self) -> dict:
        return {"version": 1}

    def wans(self) -> list[dict]:
        return []

    def events(self, after: int = 0) -> list[dict]:
        return []

    def ha_status(self, node: str = "primary", role: str = "master") -> dict:
        held = role == "master"
        return {"enabled": True, "node": node, "role": role, "keepalived_state": role.upper(), "keepalived": True, "version": 7,
                "conntrackd": {"ok": True, "stats": "cache internal: current active connections: 1843"},
                "vips": [{"interface": i, "address": a, "present": held} for i, a in
                         (("lan.10", "192.168.10.1/24"), ("lan.20", "192.168.20.1/24"), ("lan.30", "192.168.30.1/24"), ("wan1", "203.0.113.10/24"))]}


class DemoPeer:
    def ha_status(self) -> dict:
        return DemoAgent.ha_status(None, "secondary", "backup")  # type: ignore[arg-type]

    def status(self) -> dict:
        return {"version": 7}


def _demo_history(req: httpx.Request) -> httpx.Response:
    """Synthetic Prometheus/Loki answers for the dev preview (no real history in the dev server)."""
    q = req.url.params.get("query", "")
    res = []
    if "fwpro_device_bytes_total" in q:
        for i in range(20, 32):
            res.append({"metric": {"ip": f"192.168.10.{i}", "direction": "down"}, "value": [0, str((40 - i) * 310e6)]})
            res.append({"metric": {"ip": f"192.168.10.{i}", "direction": "up"}, "value": [0, str((40 - i) * 42e6)]})
    elif "fwpro_wan_up" in q:
        res = [{"metric": {"wan": "WAN1"}, "value": [0, "0.9986"]}, {"metric": {"wan": "WAN2"}, "value": [0, "0.9712"]}]
    elif "receive_bytes" in q:
        res = [{"metric": {"wan": "WAN1"}, "value": [0, "412e9"]}, {"metric": {"wan": "WAN2"}, "value": [0, "38e9"]}]
    elif "transmit_bytes" in q:
        res = [{"metric": {"wan": "WAN1"}, "value": [0, "61e9"]}, {"metric": {"wan": "WAN2"}, "value": [0, "5e9"]}]
    elif "latency" in q:
        res = [{"metric": {"wan": "WAN1"}, "value": [0, "11.4"]}, {"metric": {"wan": "WAN2"}, "value": [0, "38.2"]}]
    elif "sum by (application)" in q:
        data = {"youtube": 18200, "microsoft365": 15100, "whatsapp": 9800, "netflix": 4100, "tiktok": 2600, "": 7400}
        if "deny|blocked" in q:
            data = {"tiktok": 2600, "netflix": 410}
        res = [{"metric": {"application": k} if k else {}, "value": [0, str(v)]} for k, v in data.items()]
    elif "sum by (domain)" in q:
        data = {"www.youtube.com": 12100, "outlook.office365.com": 9300, "web.whatsapp.com": 8800, "www.tiktok.com": 2600}
        if "deny|blocked" in q:
            data = {"www.tiktok.com": 2600, "ads.example": 1900}
        res = [{"metric": {"domain": k}, "value": [0, str(v)]} for k, v in data.items()]
    return httpx.Response(200, json={"status": "success", "data": {"resultType": "vector", "result": res}})


def _seed_phase7(app, factory) -> None:  # noqa: ANN001
    from fwpro.database.models import NotificationChannelRow, NotificationRow
    from fwpro.notifications.models import ChannelConfig
    from fwpro.reports.builder import Sources
    from fwpro.reports.models import ReportSpec, Schedule
    from fwpro.reports.service import generate, save_schedules
    from fwpro.reports.sources import Loki, Prometheus

    ctx = app.state.ctx
    ctx.peer_sync.peer = DemoPeer()
    ctx.peer_sync.last = {"state": "in_sync", "local_version": 7, "peer_version": 7, "checked_at": time.time() - 12}
    ctx.history_transport = httpx.MockTransport(_demo_history)
    ctx.notifier.transport = httpx.MockTransport(lambda r: httpx.Response(200, json={"ok": True}))  # "Probar" succeeds
    now = datetime.now(timezone.utc)
    with factory() as s:
        s.add(NotificationChannelRow(id=1, config=ChannelConfig(name="SOC Telegram", kind="telegram", params={"chat_id": "-1001234567890"},
                                                               min_severity="high").model_dump(mode="json"),
                                     secret_enc=ctx.notifier.box.encrypt("123:demo")))
        s.add(NotificationChannelRow(id=2, config=ChannelConfig(name="Correo NOC", kind="email", min_severity="warning",
                                                               categories=["wan_down", "failover", "system"],
                                                               params={"host": "smtp.empresa.example", "from_addr": "fw@empresa.example",
                                                                       "to": ["noc@empresa.example"]}).model_dump(mode="json")))
        for i, (ch, kind, cat, sev, title, body, st, err) in enumerate([
            (1, "event", "ransomware", "critical", "🚨 POSIBLE RANSOMWARE", "POSIBLE RANSOMWARE desde 192.168.10.35: 1248 archivos renombrados\nEquipo: PC-CONT-35 (192.168.10.35)", "sent", ""),
            (1, "summary", "ransomware", "critical", "🚨 POSIBLE RANSOMWARE (resumen)", "Se detectaron 1.247 eventos más de «ransomware» en 4 minutos desde PC-CONT-35 (192.168.10.35).", "sent", ""),
            (2, "event", "wan_down", "high", "🔴 WAN CAÍDA", "WAN respaldo sin conexión\nSeveridad: ALTA", "failed", "smtp: [Errno 111] Connection refused"),
            (1, "digest", "digest", "warning", "📋 RESUMEN DE ALERTAS", "37 notificaciones retenidas por el límite de envío en 15 minutos:\n• IDS: 30", "sent", ""),
        ]):
            s.add(NotificationRow(channel_id=ch, channel_name="SOC Telegram" if ch == 1 else "Correo NOC", kind=kind, category=cat, severity=sev,
                                  title=title, body=body, event_ids=[], status=st, attempts=1 if st == "sent" else 3, error=err,
                                  created_at=now - timedelta(minutes=5 + 7 * i)))
        save_schedules(s, [Schedule(id=1, name="Reporte semanal SOC", period="weekly", hour=7, channel_ids=[1, 2])], {"1": "2026-W44"})
        t = ctx.history_transport
        generate(s, ReportSpec(name="Reporte diario", period="custom", date_from=now - timedelta(hours=24), date_to=now),
                 Sources(Prometheus("http://demo-prometheus", transport=t), Loki("http://demo-loki", transport=t)), "admin")
        s.commit()


def build_app():
    engine = make_engine("sqlite:///" + str(Path(__file__).with_name("devserver.db")))
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    factory = make_session_factory(engine)
    with factory() as s:
        restore_config(s, phase2_state())
        s.add(User(username="admin", role="superadmin", password_hash=hash_password(PASSWORD)))
        from fwpro.database.models import IocRow
        from fwpro.state.models import Ioc

        for i, (t, v, a, d) in enumerate([("ip", "45.33.32.0/24", "block", "C2 conocido"), ("domain", "evil-c2.example", "block", "Ransomware C2"),
                                          ("sha256", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "block", "EICAR"),
                                          ("domain", "watch.example", "monitor", "Investigación en curso")], start=1):
            s.add(IocRow(id=i, spec=Ioc(id=i, type=t, value=v, action=a, description=d, source="demo").model_dump(mode="json")))

        names = ["PC-VENTAS", "PC-CONT", "PC-RRHH", "PC-ADMIN"]
        for i in range(20, 60):
            s.add(Device(mac=f"aa:bb:cc:00:00:{i:02x}", ip=f"192.168.10.{i}", hostname=f"{names[i % 4]}-{i:02d}",
                         status="blocked" if i in (31, 47) else "authorized"))
        for i in range(10, 30):
            s.add(Device(mac=f"aa:bb:cc:00:01:{i:02x}", ip=f"192.168.30.{i}", hostname=f"WIFI-{i}", status="unknown" if i < 12 else "authorized"))
        now = datetime.now(timezone.utc)
        for i, (type_, sev, text) in enumerate([
            ("wan.down", Severity.HIGH, "WAN respaldo sin conexión"),
            ("device.unknown", Severity.WARNING, "Nuevo equipo desconocido aa:bb:cc:00:01:0a"),
            ("device.spoofing_suspected", Severity.HIGH, "IP 192.168.10.21 reservada para PC-VENTAS-21 observada con otra MAC"),
            ("config.applied", Severity.INFO, "Configuración v7 aplicada"),
            ("system.cpu_high", Severity.WARNING, "CPU al 91% (umbral 90%)"),
            ("ids.alert", Severity.CRITICAL, "ET MALWARE Ransomware CnC Checkin (detectado)"),
            ("security.device_isolated", Severity.CRITICAL, "Equipo 192.168.10.35 aislado automáticamente"),
            ("security.port_scan", Severity.WARNING, "Escaneo de puertos: 192.168.30.14 → 192.168.20.5 (212 puertos)"),
        ]):
            store_event(s, Event(type=type_, severity=sev, source="demo", description=text, ip="192.168.10.35" if type_.startswith(("ids", "security")) else None,
                                 metadata={"sid": 2027865} if type_ == "ids.alert" else {}, timestamp=now - timedelta(minutes=3 * i)))
        s.commit()

    settings = Settings(database_url="sqlite://", jwt_secret=SecretStr("d" * 48), agent_event_poll_s=0, monitor_poll_s=5,
                        notify_tick_s=0, prometheus_url="http://demo-prometheus", loki_url="http://demo-loki")
    app = create_app(settings, factory, DemoAgent())
    _seed_phase7(app, factory)

    @app.get("/dev-login", include_in_schema=False)
    def dev_login() -> HTMLResponse:
        return HTMLResponse(f"""<!doctype html><script>
fetch('/api/auth/login',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{username:'admin',password:'{PASSWORD}'}})}})
.then(r=>r.json()).then(j=>{{sessionStorage.setItem('fwpro.token',j.access_token);location.href=new URLSearchParams(location.search).get('next')||'/';}});
</script>""")

    if FRONT.exists():
        app.mount("/", StaticFiles(directory=FRONT, html=True), name="ui")
    return app


if __name__ == "__main__":
    uvicorn.run(build_app(), host="127.0.0.1", port=8090, log_level="warning")
