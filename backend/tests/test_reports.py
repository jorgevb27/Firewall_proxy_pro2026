import csv
import io
import json
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs

import httpx
import pytest
from pypdf import PdfReader

from fwpro.core.events import Event, Severity
from fwpro.database.models import Base, Device, EventRow, LanRow, WanRow
from fwpro.database.session import make_engine, make_session_factory
from fwpro.monitoring.events import store_event
from fwpro.reports.builder import Sources, build_report
from fwpro.reports.export import to_csv, to_json, to_pdf
from fwpro.reports.models import Period, ReportSpec, Schedule
from fwpro.reports.sources import Loki, Prometheus, SourceUnavailable

NOW = datetime(2026, 10, 31, 9, 0, tzinfo=timezone.utc)
DAY = datetime(2026, 10, 30, 12, 0, tzinfo=timezone.utc)  # inside the "daily" window


@pytest.fixture
def factory():
    engine = make_engine("sqlite://")
    Base.metadata.create_all(engine)
    yield make_session_factory(engine)
    engine.dispose()


def _event(type_, desc, sev="high", at=DAY, **meta):
    return Event(type=type_, severity=Severity(sev), source="agent", description=desc, timestamp=at, metadata=meta)


@pytest.fixture
def seeded(factory):
    with factory() as s:
        s.add_all([
            Device(mac="aa:bb:cc:00:00:35", ip="192.168.10.35", hostname="PC-CONTABILIDAD-03", user_name="maria", vlan_id=10),
            Device(mac="aa:bb:cc:00:00:40", ip="192.168.20.40", hostname="PC-VENTAS-01", user_name="juan"),
            LanRow(id=1, spec={"name": "ventas", "interface": "lan.20", "network": "192.168.20.0/24", "vlan_id": 20}),
            WanRow(id=1, spec={"name": "fibra"}), WanRow(id=2, spec={"name": "lte"}),
        ])
        for e in [
            _event("ids.alert", "ET SCAN Nmap Scripting Engine (detectado)", "warning", ip="192.168.10.35", sid=2009358,
                   category="Attempted Information Leak", ids_action="allowed"),
            _event("ids.alert", "ET SCAN Nmap Scripting Engine (detectado)", "warning", ip="192.168.10.35", sid=2009358),
            _event("ids.alert_summary", "40 alertas 'ET SCAN Nmap Scripting Engine' en 10 min desde 192.168.10.35", "warning",
                   ip="192.168.10.35", sid=2009358, count=40),
            _event("ids.alert", "ET EXPLOIT Log4j (bloqueado por IPS)", "critical", ip="192.168.20.40", sid=2034647, ids_action="blocked"),
            _event("file.malware", "MALWARE: factura.exe — Win.Trojan", "critical", ip="192.168.20.40", filename="factura.exe",
                   signature="Win.Trojan.Agent", sha256="a" * 64, response=["isolated"]),
            _event("security.ransomware_suspected", "POSIBLE RANSOMWARE desde 192.168.10.35: 1248 renombrados", "critical",
                   ip="192.168.10.35", response=["isolated"]),
            _event("wan.down", "WAN fibra sin conexión", wan_id=1),
            _event("wan.failover", "Failover de fibra a lte", wan_id=2, previous_wan_id=1),
            _event("device.unknown", "Nuevo equipo", "warning", ip="192.168.20.99"),
            _event("ids.alert", "fuera del periodo", at=NOW - timedelta(days=5), ip="192.168.10.35"),
        ]:
            store_event(s, e)
        s.commit()
    return factory


def history_transport(calls: list):
    def handler(req: httpx.Request) -> httpx.Response:
        q = parse_qs(req.url.query.decode())["query"][0]
        calls.append((req.url.path, q))
        if req.url.path == "/api/v1/query":
            if "fwpro_device_bytes_total" in q:
                res = [{"metric": {"ip": "192.168.10.35", "direction": "down"}, "value": [0, "5000000000"]},
                       {"metric": {"ip": "192.168.10.35", "direction": "up"}, "value": [0, "200000000"]},
                       {"metric": {"ip": "192.168.20.40", "direction": "down"}, "value": [0, "1000000000"]}]
            elif "fwpro_wan_up" in q:
                res = [{"metric": {"wan": "fibra"}, "value": [0, "0.9931"]}, {"metric": {"wan": "lte"}, "value": [0, "1"]}]
            elif "receive" in q:
                res = [{"metric": {"wan": "fibra"}, "value": [0, "120000000000"]}]
            else:
                res = []
            return httpx.Response(200, json={"status": "success", "data": {"resultType": "vector", "result": res}})
        if req.url.path == "/loki/api/v1/query":
            if "sum by (application)" in q:
                if 'action=~"deny|blocked"' in q:
                    res = [{"metric": {"application": "tiktok"}, "value": [0, "300"]}]
                else:
                    res = [{"metric": {"application": "youtube"}, "value": [0, "1200"]},
                           {"metric": {"application": "tiktok"}, "value": [0, "300"]},
                           {"metric": {}, "value": [0, "50"]}]
            elif 'action=~"deny|blocked"' in q:
                res = []
            else:
                res = [{"metric": {"domain": "www.youtube.com"}, "value": [0, "900"]}]
            return httpx.Response(200, json={"status": "success", "data": {"resultType": "vector", "result": res}})
        return httpx.Response(404)

    return httpx.MockTransport(handler)


def sources(calls):
    t = history_transport(calls)
    return Sources(Prometheus("http://prom:9090", transport=t), Loki("http://loki:3100", transport=t))


def section(report, sid):
    return next(s for s in report["sections"] if s["id"] == sid)


# ---------------------------------------------------------------------------- periods and schedules


def test_windows_align_to_local_midnight():
    assert ReportSpec(period="daily").window(NOW) == (datetime(2026, 10, 30, tzinfo=timezone.utc), datetime(2026, 10, 31, tzinfo=timezone.utc))
    assert ReportSpec(period="weekly").window(NOW)[0] == datetime(2026, 10, 24, tzinfo=timezone.utc)
    assert ReportSpec(period="monthly").window(NOW) == (datetime(2026, 9, 1, tzinfo=timezone.utc), datetime(2026, 10, 1, tzinfo=timezone.utc))
    with pytest.raises(ValueError):
        ReportSpec(period="custom", date_from=NOW, date_to=NOW - timedelta(hours=1))
    with pytest.raises(ValueError):
        ReportSpec(period="custom", date_from=NOW - timedelta(days=400), date_to=NOW)


def test_schedule_due_keys_and_catch_up():
    daily = Schedule(id=1, name="d", period="daily", hour=7)
    assert daily.due_key(datetime(2026, 10, 31, 6, 59, tzinfo=timezone.utc)) == "2026-10-30"
    assert daily.due_key(datetime(2026, 10, 31, 7, 0, tzinfo=timezone.utc)) == "2026-10-31"
    weekly = Schedule(id=2, name="w", period="weekly", hour=7)
    # Saturday 31/10/2026 -> latest Monday 26/10 (ISO week 44); missed runs are caught up
    assert weekly.due_key(NOW) == "2026-W44"
    monthly = Schedule(id=3, name="m", period="monthly", hour=7)
    assert monthly.due_key(datetime(2026, 11, 1, 6, 0, tzinfo=timezone.utc)) == "2026-10"
    assert monthly.due_key(datetime(2026, 11, 1, 8, 0, tzinfo=timezone.utc)) == "2026-11"
    with pytest.raises(ValueError):
        Schedule(id=4, name="c", period="custom")


# ---------------------------------------------------------------------------- builder


def test_daily_report_all_dimensions(seeded):
    calls = []
    with seeded() as s:
        r = build_report(s, ReportSpec(period="daily"), sources(calls), NOW)
    assert r["events_considered"] == 9  # the event 5 days ago is outside
    summary = {row["metric"]: row["value"] for row in section(r, "summary")["rows"]}
    assert summary["Eventos totales"] == 9 and summary["Ransomware"] == 1 and summary["Malware"] == 1
    assert summary["IPS"] == 1 and summary["Tráfico LAN descargado (MB)"] == 6000.0

    threats = section(r, "threats")["rows"]
    nmap = next(t for t in threats if t["sid"] == 2009358)
    assert nmap["count"] == 42 and nmap["devices"] == 1  # 2 alerts + a summary of 40
    assert next(t for t in threats if t["sid"] == 2034647)["blocked"] == 1

    mal = section(r, "malware")["rows"]
    assert {m["kind"] for m in mal} == {"Malware", "Ransomware"}
    assert next(m for m in mal if m["kind"] == "Malware")["device"] == "PC-VENTAS-01"

    devices = {d["device"]: d for d in section(r, "devices")["rows"]}
    assert devices["PC-CONTABILIDAD-03"]["down_mb"] == 5000.0 and devices["PC-CONTABILIDAD-03"]["user"] == "maria"
    assert devices["192.168.20.99"]["status"] == "no registrado"

    users = {u["key"]: u for u in section(r, "users")["rows"]}
    assert users["maria"]["down_mb"] == 5000.0 and users["juan"]["malware"] == 1

    vlans = {v["key"]: v for v in section(r, "vlans")["rows"]}
    assert vlans["VLAN 10"]["devices"] == 1 and vlans["VLAN 20"]["devices"] == 2  # PC-VENTAS-01 by its LAN

    wans = {w["wan"]: w for w in section(r, "wans")["rows"]}
    assert wans["fibra"]["availability_pct"] == 99.31 and wans["fibra"]["down_events"] == 1 and wans["fibra"]["rx_gb"] == 120.0
    assert wans["lte"]["failovers_to"] == 1

    apps = {a["application"]: a for a in section(r, "applications")["rows"]}
    assert apps["tiktok"]["blocked"] == 300 and apps["sin clasificar"]["hits"] == 50
    cats = {c["category"]: c for c in section(r, "categories")["rows"]}
    assert cats["video"]["hits"] == 1200 and cats["social"]["blocked"] == 300
    assert section(r, "domains")["rows"][0] == {"domain": "www.youtube.com", "hits": 900, "blocked": 0}
    # the range of the query matches the period (24 h)
    assert any("[86400s]" in q for _, q in calls)


def test_device_filter_restricts_everything(seeded):
    calls = []
    with seeded() as s:
        r = build_report(s, ReportSpec(period="daily", filter={"mac": "aa:bb:cc:00:00:35"}), sources(calls), NOW)
    assert r["filter"] == {"mac": "aa:bb:cc:00:00:35"}
    assert {d["ip"] for d in section(r, "devices")["rows"]} == {"192.168.10.35"}
    assert section(r, "malware")["rows"][0]["kind"] == "Ransomware"
    loki = [q for p, q in calls if p.startswith("/loki")]
    assert loki and all('client_ip="192.168.10.35"' in q for q in loki)


def test_user_filter_and_navigation_limit(seeded):
    with seeded() as s:
        s.add(Device(mac="aa:bb:cc:00:00:41", ip="192.168.20.41", hostname="PC-VENTAS-02"))
        s.commit()
        r = build_report(s, ReportSpec(period="daily", filter={"vlan_id": 20}), sources([]), NOW)
    # VLAN 20 by the LAN it belongs to; the unregistered 192.168.20.99 is not in the inventory scope
    assert {d["ip"] for d in section(r, "devices")["rows"]} == {"192.168.20.40"}  # .41 has neither events nor traffic
    apps = section(r, "applications")
    assert not apps["available"] and "un equipo" in apps["reason"]


def test_threat_filter(seeded):
    with seeded() as s:
        r = build_report(s, ReportSpec(period="daily", filter={"threat": "log4j"}), sources([]), NOW)
    assert [t["sid"] for t in section(r, "threats")["rows"]] == [2034647]


def test_missing_sources_are_reported_not_invented(seeded):
    with seeded() as s:
        r = build_report(s, ReportSpec(period="daily"), Sources(), NOW)
    assert not section(r, "wans")["available"] and "Prometheus" in section(r, "wans")["reason"]
    assert not section(r, "applications")["available"] and "Loki" in section(r, "applications")["reason"]
    devices = section(r, "devices")
    assert devices["available"] and devices["rows"][0]["down_mb"] is None and "Tráfico no disponible" in devices["note"]

    down = httpx.MockTransport(lambda r: httpx.Response(503, text="unavailable"))
    with seeded() as s:
        r = build_report(s, ReportSpec(period="daily", sections=["wans"]), Sources(Prometheus("http://p", transport=down)), NOW)
    assert "HTTP 503" in r["sections"][0]["reason"]


def test_sources_reject_errors():
    t = httpx.MockTransport(lambda r: httpx.Response(200, json={"status": "error", "error": "parse error"}))
    with pytest.raises(SourceUnavailable, match="parse error"):
        Prometheus("http://p", transport=t).query("up", 0)
    assert Loki.selector(application='a"b', ip="10.0.0.1") == \
        '{job="fwpro-navigation", application="a\\"b"} | json client_ip="client_ip" | client_ip="10.0.0.1"'


def test_agent_event_ip_is_stored_in_the_column(factory):
    with factory() as s:
        store_event(s, _event("file.malware", "x", ip="10.1.1.1"))
        s.commit()
        assert s.query(EventRow).one().ip == "10.1.1.1"


# ---------------------------------------------------------------------------- exports


def test_exports(seeded):
    with seeded() as s:
        r = build_report(s, ReportSpec(name="Reporte diario", period="daily"), sources([]), NOW)
    r["sections"][2]["rows"][0]["file"] = "=HYPERLINK(\"http://evil\")"  # attacker-controlled file name
    assert json.loads(to_json(r))["name"] == "Reporte diario"

    text = to_csv(r).decode("utf-8-sig")
    assert "## Resumen" in text and "## Por WAN" in text
    assert "'=HYPERLINK" in text and "\n=HYPERLINK" not in text
    rows = list(csv.reader(io.StringIO(to_csv(r, "devices").decode("utf-8-sig"))))
    assert rows[0][:3] == ["Equipo", "IP", "MAC"] and len(rows) == 1 + len(section(r, "devices")["rows"])

    pdf = to_pdf(r)
    assert pdf.startswith(b"%PDF")
    reader = PdfReader(io.BytesIO(pdf))
    content = "\n".join(p.extract_text() for p in reader.pages)
    assert "Reporte diario" in content and "PC-CONTABILIDAD-03" in content and "Amenazas" in content
    assert "Disponibilidad" in content and "Categorías de navegación" in content
    assert reader.metadata.title == "Reporte diario"


def test_pdf_shows_unavailable_sections(seeded):
    with seeded() as s:
        r = build_report(s, ReportSpec(name="Sin fuentes", period="daily"), Sources(), NOW)
    content = "\n".join(p.extract_text() for p in PdfReader(io.BytesIO(to_pdf(r))).pages)
    assert "No disponible: Loki no configurado" in content
