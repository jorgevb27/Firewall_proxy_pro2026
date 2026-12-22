import json
import time

import pytest
from pydantic import SecretStr
from starlette.websockets import WebSocketDisconnect

from fwpro.api.app import monitor_tick
from tests.test_api import build_network

SNAPSHOT = {
    "timestamp": 1.0,
    "wans": [
        {"id": 1, "name": "principal", "interface": "wan1", "enabled": True, "state": "up", "active": True,
         "download_bps": 120e6, "upload_bps": 20e6, "latency_ms": 12.0, "loss_pct": 0.0, "connections": 900},
        {"id": 3, "name": "respaldo", "interface": "wan3", "enabled": True, "state": "down", "active": False,
         "download_bps": 0, "upload_bps": 0, "latency_ms": None, "loss_pct": 100.0, "connections": 0},
    ],
    "lan_down_bps": 180e6, "lan_up_bps": 65e6,
    "system": {"cpu_pct": 32.0, "memory_pct": 48.0, "disk_pct": 62.0, "temperature_c": 51.0, "conntrack_count": 1248},
    "connections": {"total": 1248, "by_category": {"HTTPS": 676, "HTTP": 231}},
    "services": {"firewall": True, "proxy": True},
}


@pytest.fixture
def live_agent(agent):
    agent.metrics_current = lambda: SNAPSHOT
    agent.metrics_devices = lambda: [
        {"ip": "192.168.10.40", "online": True, "down_bps": 5e6, "up_bps": 1e6, "down_bytes": 1, "up_bytes": 1, "connections": 12},
        {"ip": "192.168.10.99", "online": True, "down_bps": 1e3, "up_bps": 1e3, "down_bytes": 1, "up_bytes": 1, "connections": 1},
    ]
    agent.metrics_history = lambda minutes: [{"t": 1.0, "down_bps": 1, "up_bps": 2}]
    agent.metrics_device = lambda ip: {"ip": ip, "online": True, "down_bps": 5e6, "top_destinations": [], "navigation": []}
    return agent


def add_devices(client, h):
    client.post("/api/devices", json={"mac": "aa:bb:cc:00:00:40", "ip": "192.168.10.40", "hostname": "PC-VENTAS-01", "status": "authorized"}, headers=h)
    client.post("/api/devices", json={"mac": "aa:bb:cc:00:00:41", "ip": "192.168.10.41", "hostname": "PC-OFF", "status": "authorized"}, headers=h)
    client.post("/api/devices", json={"mac": "aa:bb:cc:00:00:42", "ip": "192.168.10.42", "status": "blocked"}, headers=h)


def test_overview_combines_inventory_live_and_events(client, login, live_agent):
    h = login()
    build_network(client, h)
    add_devices(client, h)
    o = client.get("/api/monitoring/overview", headers=h).json()
    assert o["live"]["available"]
    assert o["devices"] == {"total": 3, "online": 1, "offline": 1, "blocked": 1, "quarantined": 0, "unknown": 1}
    assert o["wan_summary"] == {"active": 1, "down": 1, "download_bps": 120e6}
    assert o["traffic"]["download_bps"] == 180e6
    assert o["antivirus"]["available"] is False and o["antivirus"]["reason"]  # never faked: no agent data
    usuarios = next(n for n in o["network"] if n["name"] == "usuarios")
    assert usuarios["devices"] == 4 and usuarios["online"] == 2  # incl. the unregistered live IP


def test_overview_without_agent_says_so(client, login, agent):
    h = login()
    o = client.get("/api/monitoring/overview", headers=h).json()
    assert o["live"]["available"] is False and o["live"]["error"]
    assert o["system"] is None and o["wans"] == []


def test_live_device_list_sorted_by_traffic(client, login, live_agent):
    h = login()
    add_devices(client, h)
    rows = client.get("/api/monitoring/devices", headers=h).json()
    assert rows[0]["hostname"] == "PC-VENTAS-01" and rows[0]["down_bps"] == 5e6
    assert any(r["status"] == "unregistered" and r["ip"] == "192.168.10.99" for r in rows)
    assert all(r["online"] for r in client.get("/api/monitoring/devices?online=true", headers=h).json())


def test_device_detail(client, login, live_agent):
    h = login()
    add_devices(client, h)
    dev_id = client.get("/api/devices?q=ventas", headers=h).json()[0]["id"]
    d = client.get(f"/api/monitoring/devices/{dev_id}", headers=h).json()
    assert d["device"]["hostname"] == "PC-VENTAS-01" and d["live"]["down_bps"] == 5e6


def test_prometheus_endpoint_requires_token(settings, session_factory, live_agent):
    from fastapi.testclient import TestClient

    from fwpro.api.app import create_app

    s = settings.model_copy(update={"metrics_token": SecretStr("m" * 40)})
    with TestClient(create_app(s, session_factory, live_agent)) as c:
        assert c.get("/metrics").status_code == 401
        r = c.get("/metrics", headers={"Authorization": "Bearer " + "m" * 40})
        assert r.status_code == 200
        assert 'fwpro_wan_up{wan="respaldo"} 0' in r.text
        assert 'fwpro_wan_latency_ms{wan="principal"} 12.0' in r.text
        assert "fwpro_cpu_percent 32.0" in r.text
        assert 'fwpro_wan_latency_ms{wan="respaldo"}' not in r.text  # missing readings are omitted, not zero


def test_prometheus_disabled_without_token(client):
    assert client.get("/metrics").status_code == 404


def test_websocket_requires_token(client):
    with client.websocket_connect("/api/ws") as ws:
        ws.send_text(json.dumps({"token": "garbage"}))
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_text()
        assert exc.value.code == 4401


def test_websocket_receives_snapshot_and_events(client, login, live_agent):
    h = login()
    token = h["Authorization"].split()[1]
    ctx = client.app.state.ctx
    with client.websocket_connect("/api/ws") as ws:
        ws.send_text(json.dumps({"token": token}))
        assert json.loads(ws.receive_text())["type"] == "hello"
        monitor_tick(ctx)
        msg = json.loads(ws.receive_text())
        assert msg["type"] == "snapshot" and msg["data"]["wan_summary"]["down"] == 1
        # an API-side event (device discovery) reaches the socket through the event bus
        live_agent.neighbors_list = [{"ip": "192.168.10.77", "mac": "aa:bb:cc:00:00:77", "interface": "lan.10"}]
        client.post("/api/devices/discover", headers=h)
        msg = json.loads(ws.receive_text())
        assert msg["type"] == "event" and msg["data"]["type"] == "device.unknown"


def test_sse_ticket_is_single_use(client, login):
    h = login()
    ticket = client.post("/api/stream/ticket", headers=h).json()["ticket"]
    assert client.get("/api/stream?ticket=" + "x" * 20).status_code == 401
    from fwpro.api.routers import realtime

    assert ticket in realtime._tickets
    realtime._tickets[ticket] = (realtime._tickets[ticket][0], time.time() - 1)  # expire it
    assert client.get(f"/api/stream?ticket={ticket}").status_code == 401
    assert ticket not in realtime._tickets


def test_device_actions_create_policies(client, login, agent):
    h = login()
    build_network(client, h)
    add_devices(client, h)
    dev_id = client.get("/api/devices?q=ventas", headers=h).json()[0]["id"]

    r = client.post(f"/api/devices/{dev_id}/wan", json={"wan_id": 2}, headers=h).json()
    assert r["pbr_rule"]["src"] == "192.168.10.40/32" and r["pbr_rule"]["wan_id"] == 2
    client.post(f"/api/devices/{dev_id}/wan", json={"wan_id": 3}, headers=h)
    pbr = client.get("/api/routes/pbr", headers=h).json()
    assert len(pbr) == 1 and pbr[0]["wan_id"] == 3  # updated, not duplicated

    r = client.post(f"/api/devices/{dev_id}/block-site", json={"domain": "youtube.com"}, headers=h).json()
    assert r["proxy_rule"]["domains"] == ["youtube.com"] and r["warning"]  # proxy disabled
    assert client.post(f"/api/devices/{dev_id}/block-site", json={}, headers=h).status_code == 422

    status = client.get("/api/config/status", headers=h).json()
    assert status["pending"] and status["applied_version"] is None
    assert client.post("/api/config/apply", json={}, headers=h).json()["status"] == "applied"
    assert client.get("/api/config/status", headers=h).json()["pending"] is False
    applied = agent.applied[-1]
    assert applied.pbr_rules[0].comment == "device aa:bb:cc:00:00:40"

    client.post(f"/api/devices/{dev_id}/wan", json={"wan_id": None}, headers=h)
    assert client.get("/api/routes/pbr", headers=h).json() == []


def test_device_speed_limit(client, login, agent):
    h = login()
    build_network(client, h)
    add_devices(client, h)
    dev_id = client.get("/api/devices?q=ventas", headers=h).json()[0]["id"]
    r = client.post(f"/api/devices/{dev_id}/limit", json={"down_kbps": 2000, "up_kbps": 512}, headers=h)
    assert r.status_code == 200 and r.json()["down_kbps"] == 2000
    assert client.post(f"/api/devices/{dev_id}/limit", json={"down_kbps": 10}, headers=h).status_code == 422
    assert client.get("/api/config/status", headers=h).json()["pending"]
    client.post("/api/config/apply", json={}, headers=h)
    dev = next(d for d in agent.applied[-1].devices if d.mac == "aa:bb:cc:00:00:40")
    assert (dev.down_kbps, dev.up_kbps) == (2000, 512)
    client.post(f"/api/devices/{dev_id}/limit", json={}, headers=h)  # remove
    assert client.get(f"/api/devices/{dev_id}", headers=h).json()["down_kbps"] is None
    actions = [a["action"] for a in client.get("/api/audit?action=device.limit", headers=h).json()]
    assert actions == ["device.limit", "device.limit"]


def test_monitoring_settings(client, login):
    h = login()
    assert client.get("/api/monitoring/settings", headers=h).json()["cpu_pct"] == 90
    assert client.put("/api/monitoring/settings", json={"cpu_pct": 75, "temperature_c": 70}, headers=h).status_code == 200
    assert client.put("/api/monitoring/settings", json={"cpu_pct": 150}, headers=h).status_code == 422


def test_system_interfaces_hides_virtual_ones(client, login, agent):
    h = login()
    agent.interfaces = lambda: [{"name": n, "up": n != "enp1s0"} for n in
                                ("br-f03cdb0cebdd", "docker0", "enp1s0", "enp2s0", "lo", "vethb4ed759")]
    assert client.get("/api/system/interfaces", headers=h).json() == [
        {"name": "enp1s0", "up": False}, {"name": "enp2s0", "up": True}]
    assert client.get("/api/system/interfaces").status_code == 401
