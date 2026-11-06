from fwpro.core.events import Event, Severity
from fwpro.monitoring.events import store_event
from tests.test_api import build_network


def install_agent(agent):
    calls = []
    dyn = {"isolated": [], "blocked": []}

    def isolate(ip, ttl, reason, user):
        calls.append(("isolate", ip, ttl, user))
        dyn["isolated"].append({"ip": ip, "expires": 1e10, "reason": reason, "source": "manual"})
        return dyn["isolated"][-1]

    agent.isolate = isolate
    agent.block = lambda ip, ttl, reason, user: calls.append(("block", ip)) or {"ip": ip}
    agent.release = lambda kind, ip, user: calls.append(("release", kind, ip)) or {"released": True}
    agent.update_rules = lambda: {"ok": True, "rule_count": 42000, "error": None}
    agent.security_status = lambda: {"ids_mode": "ids", "suricata_active": True, "rules": {"rule_count": 42000},
                                     "alerts_seen": 3, "dynamic": dyn}
    return calls


def seed_events(session_factory):
    with session_factory() as s:
        store_event(s, Event(id="a" * 32, type="ids.alert", severity=Severity.CRITICAL, source="agent", ip="192.168.10.40",
                             description="ET MALWARE Ransomware CnC Checkin (detectado)", metadata={"sid": 2027865}))
        store_event(s, Event(id="b" * 32, type="security.lateral_movement", severity=Severity.HIGH, source="agent",
                             ip="192.168.10.41", description="lateral"))
        store_event(s, Event(id="c" * 32, type="wan.down", severity=Severity.HIGH, source="agent", description="not security"))
        s.commit()


def test_overview_and_incidents(client, login, agent, session_factory):
    install_agent(agent)
    seed_events(session_factory)
    h = login()
    client.post("/api/devices", json={"mac": "aa:bb:cc:00:00:40", "ip": "192.168.10.40", "hostname": "PC-CONT-03"}, headers=h)
    agent.isolate("192.168.10.40", 60, "x", "y")
    o = client.get("/api/security/overview", headers=h).json()
    assert o["by_severity"]["critical"] == 1 and o["by_severity"]["high"] == 1  # wan.down excluded
    assert o["ids_alerts"] == 1 and o["lateral_movement"] == 1
    assert o["top_signatures"][0]["signature"].startswith("2027865")
    assert o["agent"]["dynamic"]["isolated"][0]["device"]["hostname"] == "PC-CONT-03"
    inc = client.get("/api/security/incidents?state=new", headers=h).json()
    assert {i["type"] for i in inc} == {"ids.alert", "security.lateral_movement"}


def test_incident_workflow_is_audited(client, login, agent, session_factory):
    install_agent(agent)
    seed_events(session_factory)
    h = login()
    r = client.patch(f"/api/security/incidents/{'a' * 32}", json={"status": "contained", "note": "equipo aislado"}, headers=h)
    assert r.json()["status"] == "contained"
    inc = client.get("/api/security/incidents?state=contained", headers=h).json()[0]
    assert inc["metadata"]["history"][0]["note"] == "equipo aislado"
    assert client.patch(f"/api/security/incidents/{'a' * 32}", json={"status": "bogus"}, headers=h).status_code == 422
    assert client.get("/api/audit?action=incident.update", headers=h).json()[0]["after"]["status"] == "contained"


def test_isolate_by_device_and_release(client, login, agent):
    calls = install_agent(agent)
    h = login()
    build_network(client, h)
    dev = client.post("/api/devices", json={"mac": "aa:bb:cc:00:00:40", "ip": "192.168.10.40"}, headers=h).json()
    assert client.post("/api/security/isolate", json={"device_id": dev["id"], "ttl_minutes": 30}, headers=h).status_code == 200
    assert calls[0] == ("isolate", "192.168.10.40", 30, "root")
    client.post("/api/security/release", json={"kind": "isolated", "ip": "192.168.10.40"}, headers=h)
    assert calls[-1] == ("release", "isolated", "192.168.10.40")
    assert client.post("/api/security/isolate", json={}, headers=h).status_code == 422
    actions = {a["action"] for a in client.get("/api/audit", headers=h).json()}
    assert {"security.isolate", "security.release_isolated"} <= actions


def test_security_rbac(client, login, agent):
    install_agent(agent)
    viewer = login("viewer", "read_only")
    assert client.get("/api/security/overview", headers=viewer).status_code == 200
    assert client.post("/api/security/isolate", json={"ip": "192.168.10.40"}, headers=viewer).status_code == 403
    sec = login("sec", "security_admin")
    assert client.post("/api/security/isolate", json={"ip": "192.168.10.40"}, headers=sec).status_code == 200
    assert client.put("/api/security/settings", json={"ids_mode": "ids"}, headers=sec).status_code == 200
    net = login("net", "network_admin")
    assert client.put("/api/security/settings", json={"ids_mode": "off"}, headers=net).status_code == 403


def test_security_settings_reach_agent(client, login, agent):
    install_agent(agent)
    h = login()
    build_network(client, h)
    r = client.put("/api/security/settings", json={
        "ids_mode": "ips", "response": [{"min_severity": "critical", "actions": ["isolate_device", "block_remote"], "ttl_minutes": 120}],
    }, headers=h)
    assert r.status_code == 200
    preview = client.get("/api/config/preview", headers=h).json()
    assert "queue flags bypass,fanout to 0-1" in preview["nftables"]
    client.post("/api/config/apply", json={}, headers=h)
    assert agent.applied[-1].security.ids_mode == "ips"
