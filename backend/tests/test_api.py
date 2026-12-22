"""End-to-end control-plane flow over HTTP: build a 3-WAN network, apply, version, roll back."""

from tests.factories import sample_state_dict

FW_SETTINGS = {"management_cidrs": ["192.168.10.0/28"]}


def build_network(client, h):
    data = sample_state_dict()
    for iface in data["interfaces"]:
        assert client.post("/api/interfaces", json=iface, headers=h).status_code == 201
    for lan in data["lans"]:
        assert client.post("/api/lans", json=lan, headers=h).status_code == 201
    for wan in data["wans"]:
        body = {k: v for k, v in wan.items() if k != "id"}
        r = client.post("/api/wans", json=body, headers=h)
        assert r.status_code == 201, r.text
    assert client.put("/api/firewall/settings", json=FW_SETTINGS, headers=h).status_code == 200


def test_health_is_public(client):
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json()["database"] == "ok"


def test_login_and_me(client, login):
    h = login()
    assert client.get("/api/auth/me", headers=h).json()["role"] == "superadmin"


def test_requires_authentication(client):
    assert client.get("/api/wans").status_code == 401
    assert client.get("/api/wans", headers={"Authorization": "Bearer garbage"}).status_code == 401


def test_bad_password_locks_account(client, make_user):
    make_user("bob", "admin")
    for _ in range(3):
        assert client.post("/api/auth/login", json={"username": "bob", "password": "wrong-password!"}).status_code == 401
    r = client.post("/api/auth/login", json={"username": "bob", "password": "correct-horse-battery"})
    assert r.status_code == 423


def test_unknown_user_gets_same_error(client):
    r = client.post("/api/auth/login", json={"username": "nobody", "password": "whatever-password"})
    assert r.status_code == 401 and r.json()["detail"] == "invalid credentials"


def test_rbac(client, login):
    h = login("viewer", "read_only")
    assert client.get("/api/wans", headers=h).status_code == 200
    assert client.post("/api/interfaces", json={"name": "eth9", "role": "lan"}, headers=h).status_code == 403
    assert client.post("/api/config/apply", json={}, headers=h).status_code == 403
    assert client.get("/api/audit", headers=h).status_code == 403
    sec = login("sec", "security_admin")
    assert client.post("/api/interfaces", json={"name": "eth9", "role": "lan"}, headers=sec).status_code == 403
    assert client.get("/api/devices", headers=sec).status_code == 200


def test_new_wan_gets_masquerade_and_id(client, login):
    h = login()
    build_network(client, h)
    wans = client.get("/api/wans", headers=h).json()
    assert [w["id"] for w in wans] == [1, 2, 3]
    nat = client.get("/api/nat", headers=h).json()
    assert {(n["type"], n["wan_id"]) for n in nat} == {("masquerade", 1), ("masquerade", 2), ("masquerade", 3)}


def test_invalid_spec_rejected(client, login):
    h = login()
    r = client.post("/api/interfaces", json={"name": 'eth0"; flush ruleset', "role": "lan"}, headers=h)
    assert r.status_code == 422
    r = client.post("/api/nat", json={"type": "dnat", "wan_id": 1}, headers=h)  # dnat without to_address
    assert r.status_code == 422


def test_preview_requires_firewall_settings(client, login):
    h = login()
    assert client.get("/api/config/preview", headers=h).status_code == 409


def test_preview_apply_version_diff_rollback(client, login, agent):
    h = login()
    build_network(client, h)

    preview = client.get("/api/config/preview", headers=h).json()
    assert preview["valid"], preview["errors"]
    assert "table inet fwpro" in preview["nftables"]
    assert "fwmark 0x101 lookup 101" in preview["routing"]

    r = client.post("/api/config/apply", json={"comment": "inicial"}, headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "applied" and r.json()["version"] == 1
    assert agent.applied[-1].version == 1

    assert client.put("/api/multiwan/policy", json={"mode": "load_balance"}, headers=h).status_code == 200
    r = client.post("/api/config/apply", json={"comment": "balanceo", "confirm_timeout_s": 60}, headers=h)
    assert r.json()["version"] == 2

    diff = client.get("/api/config/versions/1/diff/2", headers=h).text
    assert '-    "mode": "failover"' in diff and '+    "mode": "load_balance"' in diff

    r = client.post("/api/config/versions/1/rollback", headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["version"] == 3
    assert agent.applied[-1].multiwan.mode == "failover"
    assert agent.applied[-1].content_hash() == agent.applied[0].content_hash()
    assert client.get("/api/multiwan/policy", headers=h).json()["mode"] == "failover"

    versions = client.get("/api/config/versions", headers=h).json()
    assert [v["version"] for v in versions] == [3, 2, 1]

    actions = [a["action"] for a in client.get("/api/audit", headers=h).json()]
    assert "config.apply" in actions and "config.rollback" in actions and "settings.multiwan" in actions


def test_semantic_errors_block_apply(client, login, agent):
    h = login()
    build_network(client, h)
    client.post("/api/routes/pbr", json={"wan_id": 77}, headers=h)
    r = client.post("/api/config/apply", json={}, headers=h)
    assert r.status_code == 422
    assert any("unknown WAN 77" in e for e in r.json()["detail"]["errors"])
    assert agent.applied == []


def test_agent_failure_recorded(client, login, agent):
    h = login()
    build_network(client, h)
    agent.next_result = {"ok": False, "error": "simulate: syntax error", "rolled_back": False}
    r = client.post("/api/config/apply", json={}, headers=h)
    assert r.json()["status"] == "failed"
    audit = client.get("/api/audit?action=config.apply", headers=h).json()
    assert audit[0]["result"] == "failure"


def test_device_lifecycle_and_discovery(client, login, agent):
    h = login()
    build_network(client, h)
    agent.neighbors_list = [{"ip": "192.168.10.40", "mac": "aa:bb:cc:00:00:40", "interface": "lan.10"}]
    r = client.post("/api/devices/discover", headers=h).json()
    assert [e["type"] for e in r["events"]] == ["device.unknown"]

    device = client.get("/api/devices?status=unknown", headers=h).json()[0]
    assert device["mac"] == "aa:bb:cc:00:00:40" and device["ip"] is None

    authorized = client.post(f"/api/devices/{device['id']}/authorize", headers=h).json()
    assert authorized["status"] == "authorized" and authorized["ip"] == "192.168.10.40"

    client.post("/api/config/apply", json={}, headers=h)
    state = agent.applied[-1]
    assert [(d.mac, str(d.ip), d.status) for d in state.devices] == [("aa:bb:cc:00:00:40", "192.168.10.40", "authorized")]

    events = client.get("/api/events?type=device.", headers=h).json()
    assert events[0]["type"] == "device.unknown"

    r = client.post("/api/devices", json={"mac": "aa:bb:cc:00:00:41", "ip": "192.168.10.40"}, headers=h)
    assert r.status_code == 409  # IP already reserved


def test_agent_events_ingested(client, login, agent, session_factory):
    from fwpro.monitoring.events import sync_agent_events

    agent.event_records = [
        {"seq": 1, "event": {"id": "a" * 32, "type": "wan.down", "severity": "high", "source": "agent", "description": "WAN2 caída"}},
        {"seq": 2, "event": {"id": "b" * 32, "type": "wan.failover", "severity": "high", "source": "agent", "description": "failover"}},
    ]
    with session_factory() as s:
        assert sync_agent_events(s, agent) == 2
        assert sync_agent_events(s, agent) == 0  # cursor advanced
    h = login()
    assert [e["type"] for e in client.get("/api/events?type=wan.", headers=h).json()] == ["wan.failover", "wan.down"]


def test_cannot_demote_self(client, login):
    h = login()
    me = client.get("/api/auth/me", headers=h).json()
    r = client.patch(f"/api/users/{me['id']}", json={"role": "read_only"}, headers=h)
    assert r.status_code == 409


def test_password_change_revokes_tokens(client, login):
    h = login()
    admin = login("other", "admin")
    other_id = client.get("/api/auth/me", headers=admin).json()["id"]
    client.patch(f"/api/users/{other_id}", json={"password": "a-brand-new-password"}, headers=h)
    assert client.get("/api/auth/me", headers=admin).status_code == 401


def test_unconfirmed_version_is_not_reported_as_running(client, login, agent, session_factory):
    from fwpro.core.events import Event, Severity
    from fwpro.monitoring.events import sync_agent_events

    h = login()
    build_network(client, h)
    client.post("/api/config/apply", json={"confirm_timeout_s": 60}, headers=h)
    assert client.get("/api/config/status", headers=h).json()["pending"] is False
    event = Event(type="config.auto_reverted", severity=Severity.HIGH, source="agent", description="x", metadata={"version": 1, "ok": True})
    agent.event_records = [{"seq": 1, "event": event.model_dump(mode="json")}]
    with session_factory() as s:
        sync_agent_events(s, agent)
    st = client.get("/api/config/status", headers=h).json()
    assert st["pending"] is True and st["applied_version"] is None
    assert client.get("/api/config/versions", headers=h).json()[0]["status"] == "rolled_back"
