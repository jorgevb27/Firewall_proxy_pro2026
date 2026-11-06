from tests.test_api import build_network


def test_ioc_crud_validation_and_apply(client, login, agent):
    h = login()
    build_network(client, h)
    r = client.post("/api/iocs", json={"type": "domain", "value": "*.Evil-C2.example", "action": "block"}, headers=h)
    assert r.status_code == 201 and r.json()["value"] == "evil-c2.example"
    assert client.post("/api/iocs", json={"type": "sha256", "value": "nothex"}, headers=h).status_code == 422
    client.post("/api/iocs", json={"type": "ip", "value": "45.33.32.0/24"}, headers=h)
    preview = client.get("/api/config/preview", headers=h).json()
    assert preview["valid"] and "45.33.32.0/24" in preview["nftables"]
    client.post("/api/config/apply", json={}, headers=h)
    assert {i.value for i in agent.applied[-1].iocs} == {"evil-c2.example", "45.33.32.0/24"}


def test_feed_import_detects_types_and_dedupes(client, login):
    h = login()
    feed = """# threat feed
45.33.32.156
evil.example
https://bad.example/drop.php
44d88612fea8a8f36de82e1278abb02f
275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f,"EICAR",2026-10-30
aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd
not an indicator!!
evil.example
"""
    r = client.post("/api/iocs/import", json={"text": feed, "source": "ExampleFeed", "expires_days": 30}, headers=h).json()
    assert r == {"added": 6, "duplicates": 1, "rejected": 1}
    types = sorted(i["type"] for i in client.get("/api/iocs", headers=h).json())
    assert types == ["certificate", "domain", "ip", "md5", "sha256", "url"]
    assert all(i["expires_at"] and i["source"] == "ExampleFeed" for i in client.get("/api/iocs", headers=h).json())


def test_runtime_iocs_promote_and_delete(client, login, agent):
    calls = []
    agent.runtime_iocs = lambda: [{"type": "sha256", "value": "e" * 64, "expires": 1e10, "reason": "malware"}]
    agent.delete_runtime_ioc = lambda t, v: calls.append((t, v)) or {"removed": True}
    h = login()
    assert client.get("/api/iocs/runtime", headers=h).json()[0]["reason"] == "malware"
    r = client.post("/api/iocs/runtime/promote", json={"type": "sha256", "value": "e" * 64}, headers=h)
    assert r.status_code == 200 and r.json()["source"] == "auto"
    assert client.post("/api/iocs/runtime/promote", json={"type": "sha256", "value": "e" * 64}, headers=h).status_code == 409
    client.delete(f"/api/iocs/runtime/ip/45.33.32.156", headers=h)
    assert calls == [("ip", "45.33.32.156")]


def test_recommended_playbook_defaults_to_simulation(client, login):
    h = login()
    assert len(client.get("/api/security/response/recommended", headers=h).json()) >= 5
    r = client.post("/api/security/response/recommended", headers=h).json()
    assert r["mode"] == "simulate" and r["pending_apply"]
    s = client.get("/api/security/settings", headers=h).json()
    assert s["response_mode"] == "simulate"
    assert any("isolate_device" in p["actions"] and "security.ransomware" in p["event_types"] for p in s["response"])


def test_sandbox_and_responses_proxy(client, login, agent):
    calls = []
    agent.sandbox_jobs = lambda: [{"id": "j1", "verdict": "MALICIOUS", "score": 8.5}]
    agent.sandbox_submit = lambda sha: calls.append(sha) or {"id": "j2", "status": "queued"}
    agent.responses = lambda: [{"event_type": "file.malware", "actions": ["would_isolated"], "mode": "simulate"}]
    h = login()
    assert client.get("/api/sandbox/jobs", headers=h).json()[0]["score"] == 8.5
    assert client.post(f"/api/quarantine/{'a' * 64}/sandbox", headers=h).json()["status"] == "queued"
    assert client.get("/api/security/responses", headers=h).json()[0]["mode"] == "simulate"
    viewer = login("v", "read_only")
    assert client.post(f"/api/quarantine/{'a' * 64}/sandbox", headers=viewer).status_code == 403
    assert client.put("/api/sandbox/settings", json={"enabled": True, "url": "https://cape.lab"}, headers=h).status_code == 200
    assert client.put("/api/sandbox/settings", json={"url": "javascript:alert(1)"}, headers=h).status_code == 422
