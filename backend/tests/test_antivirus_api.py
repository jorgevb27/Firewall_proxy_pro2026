SHA = "a" * 64


def install(agent):
    calls = []
    agent.antivirus_status = lambda: {"enabled": True, "engine": {"available": True, "db_version": "27442"},
                                      "gateway": {"scanned": 120, "blocked": 3, "malicious": 2}, "quarantined": 2}
    agent.antivirus_scans = lambda limit: {"counters": {"scanned": 120}, "recent": [{"filename": "eicar.com", "verdict": "MALICIOUS"}]}
    agent.scan_file = lambda data, filename, user: calls.append(("scan", filename, len(data), user)) or {
        "sha256": SHA, "verdict": "MALICIOUS" if b"EICAR" in data else "CLEAN", "action": "block"}
    agent.quarantine = lambda: [{"sha256": SHA, "filename": "factura.pdf.exe", "verdict": "SUSPICIOUS"}]
    agent.quarantine_release = lambda sha, user: calls.append(("release", sha, user)) or {"released": sha}
    agent.quarantine_delete = lambda sha, user: calls.append(("delete", sha, user)) or {"deleted": sha}
    agent.inspection_ca = lambda: {"pem": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"}
    return calls


def test_status_quarantine_and_scans(client, login, agent):
    install(agent)
    h = login()
    assert client.get("/api/antivirus/status", headers=h).json()["gateway"]["blocked"] == 3
    assert client.get("/api/quarantine", headers=h).json()[0]["filename"] == "factura.pdf.exe"
    assert client.get("/api/antivirus/scans", headers=h).json()["recent"][0]["verdict"] == "MALICIOUS"


def test_manual_scan_is_audited(client, login, agent):
    calls = install(agent)
    h = login()
    r = client.post("/api/antivirus/scan?filename=sospechoso.exe", content=b"X5O EICAR test", headers=h)
    assert r.status_code == 200 and r.json()["verdict"] == "MALICIOUS"
    assert calls[0] == ("scan", "sospechoso.exe", 14, "root")
    assert client.post("/api/antivirus/scan", content=b"", headers=h).status_code == 422
    assert client.get("/api/audit?action=antivirus.scan", headers=h).json()[0]["after"]["verdict"] == "MALICIOUS"


def test_release_requires_permission_and_is_audited(client, login, agent):
    calls = install(agent)
    viewer = login("viewer", "read_only")
    assert client.post(f"/api/quarantine/{SHA}/release", headers=viewer).status_code == 403
    assert client.delete(f"/api/quarantine/{SHA}", headers=viewer).status_code == 403
    sec = login("sec", "security_admin")
    assert client.post(f"/api/quarantine/{SHA}/release", headers=sec).status_code == 200
    assert client.delete(f"/api/quarantine/{SHA}", headers=sec).status_code == 200
    assert calls == [("release", SHA, "sec"), ("delete", SHA, "sec")]
    assert client.post("/api/quarantine/not-a-hash/release", headers=sec).status_code == 422
    admin = login()
    actions = [a["action"] for a in client.get("/api/audit", headers=admin).json()]
    assert "quarantine.release" in actions and "quarantine.delete" in actions


def test_inspection_ca_is_public(client, agent):
    install(agent)
    r = client.get("/api/antivirus/ca.crt")
    assert r.status_code == 200 and "BEGIN CERTIFICATE" in r.text
    assert "attachment" in r.headers["content-disposition"]


def test_antivirus_settings_reach_agent(client, login, agent):
    install(agent)
    from tests.test_api import build_network

    h = login()
    build_network(client, h)
    client.put("/api/proxy/settings", json={"enabled": True, "https_sni_filter": True}, headers=h)
    r = client.put("/api/antivirus/settings", json={"enabled": True, "tls_inspection": True, "block_executables": True}, headers=h)
    assert r.status_code == 200
    preview = client.get("/api/config/preview", headers=h).json()
    squid = preview["services"]["proxy"]["/etc/squid/squid.conf"]
    assert "icap_service fwpro_av respmod_precache bypass=on" in squid
    assert "generate-host-certificates=on" in squid and "ssl_bump splice tls_nobump" in squid
    assert client.put("/api/ransomware/settings", json={"max_renames": 2}, headers=h).status_code == 422
    client.post("/api/config/apply", json={}, headers=h)
    assert agent.applied[-1].antivirus.block_executables is True


def test_overview_antivirus_card(client, login, agent):
    install(agent)
    agent.metrics_current = lambda: {"wans": [], "system": None}
    agent.metrics_devices = lambda: []
    h = login()
    av = client.get("/api/monitoring/overview", headers=h).json()["antivirus"]
    assert av["available"] is True and av["blocked"] == 3 and av["quarantined"] == 2
