from tests.test_api import build_network


def test_acl_objects_crud_and_unique_names(client, login):
    h = login()
    r = client.post("/api/acl/groups", json={"name": "ventas", "networks": ["192.168.10.64/26"]}, headers=h)
    assert r.status_code == 201, r.text
    assert client.post("/api/acl/groups", json={"name": "ventas"}, headers=h).status_code == 409
    r = client.post("/api/acl/schedules", json={"name": "laboral", "days": ["Monday"], "start": "18:00", "end": "08:00"}, headers=h)
    assert r.status_code == 422  # crosses midnight
    assert client.post("/api/vlans", json={"vlan_id": 10, "parent": "trunk0", "name": "lan.10"}, headers=h).status_code == 201


def test_seed_applications_is_idempotent(client, login):
    h = login()
    first = client.post("/api/applications/seed", headers=h).json()
    assert "youtube" in first["added"] and "telegram" in first["added"]
    second = client.post("/api/applications/seed", headers=h).json()
    assert second["added"] == [] and "youtube" in second["kept"]
    apps = client.get("/api/applications", headers=h).json()
    assert len({a["name"] for a in apps}) == len(apps)


def test_domain_list_import(client, login):
    h = login()
    dl = client.post("/api/domain-lists", json={"name": "ads", "domains": ["tracker.example"]}, headers=h).json()
    text = "# comment\n0.0.0.0 ads.example.com\n||pixel.example.net^\nWWW.Shop.Example.\nnot a domain!!\n\n"
    r = client.post(f"/api/domain-lists/{dl['id']}/import", json={"text": text}, headers=h).json()
    assert r == {"domains": 4, "imported": 3, "rejected_lines": 1}
    domains = client.get(f"/api/domain-lists/{dl['id']}", headers=h).json()["domains"]
    assert domains == ["tracker.example", "ads.example.com", "pixel.example.net", "www.shop.example"]
    r = client.post(f"/api/domain-lists/{dl['id']}/import", json={"text": "only.example", "mode": "replace"}, headers=h).json()
    assert r["domains"] == 1


def test_full_phase2_flow_preview_and_apply(client, login, agent):
    h = login()
    build_network(client, h)
    client.post("/api/applications/seed", headers=h)
    client.post("/api/acl/groups", json={"name": "ventas", "networks": ["192.168.10.64/26"]}, headers=h)
    client.post("/api/domain-lists", json={"name": "redes", "domains": ["facebook.com"]}, headers=h)
    r = client.post("/api/proxy/rules", json={"src_groups": ["ventas"], "domain_lists": ["redes"], "applications": ["tiktok"],
                                              "action": "deny"}, headers=h)
    assert r.status_code == 201, r.text
    assert client.put("/api/proxy/settings", json={"enabled": True, "https_sni_filter": True}, headers=h).status_code == 200
    assert client.put("/api/dns/settings", json={"enabled": True, "blocked_applications": ["tiktok"]}, headers=h).status_code == 200

    preview = client.get("/api/config/preview", headers=h).json()
    assert preview["valid"], preview["errors"]
    assert "redirect to :3130" in preview["nftables"]
    squid = preview["services"]["proxy"]["/etc/squid/squid.conf"]
    assert "http_access deny r1_src r1_dst r1_note" in squid
    assert 'local-zone: "tiktok.com." always_nxdomain' in preview["services"]["dns"]["/etc/unbound/unbound.conf.d/fwpro.conf"]

    assert client.post("/api/config/apply", json={}, headers=h).json()["status"] == "applied"
    state = agent.applied[-1]
    assert state.proxy.enabled and state.proxy_rules[0].src_groups == ["ventas"]


def test_preview_reports_broken_reference(client, login):
    h = login()
    build_network(client, h)
    client.post("/api/proxy/rules", json={"domain_lists": ["no-existe"], "action": "deny"}, headers=h)
    preview = client.get("/api/config/preview", headers=h).json()
    assert not preview["valid"] and any("unknown domain list no-existe" in e for e in preview["errors"])


def test_navigation_endpoint_enriches_hostname(client, login, agent):
    h = login()
    client.post("/api/devices", json={"mac": "aa:bb:cc:00:00:40", "ip": "192.168.10.40", "hostname": "PC-VENTAS-01"}, headers=h)
    agent.navigation_records = [{"client_ip": "192.168.10.40", "domain": "www.youtube.com", "application": "youtube"}]
    r = client.get("/api/navigation?ip=192.168.10.40&source=proxy", headers=h)
    assert r.status_code == 200
    assert r.json()[0]["hostname"] == "PC-VENTAS-01"
    assert agent.last_navigation_params == {"ip": "192.168.10.40", "source": "proxy", "limit": 200}
    usage = client.get("/api/applications/usage?minutes=30", headers=h).json()
    assert usage["top_devices"][0]["hostname"] == "PC-VENTAS-01"
    assert client.get("/api/navigation?source=evil", headers=h).status_code == 422


def test_navigation_requires_permission(client, login):
    assert client.get("/api/navigation").status_code == 401
