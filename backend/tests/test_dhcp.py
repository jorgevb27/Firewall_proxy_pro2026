import pytest

from fwpro.agent.applier import Applier
from fwpro.agent.store import StateStore
from fwpro.dhcp.dnsmasq import DHCP_UNIT, parse_leases, render_dhcp
from fwpro.state.validation import collect_errors
from tests.factories import ha_state, phase2_state, sample_state
from tests.fakes import FakeKernel
from tests.test_api import build_network

SCOPE = {"lan": "usuarios", "start": "192.168.10.100", "end": "192.168.10.200"}


def dhcp(**kw):
    return {"enabled": True, "scopes": [{**SCOPE, **kw}]}


def test_render_range_options_and_reservations():
    devices = [
        {"mac": "aa:bb:cc:00:00:01", "ip": "192.168.10.40", "hostname": "PC-1", "status": "authorized"},
        {"mac": "aa:bb:cc:00:00:02", "ip": "192.168.10.41", "hostname": "con espacios", "status": "blocked"},
        {"mac": "aa:bb:cc:00:00:03", "ip": "192.168.10.42", "status": "unknown"},
        {"mac": "aa:bb:cc:00:00:04", "ip": "192.168.20.9", "status": "authorized"},
    ]
    conf = render_dhcp(sample_state(devices=devices, dhcp=dhcp()))["/etc/fwpro-dhcp/dhcp.conf"].splitlines()
    assert "port=0" in conf and "interface=lan.10" in conf
    assert "dhcp-range=set:usuarios,192.168.10.100,192.168.10.200,255.255.255.0,12h" in conf
    assert "dhcp-option=tag:usuarios,option:router,192.168.10.1" in conf
    assert "dhcp-option=tag:usuarios,option:dns-server,1.1.1.1,8.8.8.8" in conf
    assert [l for l in conf if l.startswith("dhcp-host")] == [
        "dhcp-host=aa:bb:cc:00:00:01,192.168.10.40,PC-1", "dhcp-host=aa:bb:cc:00:00:02,192.168.10.41"]
    assert not any("wan" in l for l in conf)


def test_dns_defaults_to_gateway_when_resolver_enabled():
    assert "option:dns-server,192.168.10.1\n" in render_dhcp(phase2_state(dhcp=dhcp()))["/etc/fwpro-dhcp/dhcp.conf"]


@pytest.mark.parametrize("cfg,text", [
    (dhcp(lan="fantasma"), "does not exist"),
    (dhcp(end="192.168.11.5"), "outside"),
    (dhcp(start="192.168.10.201"), "reversed"),
    (dhcp(start="192.168.10.1"), "gateway"),
    (dhcp(start="192.168.10.0"), "network or broadcast"),
    ({"enabled": True, "scopes": []}, "no LAN"),
    ({"enabled": True, "scopes": [SCOPE, SCOPE]}, "more than one range"),
])
def test_validation(cfg, text):
    assert any(text in e for e in collect_errors(sample_state(dhcp=cfg)))


def test_valid_and_disabled_have_no_errors():
    assert collect_errors(sample_state(dhcp=dhcp())) == []
    assert collect_errors(sample_state(dhcp={**dhcp(lan="fantasma"), "enabled": False})) == []


def test_not_supported_with_ha():
    data = ha_state().model_dump(mode="json")
    data["dhcp"] = dhcp()
    assert any("high availability" in e for e in collect_errors(type(ha_state()).model_validate(data)))


def test_apply_starts_and_stops_the_server(tmp_path):
    kernel = FakeKernel()
    applier = Applier(kernel, StateStore(tmp_path / "state"), fs_root=str(tmp_path / "root"))
    r = applier.apply(sample_state(version=1, dhcp=dhcp()))
    assert r.ok, r.error
    assert DHCP_UNIT in kernel.active_units and (tmp_path / "root/etc/fwpro-dhcp/dhcp.conf").exists()
    assert applier.apply(sample_state(version=2)).ok
    assert DHCP_UNIT not in kernel.active_units


def test_parse_leases():
    text = "duid 00:01\n1700000000 AA:BB:CC:00:00:01 192.168.10.101 pc *\n0 aa:bb:cc:00:00:02 192.168.10.20 * 01:aa\nbasura\n1 x fd00::1 h *\n"
    assert parse_leases(text) == [
        {"expires": 0, "mac": "aa:bb:cc:00:00:02", "ip": "192.168.10.20", "hostname": ""},
        {"expires": 1700000000, "mac": "aa:bb:cc:00:00:01", "ip": "192.168.10.101", "hostname": "pc"}]


def test_api_settings_leases_and_reserve(client, login, agent):
    h = login()
    build_network(client, h)
    lan = client.get("/api/lans", headers=h).json()[0]
    base = lan["network"].rsplit(".", 1)[0]
    cfg = {"enabled": True, "scopes": [{"lan": lan["name"], "start": f"{base}.100", "end": f"{base}.200"}]}
    assert client.put("/api/dhcp/settings", json=cfg, headers=h).status_code == 200
    p = client.get("/api/config/preview", headers=h).json()
    assert p["valid"], p["errors"]
    assert f"{base}.100" in p["services"]["dhcp"]["/etc/fwpro-dhcp/dhcp.conf"]

    agent.dhcp_leases = lambda: {"active": True, "leases": [{"expires": 5, "mac": "aa:bb:cc:00:09:01", "ip": f"{base}.150", "hostname": "movil"}]}
    assert client.get("/api/dhcp/leases", headers=h).json()["leases"][0]["status"] == "unregistered"
    r = client.post("/api/dhcp/reserve", json={"mac": "AA-BB-CC-00-09-01", "ip": f"{base}.150", "hostname": "movil<b>"}, headers=h)
    assert r.status_code == 200 and r.json()["status"] == "authorized" and r.json()["hostname"] == "movilb"
    row = client.get("/api/dhcp/leases", headers=h).json()["leases"][0]
    assert (row["status"], row["reserved_ip"]) == ("authorized", f"{base}.150")
    assert f"dhcp-host=aa:bb:cc:00:09:01,{base}.150" in client.get("/api/config/preview", headers=h).json()["services"]["dhcp"]["/etc/fwpro-dhcp/dhcp.conf"]

    def post(mac, ip):
        return client.post("/api/dhcp/reserve", json={"mac": mac, "ip": ip}, headers=h).status_code
    assert post("aa:bb:cc:00:09:02", f"{base}.150") == 409  # taken
    assert post("aa:bb:cc:00:09:02", "10.99.0.5") == 422
    assert post("aa:bb:cc:00:09:02", lan["gateway"]) == 422
    client.post(f"/api/devices/{r.json()['id']}/block", headers=h)
    assert post("aa:bb:cc:00:09:01", f"{base}.151") == 409  # never un-blocks a device
    assert client.get("/api/dhcp/leases").status_code == 401
