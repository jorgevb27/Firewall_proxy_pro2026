import pytest

from fwpro.agent.services import service_specs
from fwpro.firewall.compiler import compile_nftables, table_comment
from fwpro.ha.render import node_addresses, render_conntrackd, render_keepalived, vips
from fwpro.ha.sync import PeerSync
from fwpro.state.models import DesiredState, HaNode
from fwpro.state.validation import collect_errors
from fwpro.vlan.links import compile_links
from tests.factories import ha_state

def test_valid_ha_state_and_errors():
    assert collect_errors(ha_state()) == []
    bad = ha_state(lan_addresses=[{"lan": "usuarios", "primary": "192.168.10.1", "secondary": "192.168.99.3"}],
                   secondary_sync="10.255.254.2/30", sync_interface="nope0")
    errors = " | ".join(collect_errors(bad))
    assert "sync_interface" in errors and "same subnet" in errors and "cannot be the gateway" in errors
    assert "not a host of 192.168.10.0/24" in errors and "LAN servidores has no node addresses" in errors


def test_keepalived_per_node():
    s = ha_state()
    p, q = render_keepalived(s, HaNode.PRIMARY), render_keepalived(s, HaNode.SECONDARY)
    assert "priority 150" in p and "priority 100" in q
    assert "preempt_delay 60" in p and "preempt_delay" not in q
    assert "unicast_src_ip 192.168.10.2" in p and "unicast_src_ip 192.168.10.3" in q
    assert "192.168.10.1/24 dev lan.10" in p and "203.0.113.10/24 dev wan1" in p
    assert p.count("vrrp_instance") == 4 and "virtual_router_id 54" in p  # 51..54
    assert "vrrp_sync_group fwpro" in p and 'notify "/usr/lib/fwpro/ha-notify"' in p


def test_conntrackd_config():
    c = render_conntrackd(ha_state(), HaNode.SECONDARY)
    assert "IPv4_address 10.255.255.2" in c and "IPv4_Destination_Address 10.255.255.1" in c and "Interface ha0" in c
    assert "Mode FTFW" in c and "IPv4_address 192.168.10.3" in c  # node addresses are not replicated


def test_node_addresses_and_links():
    s = ha_state()
    assert ("lan.10", "192.168.10.3/24") in node_addresses(s, HaNode.SECONDARY)
    assert ("ha0", "10.255.255.1/30") in node_addresses(s, HaNode.PRIMARY)
    plan = compile_links(s, HaNode.PRIMARY)
    assert ("lan.10", "192.168.10.2/24") in plan.addresses
    assert all(not a.startswith("192.168.10.1/") for _, a in plan.addresses)  # the VIP is keepalived's
    assert ("lan.10", "192.168.10.1/24") in compile_links(ha_state(enabled=False)).addresses


def test_ruleset_identical_on_both_nodes_and_vrrp_filtered():
    s = ha_state()
    nft = compile_nftables(s)
    assert 'iifname "lan.10" ip protocol vrrp ip saddr { 192.168.10.2, 192.168.10.3 } accept' in nft
    assert "ip protocol vrrp counter drop" in nft
    assert 'iifname "ha0" ip saddr { 10.255.255.1, 10.255.255.2 } udp dport 3780 accept' in nft
    assert nft.index("ip protocol vrrp counter drop") < nft.index("ip saddr @dyn_block counter drop")
    assert "vrrp" not in compile_nftables(ha_state(enabled=False))
    # WAN with a shared virtual IP: SNAT to the VIP (masquerade would pick the node's own address)
    assert 'oifname "wan1" counter snat ip to 203.0.113.10' in nft
    assert 'oifname "wan2" counter masquerade' in nft
    assert table_comment(s)  # no node-specific content: the same table comment on both nodes


def test_services_only_with_ha():
    names = {sp.name: sp for sp in service_specs(ha_state(), node=HaNode.SECONDARY)}
    assert names["ha-vrrp"].enabled and names["ha-conntrack"].enabled
    files = names["ha-vrrp"].render("/stage")
    assert "priority 100" in files["/stage/etc/keepalived/keepalived.conf"]
    off = {sp.name: sp for sp in service_specs(ha_state(enabled=False))}
    assert not off["ha-vrrp"].enabled and not off["ha-conntrack"].enabled


# ---------------------------------------------------------------------------- config sync


class Agent:
    def __init__(self, version, pending=None, fail=False):
        self.version, self.pending, self.fail, self.applied = version, pending, fail, []

    def status(self):
        from fwpro.agent.client import AgentUnavailable

        if self.fail:
            raise AgentUnavailable("down")
        return {"version": self.version, "pending_confirmation": self.pending}

    def apply(self, state):
        self.applied.append(state.version)
        self.version = state.version
        return {"ok": True}


@pytest.fixture
def factory_with_version(session_factory):
    from fwpro.database.models import ConfigVersion
    from tests.factories import sample_state

    with session_factory() as s:
        st = sample_state(version=4)
        s.add(ConfigVersion(version=4, sha256=st.content_hash(), state=st.model_dump(mode="json"), author="t", status="applied"))
        s.commit()
    return session_factory


def test_peer_sync(factory_with_version):
    local, peer = Agent(4), Agent(3)
    sync = PeerSync(factory_with_version, local, peer)
    assert sync.tick()["state"] == "in_sync" and peer.applied == [4]
    assert sync.tick()["state"] == "in_sync" and peer.applied == [4]  # nothing to do
    local.pending = 5
    assert sync.tick()["state"] == "waiting_confirmation"  # never sync an unconfirmed config
    local.pending = None
    peer.fail = True
    assert sync.tick()["state"] == "peer_unavailable"
    assert PeerSync(factory_with_version, local, None).tick()["state"] == "disabled"


def test_ha_api(client, login, agent):
    h = login()
    agent.ha_status = lambda: {"enabled": True, "node": "primary", "role": "master", "vips": []}
    r = client.get("/api/system/ha", headers=h).json()
    assert r["local"]["role"] == "master" and r["peer"] is None and r["sync"]["state"] == "disabled"


def test_keepalived_validation_tolerates_only_missing_interfaces():
    from fwpro.agent.services import _keepalived_ok

    assert _keepalived_ok("(/c: Line 22) WARNING - interface lan.10 for vrrp_instance x doesn't exist\nNon-existent interface specified in configuration\n")
    assert not _keepalived_ok("(/c: Line 3) Unknown keyword 'vrrp_instanc'\n")


def test_ha_role_events(tmp_path):
    """The agent reports master/backup from the VIPs it holds and emits ha.* events on changes."""
    import json as _json

    from fwpro.agent.service import AgentService
    from fwpro.agent.store import EventLog, StateStore
    from tests.fakes import FakeKernel

    k = FakeKernel()
    svc = AgentService(k, StateStore(tmp_path), EventLog(tmp_path / "e.jsonl"), bind_probes=False)
    svc.store.commit(ha_state())
    addrs = []

    real_run = k.run

    def run(args, **kw):
        if args[:3] == ["ip", "-j", "addr"]:
            from fwpro.agent.runner import CommandResult

            return CommandResult(args, 0, _json.dumps([{"ifname": i, "addr_info": [{"local": a.split("/")[0], "prefixlen": int(a.split("/")[1])}]}
                                                         for i, a in addrs]), "")
        return real_run(args, **kw)

    k.run = run
    svc.ha_tick()
    assert svc.ha_status()["role"] == "backup"
    addrs[:] = [("lan.10", "192.168.10.1/24"), ("lan.20", "192.168.20.1/24"), ("lan.30", "192.168.30.1/24"), ("wan1", "203.0.113.10/24")]
    svc.ha_tick()
    types = [r["event"]["type"] for r in svc.events.read_after(0)]
    assert svc.ha_status()["role"] == "master" and types[-1] == "ha.master"
