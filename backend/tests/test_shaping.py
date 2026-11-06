import json

from fwpro.agent.runner import CommandResult
from fwpro.shaping.tc import apply_shaping, compile_shaping, render_batch
from tests.factories import sample_state, sample_state_dict


def limited_state():
    data = sample_state_dict()
    data["devices"][0].update({"down_kbps": 1000, "up_kbps": 500})  # 192.168.10.21 on lan.10
    data["devices"].append({"mac": "aa:bb:cc:00:00:30", "ip": "192.168.30.5", "status": "authorized", "down_kbps": 2000})
    data["devices"].append({"mac": "aa:bb:cc:00:00:99", "ip": "10.9.9.9", "status": "authorized", "down_kbps": 2000})  # not on a LAN
    return sample_state(**data)


def test_plan_groups_devices_by_lan_interface():
    plan = compile_shaping(limited_state())
    by_if = {p.interface: p for p in plan.interfaces}
    assert set(by_if) == {"lan.10", "lan.30"}
    assert by_if["lan.10"].down == [("192.168.10.21", 1000)] and by_if["lan.10"].up == [("192.168.10.21", 500)]
    assert by_if["lan.30"].up == []
    assert by_if["lan.10"].ifb != by_if["lan.30"].ifb and all(p.ifb.startswith("fwifb") for p in plan.interfaces)


def test_batch_shapes_download_on_lan_and_upload_on_ifb():
    plan = compile_shaping(limited_state())
    ifb = next(p.ifb for p in plan.interfaces if p.interface == "lan.10")
    lines = render_batch(plan).splitlines()
    assert "qdisc add dev lan.10 root handle 7f0: htb default ffff" in lines
    assert "class add dev lan.10 parent 7f0: classid 7f0:10 htb rate 1000kbit ceil 1000kbit quantum 1514" in lines
    assert "filter add dev lan.10 parent 7f0: protocol ip prio 10 u32 match ip dst 192.168.10.21/32 flowid 7f0:10" in lines
    assert f"filter add dev lan.10 parent ffff: protocol ip prio 10 u32 match u32 0 0 action mirred egress redirect dev {ifb}" in lines
    assert f"filter add dev {ifb} parent 7f0: protocol ip prio 10 u32 match ip src 192.168.10.21/32 flowid 7f0:10" in lines
    assert not any("ingress" in l and "lan.30" in l for l in lines)  # no upload limit on lan.30


def test_no_limits_no_batch():
    assert compile_shaping(sample_state()).empty
    assert render_batch(compile_shaping(sample_state())) == ""


class TcRunner:
    def __init__(self, links, qdiscs, filters=""):
        self.links, self.qdiscs, self.filters, self.calls = links, qdiscs, filters, []

    def run(self, args, *, input=None, timeout=30.0):
        self.calls.append((tuple(args), input))
        if args[:4] == ["ip", "-j", "link", "show"]:
            return CommandResult(tuple(args), 0, json.dumps(self.links), "")
        if args[:4] == ["tc", "-j", "qdisc", "show"]:
            return CommandResult(tuple(args), 0, json.dumps(self.qdiscs.get(args[-1], [])), "")
        if args[:3] == ["tc", "filter", "show"]:
            return CommandResult(tuple(args), 0, self.filters, "")
        return CommandResult(tuple(args), 0, "", "")


def test_foreign_qdiscs_are_never_removed():
    runner = TcRunner(
        links=[{"ifname": n} for n in ("lan.10", "lan.20", "lan.30")],
        qdiscs={"lan.20": [{"kind": "htb", "handle": "1:", "root": True}, {"kind": "ingress", "handle": "ffff:"}]},
        filters="filter parent ffff: protocol ip pref 1 u32 ... action order 1: police",
    )
    apply_shaping(runner, compile_shaping(sample_state()))
    assert not any(c[0][:3] == ("tc", "qdisc", "del") for c in runner.calls)


def test_previous_fwpro_shaping_and_stale_ifb_removed():
    runner = TcRunner(
        links=[{"ifname": "lan.10"}, {"ifname": "lan.20"}, {"ifname": "lan.30"}, {"ifname": "fwifb7", "ifalias": "fwpro-managed"}],
        qdiscs={"lan.10": [{"kind": "htb", "handle": "7f0:", "root": True}, {"kind": "ingress", "handle": "ffff:"}]},
        filters="filter ... action order 1: mirred (Egress Redirect to device fwifb7)",
    )
    apply_shaping(runner, compile_shaping(sample_state()))
    cmds = [c[0] for c in runner.calls]
    assert ("tc", "qdisc", "del", "dev", "lan.10", "root") in cmds
    assert ("tc", "qdisc", "del", "dev", "lan.10", "ingress") in cmds
    assert ("ip", "link", "del", "dev", "fwifb7") in cmds
    assert not any(c[:2] == ("tc", "-batch") for c in cmds)  # nothing to install
