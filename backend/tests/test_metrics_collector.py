import json
from types import SimpleNamespace

from fwpro.agent.runner import CommandResult
from fwpro.monitoring.collector import MetricsCollector
from tests.factories import sample_state
from tests.test_monitoring_readers import CONNTRACK


class ScriptedRunner:
    """Returns the current value of mutable counters for the commands the collector runs."""

    def __init__(self):
        self.ifaces = {"wan1": (1000, 500), "wan2": (0, 0), "lan.10": (100, 100)}
        self.up = {"192.168.10.21": 1000}
        self.down = {"192.168.10.21": 2000}
        self.units_active = True

    def run(self, args, *, input=None, timeout=30.0):
        def ok(out=""):
            return CommandResult(tuple(args), 0, out, "")

        if args[:4] == ["ip", "-j", "-s", "link"]:
            links = [{"ifname": n, "flags": ["UP"], "operstate": "UP",
                      "stats64": {"rx": {"bytes": rx, "packets": 1}, "tx": {"bytes": tx, "packets": 1}}}
                     for n, (rx, tx) in self.ifaces.items()]
            return ok(json.dumps(links))
        if args[:4] == ["nft", "-j", "list", "set"]:
            data = self.up if args[-1] == "acct_up" else self.down
            elems = [{"elem": {"val": ip, "counter": {"packets": 1, "bytes": b}}} for ip, b in data.items()]
            return ok(json.dumps({"nftables": [{"set": {"name": args[-1], "elem": elems}}]}))
        if args[0] == "conntrack":
            return ok(CONNTRACK)
        if args[0] == "systemctl":
            return CommandResult(tuple(args), 0 if self.units_active else 3, "", "")
        return ok()


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


def make(tmp_path, runner, state=None, neighbors=()):
    events = []
    clock = Clock()
    state = state or sample_state()
    col = MetricsCollector(
        runner, lambda: state,
        lambda: [{"id": 1, "state": "up", "active": True, "last": {"latency_ms": 12.0, "loss_pct": 0.0}},
                 {"id": 2, "state": "down", "active": False, "last": None}],
        lambda: list(neighbors),
        lambda type_, text, sev, **meta: events.append((type_, text)),
        proc=tmp_path / "proc", sys=tmp_path / "sys", disk_path=str(tmp_path), clock=clock,
    )
    return col, clock, events


def test_rates_from_two_samples(tmp_path):
    r = ScriptedRunner()
    col, clock, _ = make(tmp_path, r)
    first = col.sample()
    assert first.wans[0]["download_bps"] is None  # first sample: no rate yet
    clock.t += 5
    r.ifaces["wan1"] = (1000 + 625_000, 500 + 125_000)  # 1 Mbps down / 0.2 Mbps up over 5 s
    r.up["192.168.10.21"] += 62_500
    r.down["192.168.10.21"] += 312_500
    snap = col.sample()
    wan1 = snap.wans[0]
    assert wan1["download_bps"] == 1_000_000 and wan1["upload_bps"] == 200_000
    assert wan1["latency_ms"] == 12.0 and wan1["active"] and wan1["state"] == "up"
    assert snap.wans[1]["state"] == "down"
    assert snap.lan_down_bps == 500_000 and snap.lan_up_bps == 100_000
    dev = col.device("192.168.10.21")
    assert dev["online"] and dev["down_bps"] == 500_000 and dev["connections"] == 3
    assert dev["top_destinations"][0]["dst"] == "142.250.0.10"


def test_counter_reset_is_not_a_negative_rate(tmp_path):
    r = ScriptedRunner()
    col, clock, _ = make(tmp_path, r)
    col.sample()
    clock.t += 5
    r.ifaces["wan1"] = (10, 10)  # table/interface reloaded
    r.down["192.168.10.21"] = 50
    snap = col.sample()
    assert snap.wans[0]["download_bps"] is None
    assert col.device("192.168.10.21")["down_bps"] == 0


def test_device_first_seen_with_old_counters_is_not_online(tmp_path):
    col, clock, _ = make(tmp_path, ScriptedRunner())
    col.sample()
    assert col.device("192.168.10.21")["online"] is False


def test_device_appearing_after_baseline_is_online(tmp_path):
    r = ScriptedRunner()
    col, clock, _ = make(tmp_path, r)
    col.sample()  # baseline without 192.168.10.50
    clock.t += 5
    r.down["192.168.10.50"] = 62_500  # element created by traffic since the last sample
    col.sample()
    d = col.device("192.168.10.50")
    assert d["online"] and d["down_bps"] == 100_000


def test_neighbor_reachable_counts_as_online(tmp_path):
    neigh = [SimpleNamespace(ip="192.168.10.40", mac="aa:bb:cc:00:00:40", state="REACHABLE")]
    col, _, _ = make(tmp_path, ScriptedRunner(), neighbors=neigh)
    col.sample()
    d = col.device("192.168.10.40")
    assert d["online"] and d["mac"] == "aa:bb:cc:00:00:40"


def test_wan_connections_by_mark(tmp_path):
    col, _, _ = make(tmp_path, ScriptedRunner())
    snap = col.sample()
    assert snap.wans[0]["connections"] == 3 and snap.wans[1]["connections"] == 1
    assert snap.connections["by_category"]["HTTPS"] == 2


def test_threshold_alerts_with_cooldown(tmp_path):
    proc = tmp_path / "proc"
    proc.mkdir()
    (proc / "meminfo").write_text("MemTotal: 1000 kB\nMemAvailable: 50 kB\n")
    col, clock, events = make(tmp_path, ScriptedRunner())
    col.sample()
    assert [e[0] for e in events] == ["system.memory_high"]
    clock.t += 60
    col.sample()
    assert len(events) == 1  # cooldown (900 s default)
    clock.t += 901
    col.sample()
    assert len(events) == 2


def test_inactive_service_alert(tmp_path):
    from tests.factories import phase2_state

    r = ScriptedRunner()
    r.units_active = False
    col, clock, events = make(tmp_path, r, state=phase2_state())
    col.sample()  # first sample records service state
    clock.t += 5
    col.sample()
    assert {"service.proxy_down", "service.dns_down"} <= {e[0] for e in events}


def test_history_window(tmp_path):
    col, clock, _ = make(tmp_path, ScriptedRunner())
    for _ in range(4):
        col.sample()
        clock.t += 600
    assert len(col.history_since(25)) == 2  # samples at +1200 s and +1800 s; now is +2400 s
    assert "principal" in col.history[-1]["wans"]


def test_agent_lists_interfaces_before_any_configuration():
    from types import SimpleNamespace

    from fastapi.testclient import TestClient

    from fwpro.agent.api import create_agent_app

    raw = '[{"ifname":"enp2s0","operstate":"UP","flags":["UP"]},{"ifname":"enp1s0","operstate":"DOWN","flags":[]}]'
    runner = SimpleNamespace(run=lambda args: SimpleNamespace(ok=True, stdout=raw))
    client = TestClient(create_agent_app(SimpleNamespace(runner=runner), "t" * 40))
    assert client.get("/interfaces").status_code == 401
    r = client.get("/interfaces", headers={"Authorization": "Bearer " + "t" * 40})
    assert r.json() == [{"name": "enp1s0", "up": False, "state": None}, {"name": "enp2s0", "up": True, "state": None}]
