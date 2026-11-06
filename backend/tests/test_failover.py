from fwpro.multiwan.failover import FailoverMachine, WanState
from fwpro.multiwan.health import ProbeResult
from tests.factories import sample_state, sample_state_dict


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def probe(wan_id: int, ok: bool) -> ProbeResult:
    return ProbeResult(wan_id=wan_id, ok=ok, latency_ms=10.0 if ok else None, loss_pct=0 if ok else 100)


def feed(m: FailoverMachine, wan_id: int, ok: bool, n: int):
    out = []
    for _ in range(n):
        out += m.observe(probe(wan_id, ok))
    return out


def machine(**multiwan):
    data = sample_state_dict()
    data["multiwan"] = {"mode": "failover", "failback": "auto", "failback_delay_s": 30, **multiwan}
    clock = Clock()
    m = FailoverMachine(sample_state(**data), clock=clock)
    for wid in (1, 2, 3):
        feed(m, wid, True, 1)
    return m, clock


def test_boot_selects_best_priority():
    m, _ = machine()
    assert m.active == 1
    assert m.runtime.healthy == frozenset({1, 2, 3})


def test_down_requires_fail_threshold():
    m, _ = machine()
    assert feed(m, 1, False, 2) == []  # threshold is 3
    assert m.tracks[1].state == WanState.UP
    types = [t.type for t in feed(m, 1, False, 1)]
    assert types == ["wan.down", "wan.failover"]
    assert m.active == 2


def test_cascading_failover_wan1_wan2_wan3():
    m, _ = machine()
    feed(m, 1, False, 3)
    feed(m, 2, False, 3)
    assert m.active == 3


def test_recovery_needs_recover_threshold_and_failback_delay():
    m, clock = machine()
    feed(m, 1, False, 3)
    assert m.active == 2
    feed(m, 1, True, 4)  # recover_threshold is 5
    assert m.tracks[1].state == WanState.DOWN
    transitions = feed(m, 1, True, 1)
    assert [t.type for t in transitions] == ["wan.up"]
    assert m.active == 2  # failback delay not elapsed
    clock.t += 31
    transitions = feed(m, 1, True, 1)
    assert [t.type for t in transitions] == ["wan.failback"]
    assert m.active == 1


def test_manual_failback_stays_on_backup():
    m, clock = machine(failback="manual")
    feed(m, 1, False, 3)
    feed(m, 1, True, 5)
    clock.t += 3600
    feed(m, 1, True, 1)
    assert m.active == 2
    assert [t.type for t in m.force_active(1)] == ["wan.failback"]
    assert m.active == 1


def test_force_active_rejects_down_wan():
    m, _ = machine()
    feed(m, 3, False, 3)
    try:
        m.force_active(3)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError")


def test_all_down_keeps_last_active():
    m, _ = machine()
    for wid in (1, 2, 3):
        feed(m, wid, False, 3)
    assert m.runtime.healthy == frozenset()
    assert m.active == 3


def test_reconfigure_drops_removed_wan():
    m, _ = machine()
    data = sample_state_dict()
    data["wans"] = data["wans"][1:]
    data["nat_rules"] = [r for r in data["nat_rules"] if r["wan_id"] != 1]
    data["pbr_rules"] = [r for r in data["pbr_rules"] if r["wan_id"] != 1]
    m.reconfigure(sample_state(**data))
    assert 1 not in m.tracks
    assert m.active == 2
