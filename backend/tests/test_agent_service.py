import time

import pytest
from fastapi.testclient import TestClient

from fwpro.agent.api import create_agent_app
from fwpro.agent.service import AgentService
from fwpro.agent.store import EventLog, StateStore
from fwpro.firewall.compiler import table_comment
from fwpro.multiwan.health import ProbeResult
from tests.factories import sample_state
from tests.fakes import FakeKernel

TOKEN = "t" * 40


@pytest.fixture
def kernel():
    return FakeKernel()


@pytest.fixture
def service(tmp_path, kernel):
    return AgentService(kernel, StateStore(tmp_path), EventLog(tmp_path / "events.jsonl"), bind_probes=False)


def event_types(service):
    return [r["event"]["type"] for r in service.events.read_after(0)]


def test_boot_reapplies_state_from_disk(tmp_path, kernel):
    store = StateStore(tmp_path)
    store.commit(sample_state(version=5))
    svc = AgentService(kernel, store, EventLog(tmp_path / "events.jsonl"))
    svc.boot()
    assert kernel.table_comment == table_comment(sample_state(version=5))
    assert "agent.boot" in event_types(svc)


def test_boot_without_state_waits(service, kernel):
    service.boot()
    assert kernel.commands == []


def test_commit_confirm_auto_reverts(service, kernel):
    v1 = sample_state(version=1)
    v2 = sample_state(version=2, multiwan={"mode": "load_balance"})
    assert service.apply(v1).ok
    assert service.apply(v2, confirm_timeout_s=0.3).ok
    assert kernel.table_comment == table_comment(v2)
    # a second apply is refused while waiting for confirmation
    assert not service.apply(sample_state(version=3)).ok
    time.sleep(0.8)
    assert kernel.table_comment == table_comment(v1)
    assert "config.auto_reverted" in event_types(service)


def test_confirm_cancels_revert(service, kernel):
    service.apply(sample_state(version=1))
    v2 = sample_state(version=2, multiwan={"mode": "load_balance"})
    service.apply(v2, confirm_timeout_s=0.3)
    assert service.confirm() == 2
    time.sleep(0.6)
    assert kernel.table_comment == table_comment(v2)
    assert service.confirm() is None


def test_wan_failure_reapplies_and_flushes_conntrack(service, kernel):
    service.apply(sample_state(version=1))
    n_loads = len(kernel.loaded_rulesets)
    for _ in range(3):
        service.handle_probe(ProbeResult(wan_id=1, ok=False))
    assert len(kernel.loaded_rulesets) == n_loads + 1
    assert "meta mark set 0x102 ct mark set meta mark" in kernel.loaded_rulesets[-1]
    assert ("conntrack", "-D", "--mark", str(0x101)) in [c for c, _ in kernel.commands]
    assert ["wan.down", "wan.failover"] == [t for t in event_types(service) if t.startswith("wan.")]
    # the committed configuration did not change, only the runtime
    assert service.store.current().version == 1


def test_drift_is_repaired(service, kernel):
    v1 = sample_state(version=1)
    service.apply(v1)
    assert service.check_drift() is False
    kernel.table_comment = None  # someone flushed the ruleset
    assert service.check_drift() is True
    assert kernel.table_comment == table_comment(v1)
    assert "config.drift" in event_types(service)


def test_isolation_survives_apply_and_failover(service, kernel):
    service.apply(sample_state(version=1))
    service.isolate("192.168.10.35", 30, "test", "admin")

    def readds():
        return [c for c, _ in kernel.commands if c[:3] == ("nft", "add", "element") and "{ 192.168.10.35" in c[-1]]

    n = len(readds())
    service.apply(sample_state(version=2, multiwan={"mode": "load_balance"}))  # table replaced
    assert len(readds()) == n + 1
    for _ in range(3):
        service.handle_probe(ProbeResult(wan_id=1, ok=False))  # failover re-renders the table
    assert len(readds()) == n + 2
    assert "security.device_isolated" in event_types(service)
    service.release("isolated", "192.168.10.35", "admin")
    assert service.security_status()["dynamic"]["isolated"] == []


def test_sandbox_malicious_verdict_flows_through_agent(service, kernel):
    v = sample_state(version=1, security={"response": [{"min_severity": "high", "event_types": ["sandbox."], "actions": ["isolate_device"]}]})
    service.apply(v)
    import hashlib

    sha = hashlib.sha256(b"sample").hexdigest()
    service.quarantine.put(b"sample", {"sha256": sha, "filename": "factura.exe", "client_ip": "192.168.10.35", "verdict": "SUSPICIOUS"})
    job = {"sha256": sha, "filename": "factura.exe", "client_ip": "192.168.10.35", "score": 9.2, "ransomware": True,
           "signatures": [{"name": "ransomware_files"}], "network_hosts": ["45.33.32.156"], "network_domains": []}
    service._sandbox_malicious(job)
    assert sha in service.runtime_iocs.hashes()  # future copies blocked by the scanner
    assert service.quarantine.get(sha)["verdict"] == "MALICIOUS"
    assert "192.168.10.35" in service.dynamic.entries["isolated"]
    ev = [r["event"] for r in service.events.read_after(0) if r["event"]["type"] == "sandbox.malicious"][0]
    assert ev["severity"] == "critical" and ev["metadata"]["response"] == ["isolated"]
    assert service.scanner.scan(b"sample", "copy.exe").verdict.value == "MALICIOUS"


def test_ioc_expiry_triggers_rerender(service, kernel):
    from datetime import datetime, timedelta, timezone

    soon = (datetime.now(timezone.utc) + timedelta(seconds=1)).isoformat()
    service.apply(sample_state(version=1, iocs=[{"id": 1, "type": "domain", "value": "evil.example", "expires_at": soon}]))
    assert service.ioc_refresh() is False  # baseline
    loads = len(kernel.loaded_rulesets)
    time.sleep(1.2)
    assert service.ioc_refresh() is True and len(kernel.loaded_rulesets) == loads + 1


def test_event_log_survives_restart(tmp_path):
    log = EventLog(tmp_path / "e.jsonl")
    log.append({"type": "a"})
    log.append({"type": "b"})
    again = EventLog(tmp_path / "e.jsonl")
    assert again.append({"type": "c"}) == 3
    assert [r["seq"] for r in again.read_after(1)] == [2, 3]


def test_agent_api_requires_token(service):
    client = TestClient(create_agent_app(service, TOKEN))
    assert client.get("/status").status_code == 401
    assert client.get("/status", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.get("/status", headers={"Authorization": f"Bearer {TOKEN}"}).status_code == 200


def test_agent_api_apply_and_neighbors(service, kernel):
    kernel.neighbors_json = '[{"dst":"192.168.10.40","dev":"lan.10","lladdr":"AA:BB:CC:00:00:40","state":["REACHABLE"]},' \
                            '{"dst":"192.168.10.41","dev":"lan.10","state":["FAILED"]},' \
                            '{"dst":"203.0.113.1","dev":"wan1","lladdr":"00:11:22:33:44:55","state":["STALE"]}]'
    client = TestClient(create_agent_app(service, TOKEN))
    h = {"Authorization": f"Bearer {TOKEN}"}
    r = client.post("/apply", json={"state": sample_state(version=1).model_dump(mode="json")}, headers=h)
    assert r.status_code == 200 and r.json()["ok"]
    neigh = client.get("/neighbors", headers=h).json()
    assert neigh == [{"ip": "192.168.10.40", "mac": "aa:bb:cc:00:00:40", "interface": "lan.10", "state": "REACHABLE"}]
    assert client.post("/confirm", headers=h).status_code == 409


def test_short_token_rejected(service):
    with pytest.raises(ValueError):
        create_agent_app(service, "short")


def test_first_configuration_is_also_reverted_when_not_confirmed(service, kernel):
    v1 = sample_state(version=1, dns={"enabled": True})
    assert service.apply(v1, confirm_timeout_s=0.3).ok
    assert "unbound.service" in kernel.active_units
    time.sleep(0.8)
    assert kernel.table_comment is None
    assert not [p for p in kernel.rule_priorities if 9000 <= p <= 9999]
    assert "unbound.service" not in kernel.active_units
    assert service.store.current() is None and service.machine is None
    assert ("ip", "addr", "del", "192.168.10.1/24", "dev", "lan.10") in kernel.ran("ip", "addr", "del")
    batches = [i for c, i in kernel.commands if c[:2] == ("ip", "-batch")]
    assert "route replace default via 203.0.113.1 dev wan1 proto static\n" in batches
    event = service.events.read_after(0)[-1]["event"]
    assert event["type"] == "config.auto_reverted" and event["metadata"]["ok"] and event["metadata"]["version"] == 1
    # and a second try starts from scratch
    assert service.apply(sample_state(version=2), confirm_timeout_s=5).ok
    assert service.confirm() == 2


def test_failed_step_does_not_stop_the_first_revert(service, kernel):
    service.apply(sample_state(version=1), confirm_timeout_s=0.3)
    kernel.fail_when(lambda args, _: args[:3] == ["nft", "delete", "table"])
    time.sleep(0.8)
    assert not [p for p in kernel.rule_priorities if 9000 <= p <= 9999]
    event = service.events.read_after(0)[-1]["event"]
    assert event["severity"] == "critical" and not event["metadata"]["ok"]
