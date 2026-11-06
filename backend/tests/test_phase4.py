import json
from ipaddress import IPv4Network

import pytest
from pydantic import ValidationError

from fwpro.agent.runner import CommandResult
from fwpro.firewall.compiler import compile_nftables
from fwpro.ids.eve import parse_eve_line, severity_for
from fwpro.ids.suricata import render_dropin, render_suricata
from fwpro.ips.dynamic import DynamicSets
from fwpro.ips.engine import SecurityEngine
from fwpro.monitoring.readers import Conn
from fwpro.state.models import SecuritySettings
from tests.factories import sample_state, sample_state_dict
from tests.test_compiler import chain, index_of

HOME = [IPv4Network("192.168.10.0/24"), IPv4Network("192.168.30.0/24")]


def state_with(security: dict, **extra):
    d = sample_state_dict()
    d["security"] = security
    d.update(extra)
    return sample_state(**d)


# ---------------------------------------------------------------------------- compiler


def test_isolation_and_blocks_precede_established():
    lines = chain(compile_nftables(sample_state()), "forward")
    est = index_of(lines, "ct state established,related accept")
    assert index_of(lines, "ip saddr @dyn_block counter drop") < est
    assert index_of(lines, "ip saddr @dyn_quarantine jump quarantine") < est
    assert index_of(lines, "ip daddr @dyn_quarantine ip saddr != @quarantine_allowed counter drop") < est


def test_ips_chain_variants():
    text = compile_nftables(state_with({"ids_mode": "ips", "ips_queues": 4}))
    assert "meta nfproto ipv4 counter queue flags bypass,fanout to 0-3" in chain(text, "ips")
    text = compile_nftables(state_with({"ids_mode": "ips", "ips_queues": 1, "ips_fail_open": False}))
    assert chain(text, "ips")[-1] == "meta nfproto ipv4 counter queue to 0"
    assert "chain ips" not in compile_nftables(state_with({"ids_mode": "ids"}))


def test_quarantine_rule_action():
    d = sample_state_dict()
    d["firewall_rules"].append({"id": 20, "chain": "forward", "protocol": "tcp", "dst_ports": ["23"], "action": "quarantine", "comment": "telnet"})
    line = next(l for l in chain(compile_nftables(sample_state(**d)), "user_forward") if "rule:20" in l)
    assert "update @dyn_quarantine { ip saddr timeout 1h } drop" in line


# ---------------------------------------------------------------------------- suricata config


def test_suricata_ids_config():
    s = state_with({"ids_mode": "ids", "disabled_sids": [2010935, 2010935], "custom_rules": ['alert tcp any any -> any 23 (msg:"telnet"; sid:9100002; rev:1;)']})
    files = render_suricata(s)
    conf = files["/etc/suricata/fwpro/suricata.yaml"]
    assert 'HOME_NET: "[192.168.10.0/24,192.168.20.0/24,192.168.30.0/24]"' in conf
    assert "- interface: lan.10" in conf and "- interface: wan1" in conf and "nfq:" not in conf
    assert files["/etc/suricata/fwpro/threshold.config"].count("suppress gen_id 1, sig_id 2010935") == 1
    assert "sid:9100002" in files["/etc/suricata/fwpro/local.rules"] and "sid:9000001" in files["/etc/suricata/fwpro/local.rules"]
    assert "--af-packet" in files["/etc/systemd/system/suricata.service.d/fwpro.conf"]


def test_suricata_ips_config_and_dropin():
    s = state_with({"ids_mode": "ips", "ips_queues": 2, "ips_fail_open": False})
    conf = render_suricata(s)["/etc/suricata/fwpro/suricata.yaml"]
    assert "nfq:\n  mode: accept\n  fail-open: no" in conf and "af-packet" not in conf
    assert "-q 0 -q 1" in render_dropin(s)
    assert not any("systemd" in k for k in render_suricata(s, root="/stage"))  # no drop-in in staging


@pytest.mark.parametrize("rule", ['alert tcp any any -> any any (msg:"x"; sid:1;)\nrm -rf /', "evil", "alert x"])
def test_custom_rule_validation(rule):
    with pytest.raises(ValidationError):
        SecuritySettings(custom_rules=[rule])


# ---------------------------------------------------------------------------- eve


EVE = {
    "timestamp": "2026-10-31T10:30:15.123456+0000", "event_type": "alert", "src_ip": "192.168.10.35", "src_port": 49822,
    "dest_ip": "45.33.32.156", "dest_port": 443, "proto": "TCP", "app_proto": "tls",
    "alert": {"action": "allowed", "signature_id": 2027865, "signature": "ET MALWARE Ransomware CnC Checkin",
              "category": "A Network Trojan was detected", "severity": 1},
}


def test_parse_eve_alert():
    a = parse_eve_line(json.dumps(EVE), HOME)
    assert a.sid == 2027865 and a.severity == "critical" and a.internal_ip == "192.168.10.35" and a.remote_ip == "45.33.32.156"
    inbound = parse_eve_line(json.dumps({**EVE, "src_ip": "45.33.32.156", "dest_ip": "192.168.10.35"}), HOME)
    assert inbound.internal_ip == "192.168.10.35" and inbound.remote_ip == "45.33.32.156"
    assert parse_eve_line(json.dumps({"event_type": "flow"}), HOME) is None
    assert parse_eve_line("not json", HOME) is None


def test_severity_mapping():
    assert severity_for(1, "Attempted Administrator Privilege Gain") == "high"
    assert severity_for(1, "Malware Command and Control Activity Detected") == "critical"
    assert severity_for(2, "x") == "warning" and severity_for(3, "x") == "info"


# ---------------------------------------------------------------------------- dynamic sets


class SetKernel:
    def __init__(self):
        self.sets = {"dyn_quarantine": {}, "dyn_block": {}}
        self.calls = []

    def run(self, args, *, input=None, timeout=30.0):
        self.calls.append(tuple(args))
        if args[:3] == ["nft", "add", "element"]:
            body = args[6].strip("{} ").split()
            self.sets[args[5]][body[0]] = body[2] if len(body) > 2 else None
        elif args[:3] == ["nft", "delete", "element"]:
            self.sets[args[5]].pop(args[6].strip("{} "), None)
        elif args[:4] == ["nft", "-j", "list", "set"]:
            elems = [{"elem": {"val": ip, "expires": 1800}} for ip in self.sets[args[-1]]]
            return CommandResult(tuple(args), 0, json.dumps({"nftables": [{"set": {"elem": elems}}]}), "")
        return CommandResult(tuple(args), 0, "", "")


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


def test_dynamic_add_remove_restore_and_persistence(tmp_path):
    k, clock = SetKernel(), Clock()
    dyn = DynamicSets(k, tmp_path / "dyn.json", clock=clock)
    dyn.add("isolated", "192.168.10.35", 3600, "test", "manual")
    assert k.sets["dyn_quarantine"] == {"192.168.10.35": "3600s"}
    k.sets["dyn_quarantine"].clear()  # table reloaded
    clock.t += 600
    DynamicSets(k, tmp_path / "dyn.json", clock=clock).restore()  # fresh process reads the file
    assert k.sets["dyn_quarantine"] == {"192.168.10.35": "3000s"}  # remaining time, not a fresh hour
    clock.t += 4000
    dyn.restore()
    assert dyn.view()["isolated"] == []  # expired entries are pruned
    with pytest.raises(ValueError):
        dyn.add("blocked", "not-an-ip", 60, "x", "manual")


def test_dynamic_adopts_kernel_rule_entries(tmp_path):
    k = SetKernel()
    k.sets["dyn_quarantine"]["192.168.10.77"] = None  # added by a QUARANTINE rule in the kernel
    dyn = DynamicSets(k, tmp_path / "dyn.json", clock=Clock())
    new = dyn.sync_from_kernel()
    assert [e.ip for e in new] == ["192.168.10.77"] and new[0].source == "rule"
    assert dyn.sync_from_kernel() == []


# ---------------------------------------------------------------------------- engine


def make_engine(tmp_path, security, clock=None):
    clock = clock or Clock()
    k = SetKernel()
    events = []
    s = state_with(security)
    eng = SecurityEngine(k, lambda: s, DynamicSets(k, tmp_path / "dyn.json", clock=clock),
                         lambda t, text, sev, **m: events.append((t, sev.value, m)), tmp_path / "rules.json",
                         eve_path=tmp_path / "eve.json", rules_file=tmp_path / "suricata.rules", clock=clock)
    return eng, k, events, clock, s


def test_alert_dedup_and_summary(tmp_path):
    eng, _, events, clock, s = make_engine(tmp_path, {"alert_dedup_minutes": 5})
    a = parse_eve_line(json.dumps(EVE), HOME)
    for _ in range(50):
        eng.handle_alert(s, a)
    assert [e[0] for e in events] == ["ids.alert"]
    clock.t += 301
    eng.flush(s)
    assert events[-1][0] == "ids.alert_summary" and events[-1][2]["count"] == 50


def test_automatic_isolation_and_block(tmp_path):
    eng, k, events, _, s = make_engine(tmp_path, {"response": [
        {"min_severity": "critical", "actions": ["isolate_device", "block_remote", "alert"], "ttl_minutes": 30}]})
    eng.handle_alert(s, parse_eve_line(json.dumps(EVE), HOME))
    assert "192.168.10.35" in k.sets["dyn_quarantine"] and "45.33.32.156" in k.sets["dyn_block"]
    types = [e[0] for e in events]
    assert "security.device_isolated" in types and "security.ip_blocked" in types
    assert events[-1][2]["response"] == ["alert", "blocked_remote", "isolated"]


def test_management_network_never_auto_isolated(tmp_path):
    eng, k, _, _, s = make_engine(tmp_path, {"response": [{"min_severity": "info", "actions": ["isolate_device"]}]})
    mgmt = {**EVE, "src_ip": "192.168.10.5"}  # inside management_cidrs 192.168.10.0/28
    eng.handle_alert(s, parse_eve_line(json.dumps(mgmt), HOME))
    assert k.sets["dyn_quarantine"] == {}


def test_lower_severity_does_not_trigger_policy(tmp_path):
    eng, k, _, _, s = make_engine(tmp_path, {"response": [{"min_severity": "critical", "actions": ["isolate_device"]}]})
    low = {**EVE, "alert": {**EVE["alert"], "severity": 2}}
    eng.handle_alert(s, parse_eve_line(json.dumps(low), HOME))
    assert k.sets["dyn_quarantine"] == {}


def test_lateral_movement_and_port_scan(tmp_path):
    eng, k, events, _, _ = make_engine(tmp_path, {"lateral_max_internal_hosts": 5, "port_scan_max_ports": 20,
                                                   "response": [{"min_severity": "high", "actions": ["isolate_device"]}]})
    conns = [Conn("tcp", "192.168.10.66", f"192.168.10.{100 + i}", 445, 0, "SYN_SENT") for i in range(12)]
    conns += [Conn("tcp", "192.168.30.9", "192.168.10.200", p, 0, "SYN_SENT") for p in range(1, 40)]
    found = eng.analyze_connections(conns)
    types = [e[0] for e in events]
    assert "security.lateral_movement" in types and "security.port_scan" in types
    assert "192.168.10.66" in k.sets["dyn_quarantine"]  # lateral = high -> isolated by policy
    assert "192.168.30.9" not in k.sets["dyn_quarantine"]  # port scan = warning -> below policy
    assert eng.analyze_connections(conns) == []  # cooldown
    assert sorted(set(found)) == ["192.168.10.66", "192.168.30.9"]


def test_rules_update_records_status(tmp_path):
    eng, k, events, _, _ = make_engine(tmp_path, {"ids_mode": "ids"})
    (tmp_path / "suricata.rules").write_text("# header\nalert ip any any -> any any (sid:1;)\nalert ip any any -> any any (sid:2;)\n")
    assert eng.update_rules() is True
    info = eng.rules_info()
    assert info["rule_count"] == 2 and info["error"] is None and info["last_success"]
    assert ("systemctl", "reload", "suricata.service") in k.calls
    k.run = lambda args, **kw: CommandResult(tuple(args), 1, "", "download failed")
    assert eng.update_rules() is False and eng.rules_info()["error"] == "download failed"
    assert events[-1][0] == "ids.rules_update_failed"


def test_missing_rules_raise_outdated_alert(tmp_path):
    eng, k, events, _, _ = make_engine(tmp_path, {"ids_mode": "ids"})
    k.run = lambda args, **kw: CommandResult(tuple(args), 1, "", "offline")
    eng.maintenance()
    assert "ids.rules_outdated" in [e[0] for e in events]
