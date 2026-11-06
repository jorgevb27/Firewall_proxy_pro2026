import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from pydantic import ValidationError

from fwpro.antivirus.engine import EngineResult, Scanner, Verdict
from fwpro.dns.unbound import render_unbound
from fwpro.firewall.compiler import compile_nftables
from fwpro.ids.eve import parse_eve_line
from fwpro.ioc import enforce
from fwpro.ioc.runtime import RuntimeIocs
from fwpro.ips.dynamic import DynamicSets
from fwpro.ips.engine import SecurityEngine
from fwpro.proxy.squid import render_squid
from fwpro.sandbox.cape import CapeClient, parse_report
from fwpro.sandbox.manager import SandboxManager
from fwpro.state.models import AntivirusSettings, Ioc
from tests.factories import phase2_overrides, sample_state, sample_state_dict
from tests.test_compiler import chain
from tests.test_phase4 import HOME, SetKernel

NOW = datetime(2026, 10, 31, 12, 0, tzinfo=timezone.utc)
SHA = "e" * 64


def iocs():
    return [
        {"id": 1, "type": "ip", "value": "45.33.32.0/24", "action": "block", "description": "C2 range"},
        {"id": 2, "type": "ip", "value": "198.51.100.66", "action": "block", "expires_at": (NOW + timedelta(hours=1)).isoformat()},
        {"id": 3, "type": "ip", "value": "198.51.100.99", "action": "block", "expires_at": (NOW - timedelta(hours=1)).isoformat()},
        {"id": 4, "type": "domain", "value": "*.evil-c2.example", "action": "block", "severity": "critical"},
        {"id": 5, "type": "domain", "value": "watch.example", "action": "monitor"},
        {"id": 6, "type": "url", "value": "http://files.example/payload.exe", "action": "block"},
        {"id": 7, "type": "sha256", "value": SHA.upper(), "action": "block", "description": "Emotet loader"},
        {"id": 8, "type": "certificate", "value": "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD", "action": "alert"},
        {"id": 9, "type": "filename", "value": "Factura_Pendiente.js", "action": "block"},
    ]


def ioc_state(**extra):
    return sample_state(**{**phase2_overrides(), "iocs": iocs(), **extra})


# ---------------------------------------------------------------------------- model


def test_ioc_normalization_and_validation():
    assert Ioc(id=1, type="sha256", value=SHA.upper()).value == SHA
    assert Ioc(id=1, type="domain", value="*.Evil.Example.").value == "evil.example"
    assert Ioc(id=1, type="ip", value="10.1.2.3/8").value == "10.0.0.0/8"
    for t, v in (("sha256", "zz"), ("ip", "999.1.1.1"), ("url", "ftp://x"), ("url", 'http://x/"><script>'), ("certificate", "abc")):
        with pytest.raises(ValidationError):
            Ioc(id=1, type=t, value=v)


def test_expiry():
    s = ioc_state()
    active_ids = {i.id for i in s.active_iocs(NOW)}
    assert 3 not in active_ids and {1, 2, 4} <= active_ids


# ---------------------------------------------------------------------------- enforcement


def test_ip_iocs_in_nftables_with_kernel_timeout():
    s = ioc_state()
    assert enforce.block_ips(s, NOW) == [("45.33.32.0/24", None), ("198.51.100.66", 3600)]
    lines = chain(compile_nftables(s), "forward")
    assert lines.index('ip daddr @ioc_block counter drop comment "ioc"') < lines.index("ct state established,related accept")


def test_domain_and_url_iocs_in_dns_and_proxy():
    s = ioc_state()
    conf = render_unbound(s)["/etc/unbound/unbound.conf.d/fwpro.conf"]
    assert 'local-zone: "evil-c2.example." always_nxdomain' in conf and "watch.example" not in conf  # monitor only
    bundle = render_squid(s)
    http = [l for l in bundle.conf.splitlines() if l.startswith("http_access")]
    assert http.index("http_access deny ioc_dst ioc_note") < http.index("http_access allow r1_dst r1_note")
    assert "ssl_bump terminate ioc_sni ioc_note" in bundle.conf
    assert bundle.files["/etc/squid/fwpro/ioc_urls.txt"].strip() == r"^http://files\.example/payload\.exe"


def test_suricata_rules_for_detection():
    rules = enforce.suricata_rules(ioc_state(), NOW)
    text = "\n".join(rules)
    assert "alert ip 45.33.32.0/24 any <> $HOME_NET any" in text
    assert 'dns.query; dotprefix; content:".watch.example"; endswith; nocase; sid:9200020' in text
    assert 'tls.cert_fingerprint; content:"aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd"' in text
    assert 'http.host; content:"files.example"; http.uri; content:"/payload.exe"; startswith;' in text
    assert "http.host; content" in text and 'http.host; content:"files.example"; nocase' not in text  # rejected by Suricata
    assert "198.51.100.99" not in text  # expired
    assert enforce.ioc_id_from_sid(9200020) == 5 and enforce.ioc_id_from_sid(2010935) is None
    drop = enforce.suricata_rules(sample_state(iocs=[{**iocs()[7], "action": "block"}]), NOW, ips_mode=True)
    assert drop[0].startswith("drop tls")


def test_scanner_uses_hash_and_filename_iocs():
    class Clean:
        name = "clean"

        def scan_bytes(self, d):
            return EngineResult("clean", Verdict.CLEAN)

    import hashlib

    data = b"loader bytes"
    h = hashlib.sha256(data).hexdigest()
    sc = Scanner([Clean()], lambda: AntivirusSettings(enabled=True),
                 ioc_fn=lambda: ({h: ("block", "Emotet loader")}, {"factura_pendiente.js": ("block", "phishing")}))
    r = sc.scan(data, "x.bin")
    assert r.verdict == Verdict.MALICIOUS and r.action == "block" and r.signature == "IOC:Emotet loader"
    r = sc.scan(b"other", "Factura_Pendiente.js")
    assert r.verdict == Verdict.SUSPICIOUS and r.action == "block"


# ---------------------------------------------------------------------------- response automation


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


def engine(tmp_path, security, **extra):
    k, clock, events = SetKernel(), Clock(), []
    s = sample_state(security=security, **extra)
    eng = SecurityEngine(k, lambda: s, DynamicSets(k, tmp_path / "dyn.json", clock=clock),
                         lambda t, text, sev, **m: events.append((t, sev.value, m)), tmp_path / "r.json",
                         eve_path=tmp_path / "eve.json", rules_file=tmp_path / "s.rules", clock=clock)
    eng.runtime_iocs = RuntimeIocs(tmp_path / "rt.json", clock=clock)
    return eng, k, events, s


def test_policies_filtered_by_event_type(tmp_path):
    eng, k, _, s = engine(tmp_path, {"response": [
        {"min_severity": "high", "event_types": ["security.ransomware"], "actions": ["isolate_device"]},
        {"min_severity": "high", "event_types": ["file.malware"], "actions": ["add_ioc", "alert"]}]})
    a = eng.respond(s, "critical", "192.168.10.35", "45.33.32.156", "x", event_type="file.malware", sha256=SHA)
    assert a == ["alert", "ioc_added"] and k.sets["dyn_quarantine"] == {}
    assert SHA in eng.runtime_iocs.hashes() and "45.33.32.156" in k.sets["dyn_block"]
    a = eng.respond(s, "critical", "192.168.10.35", None, "y", event_type="security.ransomware_suspected")
    assert a == ["isolated"] and "192.168.10.35" in k.sets["dyn_quarantine"]
    assert [r["event_type"] for r in eng.responses] == ["security.ransomware_suspected", "file.malware"]


def test_simulate_mode_changes_nothing(tmp_path):
    eng, k, events, s = engine(tmp_path, {"response_mode": "simulate", "response": [
        {"min_severity": "high", "actions": ["isolate_device", "block_remote", "add_ioc"]}]})
    a = eng.respond(s, "critical", "192.168.10.35", "45.33.32.156", "x", event_type="file.malware", sha256=SHA)
    assert a == ["would_blocked_remote", "would_ioc_added", "would_isolated"]
    assert k.sets == {"dyn_quarantine": {}, "dyn_block": {}} and eng.runtime_iocs.list() == []
    assert eng.responses[0]["mode"] == "simulate"


def test_ioc_rule_hit_becomes_ioc_event(tmp_path):
    eng, _, events, s = engine(tmp_path, {})
    rec = {"timestamp": "2026-10-31T10:00:00+0000", "event_type": "alert", "src_ip": "192.168.10.35", "dest_ip": "45.33.32.10",
           "proto": "TCP", "alert": {"signature_id": 9200004, "signature": "FWPRO IOC 1 ip C2 range", "category": "x", "severity": 1}}
    eng.handle_alert(s, parse_eve_line(json.dumps(rec), HOME))
    assert events[-1][0] == "ioc.hit" and events[-1][2]["ioc_id"] == 1


def test_runtime_iocs_expire_and_persist(tmp_path):
    clock = Clock()
    rt = RuntimeIocs(tmp_path / "rt.json", clock=clock)
    rt.add("sha256", SHA, 600, "malware")
    assert SHA in RuntimeIocs(tmp_path / "rt.json", clock=clock).hashes()
    clock.t += 601
    assert rt.hashes() == {}


# ---------------------------------------------------------------------------- sandbox


class FakeCape:
    """Implements the CAPEv2 apiv2 endpoints fwpro uses (test double, not a real sandbox)."""

    def __init__(self, score=8.5, signatures=None, fail=False):
        self.tasks, self.score, self.fail = {}, score, fail
        self.signatures = signatures or [{"name": "ransomware_files", "description": "Creates many encrypted files", "severity": 3}]
        self.auth = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.auth.append(request.headers.get("authorization"))
        path = request.url.path
        if path == "/apiv2/tasks/create/file/":
            assert b'name="file"' in request.content
            tid = len(self.tasks) + 100
            self.tasks[tid] = 0
            return httpx.Response(200, json={"error": False, "data": {"task_ids": [tid]}})
        if path.startswith("/apiv2/tasks/view/"):
            tid = int(path.split("/")[-2])
            self.tasks[tid] += 1
            status = "failed_analysis" if self.fail else ("running" if self.tasks[tid] < 2 else "reported")
            return httpx.Response(200, json={"error": False, "data": {"status": status}})
        if path.startswith("/apiv2/tasks/get/report/"):
            return httpx.Response(200, json={"malscore": self.score, "signatures": self.signatures,
                                             "behavior": {"processes": [{"process_name": "factura.exe"}, {"process_name": "vssadmin.exe"}],
                                                          "summary": {"executed_commands": ["vssadmin delete shadows /all"]}},
                                             "network": {"hosts": ["45.33.32.156"], "domains": [{"domain": "evil-c2.example"}]}})
        return httpx.Response(404)


def sandbox(tmp_path, cape, **sb):
    s = sample_state(sandbox={"enabled": True, "url": "https://cape.lab", **sb})
    results = {"mal": [], "clean": [], "events": []}
    mgr = SandboxManager(lambda: s, lambda: "tok123", tmp_path / "sb.json",
                         lambda t, text, sev, **m: results["events"].append(t),
                         results["mal"].append, results["clean"].append,
                         client_factory=lambda st, tok: CapeClient(st.sandbox.url, tok, transport=httpx.MockTransport(cape.handler)),
                         load_file=lambda sha: b"from quarantine" if sha == "f" * 64 else None)
    return mgr, results


def test_report_parsing():
    r = parse_report({"malscore": 9.1, "signatures": [{"name": "deletes_shadow_copies", "description": "vssadmin", "severity": 3}],
                      "network": {"hosts": [{"ip": "1.2.3.4"}], "domains": ["x.example"]}})
    assert r.score == 9.1 and r.ransomware and r.network_hosts == ["1.2.3.4"] and r.network_domains == ["x.example"]


def test_sandbox_flags_malicious(tmp_path):
    cape = FakeCape()
    mgr, res = sandbox(tmp_path, cape)
    job = mgr.enqueue(b"MZ sample", sha256=SHA, filename="factura.exe", client_ip="192.168.10.35", source="web", reason="sospechoso")
    assert mgr.enqueue(b"MZ sample", sha256=SHA, filename="dup.exe", client_ip=None, source="web", reason="x") is None  # dedupe
    for _ in range(4):
        mgr.tick()
    done = mgr.view()[0]
    assert done["id"] == job["id"] and done["status"] == "done" and done["verdict"] == "MALICIOUS" and done["ransomware"]
    assert "vssadmin delete shadows /all" in done["behavior"]["commands"] and done["network_hosts"] == ["45.33.32.156"]
    assert res["mal"][0]["sha256"] == SHA and cape.auth[0] == "Token tok123"


def test_sandbox_clean_and_failures(tmp_path):
    mgr, res = sandbox(tmp_path, FakeCape(score=1.0, signatures=[{"name": "generic", "description": "reads registry", "severity": 1}]))
    mgr.enqueue(b"benign", sha256=SHA, filename="tool.exe", client_ip=None, source="web", reason="x")
    for _ in range(4):
        mgr.tick()
    assert res["clean"] and res["clean"][0]["verdict"] == "CLEAN"
    mgr2, res2 = sandbox(tmp_path / "b", FakeCape(fail=True))
    mgr2.enqueue(b"x", sha256=SHA, filename="a.exe", client_ip=None, source="web", reason="x")
    mgr2.tick()
    mgr2.tick()
    assert mgr2.view()[0]["status"] == "failed" and "sandbox.failed" in res2["events"]


def test_sandbox_job_survives_restart_via_quarantine(tmp_path):
    mgr, _ = sandbox(tmp_path, FakeCape())
    mgr.enqueue(b"x", sha256="f" * 64, filename="a.exe", client_ip=None, source="web", reason="x")
    mgr2, _ = sandbox(tmp_path, FakeCape())  # new process: in-memory copy lost, file read from quarantine
    mgr2.tick()
    assert mgr2.view()[0]["status"] == "submitted"


def test_sandbox_disabled_does_nothing(tmp_path):
    s = sample_state()
    mgr = SandboxManager(lambda: s, lambda: "", tmp_path / "sb.json", lambda *a, **k: None, print, print)
    assert mgr.enqueue(b"x", sha256=SHA, filename="a", client_ip=None, source="web", reason="x") is None
    assert not mgr.should_submit("SUSPICIOUS", True)
