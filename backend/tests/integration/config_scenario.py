"""Runs INSIDE the integration container: every renderer, every feature on, validated by the real
tools. Catches syntax drift between fwpro and the versions shipped by the distribution (this test
found `nocase` being rejected on http.host, Suricata 7's `files` output name, and more).
Exit code 0 = success.
"""

from __future__ import annotations

import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, "/src")

from fwpro.dns.unbound import render_unbound  # noqa: E402
from fwpro.firewall.compiler import compile_nftables  # noqa: E402
from fwpro.ids.suricata import render_suricata  # noqa: E402
from fwpro.proxy.squid import render_squid  # noqa: E402
from tests.factories import phase2_overrides, sample_state  # noqa: E402

IOCS = [
    {"id": 1, "type": "ip", "value": "45.33.32.0/24", "action": "block"},
    {"id": 2, "type": "ip", "value": "198.51.100.66", "action": "block",
     "expires_at": (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()},
    {"id": 3, "type": "ip", "value": "203.0.113.200", "action": "alert"},
    {"id": 4, "type": "domain", "value": "evil-c2.example", "action": "block", "severity": "critical"},
    {"id": 5, "type": "domain", "value": "watch.example", "action": "monitor"},
    {"id": 6, "type": "url", "value": "http://files.example/payload.exe", "action": "block"},
    {"id": 7, "type": "url", "value": "http://only-host.example", "action": "alert"},
    {"id": 8, "type": "certificate", "value": "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD", "action": "block"},
    {"id": 9, "type": "sha256", "value": "e" * 64, "action": "block"},
    {"id": 10, "type": "filename", "value": "Factura_Pendiente.js", "action": "block"},
]


def run(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True)


def expect(cond: bool, msg: str, detail: str = "") -> None:
    print(("PASS " if cond else "FAIL ") + msg, flush=True)
    if not cond:
        print(detail[-3000:])
        sys.exit(1)


def main() -> None:
    for mode in ("ids", "ips"):
        o = phase2_overrides()
        state = sample_state(**{
            **o,
            "iocs": IOCS,
            "proxy": {"enabled": True, "https_sni_filter": True},
            "antivirus": {"enabled": True, "tls_inspection": True},
            "security": {"ids_mode": mode, "custom_rules": ['alert tcp any any -> any 23 (msg:"telnet"; sid:9100002; rev:1;)'],
                         "disabled_sids": [2010935]},
            "devices": o.get("devices", []) + [{"mac": "aa:bb:cc:00:00:44", "ip": "192.168.10.44", "status": "authorized",
                                                "down_kbps": 2000, "up_kbps": 512}],
        })
        Path(f"/tmp/{mode}.nft").write_text(compile_nftables(state))
        r = run(["nft", "-c", "-f", f"/tmp/{mode}.nft"])
        expect(r.returncode == 0, f"[{mode}] nftables ruleset accepted by nft -c", r.stderr)

        root = f"/tmp/st-{mode}"
        for p, c in render_suricata(state, root=root).items():
            os.makedirs(os.path.dirname(p), exist_ok=True)
            Path(p).write_text(c)
        os.makedirs("/var/lib/suricata/rules", exist_ok=True)
        open("/var/lib/suricata/rules/suricata.rules", "a").close()
        logdir = f"/tmp/surilog-{mode}"
        os.makedirs(logdir, exist_ok=True)
        r = run(["suricata", "-T", "-c", f"{root}/etc/suricata/fwpro/suricata.yaml", "-l", logdir])
        log = Path(f"{logdir}/suricata.log").read_text() if Path(f"{logdir}/suricata.log").exists() else ""
        expect(r.returncode == 0, f"[{mode}] Suricata config + IOC/custom/file rules accepted by suricata -T", log)

        conf = render_unbound(state, conf_path=f"/tmp/unbound-{mode}.conf", query_log="/tmp/q.log")
        for p, c in conf.items():
            Path(p).write_text(c)
        r = run(["unbound-checkconf", f"/tmp/unbound-{mode}.conf"])
        expect(r.returncode == 0, f"[{mode}] Unbound config accepted by unbound-checkconf", r.stdout + r.stderr)

        sq = Path(f"/tmp/sq-{mode}")
        sq.mkdir(exist_ok=True)
        run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3", "-subj", "/CN=t",
             "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", f"{sq}/k", "-out", f"{sq}/c"])
        Path(f"{sq}/ca.pem").write_text(Path(f"{sq}/k").read_text() + Path(f"{sq}/c").read_text())
        bundle = render_squid(state, conf_path=f"{sq}/squid.conf", list_dir=str(sq), cert_path=f"{sq}/ca.pem",
                              access_log=f"{sq}/a.log", inspection_ca=f"{sq}/ca.pem")
        for p, c in bundle.files.items():
            Path(p).write_text(c)
        r = run(["squid", "-k", "parse", "-f", f"{sq}/squid.conf"])
        errors = [l for l in (r.stdout + r.stderr).splitlines() if "ERROR" in l or "FATAL" in l]
        expect(r.returncode == 0 and not errors, f"[{mode}] Squid config (ICAP, TLS inspection, IOC) accepted by squid -k parse",
               "\n".join(errors))
    # phase 8: keepalived accepts the HA configuration of both nodes
    from fwpro.ha.render import render_keepalived
    from fwpro.state.models import HaNode
    from tests.factories import ha_state

    for iface in ("lan.10", "lan.20", "lan.30", "wan1"):  # keepalived checks that interfaces exist
        run(["ip", "link", "add", iface, "type", "dummy"])
    for node in HaNode:
        Path(f"/tmp/keepalived-{node.value}.conf").write_text(render_keepalived(ha_state(), node))
        r = run(["keepalived", "--config-test", "-f", f"/tmp/keepalived-{node.value}.conf"])
        expect(r.returncode == 0, f"[ha] keepalived accepts the {node.value} node configuration", r.stdout + r.stderr)
    Path("/tmp/ha.nft").write_text(compile_nftables(ha_state()))
    r = run(["nft", "-c", "-f", "/tmp/ha.nft"])
    expect(r.returncode == 0, "[ha] nftables ruleset with VRRP/conntrackd/peer rules and SNAT to the VIP", r.stderr)
    print("ALL CONFIG SCENARIOS PASSED")


if __name__ == "__main__":
    main()
