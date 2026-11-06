"""Runs INSIDE the integration container (privileged: network namespaces). Real Suricata 7.

Topology: client netns (192.168.10.21, lan.10) -- gateway -- server netns (192.168.20.10, lan.20)

IDS:  a test signature fires on the client's traffic, fwpro's SecurityEngine reads eve.json and
      isolates the client in the kernel; an already-open TCP session to the server is cut.
IPS:  Suricata inline on NFQUEUE drops a packet carrying a malicious marker while normal traffic
      on the same port passes; with Suricata stopped, traffic still flows (fail-open bypass).
Exit code 0 = success.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time

sys.path.insert(0, "/src")

from fwpro.agent.runner import SubprocessRunner  # noqa: E402
from fwpro.firewall.compiler import compile_nftables  # noqa: E402
from fwpro.ids.suricata import render_suricata  # noqa: E402
from fwpro.ips.dynamic import DynamicSets  # noqa: E402
from fwpro.ips.engine import SecurityEngine  # noqa: E402
from tests.factories import sample_state, sample_state_dict  # noqa: E402

SERVER = r"""
import socket, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 445)); s.listen(50)
def handle(c):
    while True:
        try:
            d = c.recv(4096)
        except OSError:
            return
        if not d:
            return
        c.sendall(b"ACK:" + d[:20])
while True:
    c, _ = s.accept(); threading.Thread(target=handle, args=(c,), daemon=True).start()
"""

ROUNDTRIP = r"""
import socket, sys
try:
    s = socket.create_connection(("192.168.20.10", 445), timeout=3)
    s.sendall(sys.argv[1].encode()); s.settimeout(3)
    print("OK" if s.recv(100).startswith(b"ACK") else "BAD")
except OSError as e:
    print("FAIL", type(e).__name__)
"""

PERSISTENT = r"""
import socket, time, sys
s = socket.create_connection(("192.168.20.10", 445), timeout=3); s.settimeout(2)
while True:
    try:
        s.sendall(b"ping"); s.recv(100); print("alive", flush=True)
    except OSError as e:
        print("dead", type(e).__name__, flush=True); break
    time.sleep(0.5)
"""


def sh(*args: str, check=True) -> str:
    return subprocess.run(args, check=check, capture_output=True, text=True).stdout


def expect(cond: bool, msg: str) -> None:
    print(("PASS " if cond else "FAIL ") + msg, flush=True)
    if not cond:
        for f in ("/var/log/suricata/suricata.log",):
            if os.path.exists(f):
                print(open(f).read()[-2000:])
        sys.exit(1)


def netns(name: str, iface: str, gw_ip: str, ip: str) -> None:
    sh("ip", "netns", "add", name)
    sh("ip", "link", "add", iface, "type", "veth", "peer", "name", f"{name}0")
    sh("ip", "link", "set", f"{name}0", "netns", name)
    sh("ip", "addr", "add", f"{gw_ip}/24", "dev", iface)
    sh("ip", "link", "set", iface, "up")
    for cmd in (["ip", "addr", "add", f"{ip}/24", "dev", f"{name}0"], ["ip", "link", "set", f"{name}0", "up"],
                ["ip", "link", "set", "lo", "up"], ["ip", "route", "add", "default", "via", gw_ip]):
        sh("ip", "netns", "exec", name, *cmd)


def roundtrip(payload: str) -> str:
    return sh("ip", "netns", "exec", "client", "python3", "-c", ROUNDTRIP, payload).strip()


def start_suricata(conf: str, *capture: str) -> subprocess.Popen:
    for f in ("/var/log/suricata/eve.json", "/var/log/suricata/suricata.log"):
        if os.path.exists(f):
            os.remove(f)
    p = subprocess.Popen(["suricata", "-c", conf, "-l", "/var/log/suricata", *capture],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 60
    while time.time() < deadline:
        log = open("/var/log/suricata/suricata.log").read() if os.path.exists("/var/log/suricata/suricata.log") else ""
        if "Engine started" in log or "engine started" in log.lower():
            return p
        time.sleep(0.5)
    expect(False, "suricata started")
    return p


def write_config(state) -> str:
    for path, content in render_suricata(state).items():
        if "systemd" in path:
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(content)
    os.makedirs("/var/lib/suricata/rules", exist_ok=True)
    open("/var/lib/suricata/rules/suricata.rules", "a").close()
    os.makedirs("/var/log/suricata", exist_ok=True)
    return "/etc/suricata/fwpro/suricata.yaml"


def main() -> None:
    netns("client", "lan.10", "192.168.10.1", "192.168.10.21")
    netns("server", "lan.20", "192.168.20.1", "192.168.20.10")
    for name in ("wan1", "wan2", "wan3", "lan.30"):
        sh("ip", "link", "add", name, "type", "dummy")
        sh("ip", "link", "set", name, "up")
    with open("/proc/sys/net/ipv4/ip_forward", "w") as f:  # no procps in the slim image
        f.write("1")
    server = subprocess.Popen(["ip", "netns", "exec", "server", "python3", "-c", SERVER])
    time.sleep(1)

    base = sample_state_dict()
    rule_ping = ('alert icmp $HOME_NET any -> any any (msg:"FWPRO TEST trojan beacon"; itype:8; '
                 'classtype:trojan-activity; sid:9100010; rev:1; priority:1;)')
    rule_drop = 'drop tcp any any -> any 445 (msg:"FWPRO TEST malicious marker"; content:"EVIL-PAYLOAD"; sid:9100011; rev:1;)'

    # ------------------------------------------------------------------ IDS + automatic isolation
    ids_state = sample_state(**{**base, "security": {
        "ids_mode": "ids", "ids_interfaces": ["lan.10"], "custom_rules": [rule_ping], "alert_dedup_minutes": 1,
        "response": [{"min_severity": "critical", "actions": ["isolate_device", "alert"], "ttl_minutes": 10}]}})
    with open("/tmp/ids.nft", "w") as f:
        f.write(compile_nftables(ids_state))
    sh("nft", "-f", "/tmp/ids.nft")
    expect(roundtrip("hello") == "OK", "client reaches server (lan.10 -> lan.20 tcp/445 rule)")

    conf = write_config(ids_state)
    sh("suricata", "-T", "-c", conf, "-l", "/tmp")
    suri = start_suricata(conf, "--af-packet")
    persistent = subprocess.Popen(["ip", "netns", "exec", "client", "python3", "-u", "-c", PERSISTENT],
                                  stdout=subprocess.PIPE, text=True)
    expect(persistent.stdout.readline().strip() == "alive", "long-lived session established before the alert")

    events: list = []
    runner = SubprocessRunner()
    engine = SecurityEngine(runner, lambda: ids_state, DynamicSets(runner, __import__("pathlib").Path("/tmp/dyn.json")),
                            lambda t, text, sev, **m: events.append((t, sev.value, text)), __import__("pathlib").Path("/tmp/rules.json"))
    engine.poll()  # position at the end of eve.json
    sh("ip", "netns", "exec", "client", "ping", "-c", "3", "-i", "0.3", "192.168.10.1", check=False)
    deadline = time.time() + 20
    while time.time() < deadline and not any(e[0] == "ids.alert" for e in events):
        engine.poll()
        time.sleep(0.5)
    alert = next((e for e in events if e[0] == "ids.alert"), None)
    expect(alert is not None and alert[1] == "critical", f"Suricata alert read from eve.json: {alert}")
    expect(any(e[0] == "security.device_isolated" for e in events), "automatic response isolated the device")
    expect("192.168.10.21" in sh("nft", "list", "set", "inet", "fwpro", "dyn_quarantine"), "device in the kernel quarantine set")
    cut = False
    for _ in range(10):
        line = persistent.stdout.readline().strip()
        if line.startswith("dead"):
            cut = True
            break
    expect(cut, "already-open session cut by the isolation")
    expect(roundtrip("again").startswith("FAIL"), "new connections from the isolated device fail")
    engine.dynamic.remove("isolated", "192.168.10.21")
    expect(roundtrip("released") == "OK", "traffic restored after release")
    suri.terminate()
    suri.wait(30)
    persistent.kill()

    # ------------------------------------------------------------------ IPS inline (NFQUEUE)
    ips_state = sample_state(**{**base, "security": {"ids_mode": "ips", "ips_queues": 1, "ips_fail_open": True,
                                                     "custom_rules": [rule_drop]}})
    with open("/tmp/ips.nft", "w") as f:
        f.write(compile_nftables(ips_state))
    sh("nft", "-f", "/tmp/ips.nft")
    conf = write_config(ips_state)
    sh("suricata", "-T", "-c", conf, "-l", "/tmp")
    suri = start_suricata(conf, "-q", "0")
    expect(roundtrip("normal traffic") == "OK", "IPS passes normal traffic")
    expect(roundtrip("xx EVIL-PAYLOAD xx").startswith(("FAIL", "BAD")), "IPS drops the malicious payload inline")
    time.sleep(1)
    drops = [json.loads(l) for l in open("/var/log/suricata/eve.json") if '"event_type":"drop"' in l or '"blocked"' in l]
    expect(bool(drops), "drop recorded in eve.json")
    suri.terminate()
    suri.wait(30)
    expect(roundtrip("suricata stopped") == "OK", "fail-open: traffic flows with Suricata stopped (queue bypass)")
    server.kill()
    print("ALL IDS SCENARIOS PASSED")


if __name__ == "__main__":
    main()
