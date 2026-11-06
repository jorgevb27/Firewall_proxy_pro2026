"""Runs INSIDE the integration container (privileged): a real HA failover (phase 8, spec §57).

    cli (192.168.10.50) ── brlan ──┬── nodeA lan.10 .2 ┐            ┌ wan1 .11 ──┬── brwan ── srv 203.0.113.1
                                   └── nodeB lan.10 .3 ┘  ha0 sync  └ wan1 .12 ──┘
    VIPs: 192.168.10.1 (LAN gateway) and 203.0.113.10 (WAN, SNAT source), moved by keepalived.

Each node runs the real keepalived and conntrackd with the configurations rendered by fwpro and
loads the fwpro nftables ruleset. A TCP session from the client to the server is open while the
primary "loses power" (daemons killed, links down). The secondary takes the VIPs, keepalived runs
fwpro's notify script, conntrackd commits the replicated connection, and the SAME session keeps
working. nf_conntrack_tcp_loose=0 on the secondary: without the replicated entry its mid-stream
packets would be INVALID and dropped, so surviving proves the state sync.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, "/src")

from fwpro.firewall.compiler import compile_nftables  # noqa: E402
from fwpro.ha.render import node_addresses, render_conntrackd, render_keepalived  # noqa: E402
from fwpro.state.models import DesiredState, HaNode  # noqa: E402

STATE = DesiredState.model_validate({
    "version": 1,
    "interfaces": [{"name": "lan.10", "role": "lan"}, {"name": "wan1", "role": "wan"}, {"name": "ha0", "role": "mgmt"}],
    "lans": [{"name": "usuarios", "interface": "lan.10", "network": "192.168.10.0/24", "gateway": "192.168.10.1"}],
    "wans": [{"id": 1, "name": "fibra", "interface": "wan1", "gateway": "203.0.113.1", "address": "203.0.113.10/24"}],
    "nat_rules": [{"id": 1, "type": "masquerade", "wan_id": 1}],
    "devices": [{"mac": "02:aa:00:00:00:50", "ip": "192.168.10.50", "hostname": "PC-CLIENTE", "status": "authorized"}],
    "firewall": {"management_cidrs": ["10.99.0.0/16"]},
    "ha": {"enabled": True, "sync_interface": "ha0", "primary_sync": "10.255.255.1/30", "secondary_sync": "10.255.255.2/30",
           "preempt_delay_s": 0,
           "lan_addresses": [{"lan": "usuarios", "primary": "192.168.10.2", "secondary": "192.168.10.3"}],
           "wan_vips": [{"wan_id": 1, "vip": "203.0.113.10/24", "primary": "203.0.113.11/24", "secondary": "203.0.113.12/24"}]},
})
NODES = {"A": HaNode.PRIMARY, "B": HaNode.SECONDARY}
PROCS: list[subprocess.Popen] = []
# Negative control (HA_NEGATIVE=1): no conntrackd. The same failover must then BREAK the session,
# which shows that the positive run really depends on the state replication.
NEGATIVE = os.environ.get("HA_NEGATIVE") == "1"


def sh(cmd: str, check: bool = True) -> subprocess.CompletedProcess:
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode != 0:
        print(f"FAIL {cmd}\n{r.stdout}\n{r.stderr}"[-3000:])
        sys.exit(1)
    return r


def expect(cond: bool, msg: str, detail: str = "") -> None:
    print(("PASS " if cond else "FAIL ") + msg, flush=True)
    if not cond:
        print(detail[-4000:])
        for n in NODES:
            print(f"--- node {n} keepalived log ---")
            print(Path(f"/opt/ha/{n}/keepalived.log").read_text()[-1500:] if Path(f"/opt/ha/{n}/keepalived.log").exists() else "")
        sys.exit(1)


def ns(name: str, cmd: str, check: bool = True) -> subprocess.CompletedProcess:
    return sh(f"ip netns exec {name} {cmd}", check)


def has_ip(node: str, ip: str) -> bool:
    return ip in ns(f"node{node}", "ip -o addr show", check=False).stdout


def wait_for(cond, timeout: float, step: float = 0.2) -> float | None:  # noqa: ANN001
    t = time.time()
    while time.time() - t < timeout:
        if cond():
            return round(time.time() - t, 1)
        time.sleep(step)
    return None


def topology() -> None:
    for br in ("brlan", "brwan", "brsync"):
        sh(f"ip link add {br} type bridge && ip link set {br} up")
    for n in ("cli", "srv", "nodeA", "nodeB"):
        sh(f"ip netns add {n}")
        ns(n, "ip link set lo up")

    def wire(nsname: str, ifname: str, bridge: str, tag: str) -> None:
        sh(f"ip link add {tag} type veth peer name {tag}p")
        sh(f"ip link set {tag}p master {bridge} up")
        sh(f"ip link set {tag} netns {nsname}")
        ns(nsname, f"ip link set {tag} name {ifname}")
        ns(nsname, f"ip link set {ifname} up")

    wire("cli", "eth0", "brlan", "vcli")
    ns("cli", "ip link set eth0 address 02:aa:00:00:00:50")
    ns("cli", "ip addr add 192.168.10.50/24 dev eth0")
    ns("cli", "ip route add default via 192.168.10.1")
    wire("srv", "eth0", "brwan", "vsrv")
    ns("srv", "ip addr add 203.0.113.1/24 dev eth0")
    for n, node in NODES.items():
        wire(f"node{n}", "lan.10", "brlan", f"vl{n}")
        wire(f"node{n}", "wan1", "brwan", f"vw{n}")
        wire(f"node{n}", "ha0", "brsync", f"vh{n}")
        for iface, cidr in node_addresses(STATE, node):  # exactly what the agent assigns (compile_links)
            ns(f"node{n}", f"ip addr add {cidr} dev {iface}")
        ns(f"node{n}", "sysctl -qw net.ipv4.ip_forward=1")
        ns(f"node{n}", "ip route add default via 203.0.113.1")


def start_node(n: str, node: HaNode) -> None:
    d = Path(f"/opt/ha/{n}")
    d.mkdir(parents=True, exist_ok=True)
    os.chmod("/opt/ha", 0o755)
    os.chmod(d, 0o755)
    shutil.copy("/deploy/ha/ha-notify", d / "ha-notify")  # the script install.sh ships (deploy/ mounted at /deploy)
    os.chmod(d / "ha-notify", 0o755)
    ct_conf = render_conntrackd(STATE, node).replace("/var/run/conntrackd.ctl", f"{d}/ct.ctl").replace(
        "/var/lock/conntrackd.lock", f"{d}/ct.lock")
    (d / "conntrackd.conf").write_text(ct_conf)
    # keepalived does not pass the environment to scripts: a root-owned wrapper sets the paths
    (d / "notify").write_text(f"#!/bin/sh\nFWPRO_CONNTRACKD_CONF={d}/conntrackd.conf FWPRO_HA_STATE_FILE={d}/ha.state "
                              f"exec {d}/ha-notify \"$@\"\n")
    os.chmod(d / "notify", 0o755)
    (d / "keepalived.conf").write_text(render_keepalived(STATE, node, notify=str(d / "notify")))
    ns(f"node{n}", f"nft -f /tmp/fwpro.nft")
    if not NEGATIVE:
        PROCS.append(subprocess.Popen(f"ip netns exec node{n} conntrackd -C {d}/conntrackd.conf", shell=True,
                                      stdout=open(d / "conntrackd.log", "w"), stderr=subprocess.STDOUT))
    time.sleep(0.5)
    PROCS.append(subprocess.Popen(
        f"ip netns exec node{n} keepalived -n -l -D -P -f {d}/keepalived.conf -p {d}/k.pid -r {d}/v.pid",
        shell=True, stdout=open(d / "keepalived.log", "w"), stderr=subprocess.STDOUT))


SERVER = r"""
import socket, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 9000)); s.listen()
def h(c):
    while True:
        d = c.recv(1024)
        if not d: return
        c.sendall(d)
while True:
    c, _ = s.accept(); threading.Thread(target=h, args=(c,), daemon=True).start()
"""

CLIENT = r"""
import json, socket, sys, time
s = socket.create_connection(("203.0.113.1", 9000), timeout=30)
s.settimeout(30)
print(json.dumps({"local_port": s.getsockname()[1]}), flush=True)
ok, last, gap, errors = 0, time.time(), 0.0, []
end = time.time() + float(sys.argv[1])
while time.time() < end:
    try:
        s.sendall(b"ping"); assert s.recv(16) == b"ping"
        now = time.time(); gap = max(gap, now - last); last = now; ok += 1
    except Exception as e:
        errors.append(repr(e)); break
    time.sleep(0.2)
print(json.dumps({"ok": ok, "max_gap_s": round(gap, 2), "errors": errors}), flush=True)
"""


def main() -> None:
    topology()
    Path("/tmp/fwpro.nft").write_text(compile_nftables(STATE))
    for n, node in NODES.items():
        start_node(n, node)

    t = wait_for(lambda: has_ip("A", "192.168.10.1/24") and has_ip("A", "203.0.113.10/24"), 15)
    expect(t is not None, f"the primary holds both virtual IPs ({t}s after start)")
    expect(not has_ip("B", "192.168.10.1/24"), "the secondary does not hold them (no split brain)")
    expect(wait_for(lambda: Path("/opt/ha/A/ha.state").exists() and Path("/opt/ha/A/ha.state").read_text().strip() == "MASTER", 10)
           is not None, "fwpro's notify script ran on the primary (state file = MASTER)")

    PROCS.append(subprocess.Popen(["ip", "netns", "exec", "srv", "python3", "-c", SERVER]))
    time.sleep(0.5)
    client = subprocess.Popen(["ip", "netns", "exec", "cli", "python3", "-c", CLIENT, "25"], stdout=subprocess.PIPE, text=True)
    port = json.loads(client.stdout.readline())["local_port"]
    time.sleep(3)

    snat = ns("nodeA", f"conntrack -L -p tcp --sport {port}", check=False).stdout
    expect("203.0.113.10" in snat or "dst=203.0.113.10" in snat, "the session is translated to the WAN virtual IP on the primary", snat)
    if NEGATIVE:
        ns("nodeB", "sysctl -qw net.netfilter.nf_conntrack_tcp_loose=0")
        sh("pkill -9 -f 'keepalived -n -l -D -P -f /opt/ha/A'", check=False)
        for iface in ("lan.10", "wan1", "ha0"):
            ns("nodeA", f"ip link set {iface} down")
        wait_for(lambda: has_ip("B", "192.168.10.1/24"), 15)
        res = json.loads(client.communicate(timeout=90)[0].strip().splitlines()[-1])
        expect(bool(res["errors"]), f"negative control: without conntrackd the session breaks ({res['errors'][:1]})", json.dumps(res))
        print("NEGATIVE CONTROL PASSED")
        return
    ext = wait_for(lambda: str(port) in ns("nodeB", "conntrackd -C /opt/ha/B/conntrackd.conf -e", check=False).stdout, 10)
    expect(ext is not None, "conntrackd replicated the session to the secondary's external cache",
           ns("nodeB", "conntrackd -C /opt/ha/B/conntrackd.conf -e", check=False).stdout)
    expect(str(port) not in ns("nodeB", "conntrack -L", check=False).stdout, "…but not into its kernel table while it is passive")
    ns("nodeB", "sysctl -qw net.netfilter.nf_conntrack_tcp_loose=0")

    # ---- the primary loses power
    sh("pkill -9 -f 'keepalived -n -l -D -P -f /opt/ha/A' ; pkill -9 -f 'conntrackd -C /opt/ha/A'", check=False)
    for iface in ("lan.10", "wan1", "ha0"):
        ns("nodeA", f"ip link set {iface} down")
    t0 = time.time()
    took = wait_for(lambda: has_ip("B", "192.168.10.1/24") and has_ip("B", "203.0.113.10/24"), 15)
    expect(took is not None, f"the secondary took both virtual IPs {took}s after the failure")
    expect(wait_for(lambda: Path("/opt/ha/B/ha.state").exists() and Path("/opt/ha/B/ha.state").read_text().strip() == "MASTER", 5)
           is not None, "notify script on the secondary: MASTER (conntrackd commit executed)")
    expect(str(port) in ns("nodeB", "conntrack -L", check=False).stdout, "the replicated session is now in the secondary's kernel table")

    out = client.communicate(timeout=60)[0].strip().splitlines()[-1]
    res = json.loads(out)
    expect(not res["errors"] and res["ok"] > 50,
           f"the SAME TCP session survived the failover ({res['ok']} round trips, longest gap {res['max_gap_s']}s)", out)
    print("RESULT " + json.dumps({"test": "ha_failover", "vip_takeover_s": took, "session_max_gap_s": res["max_gap_s"],
                                  "round_trips": res["ok"], "since_failure_s": round(time.time() - t0, 1)}))
    for p in PROCS:
        p.kill()
    print("ALL HA SCENARIOS PASSED")


if __name__ == "__main__":
    main()
