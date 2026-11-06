"""Runs INSIDE the integration container (privileged, own network namespaces): load tests on the
real kernel and services with large configurations (phase 8).

  1. nft: load and atomic replacement times of the full ruleset at 1x (target, ~300 devices) and 4x.
  2. Forwarding throughput (iperf3, client netns -> gateway -> server netns) with no ruleset vs the
     4x ruleset: the cost of the firewall per packet.
  3. Unbound and Squid accept and start with the 4x block lists (400k domains); start time and RSS.

Prints one JSON line per measure (collected into docs/LOAD_TESTS.md) and exits 0 on success.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, "/src")

from fwpro.dns.unbound import render_unbound  # noqa: E402
from fwpro.firewall.compiler import compile_nftables  # noqa: E402
from fwpro.proxy.squid import render_squid  # noqa: E402
from fwpro.shaping.tc import compile_shaping, render_batch  # noqa: E402
from tests.load.scale import scale_state  # noqa: E402

RESULTS: list[dict] = []


def sh(cmd: str, check: bool = True) -> subprocess.CompletedProcess:
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode != 0:
        print(f"FAIL {cmd}\n{r.stdout}\n{r.stderr}"[-3000:])
        sys.exit(1)
    return r


def expect(cond: bool, msg: str, detail: str = "") -> None:
    print(("PASS " if cond else "FAIL ") + msg, flush=True)
    if not cond:
        print(detail[-3000:])
        sys.exit(1)


def record(**kw) -> None:
    RESULTS.append(kw)
    print("RESULT " + json.dumps(kw), flush=True)


def timed(cmd: str) -> float:
    t = time.perf_counter()
    sh(cmd)
    return round(time.perf_counter() - t, 3)


def rss_kb(pid: int) -> int:
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    return 0


def topology() -> None:
    """client(ns cli) --veth lan.100-- gateway (this ns) --veth wan1-- server(ns srv)."""
    sh("ip netns add cli; ip netns add srv")
    sh("ip link add lan.100 type veth peer name c0 && ip link set c0 netns cli")
    sh("ip link add wan1 type veth peer name s0 && ip link set s0 netns srv")
    sh("ip addr add 10.0.100.1/24 dev lan.100 && ip link set lan.100 up")
    sh("ip addr add 203.0.113.10/24 dev wan1 && ip link set wan1 up")
    # the client is device PC-00-001 of the scale state: 10.0.100.11 with its authorized MAC
    sh("ip netns exec cli ip link set c0 address 02:00:00:00:01:01")
    sh("ip netns exec cli ip addr add 10.0.100.11/24 dev c0 && ip netns exec cli ip link set c0 up && ip netns exec cli ip link set lo up")
    sh("ip netns exec cli ip route add default via 10.0.100.1")
    sh("ip netns exec srv ip addr add 203.0.113.1/24 dev s0 && ip netns exec srv ip link set s0 up && ip netns exec srv ip link set lo up")
    sh("ip netns exec srv ip route add 10.0.100.0/24 via 203.0.113.10")  # baseline without NAT needs the way back
    sh("sysctl -qw net.ipv4.ip_forward=1")


def iperf(seconds: int = 5) -> float:
    r = sh(f"ip netns exec cli iperf3 -c 203.0.113.1 -t {seconds} -J", check=False)
    data = json.loads(r.stdout or "{}")
    if "end" not in data or "sum_received" not in data["end"]:
        print("iperf3:", data.get("error"), r.stderr[-500:])
        return 0.0
    return round(json.loads(r.stdout)["end"]["sum_received"]["bits_per_second"] / 1e9, 2)


def main() -> None:
    for factor in (1, 4):
        state = scale_state(factor, ids_mode="ids")  # no NFQUEUE: no Suricata in this test
        nft = compile_nftables(state)
        Path(f"/tmp/scale{factor}.nft").write_text(nft)
        check_s = timed(f"nft -c -f /tmp/scale{factor}.nft")
        load_s = timed(f"nft -f /tmp/scale{factor}.nft")
        # replacement = what every apply does (delete + add in one atomic transaction)
        Path(f"/tmp/replace{factor}.nft").write_text("delete table inet fwpro\n" + nft)
        replace_s = timed(f"nft -f /tmp/replace{factor}.nft")
        elements = sh("nft list set inet fwpro ioc_block | grep -o '\\.7' | wc -l").stdout.strip()
        record(test="nft_load", factor=factor, devices=len(state.devices), rules=len(state.firewall_rules),
               ioc_ips=sum(1 for i in state.iocs if i.type.value == "ip"), nft_check_s=check_s, nft_load_s=load_s,
               nft_atomic_replace_s=replace_s, ioc_elements_in_kernel=int(elements or 0))
        expect(load_s < 10 and replace_s < 10, f"[{factor}x] ruleset loads in {load_s}s, atomic replace {replace_s}s")
        sh("nft delete table inet fwpro")

    # ---- throughput: the cost of the full ruleset on forwarding
    topology()
    sh("ip netns exec srv iperf3 -s -D")
    time.sleep(1)
    base = iperf()
    sh("nft -f /tmp/scale4.nft")
    full = iperf()
    expect(base > 0 and full > 0, f"traffic of an authorized device flows through the 4x ruleset ({full} Gbit/s vs {base} without)")
    counted = sh("nft list ruleset | grep -c 'counter packets [1-9]'").stdout.strip()
    record(test="forwarding", ruleset="none", gbps=base)
    record(test="forwarding", ruleset="4x (1204 devices, 1005 rules, 22k IOC IPs)", gbps=full,
           relative=round(full / base, 2) if base else None, active_counters=int(counted or 0))
    # a quarantined device of the same ruleset is cut (the ruleset is really evaluated)
    sh("ip netns exec cli ip addr add 10.0.100.10/24 dev c0 && ip netns exec cli ip link set c0 address 02:00:00:00:00:01")
    r = sh("ip netns exec cli ping -c 2 -W 1 -I 10.0.100.10 203.0.113.1", check=False)
    expect(r.returncode != 0, "a quarantined device of the 4x ruleset has no Internet")

    # ---- control-plane containers (Docker bridge) keep Internet access with the ruleset loaded
    sh("ip link add br-ctr type bridge && ip addr add 172.18.0.1/16 dev br-ctr && ip link set br-ctr up")
    sh("ip netns add ctr && ip link add vctr type veth peer name vctrp && ip link set vctrp master br-ctr up && ip link set vctr netns ctr")
    sh("ip netns exec ctr ip addr add 172.18.0.2/16 dev vctr && ip netns exec ctr ip link set vctr up && ip netns exec ctr ip route add default via 172.18.0.1")
    r = sh("ip netns exec ctr ping -c 2 -W 2 203.0.113.1", check=False)
    expect(r.returncode == 0, "a container on a Docker bridge (br-*) reaches the Internet through the ruleset", r.stdout + r.stderr)
    no_ctr = scale_state(4, ids_mode="ids")
    no_ctr = no_ctr.model_copy(update={"firewall": no_ctr.firewall.model_copy(update={"container_interfaces": []})})
    Path("/tmp/noctr.nft").write_text(compile_nftables(no_ctr))
    sh("nft -f /tmp/noctr.nft")
    r = sh("ip netns exec ctr ping -c 2 -W 2 203.0.113.1", check=False)
    expect(r.returncode != 0, "…and without firewall.container_interfaces it would be cut (the phase 8 finding)")
    sh("nft -f /tmp/scale4.nft")

    # ---- shaping: ~400 limited devices, applied exactly as the agent does (IFBs + one tc batch)
    from fwpro.agent.runner import SubprocessRunner
    from fwpro.shaping.tc import apply_shaping, verify_shaping

    plan = compile_shaping(scale_state(4))
    for p in plan.interfaces:
        if sh(f"ip link show {p.interface}", check=False).returncode != 0:
            sh(f"ip link add {p.interface} type dummy && ip link set {p.interface} up")
    sh("modprobe ifb 2>/dev/null || true", check=False)
    t = time.perf_counter()
    apply_shaping(SubprocessRunner(), plan)
    apply_s = round(time.perf_counter() - t, 2)
    verify_shaping(SubprocessRunner(), plan)
    classes = int(sh("tc class show dev lan.101 | wc -l").stdout.strip())
    record(test="tc_apply", limited_devices=sum(1 for d in scale_state(4).devices if d.down_kbps), interfaces=len(plan.interfaces),
           batch_lines=render_batch(plan).count("\n"), apply_s=apply_s, classes_on_one_lan=classes)
    expect(apply_s < 20, f"bandwidth limits for ~400 devices applied in {apply_s}s")
    # ---- services with the 4x block lists
    state = scale_state(4)
    conf = render_unbound(state, conf_path="/tmp/unbound-scale.conf", query_log="/tmp/q.log")
    for p, c in conf.items():
        Path(p).write_text(c)
    expect(sh("unbound-checkconf /tmp/unbound-scale.conf", check=False).returncode == 0, "Unbound accepts 400k blocked domains")
    Path("/tmp/unbound-run.conf").write_text(
        "server:\n  interface: 127.0.0.53\n  port: 5353\n  do-daemonize: no\n  username: \"\"\n  chroot: \"\"\n"
        "  use-syslog: no\n  directory: /tmp\n  pidfile: /tmp/unb.pid\n"
        + "\n".join(l for l in Path("/tmp/unbound-scale.conf").read_text().splitlines() if l.strip().startswith(("local-zone", "local-data")))
        + "\n")
    t = time.perf_counter()
    proc = subprocess.Popen(["unbound", "-d", "-c", "/tmp/unbound-run.conf"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    ready = None
    for _ in range(600):
        if proc.poll() is not None:
            break
        if subprocess.run(["sh", "-c", "ss -lun | grep -q 127.0.0.53:5353"]).returncode == 0:
            ready = round(time.perf_counter() - t, 2)
            break
        time.sleep(0.1)
    expect(ready is not None, f"Unbound starts with 400k local zones ({ready}s)", proc.stdout.read().decode() if proc.poll() is not None else "")
    record(test="unbound_start", blocked_domains=400_007, start_s=ready, rss_mb=round(rss_kb(proc.pid) / 1024, 1))
    proc.terminate()

    sq = Path("/tmp/sq-scale")
    sq.mkdir(exist_ok=True)
    sh(f"openssl req -x509 -newkey rsa:2048 -nodes -days 3 -subj /CN=t -keyout {sq}/k -out {sq}/c 2>/dev/null && cat {sq}/k {sq}/c > {sq}/ca.pem")
    bundle = render_squid(state, conf_path=f"{sq}/squid.conf", list_dir=str(sq), cert_path=f"{sq}/ca.pem", access_log=f"{sq}/a.log")
    for p, c in bundle.files.items():
        Path(p).write_text(c)
    t = time.perf_counter()
    r = sh(f"squid -k parse -f {sq}/squid.conf", check=False)
    errors = [l for l in (r.stdout + r.stderr).splitlines() if "ERROR" in l or "FATAL" in l]
    expect(r.returncode == 0 and not errors, "Squid parses the 400k-domain lists", "\n".join(errors))
    record(test="squid_parse", blocked_domains=400_007, parse_s=round(time.perf_counter() - t, 2))

    Path("/src/tests/load").exists() and print("RESULTS " + json.dumps(RESULTS))
    print("ALL SCALE SCENARIOS PASSED")


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    main()
