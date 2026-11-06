"""Readers for live data-plane metrics. Each takes its source (command runner or filesystem root)
as a parameter so it can be tested with captured real output.

Sources:
  interfaces   `ip -j -s link show`               (kernel counters per interface)
  per device   `nft -j list set inet fwpro acct_*` (per-IP counters, see firewall.compiler)
  connections  `conntrack -L -f ipv4`              (state table; mark = WAN of the connection)
  system       /proc/stat, /proc/meminfo, /proc/loadavg, /proc/uptime, /sys/class/thermal, statvfs
"""

from __future__ import annotations

import json
import os
import re
import shutil
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from fwpro.agent.runner import CommandRunner
from fwpro.firewall.compiler import TABLE, TABLE_FAMILY


# ---------------------------------------------------------------------------- interfaces


@dataclass(frozen=True)
class IfCounters:
    rx_bytes: int
    tx_bytes: int
    rx_packets: int
    tx_packets: int
    oper_up: bool


def parse_ip_stats(raw: str) -> dict[str, IfCounters]:
    out = {}
    for link in json.loads(raw or "[]"):
        stats = link.get("stats64") or link.get("stats") or {}
        rx, tx = stats.get("rx", {}), stats.get("tx", {})
        out[link["ifname"]] = IfCounters(
            rx.get("bytes", 0), tx.get("bytes", 0), rx.get("packets", 0), tx.get("packets", 0),
            link.get("operstate") in ("UP", "UNKNOWN") and "UP" in link.get("flags", []),
        )
    return out


def read_interfaces(runner: CommandRunner) -> dict[str, IfCounters]:
    res = runner.run(["ip", "-j", "-s", "link", "show"])
    return parse_ip_stats(res.stdout) if res.ok else {}


# ---------------------------------------------------------------------------- per-device counters


def parse_acct_set(raw: str) -> dict[str, tuple[int, int]]:
    """{ip: (packets, bytes)} from `nft -j list set`."""
    out: dict[str, tuple[int, int]] = {}
    for item in json.loads(raw or "{}").get("nftables", []):
        for elem in (item.get("set") or {}).get("elem", []) or []:
            e = elem.get("elem", elem) if isinstance(elem, dict) else {}
            val, counter = e.get("val"), e.get("counter") or {}
            if isinstance(val, str):
                out[val] = (counter.get("packets", 0), counter.get("bytes", 0))
    return out


def read_acct(runner: CommandRunner, set_name: str) -> dict[str, tuple[int, int]]:
    res = runner.run(["nft", "-j", "list", "set", TABLE_FAMILY, TABLE, set_name])
    return parse_acct_set(res.stdout) if res.ok else {}


# ---------------------------------------------------------------------------- connections

_KV = re.compile(r"(\w+)=(\S+)")


@dataclass(frozen=True)
class Conn:
    proto: str
    src: str
    dst: str
    dport: int | None
    mark: int
    state: str | None


def parse_conntrack(text: str, limit: int = 300_000) -> list[Conn]:
    """Parse `conntrack -L` lines; only the original direction (first src/dst/dport) is used."""
    conns = []
    for i, line in enumerate(text.splitlines()):
        if i >= limit:
            break
        parts = line.split()
        if len(parts) < 4 or not parts[1].isdigit():
            continue
        first: dict[str, str] = {}
        mark = 0
        for key, value in _KV.findall(line):
            if key in ("src", "dst", "dport") and key not in first:
                first[key] = value
            elif key == "mark":
                mark = int(value)
        if "src" not in first or "dst" not in first:
            continue
        state = parts[3] if parts[3].isupper() and "=" not in parts[3] else None
        dport = first.get("dport")
        conns.append(Conn(parts[0], first["src"], first["dst"], int(dport) if dport and dport.isdigit() else None, mark, state))
    return conns


def connection_category(c: Conn) -> str:
    if c.dport == 443 and c.proto == "tcp":
        return "HTTPS"
    if c.dport == 443 and c.proto == "udp":
        return "QUIC"
    if c.dport in (80, 8080) and c.proto == "tcp":
        return "HTTP"
    if c.dport in (53, 853):
        return "DNS"
    return "Otros"


@dataclass
class ConnSummary:
    total: int = 0
    by_category: dict[str, int] = field(default_factory=dict)
    by_mark: dict[int, int] = field(default_factory=dict)
    per_source: dict[str, int] = field(default_factory=dict)
    top_destinations: dict[str, list[dict]] = field(default_factory=dict)  # src ip -> [{dst, dport, proto, count}]


def summarize_connections(conns: list[Conn], sources: set[str] | None = None, top: int = 10) -> ConnSummary:
    """Aggregate by category, by WAN mark and per LAN source. `sources` restricts the per-source
    data to known LAN addresses (the gateway's own and inbound connections are excluded)."""
    s = ConnSummary(total=len(conns))
    cats: Counter[str] = Counter()
    marks: Counter[int] = Counter()
    per_src: Counter[str] = Counter()
    dests: dict[str, Counter] = defaultdict(Counter)
    for c in conns:
        cats[connection_category(c)] += 1
        if c.mark:
            marks[c.mark & 0xFFF] += 1
        if sources is None or c.src in sources:
            per_src[c.src] += 1
            dests[c.src][(c.dst, c.dport, c.proto)] += 1
    s.by_category, s.by_mark, s.per_source = dict(cats), dict(marks), dict(per_src)
    s.top_destinations = {
        src: [{"dst": d, "dport": p, "proto": pr, "count": n} for (d, p, pr), n in cnt.most_common(top)]
        for src, cnt in dests.items()
    }
    return s


def read_conntrack(runner: CommandRunner) -> list[Conn]:
    res = runner.run(["conntrack", "-L", "-f", "ipv4"], timeout=20)
    return parse_conntrack(res.stdout) if res.ok else []


# ---------------------------------------------------------------------------- system


@dataclass(frozen=True)
class CpuTimes:
    busy: int
    total: int


def parse_proc_stat(text: str) -> CpuTimes:
    fields = [int(x) for x in text.splitlines()[0].split()[1:]]
    idle = fields[3] + (fields[4] if len(fields) > 4 else 0)  # idle + iowait
    total = sum(fields[:8])
    return CpuTimes(total - idle, total)


def parse_meminfo(text: str) -> tuple[int, int]:
    """(total_kb, available_kb)"""
    values = {}
    for line in text.splitlines():
        key, _, rest = line.partition(":")
        values[key] = int(rest.split()[0]) if rest.split() else 0
    return values.get("MemTotal", 0), values.get("MemAvailable", values.get("MemFree", 0))


@dataclass
class SystemReading:
    cpu: CpuTimes | None
    mem_total_kb: int
    mem_available_kb: int
    load1: float | None
    uptime_s: float | None
    temperature_c: float | None
    disk_total: int
    disk_used: int
    conntrack_count: int | None
    conntrack_max: int | None


def _read(path: Path) -> str | None:
    try:
        return path.read_text()
    except OSError:
        return None


def read_system(proc: Path = Path("/proc"), sys: Path = Path("/sys"), disk_path: str = "/") -> SystemReading:
    stat = _read(proc / "stat")
    mem = _read(proc / "meminfo")
    load = _read(proc / "loadavg")
    up = _read(proc / "uptime")
    mt, ma = parse_meminfo(mem) if mem else (0, 0)
    temps = []
    for zone in sorted((sys / "class" / "thermal").glob("thermal_zone*")):
        raw = _read(zone / "temp")
        if raw and raw.strip().lstrip("-").isdigit():
            temps.append(int(raw) / 1000)
    try:
        du = shutil.disk_usage(disk_path)
        disk_total, disk_used = du.total, du.used
    except OSError:
        disk_total = disk_used = 0
    ct_count = _read(proc / "sys/net/netfilter/nf_conntrack_count")
    ct_max = _read(proc / "sys/net/netfilter/nf_conntrack_max")
    return SystemReading(
        cpu=parse_proc_stat(stat) if stat else None,
        mem_total_kb=mt,
        mem_available_kb=ma,
        load1=float(load.split()[0]) if load else None,
        uptime_s=float(up.split()[0]) if up else None,
        temperature_c=max(temps) if temps else None,
        disk_total=disk_total,
        disk_used=disk_used,
        conntrack_count=int(ct_count) if ct_count and ct_count.strip().isdigit() else None,
        conntrack_max=int(ct_max) if ct_max and ct_max.strip().isdigit() else None,
    )


def cpu_percent(prev: CpuTimes | None, cur: CpuTimes | None) -> float | None:
    if prev is None or cur is None or cur.total <= prev.total:
        return None
    return round(100.0 * (cur.busy - prev.busy) / (cur.total - prev.total), 1)


def unit_active(runner: CommandRunner, unit: str) -> bool:
    return runner.run(["systemctl", "is-active", "--quiet", unit]).ok


__all__ = [n for n in dir() if not n.startswith("_") and n not in ("annotations", "os")]
