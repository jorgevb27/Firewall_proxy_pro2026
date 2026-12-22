"""Agent-side metrics collector: periodic snapshots with rates, a one-hour history for the charts,
per-device live data and resource-threshold alerts (spec §18, §19, §59).

Rates are derived from kernel counters between two samples. A counter that goes backwards (table
reload, interface recreated) is treated as a reset: that interval reports no rate instead of a
negative or absurd one.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from fwpro.agent.runner import CommandRunner
from fwpro.core.events import Severity
from fwpro.firewall.compiler import ACCT_DOWN, ACCT_UP
from fwpro.monitoring import readers
from fwpro.state.models import DesiredState

ONLINE_NEIGHBOR_STATES = {"REACHABLE", "DELAY", "PROBE"}


def _rate(prev: int | None, cur: int, dt: float) -> float | None:
    """bits per second, or None on reset/first sample."""
    if prev is None or dt <= 0 or cur < prev:
        return None
    return (cur - prev) * 8 / dt


@dataclass
class DeviceLive:
    ip: str
    up_bytes: int = 0
    down_bytes: int = 0
    up_bps: float = 0.0
    down_bps: float = 0.0
    last_active: float | None = None  # wall clock of last observed traffic
    neighbor_state: str | None = None
    mac: str | None = None
    connections: int = 0

    def to_dict(self, now: float, online_window_s: float) -> dict:
        online = (self.last_active is not None and now - self.last_active <= online_window_s) or (
            self.neighbor_state in ONLINE_NEIGHBOR_STATES
        )
        return {
            "ip": self.ip, "mac": self.mac, "online": online,
            "up_bps": round(self.up_bps), "down_bps": round(self.down_bps),
            "up_bytes": self.up_bytes, "down_bytes": self.down_bytes,
            "connections": self.connections, "last_active": self.last_active,
            "neighbor_state": self.neighbor_state,
        }


@dataclass
class Snapshot:
    timestamp: float
    interfaces: dict[str, dict] = field(default_factory=dict)
    wans: list[dict] = field(default_factory=list)
    lan_down_bps: float = 0.0
    lan_up_bps: float = 0.0
    system: dict = field(default_factory=dict)
    connections: dict = field(default_factory=dict)
    services: dict = field(default_factory=dict)
    devices_online: int = 0

    def to_dict(self) -> dict:
        return dict(self.__dict__)


class MetricsCollector:
    def __init__(
        self,
        runner: CommandRunner,
        state: Callable[[], DesiredState | None],
        wan_status: Callable[[], list[dict]],
        neighbors: Callable[[], list],
        emit: Callable[..., None],
        *,
        proc: Path = Path("/proc"),
        sys: Path = Path("/sys"),
        disk_path: str = "/",
        clock: Callable[[], float] = time.time,
        history_s: int = 3600,
        on_connections: Callable[[list], object] | None = None,
    ) -> None:
        self.on_connections = on_connections
        self.runner, self._state, self._wan_status, self._neighbors, self._emit = runner, state, wan_status, neighbors, emit
        self.proc, self.sys, self.disk_path, self.clock = proc, sys, disk_path, clock
        self.history_s = history_s
        self.history: deque[dict] = deque(maxlen=history_s // 2)
        self.devices: dict[str, DeviceLive] = {}
        self.latest: Snapshot | None = None
        self.conn_summary = readers.ConnSummary()
        self._prev_if: dict[str, readers.IfCounters] = {}
        self._prev_t: float | None = None
        self._prev_cpu: readers.CpuTimes | None = None
        self._last_conntrack = 0.0
        self._last_alert: dict[str, float] = {}
        self.lock = threading.Lock()

    # ------------------------------------------------------------------ sampling
    def sample(self) -> Snapshot | None:
        state = self._state()
        if state is None:
            return None
        mon = state.monitoring
        now = self.clock()
        dt = now - self._prev_t if self._prev_t is not None else 0.0

        ifaces = readers.read_interfaces(self.runner)
        if_out: dict[str, dict] = {}
        for name, c in ifaces.items():
            prev = self._prev_if.get(name)
            if_out[name] = {
                "up": c.oper_up,
                "rx_bytes": c.rx_bytes, "tx_bytes": c.tx_bytes,
                "rx_bps": _rate(prev.rx_bytes if prev else None, c.rx_bytes, dt),
                "tx_bps": _rate(prev.tx_bytes if prev else None, c.tx_bytes, dt),
            }
        self._prev_if = ifaces

        # Connections first: the per-WAN counts below are read from this summary.
        if now - self._last_conntrack >= mon.conntrack_interval_s:
            self._sample_conntrack(state)
            self._last_conntrack = now

        wan_health = {w["id"]: w for w in self._wan_status()}
        wans = []
        for wan in state.wans:
            i = if_out.get(wan.interface, {})
            h = wan_health.get(wan.id, {})
            last = h.get("last") or {}
            wans.append({
                "id": wan.id, "name": wan.name, "interface": wan.interface, "enabled": wan.enabled,
                "state": h.get("state", "unknown"), "active": h.get("active", False),
                "link_up": i.get("up"),
                "download_bps": i.get("rx_bps"), "upload_bps": i.get("tx_bps"),
                "rx_bytes": i.get("rx_bytes"), "tx_bytes": i.get("tx_bytes"),  # counters for Prometheus increase()
                "latency_ms": last.get("latency_ms"), "loss_pct": last.get("loss_pct"), "jitter_ms": last.get("jitter_ms"),
                "bandwidth_down_mbps": wan.bandwidth_down_mbps, "bandwidth_up_mbps": wan.bandwidth_up_mbps,
                "connections": self.conn_summary.by_mark.get(wan.fwmark, 0),
            })

        self._sample_devices(now, dt)
        with self.lock:
            for ip, d in self.devices.items():
                d.connections = self.conn_summary.per_source.get(ip, 0)

        sysr = readers.read_system(self.proc, self.sys, self.disk_path)
        cpu = readers.cpu_percent(self._prev_cpu, sysr.cpu)
        self._prev_cpu = sysr.cpu
        mem_pct = round(100 * (1 - sysr.mem_available_kb / sysr.mem_total_kb), 1) if sysr.mem_total_kb else None
        disk_pct = round(100 * sysr.disk_used / sysr.disk_total, 1) if sysr.disk_total else None
        ct_pct = round(100 * sysr.conntrack_count / sysr.conntrack_max, 1) if sysr.conntrack_count is not None and sysr.conntrack_max else None
        system = {
            "cpu_pct": cpu, "memory_pct": mem_pct, "disk_pct": disk_pct, "temperature_c": sysr.temperature_c,
            "load1": sysr.load1, "uptime_s": sysr.uptime_s,
            "conntrack_count": sysr.conntrack_count, "conntrack_max": sysr.conntrack_max, "conntrack_pct": ct_pct,
        }

        online_window = mon.device_online_minutes * 60
        with self.lock:
            down = sum(d.down_bps for d in self.devices.values())
            up = sum(d.up_bps for d in self.devices.values())
            online = sum(1 for d in self.devices.values() if d.to_dict(now, online_window)["online"])

        snap = Snapshot(
            timestamp=now, interfaces=if_out, wans=wans, lan_down_bps=down, lan_up_bps=up, system=system,
            connections={"total": self.conn_summary.total, "by_category": self.conn_summary.by_category},
            services=self._services(state), devices_online=online,
        )
        self.latest = snap
        self.history.append({
            "t": now, "down_bps": round(down), "up_bps": round(up), "cpu_pct": cpu, "memory_pct": mem_pct,
            "connections": self.conn_summary.total,
            "wans": {w["name"]: {"down_bps": w["download_bps"], "up_bps": w["upload_bps"], "latency_ms": w["latency_ms"]} for w in wans},
        })
        self._prev_t = now
        self._check_thresholds(state, system, now)
        return snap

    def _sample_devices(self, now: float, dt: float) -> None:
        up = readers.read_acct(self.runner, ACCT_UP)
        down = readers.read_acct(self.runner, ACCT_DOWN)
        try:
            neigh = {n.ip: n for n in self._neighbors()}
        except Exception:  # noqa: BLE001 - neighbor table is enrichment only
            neigh = {}
        with self.lock:
            for ip in set(up) | set(down) | set(neigh):
                new = ip not in self.devices
                d = self.devices.setdefault(ip, DeviceLive(ip))
                ub = up[ip][1] if ip in up else d.up_bytes
                db = down[ip][1] if ip in down else d.down_bytes
                # Set elements are only created by traffic. A device absent at the previous sample and
                # present now therefore started from zero since then. Only on the very first sample
                # after the agent starts are existing counters ambiguous (they live up to 1 h idle).
                baseline = dt > 0
                if new:
                    prev_up, prev_down = (0, 0) if baseline else (None, None)
                else:
                    prev_up, prev_down = d.up_bytes, d.down_bytes
                d.up_bps = _rate(prev_up, ub, dt) or 0.0
                d.down_bps = _rate(prev_down, db, dt) or 0.0
                if prev_up is not None and (ub > prev_up or db > prev_down):
                    d.last_active = now
                d.up_bytes, d.down_bytes = ub, db
                if ip in neigh:
                    d.neighbor_state, d.mac = neigh[ip].state, neigh[ip].mac

    def _sample_conntrack(self, state: DesiredState) -> None:
        lan_nets = [l.network for l in state.lans]
        conns = readers.read_conntrack(self.runner)
        from ipaddress import IPv4Address

        def is_lan(ip: str) -> bool:
            try:
                a = IPv4Address(ip)
            except ValueError:
                return False
            return any(a in n for n in lan_nets)

        sources = {c.src for c in conns if is_lan(c.src)}
        self.conn_summary = readers.summarize_connections(conns, sources)
        if self.on_connections is not None:
            try:
                self.on_connections(conns)  # security heuristics (lateral movement, port scans)
            except Exception:  # noqa: BLE001
                pass
        with self.lock:
            for ip, d in self.devices.items():
                d.connections = self.conn_summary.per_source.get(ip, 0)

    def _services(self, state: DesiredState) -> dict:
        out = {"firewall": self.runner.run(["nft", "list", "table", "inet", "fwpro"]).ok}
        if state.proxy.enabled:
            out["proxy"] = readers.unit_active(self.runner, "squid.service")
        if state.dns.enabled:
            out["dns"] = readers.unit_active(self.runner, "unbound.service")
        if state.dhcp.enabled:
            out["dhcp"] = readers.unit_active(self.runner, "fwpro-dhcp.service")
        return out

    # ------------------------------------------------------------------ alerts
    def _check_thresholds(self, state: DesiredState, system: dict, now: float) -> None:
        mon = state.monitoring
        checks = (
            ("cpu_pct", mon.cpu_pct, "system.cpu_high", "CPU al {v:.0f}% (umbral {t:.0f}%)"),
            ("memory_pct", mon.memory_pct, "system.memory_high", "Memoria al {v:.0f}% (umbral {t:.0f}%)"),
            ("disk_pct", mon.disk_pct, "system.disk_high", "Disco al {v:.0f}% (umbral {t:.0f}%)"),
            ("temperature_c", mon.temperature_c, "system.temperature_high", "Temperatura {v:.0f} C (umbral {t:.0f} C)"),
            ("conntrack_pct", mon.conntrack_pct, "system.conntrack_high", "Tabla de conexiones al {v:.0f}% (umbral {t:.0f}%)"),
        )
        for key, threshold, type_, text in checks:
            value = system.get(key)
            if value is None or value < threshold:
                continue
            if now - self._last_alert.get(type_, -1e18) < mon.alert_cooldown_s:
                continue  # anti-spam (spec §40)
            self._last_alert[type_] = now
            self._emit(type_, text.format(v=value, t=threshold), Severity.WARNING, value=value, threshold=threshold)
        for svc, ok in (self.latest.services if self.latest else {}).items():
            type_ = f"service.{svc}_down"
            if not ok and now - self._last_alert.get(type_, -1e18) >= mon.alert_cooldown_s:
                self._last_alert[type_] = now
                self._emit(type_, f"Servicio {svc} no está activo", Severity.HIGH)

    # ------------------------------------------------------------------ queries
    def devices_view(self) -> list[dict]:
        state = self._state()
        window = (state.monitoring.device_online_minutes if state else 5) * 60
        now = self.clock()
        with self.lock:
            return [d.to_dict(now, window) for d in self.devices.values()]

    def device(self, ip: str) -> dict | None:
        state = self._state()
        window = (state.monitoring.device_online_minutes if state else 5) * 60
        with self.lock:
            d = self.devices.get(ip)
            data = d.to_dict(self.clock(), window) if d else None
        if data is None:
            return None
        data["top_destinations"] = self.conn_summary.top_destinations.get(ip, [])
        return data

    def history_since(self, minutes: int) -> list[dict]:
        cutoff = self.clock() - minutes * 60
        return [h for h in self.history if h["t"] >= cutoff]
