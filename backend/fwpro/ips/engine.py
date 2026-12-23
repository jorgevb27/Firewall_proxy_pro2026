"""Security engine of the agent: IDS alerts, network heuristics, automatic response, signature
updates (spec §20, §29, §30, §33, §40, §62). Runs in the data plane: it keeps detecting and
responding when the dashboard, the API or the database are down (spec §32).
"""

from __future__ import annotations

import json
import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

from fwpro.agent.runner import CommandRunner
from fwpro.agent.store import atomic_write
from fwpro.core.events import Severity
from fwpro.ids.eve import IdsAlert, parse_eve_line
from fwpro.ids.suricata import EVE_LOG, RULES_DIR, home_net
from fwpro.ips.dynamic import DynamicSets
from fwpro.monitoring.readers import Conn
from fwpro.navigation.collector import LogTailer
from fwpro.ioc.enforce import ioc_id_from_sid
from fwpro.state.models import DesiredState, IdsMode, ResponseAction, ResponseMode

RANK = {"info": 0, "warning": 1, "high": 2, "critical": 3}


@dataclass
class _Group:
    first: float
    alert: IdsAlert
    count: int = 1


@dataclass
class RulesStatus:
    last_attempt: float | None = None
    last_success: float | None = None
    rules_sha256: str | None = None
    rule_count: int | None = None
    error: str | None = None
    extra: dict = field(default_factory=dict)


def _in_any(ip: str | None, nets: list[IPv4Network]) -> bool:
    if not ip:
        return False
    try:
        a = IPv4Address(ip)
    except ValueError:
        return False
    return any(a in n for n in nets)


class SecurityEngine:
    def __init__(self, runner: CommandRunner, state: Callable[[], DesiredState | None], dynamic: DynamicSets,
                 emit: Callable[..., None], status_path: Path, *, eve_path: Path = Path(EVE_LOG),
                 rules_file: Path = Path(RULES_DIR) / "suricata.rules", clock: Callable[[], float] = time.time) -> None:
        self.runner, self._state, self.dynamic, self._emit, self.clock = runner, state, dynamic, emit, clock
        self.tailer = LogTailer(eve_path)
        self.rules_file = rules_file
        self.status_path = status_path
        self.groups: dict[tuple, _Group] = {}
        self._cooldown: dict[tuple, float] = {}
        self.alerts_seen = 0
        self.rules = self._load_status()
        # Other EVE record types (smb, fileinfo) dispatched to the ransomware monitor / file gateway.
        self.handlers: dict[str, Callable[[dict, DesiredState], None]] = {}
        self.runtime_iocs = None  # set by the agent (fwpro.ioc.runtime.RuntimeIocs)
        self.responses: deque[dict] = deque(maxlen=1000)  # automatic response log (Security Center)

    # ------------------------------------------------------------------ IDS alerts
    def poll(self) -> int:
        state = self._state()
        if state is None:
            return 0
        nets = [IPv4Network(n) for n in home_net(state)]
        n = 0
        for line in self.tailer.read_lines():
            if '"event_type":"alert"' in line or '"event_type":"drop"' in line:
                alert = parse_eve_line(line, nets)
                if alert is not None:
                    self.handle_alert(state, alert)
                    n += 1
                continue
            for etype, handler in self.handlers.items():
                if f'"event_type":"{etype}"' in line:
                    try:
                        handler(json.loads(line), state)
                    except (ValueError, KeyError):
                        pass
                    except Exception:  # noqa: BLE001 - one bad record must not stop detection
                        import logging

                        logging.getLogger(__name__).exception("EVE handler %s failed", etype)
                    break
        self.flush(state)
        return n

    def handle_alert(self, state: DesiredState, a: IdsAlert) -> None:
        self.alerts_seen += 1
        key = (a.sid, a.src_ip, a.dest_ip)
        now = self.clock()
        g = self.groups.get(key)
        if g is not None and now - g.first < state.security.alert_dedup_minutes * 60:
            g.count += 1  # grouped: one notification per window, summary at the end (spec §40)
            return
        self.groups[key] = _Group(now, a)
        verb = "bloqueado por IPS" if a.action == "blocked" else "detectado"
        ioc_id = ioc_id_from_sid(a.sid)
        event_type = "ioc.hit" if ioc_id is not None else "ids.alert"
        actions = self.respond(state, a.severity, a.internal_ip, a.remote_ip, f"IDS sid {a.sid}: {a.signature}",
                               event_type=event_type)
        self._emit(
            event_type, f"{a.signature} ({verb})", Severity(a.severity), ioc_id=ioc_id,
            ip=a.internal_ip, sid=a.sid, category=a.category, priority=a.priority, src=f"{a.src_ip}:{a.src_port}",
            dst=f"{a.dest_ip}:{a.dest_port}", proto=a.proto, app_proto=a.app_proto, ids_action=a.action, response=actions,
        )

    def flush(self, state: DesiredState) -> None:
        window = state.security.alert_dedup_minutes * 60
        now = self.clock()
        for key, g in list(self.groups.items()):
            if now - g.first < window:
                continue
            del self.groups[key]
            if g.count > 1:
                a = g.alert
                self._emit(
                    "ids.alert_summary",
                    f"{g.count} alertas '{a.signature}' en {state.security.alert_dedup_minutes} min desde {a.src_ip}",
                    Severity(a.severity), ip=a.internal_ip, sid=a.sid, count=g.count,
                )

    # ------------------------------------------------------------------ automatic response (spec §62)
    def respond(self, state: DesiredState, severity: str, internal_ip: str | None, remote_ip: str | None, reason: str,
                *, event_type: str = "", sha256: str | None = None) -> list[str]:
        """Apply every policy matching the severity and the event type. In simulate mode nothing is
        changed and the actions are reported as would_<action>. Each response is logged."""
        sec = state.security
        exempt = list(sec.response_exempt) + list(state.firewall.management_cidrs)  # anti-lockout
        nets = [IPv4Network(n) for n in home_net(state)]
        simulate = sec.response_mode == ResponseMode.SIMULATE
        done: list[str] = []
        matched: list[str] = []

        def act(name: str, fn) -> None:
            done.append(f"would_{name}" if simulate else name)
            if not simulate:
                fn()

        for policy in sec.response:
            if RANK[severity] < RANK[policy.min_severity.value]:
                continue
            if policy.event_types and not any(event_type.startswith(p) for p in policy.event_types):
                continue
            matched.append(policy.name or f">={policy.min_severity.value}")
            ttl = policy.ttl_minutes * 60
            for action in policy.actions:
                if action == ResponseAction.ISOLATE_DEVICE and internal_ip and not _in_any(internal_ip, exempt):
                    def isolate(ip=internal_ip, ttl=ttl, minutes=policy.ttl_minutes):
                        if ip not in self.dynamic.entries["isolated"]:
                            self.dynamic.add("isolated", ip, ttl, reason, "auto")
                            self._emit("security.device_isolated", f"Equipo {ip} aislado automáticamente: {reason}",
                                       Severity.CRITICAL, ip=ip, ttl_minutes=minutes, source="auto")
                    act("isolated", isolate)
                elif action == ResponseAction.BLOCK_REMOTE and remote_ip and not _in_any(remote_ip, nets + exempt):
                    def block(ip=remote_ip, ttl=ttl, minutes=policy.ttl_minutes):
                        if ip not in self.dynamic.entries["blocked"]:
                            self.dynamic.add("blocked", ip, ttl, reason, "auto")
                            self._emit("security.ip_blocked", f"IP {ip} bloqueada automáticamente: {reason}",
                                       Severity.HIGH, ip=internal_ip, remote_ip=ip, ttl_minutes=minutes)
                    act("blocked_remote", block)
                elif action == ResponseAction.ADD_IOC and (sha256 or (remote_ip and not _in_any(remote_ip, nets + exempt))):
                    def add_ioc(ttl=ttl):
                        if sha256 and self.runtime_iocs is not None:
                            self.runtime_iocs.add("sha256", sha256, ttl, reason)
                        if remote_ip and not _in_any(remote_ip, nets + exempt):
                            if self.runtime_iocs is not None:
                                self.runtime_iocs.add("ip", remote_ip, ttl, reason)
                            if remote_ip not in self.dynamic.entries["blocked"]:
                                self.dynamic.add("blocked", remote_ip, ttl, f"IOC: {reason}", "auto")
                    act("ioc_added", add_ioc)
                elif action in (ResponseAction.ALERT, ResponseAction.LOG):
                    done.append(action.value)
        result = sorted(set(done))
        if matched:
            self.responses.appendleft({"at": self.clock(), "event_type": event_type, "severity": severity,
                                       "device": internal_ip, "remote": remote_ip, "reason": reason[:200],
                                       "policies": matched, "actions": result, "mode": sec.response_mode.value})
        return result

    # ------------------------------------------------------------------ heuristics on connections
    def analyze_connections(self, conns: list[Conn]) -> list[str]:
        """Lateral movement (one device talking to many internal hosts, spec §30) and port scans."""
        state = self._state()
        if state is None or not state.security.lateral_movement:
            return []
        sec = state.security
        nets = [IPv4Network(n) for n in home_net(state)]
        gateways = {str(l.gateway) for l in state.lans}
        peers: dict[str, set[str]] = defaultdict(set)
        ports: dict[tuple[str, str], set[int]] = defaultdict(set)
        for c in conns:
            if not _in_any(c.src, nets):
                continue
            if _in_any(c.dst, nets) and c.dst != c.src and c.dst not in gateways:
                peers[c.src].add(c.dst)
            if c.dport is not None:
                ports[(c.src, c.dst)].add(c.dport)
        found: list[str] = []
        now = self.clock()
        cooldown = sec.alert_dedup_minutes * 60
        for src, dsts in peers.items():
            if len(dsts) > sec.lateral_max_internal_hosts and now - self._cooldown.get(("lateral", src), -1e18) >= cooldown:
                self._cooldown[("lateral", src)] = now
                actions = self.respond(state, "high", src, None, f"movimiento lateral: {len(dsts)} equipos internos",
                                       event_type="security.lateral_movement")
                self._emit("security.lateral_movement",
                           f"{src} se comunica con {len(dsts)} equipos internos (umbral {sec.lateral_max_internal_hosts})",
                           Severity.HIGH, ip=src, peers=len(dsts), sample=sorted(dsts)[:10], response=actions)
                found.append(src)
        for (src, dst), ps in ports.items():
            if len(ps) > sec.port_scan_max_ports and now - self._cooldown.get(("scan", src, dst), -1e18) >= cooldown:
                self._cooldown[("scan", src, dst)] = now
                actions = self.respond(state, "warning", src, None, f"escaneo de puertos hacia {dst}",
                                       event_type="security.port_scan")
                self._emit("security.port_scan", f"Escaneo de puertos: {src} → {dst} ({len(ps)} puertos)",
                           Severity.WARNING, ip=src, target=dst, ports=len(ps), response=actions)
                found.append(src)
        return found

    # ------------------------------------------------------------------ signature updates (spec §33)
    def _load_status(self) -> RulesStatus:
        try:
            return RulesStatus(**json.loads(self.status_path.read_text(encoding="utf-8")))
        except (OSError, ValueError, TypeError):
            return RulesStatus()

    def _save_status(self) -> None:
        atomic_write(self.status_path, json.dumps(self.rules.__dict__, indent=1))

    def rules_info(self) -> dict:
        try:
            st = self.rules_file.stat()
            age_h = (self.clock() - st.st_mtime) / 3600
        except OSError:
            age_h = None
        return {**self.rules.__dict__, "rules_file_age_hours": None if age_h is None else round(age_h, 1)}

    def update_rules(self) -> bool:
        """Run suricata-update (downloads ET Open, tests with suricata -T) and reload Suricata."""
        import hashlib

        self.rules.last_attempt = self.clock()
        res = self.runner.run(["suricata-update", "--no-reload", "-q"], timeout=900)
        if not res.ok:
            self.rules.error = (res.stderr or res.stdout).strip()[-800:] or f"exit {res.returncode}"
            self._save_status()
            self._emit("ids.rules_update_failed", "Falló la actualización de firmas IDS", Severity.WARNING, error=self.rules.error)
            return False
        try:
            data = self.rules_file.read_bytes()
            self.rules.rules_sha256 = hashlib.sha256(data).hexdigest()
            self.rules.rule_count = sum(1 for l in data.splitlines() if l and not l.startswith(b"#"))
        except OSError:
            pass
        self.rules.last_success, self.rules.error = self.clock(), None
        self._save_status()
        if not self.runner.run(["systemctl", "reload", "suricata.service"], timeout=120).ok:
            self.runner.run(["systemctl", "restart", "suricata.service"], timeout=180)  # downloaded rules must be the ones in use
        self._emit("ids.rules_updated", f"Firmas IDS actualizadas ({self.rules.rule_count} reglas)", Severity.INFO,
                   rules=self.rules.rule_count, sha256=self.rules.rules_sha256)
        return True

    def maintenance(self) -> None:
        """Periodic: scheduled rule update and outdated-signature alert."""
        state = self._state()
        if state is None or state.security.ids_mode == IdsMode.OFF:
            return
        sec = state.security
        now = self.clock()
        if self.rules.last_attempt is None or now - self.rules.last_attempt >= sec.rule_update_hours * 3600:
            self.update_rules()
        age = self.rules_info()["rules_file_age_hours"]
        if (age is None or age > sec.rules_max_age_days * 24) and now - self._cooldown.get(("outdated",), -1e18) >= 86400:
            self._cooldown[("outdated",)] = now
            self._emit("ids.rules_outdated",
                       "Firmas IDS ausentes" if age is None else f"Firmas IDS con {age / 24:.0f} días de antigüedad",
                       Severity.HIGH, max_age_days=sec.rules_max_age_days)
