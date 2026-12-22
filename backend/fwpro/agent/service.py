"""The agent's orchestration: boot from disk, apply, health loop, failover, commit-confirm."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from fwpro.agent.applier import Applier, ApplyResult
from fwpro.agent.neighbors import Neighbor, read_neighbors
from fwpro.agent.runner import CommandRunner
from fwpro.agent.store import EventLog, StateStore
from fwpro.core.events import Event, Severity
from fwpro.multiwan.failover import FailoverMachine, Transition
from fwpro.multiwan.health import ProbeResult, check_wan
from ipaddress import IPv4Address, IPv4Network

from fwpro.antivirus.engine import ClamAVEngine, Scanner
from fwpro.ids.suricata import home_net
from fwpro.ips.dynamic import DynamicSets
from fwpro.proxy.squid import ICAP_PORT
from fwpro.ioc.enforce import file_iocs
from fwpro.ioc.runtime import RuntimeIocs
from fwpro.quarantine.store import QuarantineStore
from fwpro.sandbox.manager import SandboxManager
from fwpro.ransomware.smb import SmbMonitor
from fwpro.secure_file_gateway.gateway import FileGateway
from fwpro.secure_file_gateway.icap import IcapServer, serve_in_thread
from fwpro.state.models import AntivirusSettings, RansomwareSettings
from fwpro.ips.engine import SecurityEngine
from fwpro.monitoring.collector import MetricsCollector
from fwpro.navigation.collector import NavigationCollector
from fwpro.state.models import DesiredState, InterfaceRole

log = logging.getLogger(__name__)

def _sandbox_token() -> str:
    """Sandbox API token from the agent's environment, never from the versioned configuration."""
    import os

    path = os.environ.get("FWPRO_SANDBOX_TOKEN_FILE", "/etc/fwpro/sandbox.token")
    try:
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return os.environ.get("FWPRO_SANDBOX_TOKEN", "")


class _DefaultHolder:
    ransomware = RansomwareSettings()


_DEFAULT_STATE_HOLDER = _DefaultHolder()


def signature_age_days(db_date: str | None) -> float | None:
    """clamd reports e.g. 'Thu Oct 30 08:21:42 2026'."""
    if not db_date:
        return None
    from datetime import datetime

    try:
        dt = datetime.strptime(db_date.strip(), "%a %b %d %H:%M:%S %Y")
    except ValueError:
        return None
    return (datetime.now() - dt).total_seconds() / 86400


_TRANSITION_SEVERITY = {
    "wan.down": Severity.HIGH,
    "wan.up": Severity.INFO,
    "wan.failover": Severity.HIGH,
    "wan.failback": Severity.INFO,
}


class AgentService:
    def __init__(self, runner: CommandRunner, store: StateStore, events: EventLog, *, bind_probes: bool = True,
                 fs_root: str = "/", navigation: NavigationCollector | None = None) -> None:
        self.runner = runner
        self.store = store
        self.events = events
        self.applier = Applier(runner, store, fs_root, post_load=self._restore_dynamic)
        self.dynamic = DynamicSets(runner, store.state_dir / "dynamic.json")
        self.security = SecurityEngine(runner, self.store.current, self.dynamic,
                                       lambda type_, text, severity, **meta: self.emit(type_, text, severity, **meta),
                                       store.state_dir / "rules_status.json")
        self._next_maintenance = 0.0
        self._ha_role: str | None = None
        # phase 5: antivirus, Secure File Gateway, quarantine, ransomware
        self.quarantine = QuarantineStore(store.root / "quarantine")
        # phase 6: runtime IOCs (automatic response) + configured IOCs feed the scanner
        self.runtime_iocs = RuntimeIocs(store.state_dir / "runtime_iocs.json")
        self.security.runtime_iocs = self.runtime_iocs
        self.scanner = Scanner(self._av_engines, self._av_settings, self.quarantine.allowlist, ioc_fn=self._file_iocs)
        self.files = FileGateway(self.scanner, self.quarantine, self.store.current,
                                 lambda type_, text, severity, **meta: self.emit(type_, text, severity, **meta),
                                 self.security.respond, store.root / "scans.jsonl")
        self.smb = SmbMonitor(lambda: (self.store.current() or _DEFAULT_STATE_HOLDER).ransomware)
        self.security.handlers = {"smb": self._on_smb, "fileinfo": self._on_fileinfo}
        self.sandbox = SandboxManager(self.store.current, _sandbox_token, store.state_dir / "sandbox.json",
                                      lambda type_, text, severity, **meta: self.emit(type_, text, severity, **meta),
                                      self._sandbox_malicious, self._sandbox_clean, load_file=self.quarantine.read)
        self.files.sandbox = self.sandbox
        self._ioc_fingerprint: str | None = None
        self._next_sandbox = 0.0
        self.icap = None
        self._av_alerted = 0.0
        self.navigation = navigation or NavigationCollector(self.store.current, self.mac_for_ip, store.root / "navigation.jsonl")
        self.metrics = MetricsCollector(
            runner, self.store.current,
            lambda: self.machine.snapshot() if self.machine else [],
            self.neighbors,
            lambda type_, text, severity, **meta: self.emit(type_, text, severity, **meta),
            on_connections=self.security.analyze_connections,
        )
        self._next_sample = 0.0
        self._mac_cache: dict[str, str] = {}
        self._mac_cache_at = 0.0
        self._utc_offset = time.localtime().tm_gmtoff
        self.bind_probes = bind_probes
        self.lock = threading.RLock()
        self.machine: FailoverMachine | None = None
        self._pending_confirm: threading.Timer | None = None
        self._pending_version: int | None = None
        self._stop = threading.Event()
        self._next_probe: dict[int, float] = {}
        self.started_at = datetime.now(timezone.utc)
        self.last_apply: ApplyResult | None = None

    # ------------------------------------------------------------------ events
    def emit(self, type_: str, description: str, severity: Severity = Severity.INFO, **metadata) -> None:
        event = Event(type=type_, severity=severity, source="agent", description=description, metadata=metadata)
        self.events.append(event.model_dump(mode="json"))
        log.info("event %s: %s", type_, description)

    def _emit_transition(self, t: Transition) -> None:
        state = self.store.current()
        name = lambda wid: (state.wan(wid).name if state and wid and state.wan(wid) else str(wid))  # noqa: E731
        text = {
            "wan.down": f"WAN {name(t.wan_id)} sin conexión",
            "wan.up": f"WAN {name(t.wan_id)} operativa",
            "wan.failover": f"Failover de {name(t.previous_wan_id)} a {name(t.wan_id)}",
            "wan.failback": f"Failback de {name(t.previous_wan_id)} a {name(t.wan_id)}",
        }[t.type]
        self.emit(t.type, text, _TRANSITION_SEVERITY[t.type], wan_id=t.wan_id, previous_wan_id=t.previous_wan_id, **t.detail)

    # ------------------------------------------------------------------ lifecycle
    def boot(self) -> None:
        """Re-apply the last committed state from disk. Needs nothing but the local filesystem."""
        state = self.store.current()
        if state is None:
            log.warning("no committed state on disk; waiting for the control plane")
            return
        self.machine = FailoverMachine(state)
        result = self.applier.apply(state, self.machine.runtime, force=True)
        self.last_apply = result
        if result.ok:
            self.emit("agent.boot", f"Configuración v{state.version} reaplicada al arrancar")
        else:
            self.emit("config.failed", f"Fallo al reaplicar v{state.version} al arrancar", Severity.CRITICAL, error=result.error)

    def stop(self) -> None:
        self._stop.set()
        if self._pending_confirm:
            self._pending_confirm.cancel()

    # ------------------------------------------------------------------ apply / confirm / rollback
    def apply(self, state: DesiredState, *, confirm_timeout_s: int | None = None, force: bool = False) -> ApplyResult:
        with self.lock:
            if self._pending_confirm is not None:
                return ApplyResult(
                    ok=False,
                    version=state.version,
                    sha256=state.content_hash(),
                    error=f"version {self._pending_version} is awaiting confirmation; confirm or roll back first",
                )
            machine = self.machine or FailoverMachine(state)
            machine.reconfigure(state)
            result = self.applier.apply(state, machine.runtime, force=force)
            self.last_apply = result
            if not result.ok:
                self.emit(
                    "config.failed",
                    f"Fallo al aplicar configuración v{state.version}",
                    Severity.HIGH,
                    error=result.error,
                    rolled_back=result.rolled_back,
                )
                if self.machine is not None and (current := self.store.current()) is not None:
                    self.machine.reconfigure(current)
                return result
            self.machine = machine
            if result.unchanged:
                return result
            self.emit("config.applied", f"Configuración v{state.version} aplicada", version=state.version, sha256=result.sha256)
            if confirm_timeout_s:
                self._arm_confirm(state.version, confirm_timeout_s)
            return result

    def _arm_confirm(self, version: int, timeout_s: int) -> None:
        timer = threading.Timer(timeout_s, self._auto_revert, args=(version,))
        timer.daemon = True
        self._pending_confirm, self._pending_version = timer, version
        timer.start()

    def _auto_revert(self, version: int) -> None:
        with self.lock:
            if self._pending_version != version:
                return
            self._pending_confirm = self._pending_version = None
            result = self.applier.rollback()
            self._sync_machine()
            self.emit(
                "config.auto_reverted",
                f"Versión {version} no confirmada a tiempo: revertida automáticamente",
                Severity.CRITICAL if not result.ok else Severity.HIGH,
                version=version,
                ok=result.ok,
                error=result.error,
            )

    def _sync_machine(self) -> None:
        """After a rollback: follow the restored state, or none if the first configuration was undone."""
        current = self.store.current()
        if current is None:
            self.machine = None
        elif self.machine:
            self.machine.reconfigure(current)

    def confirm(self) -> int | None:
        with self.lock:
            if self._pending_confirm is None:
                return None
            self._pending_confirm.cancel()
            version, self._pending_confirm, self._pending_version = self._pending_version, None, None
            self.emit("config.confirmed", f"Versión {version} confirmada")
            return version

    def rollback(self) -> ApplyResult:
        with self.lock:
            if self._pending_confirm:
                self._pending_confirm.cancel()
                self._pending_confirm = self._pending_version = None
            result = self.applier.rollback()
            self._sync_machine()
            self.emit(
                "config.rolled_back",
                f"Rollback a la versión {result.version}" if result.ok else "Rollback fallido",
                Severity.HIGH if result.ok else Severity.CRITICAL,
                error=result.error,
            )
            return result

    # ------------------------------------------------------------------ multi-WAN
    def handle_probe(self, result: ProbeResult) -> None:
        with self.lock:
            if self.machine is None:
                return
            before = self.machine.runtime
            transitions = self.machine.observe(result)
            for t in transitions:
                self._emit_transition(t)
            after = self.machine.runtime
            if after != before:
                self._reapply_runtime(transitions)

    def force_wan(self, wan_id: int) -> None:
        with self.lock:
            if self.machine is None:
                raise ValueError("no configuration applied yet")
            for t in self.machine.force_active(wan_id):
                self._emit_transition(t)
            self._reapply_runtime([])

    def _reapply_runtime(self, transitions: list[Transition]) -> None:
        state = self.store.current()
        if state is None or self.machine is None:
            return
        try:
            self.applier.apply_runtime(state, self.machine.runtime)
        except Exception as exc:  # noqa: BLE001 - keep the loop alive; the old ruleset stays loaded
            self.emit("wan.reapply_failed", "No se pudo reaplicar tras cambio de WAN", Severity.CRITICAL, error=str(exc))
            return
        if state.multiwan.flush_conntrack_on_failover:
            for t in transitions:
                if t.type == "wan.down":
                    wan = state.wan(t.wan_id)
                    if wan:
                        # Existing sessions pinned to the dead WAN would hang until timeout.
                        self.runner.run(["conntrack", "-D", "--mark", str(wan.fwmark)])

    def health_tick(self, pool: ThreadPoolExecutor) -> None:
        state = self.store.current()
        if state is None or self.machine is None:
            return
        now = time.monotonic()
        due = [w for w in state.wans if w.enabled and self._next_probe.get(w.id, 0) <= now]
        for wan in due:
            self._next_probe[wan.id] = now + wan.health.interval_s
        futures = [pool.submit(check_wan, wan, self.runner, bind=self.bind_probes) for wan in due]
        for fut in futures:
            try:
                self.handle_probe(fut.result())
            except Exception:  # noqa: BLE001
                log.exception("health probe crashed")

    def check_drift(self) -> bool:
        """Re-apply if the kernel no longer holds the committed configuration (e.g. someone ran
        `systemctl restart nftables`, whose default config starts with `flush ruleset`).
        Returns True when a repair was performed."""
        with self.lock:
            state = self.store.current()
            if state is None or self.machine is None:
                return False
            try:
                self.applier.verify(state)
                return False
            except Exception as exc:  # noqa: BLE001
                self.emit("config.drift", "El kernel no tiene la configuración aplicada: reparando", Severity.HIGH, detail=str(exc))
            self._reapply_runtime([])
            return True

    def check_utc_offset(self) -> bool:
        """nft converts schedule times to UTC at load time: re-apply when DST changes the offset."""
        offset = time.localtime().tm_gmtoff
        if offset == self._utc_offset:
            return False
        self._utc_offset = offset
        with self.lock:
            self.emit("config.timezone_reload", f"Cambio de hora local (UTC{offset / 3600:+.0f}): horarios recargados")
            self._reapply_runtime([])
        return True

    def run_health_loop(self, drift_every_s: float = 30.0) -> None:
        last_drift = time.monotonic()
        with ThreadPoolExecutor(max_workers=8, thread_name_prefix="probe") as pool:
            while not self._stop.is_set():
                self.health_tick(pool)
                try:
                    self.navigation.poll()
                except Exception:  # noqa: BLE001 - logs are best effort, never stop the loop
                    log.exception("navigation collection failed")
                self.metrics_tick()
                self.security_tick()
                if time.monotonic() - last_drift >= drift_every_s:
                    last_drift = time.monotonic()
                    self.check_drift()
                    self.check_utc_offset()
                self._stop.wait(1.0)

    # ---------------------------------------------------------------- phase 5
    def _av_settings(self) -> AntivirusSettings:
        state = self.store.current()
        return state.antivirus if state else AntivirusSettings()

    def _av_engines(self) -> list:
        return [ClamAVEngine(self._av_settings().clamd_socket)]

    def _home_contains(self, state: DesiredState):
        nets = [IPv4Network(n) for n in home_net(state)]

        def contains(ip: str) -> bool:
            try:
                return any(IPv4Address(ip) in n for n in nets)
            except ValueError:
                return False

        return contains

    def _on_fileinfo(self, rec: dict, state: DesiredState) -> None:
        self.files.on_fileinfo(rec, self._home_contains(state))

    def _on_smb(self, rec: dict, state: DesiredState) -> None:
        finding = self.smb.observe(rec)
        if finding is None:
            return
        actions = self.security.respond(state, "critical", finding.ip, None, "posible ransomware en recursos compartidos",
                                        event_type="security.ransomware_suspected")
        isolated = "isolated" in actions
        self.emit(
            "security.ransomware_suspected",
            f"POSIBLE RANSOMWARE desde {finding.ip}: " + "; ".join(finding.reasons)
            + (". Equipo aislado automáticamente." if isolated else "."),
            Severity.CRITICAL, ip=finding.ip, server=finding.server, renames=finding.renames, writes=finding.writes,
            samples=finding.samples, reasons=finding.reasons, response=actions,
        )

    # ---------------------------------------------------------------- phase 6
    def _file_iocs(self) -> tuple[dict, dict]:
        state = self.store.current()
        hashes: dict = {}
        names: dict = {}
        if state is not None:
            h, n = file_iocs(state)
            hashes = {k: (i.action.value, i.description or f"IOC {i.id}") for k, i in h.items()}
            names = {k: (i.action.value, i.description or f"IOC {i.id}") for k, i in n.items()}
        hashes.update(self.runtime_iocs.hashes())
        return hashes, names

    def _sandbox_malicious(self, job: dict) -> None:
        state = self.store.current()
        self.runtime_iocs.add("sha256", job["sha256"], 30 * 86400, f"sandbox: {job['filename']}")  # future copies blocked
        self.quarantine.update(job["sha256"], verdict="MALICIOUS", signature=f"sandbox score {job['score']}",
                               sandbox={"score": job["score"], "signatures": [s["name"] for s in job["signatures"][:10]]})
        severity = "critical" if job.get("ransomware") else "high"
        actions = self.security.respond(state, severity, job["client_ip"], None, f"sandbox: {job['filename']} puntuación {job['score']}",
                                        event_type="sandbox.malicious", sha256=job["sha256"]) if state else []
        self.emit("sandbox.malicious",
                  f"Sandbox: {job['filename']} es MALICIOSO (puntuación {job['score']}"
                  + (", comportamiento de ransomware" if job.get("ransomware") else "") + ")",
                  Severity(severity), ip=job["client_ip"], sha256=job["sha256"], score=job["score"],
                  signatures=[s["name"] for s in job["signatures"][:10]], network_hosts=job["network_hosts"][:10],
                  network_domains=job["network_domains"][:10], response=actions)

    def _sandbox_clean(self, job: dict) -> None:
        state = self.store.current()
        released = False
        if state is not None and state.sandbox.auto_release_clean and self.quarantine.get(job["sha256"]):
            released = self.quarantine.release(job["sha256"])
        self.quarantine.update(job["sha256"], sandbox={"score": job["score"], "verdict": "CLEAN"})
        self.emit("sandbox.clean", f"Sandbox: {job['filename']} sin comportamiento malicioso (puntuación {job['score']})"
                  + ("; liberado automáticamente" if released else ""), Severity.INFO, ip=job["client_ip"],
                  sha256=job["sha256"], score=job["score"], released=released)

    def submit_quarantined(self, sha256: str) -> dict | None:
        rec = self.quarantine.get(sha256)
        data = self.quarantine.read(sha256)
        if rec is None or data is None:
            return None
        return self.sandbox.enqueue(data, sha256=sha256, filename=rec.get("filename"), client_ip=rec.get("client_ip"),
                                    source="manual", reason="enviado manualmente desde la cuarentena")

    def ioc_refresh(self) -> bool:
        """Re-render when the set of active IOCs changes by expiry (domains/URLs live in service configs)."""
        state = self.store.current()
        if state is None:
            return False
        fp = ",".join(sorted(str(i.id) for i in state.active_iocs()))
        if self._ioc_fingerprint is None:
            self._ioc_fingerprint = fp
            return False
        if fp == self._ioc_fingerprint:
            return False
        self._ioc_fingerprint = fp
        with self.lock:
            self.emit("ioc.expired", "IOC caducados: configuración de bloqueo actualizada", Severity.INFO)
            self._reapply_runtime([])
        return True

    def start_icap(self, host: str = "127.0.0.1", port: int = ICAP_PORT) -> None:
        self.icap = IcapServer((host, port), self.files.icap_decide, self.files.max_body)
        serve_in_thread(self.icap)

    def antivirus_status(self) -> dict:
        state = self.store.current()
        av = state.antivirus if state else AntivirusSettings()
        info = ClamAVEngine(av.clamd_socket, timeout=5).info() if av.enabled else {"engine": "clamav", "available": False}
        return {"enabled": av.enabled, "engine": info, "gateway": self.files.view(limit=0)["counters"],
                "quarantined": len(self.quarantine.list()), "tls_inspection": av.tls_inspection,
                "icap_listening": self.icap is not None}

    def antivirus_maintenance(self) -> None:
        state = self.store.current()
        if state is None or not state.antivirus.enabled:
            return
        self.quarantine.purge(state.antivirus.quarantine_retention_days)
        info = ClamAVEngine(state.antivirus.clamd_socket, timeout=5).info()
        age = signature_age_days(info.get("db_date"))
        problem = None
        if not info.get("available"):
            problem = f"ClamAV no responde: {info.get('error')}"
        elif age is not None and age > state.antivirus.signature_max_age_days:
            problem = f"Firmas antivirus con {age:.0f} días de antigüedad"
        if problem and time.monotonic() - self._av_alerted > 86400:
            self._av_alerted = time.monotonic()
            self.emit("antivirus.signatures_outdated" if info.get("available") else "antivirus.unavailable", problem,
                      Severity.HIGH, db_version=info.get("db_version"), db_date=info.get("db_date"))

    def _restore_dynamic(self) -> None:
        try:
            self.dynamic.restore()
        except Exception as exc:  # noqa: BLE001 - never fail an apply because of a runtime entry
            log.error("could not restore isolation/block entries: %s", exc)

    # ---------------------------------------------------------------- phase 8: high availability
    def ha_status(self) -> dict:
        """Role from keepalived (written by the notify script) cross-checked with the kernel: the
        node is active when it holds every virtual IP."""
        from fwpro.ha.render import STATE_FILE, current_node, vips

        state = self.store.current()
        if state is None or not state.ha.enabled:
            return {"enabled": False}
        node = current_node()
        addrs = {}
        res = self.runner.run(["ip", "-j", "addr", "show"])
        try:
            for link in json.loads(res.stdout or "[]") if res.ok else []:
                for a in link.get("addr_info", []):
                    addrs.setdefault(link["ifname"], set()).add(f"{a.get('local')}/{a.get('prefixlen')}")
        except ValueError:
            pass
        items = [{"interface": v.interface, "address": v.address, "present": v.address in addrs.get(v.interface, set())}
                 for v in vips(state, node)]
        try:
            reported = Path(STATE_FILE).read_text().strip().lower()
        except OSError:
            reported = "unknown"
        held = sum(i["present"] for i in items)
        role = "master" if items and held == len(items) else "backup" if held == 0 else "split"
        ct = self.runner.run(["conntrackd", "-s"]) if state.ha.conntrack_sync else None
        return {"enabled": True, "node": node.value, "role": role, "keepalived_state": reported, "vips": items,
                "keepalived": self.runner.run(["systemctl", "is-active", "--quiet", "keepalived.service"]).ok,
                "conntrackd": None if ct is None else {"ok": ct.ok, "stats": (ct.stdout or ct.stderr)[-2000:]},
                "version": state.version}

    def ha_tick(self) -> None:
        state = self.store.current()
        if state is None or not state.ha.enabled:
            return
        role = self.ha_status()["role"]
        if role != self._ha_role:
            if self._ha_role is not None or role == "master":
                text = {"master": "Este nodo pasa a ACTIVO (tiene las IP virtuales)",
                        "backup": "Este nodo pasa a PASIVO (el otro nodo tiene las IP virtuales)",
                        "split": "HA inconsistente: este nodo solo tiene parte de las IP virtuales"}[role]
                sev = Severity.HIGH if role in ("master", "split") and self._ha_role is not None else Severity.INFO
                self.emit(f"ha.{role}", text, sev, node=os.environ.get("FWPRO_HA_NODE", "primary"), previous=self._ha_role)
            self._ha_role = role

    def security_tick(self) -> None:
        try:
            self.ha_tick()
            self.security.poll()
            for e in self.dynamic.sync_from_kernel():
                self.emit("security.device_isolated", f"Equipo {e.ip} aislado por regla QUARANTINE", Severity.HIGH,
                          ip=e.ip, source="rule")
            if time.monotonic() >= self._next_sandbox:
                self._next_sandbox = time.monotonic() + 30
                self.sandbox.tick()
            if time.monotonic() >= self._next_maintenance:
                self._next_maintenance = time.monotonic() + 300
                self.security.maintenance()
                self.antivirus_maintenance()
                self.ioc_refresh()
        except Exception:  # noqa: BLE001 - detection is best effort, the data plane loop continues
            log.exception("security tick failed")

    def isolate(self, ip: str, ttl_minutes: int, reason: str, user: str | None = None) -> dict:
        entry = self.dynamic.add("isolated", ip, ttl_minutes * 60, reason, "manual")
        self.emit("security.device_isolated", f"Equipo {ip} aislado manualmente: {reason}", Severity.HIGH,
                  ip=ip, ttl_minutes=ttl_minutes, source="manual", by=user)
        return entry.to_dict()

    def release(self, kind: str, ip: str, user: str | None = None) -> bool:
        ok = self.dynamic.remove(kind, ip)
        type_ = "security.device_restored" if kind == "isolated" else "security.ip_unblocked"
        self.emit(type_, f"{'Equipo' if kind == 'isolated' else 'IP'} {ip} liberado", Severity.INFO, ip=ip, by=user)
        return ok

    def block(self, ip: str, ttl_minutes: int, reason: str, user: str | None = None) -> dict:
        entry = self.dynamic.add("blocked", ip, ttl_minutes * 60, reason, "manual")
        self.emit("security.ip_blocked", f"IP {ip} bloqueada manualmente: {reason}", Severity.WARNING,
                  remote_ip=ip, ttl_minutes=ttl_minutes, by=user)
        return entry.to_dict()

    def security_status(self) -> dict:
        state = self.store.current()
        mode = state.security.ids_mode.value if state else "off"
        return {
            "ids_mode": mode,
            "suricata_active": mode != "off" and self.runner.run(["systemctl", "is-active", "--quiet", "suricata.service"]).ok,
            "rules": self.security.rules_info(),
            "alerts_seen": self.security.alerts_seen,
            "dynamic": self.dynamic.view(),
        }

    def metrics_tick(self) -> None:
        state = self.store.current()
        if state is None or time.monotonic() < self._next_sample:
            return
        self._next_sample = time.monotonic() + state.monitoring.sample_interval_s
        try:
            self.metrics.sample()
        except Exception:  # noqa: BLE001 - monitoring must never stop the data plane loop
            log.exception("metrics sampling failed")

    def mac_for_ip(self, ip: str) -> str | None:
        """MAC of a LAN client from the neighbor table, cached for 60 s."""
        if time.monotonic() - self._mac_cache_at > 60:
            try:
                self._mac_cache = {n.ip: n.mac for n in self.neighbors()}
            except Exception:  # noqa: BLE001
                self._mac_cache = {}
            self._mac_cache_at = time.monotonic()
        return self._mac_cache.get(ip)

    # ------------------------------------------------------------------ inventory
    def neighbors(self) -> list[Neighbor]:
        state = self.store.current()
        ifaces = None
        if state is not None:
            ifaces = {i.name for i in state.interfaces_with_role(InterfaceRole.LAN, InterfaceRole.DMZ, InterfaceRole.MGMT)}
        return read_neighbors(self.runner, ifaces)

    def status(self) -> dict:
        current = self.store.current()
        return {
            "started_at": self.started_at.isoformat(),
            "version": current.version if current else None,
            "sha256": current.content_hash() if current else None,
            "pending_confirmation": self._pending_version,
            "last_apply": self.last_apply.to_dict() if self.last_apply else None,
            "wans": self.machine.snapshot() if self.machine else [],
        }
