"""Managed system services (Squid, Unbound): render, validate in a staging directory, install
atomically, reload, verify. Services run as their own systemd units and keep working with the
last installed configuration if the agent, the API or the database go down (spec §4, §32)."""

from __future__ import annotations

import os
import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from fwpro.agent.runner import CommandError, CommandRunner, check
from fwpro.agent.store import atomic_write
from fwpro.dhcp.dnsmasq import DHCP_CONF, DHCP_UNIT, render_dhcp
from fwpro.dns.unbound import UNBOUND_CONF, render_unbound
from fwpro.multiwan.policy import WanRuntime
from fwpro.proxy.squid import (
    CERT_PATH, CERTGEN, INSPECTION_CA, INSPECTION_CA_PUBLIC, LIST_DIR, SQUID_CONF, SSL_DB, render_squid,
)
from fwpro.ids.suricata import CONF as SURICATA_CONF
from fwpro.ids.suricata import RULES_DIR, render_suricata
from fwpro.ha.render import CONNTRACKD_CONF, KEEPALIVED_CONF, current_node, render_conntrackd, render_keepalived
from fwpro.state.models import DesiredState, HaNode, IdsMode


@dataclass
class ServiceSpec:
    name: str
    unit: str
    enabled: bool
    render: Callable[[str], dict[str, str]]  # root prefix -> {absolute path: content}
    check_cmd: Callable[[str], list[str]]  # root prefix -> validation command
    managed_dirs: tuple[str, ...] = ()  # files there that are not rendered get removed
    prepare: Callable[["ServiceManager"], None] | None = None
    reload_cmd: list[str] = field(default_factory=list)
    restart_on_change: bool = False  # e.g. Suricata: the capture mode is a command-line option
    # Validation result filter: True = acceptable despite a non-zero exit (see keepalived below)
    accept: Callable[[str], bool] | None = None


def _keepalived_ok(output: str) -> bool:
    """keepalived --config-test also fails when an interface does not exist yet. On a first apply the
    VLAN interfaces are created later in the same pipeline (links step), so that error alone is
    accepted here; the verify step then requires keepalived to be running."""
    problems = [l for l in output.splitlines() if l.strip() and "doesn't exist" not in l and "Non-existent interface" not in l]
    return not problems


def service_specs(state: DesiredState, runtime: WanRuntime | None = None, node: HaNode | None = None) -> list[ServiceSpec]:
    node = node or current_node()
    ha = state.ha
    return [
        ServiceSpec(
            name="dns",
            unit="unbound.service",
            enabled=state.dns.enabled,
            render=lambda root: render_unbound(state, conf_path=root + UNBOUND_CONF),
            check_cmd=lambda root: ["unbound-checkconf", root + UNBOUND_CONF],
        ),
        ServiceSpec(
            name="dhcp",
            unit=DHCP_UNIT,
            enabled=state.dhcp.enabled,
            render=lambda root: render_dhcp(state, conf_path=root + DHCP_CONF),
            check_cmd=lambda root: ["dnsmasq", "--test", f"--conf-file={root}{DHCP_CONF}"],
            restart_on_change=True,  # dnsmasq does not re-read its configuration on reload; leases are on disk
        ),
        ServiceSpec(
            name="proxy",
            unit="squid.service",
            enabled=state.proxy.enabled,
            render=lambda root: render_squid(
                state, runtime, conf_path=root + SQUID_CONF, list_dir=root + LIST_DIR
            ).files,
            check_cmd=lambda root: ["squid", "-k", "parse", "-f", root + SQUID_CONF],
            managed_dirs=(LIST_DIR,),
            prepare=(lambda mgr: mgr.prepare_proxy(state)) if state.proxy.https_sni_filter else None,
        ),
        ServiceSpec(
            name="ids",
            unit="suricata.service",
            enabled=state.security.ids_mode != IdsMode.OFF,
            render=lambda root: render_suricata(state, root=root),
            check_cmd=lambda root: ["suricata", "-T", "-c", root + SURICATA_CONF, "-l", root or "/var/log/suricata"],
            prepare=lambda mgr: mgr.ensure_rules_file(),
            restart_on_change=True,
        ),
        # ClamAV: distribution units with their own configuration; fwpro only keeps them running
        # when the antivirus is enabled (signature updates are freshclam's job).
        ServiceSpec(name="antivirus", unit="clamav-daemon.service", enabled=state.antivirus.enabled,
                    render=lambda root: {}, check_cmd=lambda root: ["true"]),
        ServiceSpec(name="signatures", unit="clamav-freshclam.service", enabled=state.antivirus.enabled,
                    render=lambda root: {}, check_cmd=lambda root: ["true"]),
        # phase 8: high availability (spec §57)
        ServiceSpec(
            name="ha-vrrp",
            unit="keepalived.service",
            enabled=ha.enabled,
            render=lambda root: {root + KEEPALIVED_CONF: render_keepalived(state, node)},
            check_cmd=lambda root: ["keepalived", "--config-test", "-f", root + KEEPALIVED_CONF],
            accept=_keepalived_ok,
        ),
        ServiceSpec(
            name="ha-conntrack",
            unit="conntrackd.service",
            enabled=ha.enabled and ha.conntrack_sync,
            render=lambda root: {root + CONNTRACKD_CONF: render_conntrackd(state, node)},
            # conntrackd has no configuration test mode: validated by the integration test (real daemon)
            check_cmd=lambda root: ["true"],
            restart_on_change=True,
        ),
    ]


class ServiceError(RuntimeError):
    pass


class ServiceManager:
    """`fs_root` prefixes every installed path; tests point it at a temporary directory."""

    def __init__(self, runner: CommandRunner, fs_root: str = "/") -> None:
        self.runner = runner
        self.fs_root = fs_root.rstrip("/")

    def _real(self, path: str) -> Path:
        return Path(self.fs_root + path)

    # -------------------------------------------------------------- certificate for ssl-bump
    def ensure_proxy_certificate(self) -> None:
        """Squid requires a certificate on an ssl-bump port even when it only peeks, splices and
        terminates. This one is generated locally, never distributed and never presented to
        clients (generate-host-certificates=off, no bump action)."""
        target = self._real(CERT_PATH)
        if target.exists():
            return
        work = Path(tempfile.mkdtemp(prefix="fwpro-ca-"))
        try:
            key, crt = work / "key.pem", work / "crt.pem"
            check(self.runner.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650",
                                   "-subj", "/CN=fwpro proxy (not trusted, never presented)",
                                   "-keyout", str(key), "-out", str(crt)], timeout=60))
            atomic_write(target, key.read_text() + crt.read_text(), mode=0o640)
            _chgrp(target, "proxy")
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def prepare_proxy(self, state: DesiredState) -> None:
        self.ensure_proxy_certificate()
        if state.antivirus.enabled and state.antivirus.tls_inspection:
            self.ensure_inspection_ca()

    def ensure_inspection_ca(self) -> None:
        """CA for TLS inspection (spec §34). Unlike the peek-only certificate, this one IS presented
        (as issuer of per-site certificates), so clients must trust INSPECTION_CA_PUBLIC."""
        target, public = self._real(INSPECTION_CA), self._real(INSPECTION_CA_PUBLIC)
        if not target.exists():
            work = Path(tempfile.mkdtemp(prefix="fwpro-ica-"))
            try:
                key, crt = work / "key.pem", work / "crt.pem"
                check(self.runner.run([
                    "openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "1825", "-sha256",
                    "-subj", "/O=Sistema PRO/CN=Sistema PRO TLS Inspection CA",
                    "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                    "-keyout", str(key), "-out", str(crt)], timeout=120))
                atomic_write(target, key.read_text() + crt.read_text(), mode=0o640)
                atomic_write(public, crt.read_text(), mode=0o644)
                _chgrp(target, "proxy")
            finally:
                shutil.rmtree(work, ignore_errors=True)
        db = self._real(SSL_DB)
        if not db.exists():
            # certgen creates the db directory but not its parent (/var/lib/squid is not always
            # shipped by the package): found when validating against the real binary.
            db.parent.mkdir(parents=True, exist_ok=True)
            check(self.runner.run([CERTGEN, "-c", "-s", str(db), "-M", "16MB"], timeout=60))
            self.runner.run(["chown", "-R", "proxy:proxy", str(db)])

    def ensure_rules_file(self) -> None:
        """Suricata refuses to start without its rule file; until suricata-update has run once an
        empty file lets it start with fwpro's local rules only (reported as 'rules missing')."""
        path = self._real(RULES_DIR) / "suricata.rules"
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("", encoding="utf-8")

    # -------------------------------------------------------------- pipeline steps
    def simulate(self, spec: ServiceSpec) -> None:
        if not spec.enabled:
            return
        if spec.prepare:
            spec.prepare(self)
        if self._installed(spec):
            return
        stage = tempfile.mkdtemp(prefix=f"fwpro-{spec.name}-")
        try:
            for path, content in spec.render(stage).items():
                Path(path).parent.mkdir(parents=True, exist_ok=True)
                Path(path).write_text(content, encoding="utf-8")
            res = self.runner.run(spec.check_cmd(stage), timeout=60)
            if not res.ok and not (spec.accept and spec.accept((res.stdout or "") + (res.stderr or ""))):
                raise ServiceError(f"{spec.name}: {(res.stderr or res.stdout).strip()[-1500:]}")
        finally:
            shutil.rmtree(stage, ignore_errors=True)

    def _installed(self, spec: ServiceSpec) -> bool:
        """Exactly this configuration is already on disk, so it was validated when it was installed.
        Checking again would delay the firewall at boot: Suricata alone needs about 30 s to read its rules."""
        files = {self._real(p): c for p, c in spec.render("").items()}
        return bool(files) and all(p.exists() and p.read_text(encoding="utf-8") == c for p, c in files.items())

    def install(self, spec: ServiceSpec) -> bool:
        """Write the rendered files. Returns True if anything changed on disk."""
        if not spec.enabled:
            return False
        files = {self._real(p): c for p, c in spec.render("").items()}
        changed = False
        unit_changed = False
        for path, content in files.items():
            if not path.exists() or path.read_text(encoding="utf-8") != content:
                atomic_write(path, content, mode=0o644)
                changed = True
                unit_changed |= "/systemd/" in path.as_posix()
        if unit_changed:
            check(self.runner.run(["systemctl", "daemon-reload"]))
        for d in spec.managed_dirs:
            directory = self._real(d)
            if directory.is_dir():
                for f in directory.glob("*.txt"):
                    if f not in files:
                        f.unlink()
                        changed = True
        return changed

    def reload(self, spec: ServiceSpec, changed: bool) -> None:
        if not spec.enabled:
            if self.runner.run(["systemctl", "is-active", "--quiet", spec.unit]).ok:
                check(self.runner.run(["systemctl", "stop", spec.unit]))
            return
        active = self.runner.run(["systemctl", "is-active", "--quiet", spec.unit]).ok
        if changed or not active:
            verb = "restart" if spec.restart_on_change else "reload-or-restart"
            check(self.runner.run(["systemctl", verb, spec.unit], timeout=120))

    def verify(self, spec: ServiceSpec) -> None:
        if spec.enabled and not self.runner.run(["systemctl", "is-active", "--quiet", spec.unit]).ok:
            raise ServiceError(f"{spec.unit} is not active after reload")

    def converge(self, spec: ServiceSpec) -> None:
        try:
            if spec.enabled and spec.prepare:
                spec.prepare(self)
            self.reload(spec, self.install(spec))
        except CommandError as exc:
            raise ServiceError(f"{spec.name}: {exc}") from exc


def _chgrp(path: Path, group: str) -> None:
    try:
        import grp

        os.chown(path, 0, grp.getgrnam(group).gr_gid)
    except (ImportError, KeyError, PermissionError, OSError):
        pass  # non-Linux test environments; on the gateway the proxy group exists
