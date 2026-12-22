"""BACKUP -> VALIDATE -> SIMULATE -> APPLY -> VERIFY -> ROLLBACK IF FAILURE (spec §43, §66)."""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
from dataclasses import dataclass, field, replace
from enum import StrEnum

from fwpro.agent.runner import CommandError, CommandRunner, check
from fwpro.agent.services import ServiceError, ServiceManager, service_specs
from fwpro.dhcp.dnsmasq import DHCP_CONF
from fwpro.dns.unbound import UNBOUND_CONF
from fwpro.proxy.squid import SQUID_CONF
from fwpro.shaping.tc import apply_shaping, compile_shaping, verify_shaping
from fwpro.vlan.links import LinkConflict, LinkPlan, apply_links, compile_links, wan_addresses
from fwpro.agent.store import StateStore
from fwpro.firewall.compiler import TABLE, TABLE_FAMILY, compile_nftables, table_comment
from fwpro.multiwan.policy import WanRuntime
from fwpro.routing.compiler import RULE_PRIO_MAX, RULE_PRIO_MIN, RoutingPlan, compile_routing
from fwpro.state.models import DesiredState
from fwpro.state.validation import StateValidationError, validate_state

log = logging.getLogger(__name__)

_TABLE_COMMENT = re.compile(r'^\tcomment "([^"]*)"$', re.MULTILINE)


class Step(StrEnum):
    BACKUP = "backup"
    VALIDATE = "validate"
    SIMULATE = "simulate"
    APPLY = "apply"
    VERIFY = "verify"
    ROLLBACK = "rollback"


@dataclass
class StepLog:
    step: Step
    ok: bool
    detail: str = ""


@dataclass
class ApplyResult:
    ok: bool
    version: int
    sha256: str
    steps: list[StepLog] = field(default_factory=list)
    error: str | None = None
    rolled_back: bool = False
    unchanged: bool = False
    backup_path: str | None = None

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "version": self.version,
            "sha256": self.sha256,
            "steps": [{"step": s.step.value, "ok": s.ok, "detail": s.detail} for s in self.steps],
            "error": self.error,
            "rolled_back": self.rolled_back,
            "unchanged": self.unchanged,
            "backup_path": self.backup_path,
        }


class _StepFailed(Exception):
    def __init__(self, step: Step, detail: str):
        self.step = step
        self.detail = detail
        super().__init__(f"{step}: {detail}")


class Applier:
    def __init__(self, runner: CommandRunner, store: StateStore, fs_root: str = "/", post_load=None) -> None:
        self.runner = runner
        self.store = store
        self.services = ServiceManager(runner, fs_root)
        # Called after every successful table load (the agent re-adds runtime isolation/blocks).
        self.post_load = post_load

    def _load_table(self, text: str) -> None:
        self._nft_file(text, check_only=False)
        if self.post_load is not None:
            self.post_load()

    # ------------------------------------------------------------------ kernel operations
    def _nft_file(self, text: str, *, check_only: bool) -> None:
        fd, path = tempfile.mkstemp(prefix="fwpro-", suffix=".nft")
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            args = ["nft", "-c", "-f", path] if check_only else ["nft", "-f", path]
            check(self.runner.run(args))
        finally:
            os.unlink(path)

    def _owned_rule_priorities(self) -> list[int]:
        res = check(self.runner.run(["ip", "-j", "rule", "show"]))
        rules = json.loads(res.stdout or "[]")
        return [r["priority"] for r in rules if RULE_PRIO_MIN <= r.get("priority", -1) <= RULE_PRIO_MAX]

    def apply_routing(self, plan: RoutingPlan) -> None:
        # Remove everything fwpro owns, then add the plan. `ip rule del priority N` removes one
        # rule per call, so duplicates are deleted one by one.
        deletes = [f"rule del priority {p}" for p in self._owned_rule_priorities()]
        if deletes:
            check(self.runner.run(["ip", "-batch", "-"], input="\n".join(deletes) + "\n"))
        for table in plan.managed_tables:
            # Flushing a table that does not exist yet is not an error worth stopping for.
            self.runner.run(["ip", "route", "flush", "table", str(table)])
        check(self.runner.run(["ip", "-batch", "-"], input=plan.batch()))

    def apply_runtime(self, state: DesiredState, runtime: WanRuntime, *, full: bool = False) -> None:
        """Re-apply the committed configuration with new WAN health (failover / failback), or
        completely (`full`, used by rollback: also VLAN links).

        The configuration already passed the full pipeline when it was committed, so this only
        re-renders and loads. nft keeps the old table if loading fails. Services are only
        reloaded when their rendered files change (Squid's PBR marks depend on WAN health).
        """
        if full:
            apply_links(self.runner, compile_links(state))
        self._load_table(compile_nftables(state, runtime))
        self.apply_routing(compile_routing(state, runtime))
        if full:
            apply_shaping(self.runner, compile_shaping(state))
        for spec in service_specs(state, runtime):
            self.services.converge(spec)

    def _drop_wan_addresses(self, old: DesiredState, new: DesiredState) -> None:
        """Remove the WAN addresses fwpro assigned for `old` that `new` does not use. Runs before the
        new ones are added: deleting a primary address can take its secondaries with it."""
        pristine = self.store.pristine()
        if pristine is None:
            return  # unknown whether the host had them before fwpro: leave them
        for iface, cidr in set(wan_addresses(old)) - set(compile_links(new).addresses):
            if cidr not in pristine["addresses"].get(iface, []):
                # It may already be gone together with its interface.
                self.runner.run(["ip", "addr", "del", cidr, "dev", iface])

    def _snapshot(self) -> dict[str, str]:
        files: dict[str, str] = {}
        for name, args in {
            "ruleset.json": ["nft", "-j", "list", "ruleset"],
            "rules.json": ["ip", "-j", "rule", "show"],
            "routes.json": ["ip", "-j", "route", "show", "table", "all"],
            "links.json": ["ip", "-j", "-d", "link", "show"],
        }.items():
            res = self.runner.run(args)
            files[name] = res.stdout if res.ok else json.dumps({"error": res.stderr})
        for path in (SQUID_CONF, UNBOUND_CONF, DHCP_CONF):
            real = self.services._real(path)
            if real.exists():
                files[real.name] = real.read_text(encoding="utf-8")
        return files

    def verify(self, state: DesiredState) -> None:
        """Raise if the kernel does not hold `state` (used for drift detection)."""
        self._verify(state)

    def _verify(self, state: DesiredState) -> None:
        # Text output on purpose: nftables 1.0.6 (Debian 12) keeps table comments in the kernel
        # but omits them from `nft -j` output. The table-level comment is the only one indented
        # by exactly one tab.
        res = check(self.runner.run(["nft", "list", "table", TABLE_FAMILY, TABLE]))
        match = _TABLE_COMMENT.search(res.stdout)
        got = match.group(1) if match else None
        expected = table_comment(state)
        if got != expected:
            raise _StepFailed(Step.VERIFY, f"kernel table comment {got!r} != expected {expected!r}")
        owned = self._owned_rule_priorities()
        if RULE_PRIO_MIN not in owned:
            raise _StepFailed(Step.VERIFY, "policy routing rules are missing after apply")

    # ------------------------------------------------------------------ pipeline
    def apply(self, state: DesiredState, runtime: WanRuntime | None = None, *, force: bool = False) -> ApplyResult:
        runtime = runtime or WanRuntime.all_healthy(state)
        result = ApplyResult(ok=False, version=state.version, sha256=state.content_hash())
        current = self.store.current()
        if not force and current is not None and current.content_hash() == result.sha256:
            result.ok = result.unchanged = True
            return result

        kernel_touched = False
        try:
            # BACKUP
            backup = self.store.new_backup(self._snapshot())
            result.backup_path = str(backup)
            result.steps.append(StepLog(Step.BACKUP, True, str(backup)))

            if current is None:
                self._save_pristine()

            # VALIDATE
            try:
                validate_state(state)
            except StateValidationError as exc:
                raise _StepFailed(Step.VALIDATE, str(exc)) from exc
            nft_text = compile_nftables(state, runtime)
            plan = compile_routing(state, runtime)
            links = compile_links(state)
            shaping = compile_shaping(state)
            specs = service_specs(state, runtime)
            result.steps.append(StepLog(Step.VALIDATE, True))

            # SIMULATE: the kernel parses and checks the whole transaction without committing it;
            # each service validates its rendered config in a staging directory.
            try:
                self._nft_file(nft_text, check_only=True)
                for spec in specs:
                    self.services.simulate(spec)
            except CommandError as exc:
                raise _StepFailed(Step.SIMULATE, exc.result.stderr.strip()) from exc
            except ServiceError as exc:
                raise _StepFailed(Step.SIMULATE, str(exc)) from exc
            checked = ["nft -c"] + [f"{s.name} config" for s in specs if s.enabled]
            result.steps.append(StepLog(Step.SIMULATE, True, ", ".join(checked) + " ok"))

            # APPLY: links first (routes and services need the interfaces), then kernel, then services.
            kernel_touched = True
            try:
                if current is not None:
                    self._drop_wan_addresses(current, state)
                changes = apply_links(self.runner, links)
                self._load_table(nft_text)
                self.apply_routing(plan)
                apply_shaping(self.runner, shaping)
                for spec in specs:
                    self.services.converge(spec)
            except (CommandError, LinkConflict, ServiceError) as exc:
                raise _StepFailed(Step.APPLY, str(exc)) from exc
            result.steps.append(StepLog(Step.APPLY, True, "; ".join(changes)))

            # VERIFY
            try:
                self._verify(state)
                verify_shaping(self.runner, shaping)
                for spec in specs:
                    self.services.verify(spec)
            except (CommandError, ServiceError, RuntimeError) as exc:
                raise _StepFailed(Step.VERIFY, str(exc)) from exc
            result.steps.append(StepLog(Step.VERIFY, True))

            self.store.commit(state)
            result.ok = True
            return result

        except _StepFailed as failure:
            log.error("apply of version %s failed at %s: %s", state.version, failure.step, failure.detail)
            result.steps.append(StepLog(failure.step, False, failure.detail))
            result.error = f"{failure.step}: {failure.detail}"
            if kernel_touched:
                result.rolled_back = self._rollback_to(current, state, result)
            return result

    def _rollback_to(self, previous: DesiredState | None, attempted: DesiredState, result: ApplyResult) -> bool:
        if previous is None:
            # First ever apply. Removing the table would leave the host with no filtering at all,
            # so the (atomically loaded, deny-by-default) ruleset stays and the failure is reported.
            result.steps.append(
                StepLog(Step.ROLLBACK, False, "no previous state to restore; new ruleset kept, routing may be incomplete")
            )
            return False
        try:
            self._drop_wan_addresses(attempted, previous)
            self.apply_runtime(previous, WanRuntime.all_healthy(previous), full=True)
            self._verify(previous)
        except (CommandError, _StepFailed, LinkConflict, ServiceError) as exc:
            log.critical("ROLLBACK FAILED: %s", exc)
            result.steps.append(StepLog(Step.ROLLBACK, False, str(exc)))
            return False
        result.steps.append(StepLog(Step.ROLLBACK, True, f"restored version {previous.version}"))
        return True

    def rollback(self) -> ApplyResult:
        """Operator/commit-confirm rollback: re-apply previous.json through the full pipeline."""
        previous = self.store.previous()
        if previous is None:
            current, pristine = self.store.current(), self.store.pristine()
            if current is None or pristine is None:
                return ApplyResult(ok=False, version=0, sha256="", error="no previous state to roll back to")
            return self._remove(current, pristine)
        return self.apply(previous, force=True)

    # ------------------------------------------------------------------ undoing the first apply
    def _default_routes(self) -> list[str]:
        out = check(self.runner.run(["ip", "route", "show", "default"])).stdout
        flags = {"linkdown", "dead"}
        return [" ".join(w for w in line.split() if w not in flags) for line in out.splitlines() if line.strip()]

    def _save_pristine(self) -> None:
        """Before the first ever apply: what is needed to undo it. Without this, a first configuration
        that cuts the administrator's access could not be reverted by commit-confirm."""
        if self.store.pristine() is not None or self.runner.run(["nft", "list", "table", TABLE_FAMILY, TABLE]).ok:
            return
        try:
            addrs = json.loads(check(self.runner.run(["ip", "-j", "addr", "show"])).stdout or "[]")
            self.store.save_pristine({
                "default_routes": self._default_routes(),
                "addresses": {a["ifname"]: [f"{i['local']}/{i['prefixlen']}" for i in a.get("addr_info", [])] for a in addrs},
            })
        except CommandError as exc:
            raise _StepFailed(Step.BACKUP, str(exc)) from exc

    def _remove(self, state: DesiredState, pristine: dict) -> ApplyResult:
        """Take the only configuration ever applied out of the host. Every step is attempted: one
        failure must not keep the rest (and the administrator's access) from being restored."""
        errors: list[str] = []

        def step(fn) -> None:  # noqa: ANN001
            try:
                fn()
            except (CommandError, LinkConflict, ServiceError) as exc:
                errors.append(str(exc))

        def restore_defaults() -> None:
            wanted = pristine["default_routes"]
            if wanted:
                check(self.runner.run(["ip", "-batch", "-"], input="".join(f"route replace {r}\n" for r in wanted)))
            for route in self._default_routes():
                if route not in wanted:
                    check(self.runner.run(["ip", "route", "del", *route.split()]))

        def remove_static() -> None:
            for r in state.static_routes:
                via = (["via", str(r.gateway)] if r.gateway else []) + (["dev", r.interface] if r.interface else [])
                # It may already be gone together with its interface.
                self.runner.run(["ip", "route", "del", str(r.destination), *via, "metric", str(r.metric)])

        def remove_links() -> None:
            for iface, cidr in compile_links(state).addresses:
                if cidr not in pristine["addresses"].get(iface, []):
                    self.runner.run(["ip", "addr", "del", cidr, "dev", iface])
            apply_links(self.runner, LinkPlan((), ()))

        step(lambda: check(self.runner.run(["nft", "delete", "table", TABLE_FAMILY, TABLE])))
        step(lambda: self.apply_routing(replace(compile_routing(state), rules=(), routes=())))
        step(restore_defaults)
        step(remove_static)
        for spec in service_specs(state):
            # ClamAV runs with the distribution's own configuration and does not affect traffic.
            if spec.enabled and spec.name not in ("antivirus", "signatures"):
                step(lambda spec=spec: self.services.reload(replace(spec, enabled=False), False))
        step(lambda: apply_shaping(self.runner, replace(compile_shaping(state), interfaces=())))
        step(remove_links)
        self.store.clear()
        if errors:
            log.critical("first configuration removed with errors: %s", errors)
        return ApplyResult(ok=not errors, version=0, sha256="", rolled_back=not errors, error="; ".join(errors) or None)
