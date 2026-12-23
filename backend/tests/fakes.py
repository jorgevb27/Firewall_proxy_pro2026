"""Test doubles: a fake kernel behind the CommandRunner interface, and a fake agent client."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path

from fwpro.agent.runner import CommandResult
from fwpro.state.models import DesiredState

FailRule = Callable[[list[str], str | None], bool]


class FakeKernel:
    """Models just enough of nft and iproute2 for the applier: the loaded table comment and the
    set of `ip rule` priorities. Commands matching a fail rule return exit code 1."""

    def __init__(self) -> None:
        self.table_comment: str | None = None
        self.loaded_rulesets: list[str] = []
        self.rule_priorities: list[int] = [0, 32766, 32767]
        self.commands: list[tuple[tuple[str, ...], str | None]] = []
        self.fail_rules: list[FailRule] = []
        self.neighbors_json = "[]"
        self.default_routes = ["default via 203.0.113.1 dev wan1 proto static"]
        self.stale_comment = False  # simulate a kernel that silently kept the old table
        self.links: dict[str, dict] = {
            n: {"ifname": n} for n in ("lo", "wan1", "wan2", "wan3", "lan.10", "lan.20", "lan.30", "trunk0")
        }
        self.addresses: set[tuple[str, str]] = set()
        self.active_units: set[str] = set()
        self.unit_reloads: list[str] = []

    def fail_when(self, rule: FailRule) -> None:
        self.fail_rules.append(rule)

    def _ok(self, args, stdout: str = "") -> CommandResult:
        return CommandResult(tuple(args), 0, stdout, "")

    def run(self, args: list[str], *, input: str | None = None, timeout: float = 30.0) -> CommandResult:
        self.commands.append((tuple(args), input))
        for rule in self.fail_rules:
            if rule(args, input):
                return CommandResult(tuple(args), 1, "", f"simulated failure: {' '.join(args)}")

        if args[:2] == ["nft", "-c"]:
            return self._ok(args)
        if args[:2] == ["nft", "-f"]:
            text = Path(args[2]).read_text(encoding="utf-8")
            self.loaded_rulesets.append(text)
            if not self.stale_comment:
                m = re.search(r'comment "(fwpro v[^"]+)"', text)
                self.table_comment = m.group(1) if m else None
            return self._ok(args)
        if args[:3] == ["nft", "list", "table"]:
            if self.table_comment is None:
                return CommandResult(tuple(args), 1, "", "No such file or directory")
            body = f'table inet fwpro {{\n\tcomment "{self.table_comment}"\n\tchain input {{\n\t\tcomment "rule:1"\n\t}}\n}}\n'
            return self._ok(args, body)
        if args[:3] == ["nft", "delete", "table"]:
            self.table_comment = None
            return self._ok(args)
        if args[:4] == ["ip", "route", "show", "default"]:
            return self._ok(args, "".join(f"{r}\n" for r in self.default_routes))
        if args[:4] == ["nft", "-j", "list", "ruleset"]:
            return self._ok(args, '{"nftables": []}')
        if args[:4] == ["ip", "-j", "rule", "show"]:
            return self._ok(args, json.dumps([{"priority": p} for p in self.rule_priorities]))
        if args[:3] == ["ip", "-j", "neigh"]:
            return self._ok(args, self.neighbors_json)
        if args[:5] == ["ip", "-j", "-d", "link", "show"]:
            return self._ok(args, json.dumps(list(self.links.values())))
        if args[:3] == ["ip", "link", "add"]:  # ip link add link P name X type vlan id N
            parent, name, vid = args[4], args[6], int(args[10])
            if parent not in self.links:
                return CommandResult(tuple(args), 1, "", f'Cannot find device "{parent}"')
            self.links[name] = {"ifname": name, "link": parent, "linkinfo": {"info_kind": "vlan", "info_data": {"id": vid}}}
            return self._ok(args)
        if args[:4] == ["ip", "link", "del", "dev"]:
            self.links.pop(args[4], None)
            return self._ok(args)
        if args[:4] == ["ip", "link", "set", "dev"] and len(args) > 6 and args[5] == "alias":
            self.links[args[4]]["ifalias"] = args[6]
            return self._ok(args)
        if args[:3] == ["ip", "addr", "replace"]:
            if args[5] not in self.links:
                return CommandResult(tuple(args), 1, "", f'Cannot find device "{args[5]}"')
            self.addresses.add((args[5], args[3]))
            return self._ok(args)
        if args[:3] == ["ip", "addr", "del"]:
            self.addresses.discard((args[5], args[3]))
            return self._ok(args)
        if args[:4] == ["ip", "-j", "addr", "show"]:
            out: dict[str, list] = {n: [] for n in self.links}
            for iface, cidr in self.addresses:
                ip, prefix = cidr.split("/")
                out.setdefault(iface, []).append({"local": ip, "prefixlen": int(prefix)})
            return self._ok(args, json.dumps([{"ifname": n, "addr_info": a} for n, a in out.items()]))
        if args[0] == "systemctl":
            unit = args[-1]
            if args[1] == "is-active":
                return CommandResult(tuple(args), 0 if unit in self.active_units else 3, "", "")
            if args[1] in ("reload-or-restart", "restart", "start"):
                self.active_units.add(unit)
                self.unit_reloads.append(unit)
            elif args[1] == "stop":
                self.active_units.discard(unit)
            return self._ok(args)
        if args[0] == "openssl":
            Path(args[args.index("-keyout") + 1]).write_text("-----BEGIN PRIVATE KEY-----\nfake\n")
            Path(args[args.index("-out") + 1]).write_text("-----BEGIN CERTIFICATE-----\nfake\n")
            return self._ok(args)
        if args[:2] == ["ip", "-batch"]:
            for line in (input or "").splitlines():
                if m := re.match(r"rule add priority (\d+)", line):
                    self.rule_priorities.append(int(m.group(1)))
                elif m := re.match(r"rule del priority (\d+)", line):
                    self.rule_priorities.remove(int(m.group(1)))
            return self._ok(args)
        return self._ok(args)

    def ran(self, *prefix: str) -> list[tuple[str, ...]]:
        return [c for c, _ in self.commands if c[: len(prefix)] == prefix]


class FakeAgentClient:
    """Stands in for AgentClient in API tests; records what the API delivered."""

    def __init__(self) -> None:
        self.applied: list[DesiredState] = []
        self.next_result: dict | None = None
        self.neighbors_list: list[dict] = []
        self.event_records: list[dict] = []
        self.confirmed = False

    def nettool(self, tool: str, body: dict) -> dict:
        self.nettools = [*getattr(self, "nettools", []), (tool, body)]
        return {"ok": True}

    def status(self) -> dict:
        return {"version": self.applied[-1].version if self.applied else None}

    def apply(self, state: DesiredState, *, confirm_timeout_s=None, force=False) -> dict:
        self.applied.append(state)
        if self.next_result is not None:
            return self.next_result
        return {"ok": True, "version": state.version, "sha256": state.content_hash(), "steps": [], "rolled_back": False}

    def confirm(self) -> dict:
        self.confirmed = True
        return {"confirmed": self.applied[-1].version}

    def rollback(self) -> dict:
        return {"ok": True}

    def wans(self) -> list[dict]:
        return [{"id": 1, "state": "up", "active": True}]

    def force_wan(self, wan_id: int) -> dict:
        return {"active": wan_id}

    def neighbors(self) -> list[dict]:
        return self.neighbors_list

    def events(self, after: int = 0) -> list[dict]:
        return [r for r in self.event_records if r["seq"] > after]

    navigation_records: list[dict] = []

    # Live metrics: unavailable unless a test installs them (mirrors an agent that is down).
    def metrics_current(self) -> dict:
        from fwpro.agent.client import AgentUnavailable

        raise AgentUnavailable("agent unreachable (test double)")

    metrics_devices = metrics_current

    def metrics_history(self, minutes: int = 30) -> list[dict]:
        return self.metrics_current()

    def metrics_device(self, ip: str) -> dict | None:
        return self.metrics_current()

    def navigation(self, params: dict) -> list[dict]:
        self.last_navigation_params = params
        return [dict(r) for r in self.navigation_records]

    def navigation_usage(self, minutes: int = 60) -> dict:
        return {"window_minutes": minutes, "applications": [], "top_domains": [],
                "top_devices": [{"ip": "192.168.10.40", "hits": 3, "bytes": 10}]}
