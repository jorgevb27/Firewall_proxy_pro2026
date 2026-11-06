"""Runtime isolation and blocking (spec §29): the dyn_quarantine and dyn_block nftables sets.

Changes take effect immediately with `nft add/delete element` - no config apply, no API needed.
Every entry has an expiry. The agent persists the entries (including those added by QUARANTINE
firewall rules inside the kernel) and re-adds them after each table reload, so an apply or a
failover never silently releases an isolated device.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass
from ipaddress import IPv4Address
from pathlib import Path

from fwpro.agent.runner import CommandRunner, check
from fwpro.agent.store import atomic_write
from fwpro.firewall.compiler import DYN_BLOCK, DYN_QUARANTINE, TABLE, TABLE_FAMILY

SETS = {"isolated": DYN_QUARANTINE, "blocked": DYN_BLOCK}


@dataclass
class Entry:
    ip: str
    expires: float  # epoch seconds
    reason: str
    source: str  # manual | auto | rule

    def to_dict(self) -> dict:
        return {"ip": self.ip, "expires": self.expires, "reason": self.reason, "source": self.source}


class DynamicSets:
    def __init__(self, runner: CommandRunner, path: Path, clock=time.time) -> None:
        self.runner, self.path, self.clock = runner, path, clock
        self.lock = threading.Lock()
        self.entries: dict[str, dict[str, Entry]] = {"isolated": {}, "blocked": {}}
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        data = json.loads(self.path.read_text(encoding="utf-8"))
        for kind in self.entries:
            for e in data.get(kind, []):
                self.entries[kind][e["ip"]] = Entry(**e)

    def _save(self) -> None:
        atomic_write(self.path, json.dumps({k: [e.to_dict() for e in v.values()] for k, v in self.entries.items()}, indent=1))

    def _prune(self) -> None:
        now = self.clock()
        for kind in self.entries:
            for ip in [ip for ip, e in self.entries[kind].items() if e.expires <= now]:
                del self.entries[kind][ip]

    def add(self, kind: str, ip: str, ttl_s: int, reason: str, source: str) -> Entry:
        IPv4Address(ip)  # validates; raises ValueError
        ttl_s = max(60, int(ttl_s))
        with self.lock:
            entry = Entry(ip, self.clock() + ttl_s, reason[:200], source)
            self.entries[kind][ip] = entry
            self._kernel_add(kind, entry)
            self._save()
        return entry

    def remove(self, kind: str, ip: str) -> bool:
        with self.lock:
            existed = self.entries[kind].pop(ip, None) is not None
            res = self.runner.run(["nft", "delete", "element", TABLE_FAMILY, TABLE, SETS[kind], f"{{ {ip} }}"])
            self._save()
            return existed or res.ok

    def _kernel_add(self, kind: str, e: Entry) -> None:
        remaining = max(60, int(e.expires - self.clock()))
        # `add` keeps an existing element; delete first so a re-isolation refreshes the timeout.
        self.runner.run(["nft", "delete", "element", TABLE_FAMILY, TABLE, SETS[kind], f"{{ {e.ip} }}"])
        check(self.runner.run(["nft", "add", "element", TABLE_FAMILY, TABLE, SETS[kind], f"{{ {e.ip} timeout {remaining}s }}"]))

    def sync_from_kernel(self) -> list[Entry]:
        """Adopt entries the kernel added by itself (QUARANTINE rules). Returns the new ones."""
        new: list[Entry] = []
        res = self.runner.run(["nft", "-j", "list", "set", TABLE_FAMILY, TABLE, DYN_QUARANTINE])
        if not res.ok:
            return new
        try:
            items = json.loads(res.stdout).get("nftables", [])
        except ValueError:
            return new
        with self.lock:
            for item in items:
                for elem in (item.get("set") or {}).get("elem", []) or []:
                    e = elem.get("elem", elem) if isinstance(elem, dict) else {"val": elem}
                    ip = e.get("val")
                    if isinstance(ip, str) and ip not in self.entries["isolated"]:
                        entry = Entry(ip, self.clock() + int(e.get("expires", 3600)), "firewall rule QUARANTINE", "rule")
                        self.entries["isolated"][ip] = entry
                        new.append(entry)
            if new:
                self._save()
        return new

    def restore(self) -> None:
        """Re-add every live entry after the table was reloaded."""
        with self.lock:
            self._prune()
            for kind, entries in self.entries.items():
                for e in entries.values():
                    self._kernel_add(kind, e)
            self._save()

    def view(self) -> dict[str, list[dict]]:
        with self.lock:
            self._prune()
            return {k: sorted((e.to_dict() for e in v.values()), key=lambda d: d["expires"]) for k, v in self.entries.items()}
