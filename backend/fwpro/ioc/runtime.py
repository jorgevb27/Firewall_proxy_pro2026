"""Runtime IOCs created by the automatic response (spec §62 "BLOCK IOC") on the gateway itself.

They take effect immediately (file hashes in the scanner, IPs in the dyn_block set), expire on their
own and persist across agent restarts. The dashboard can promote one to a permanent IOC.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from fwpro.agent.store import atomic_write


class RuntimeIocs:
    def __init__(self, path: Path, clock=time.time) -> None:
        self.path, self.clock = path, clock
        self.lock = threading.Lock()
        self.entries: dict[str, dict] = {}  # "type:value" -> entry
        try:
            for e in json.loads(path.read_text(encoding="utf-8")):
                self.entries[f"{e['type']}:{e['value']}"] = e
        except (OSError, ValueError, KeyError):
            pass

    def _prune(self) -> None:
        now = self.clock()
        for k in [k for k, e in self.entries.items() if e["expires"] <= now]:
            del self.entries[k]

    def add(self, type_: str, value: str, ttl_s: int, reason: str) -> dict:
        with self.lock:
            entry = {"type": type_, "value": value.lower(), "expires": self.clock() + max(60, ttl_s),
                     "reason": reason[:200], "created": self.clock()}
            self.entries[f"{type_}:{entry['value']}"] = entry
            self._save()
            return entry

    def remove(self, type_: str, value: str) -> bool:
        with self.lock:
            existed = self.entries.pop(f"{type_}:{value.lower()}", None) is not None
            self._save()
            return existed

    def hashes(self) -> dict[str, tuple[str, str]]:
        with self.lock:
            self._prune()
            return {e["value"]: ("block", f"automático: {e['reason']}") for e in self.entries.values() if e["type"] == "sha256"}

    def list(self) -> list[dict]:
        with self.lock:
            self._prune()
            return sorted(self.entries.values(), key=lambda e: e["created"], reverse=True)

    def _save(self) -> None:
        atomic_write(self.path, json.dumps(list(self.entries.values())))
