"""Ransomware indicators on SMB traffic (spec §28, §31), from Suricata's SMB transaction log.

Per client IP, within a sliding window:
  * a ransom note created on a share (README_DECRYPT.txt ...)            -> immediately
  * files renamed to a known ransomware extension (.locked, .wncry ...)   -> >= 3
  * renames in general                                                    -> > max_renames
  * distinct new extensions introduced by renames                         -> > max_new_extensions
  * write operations                                                      -> > max_writes

What the network cannot see: process behaviour, registry changes, shadow-copy deletion on the host
(only an endpoint agent can), and SMB3 traffic with encryption enabled (opaque to Suricata).
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field

from fwpro.state.models import RansomwareSettings


def _ext(name: str) -> str:
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    return base.rsplit(".", 1)[-1].lower() if "." in base else ""


@dataclass
class _Window:
    renames: deque = field(default_factory=deque)  # (t, from, to)
    writes: deque = field(default_factory=deque)  # t
    notes: deque = field(default_factory=deque)  # (t, filename)
    suspicious: deque = field(default_factory=deque)  # (t, filename)
    total_ops: int = 0
    first_seen: float | None = None


@dataclass
class RansomwareFinding:
    ip: str
    server: str | None
    reasons: list[str]
    renames: int
    writes: int
    samples: list[str]
    duration_s: float


class SmbMonitor:
    def __init__(self, settings: Callable[[], RansomwareSettings], clock: Callable[[], float] = time.time) -> None:
        self._settings, self.clock = settings, clock
        self.windows: dict[str, _Window] = defaultdict(_Window)
        self.servers: dict[str, str] = {}
        self._flagged: dict[str, float] = {}

    def observe(self, rec: dict) -> RansomwareFinding | None:
        s = self._settings()
        if not s.enabled:
            return None
        smb = rec.get("smb") or {}
        ip = rec.get("src_ip")
        if not ip:
            return None
        now = self.clock()
        w = self.windows[ip]
        w.first_seen = w.first_seen or now
        w.total_ops += 1
        self.servers[ip] = rec.get("dest_ip")
        command = str(smb.get("command", "")).upper()
        filename = smb.get("filename") or ""
        rename = smb.get("rename") or {}
        if rename.get("to"):
            w.renames.append((now, rename.get("from", ""), rename["to"]))
            if _ext(rename["to"]) in s.suspicious_extensions:
                w.suspicious.append((now, rename["to"]))
        if "WRITE" in command:
            w.writes.append(now)
        if filename:
            low = filename.lower().replace("\\", "/").rsplit("/", 1)[-1]
            if any(p in low for p in s.ransom_note_patterns):
                w.notes.append((now, filename))
            if "CREATE" in command and _ext(filename) in s.suspicious_extensions:
                w.suspicious.append((now, filename))
        self._expire(w, now - s.window_s)
        return self._evaluate(ip, w, s, now)

    @staticmethod
    def _expire(w: _Window, cutoff: float) -> None:
        for q in (w.renames, w.notes, w.suspicious):
            while q and q[0][0] < cutoff:
                q.popleft()
        while w.writes and w.writes[0] < cutoff:
            w.writes.popleft()

    def _evaluate(self, ip: str, w: _Window, s: RansomwareSettings, now: float) -> RansomwareFinding | None:
        reasons: list[str] = []
        if w.notes:
            reasons.append(f"nota de rescate creada: {w.notes[-1][1]}")
        if len(w.suspicious) >= 3:
            reasons.append(f"{len(w.suspicious)} archivos con extensión de ransomware (.{_ext(w.suspicious[-1][1])})")
        if len(w.renames) > s.max_renames:
            reasons.append(f"{len(w.renames)} renombrados en {s.window_s} s")
        new_exts = {_ext(to) for _, frm, to in w.renames if _ext(to) and _ext(to) != _ext(frm)}
        if len(new_exts) > s.max_new_extensions:
            reasons.append(f"{len(new_exts)} extensiones nuevas por renombrado")
        if len(w.writes) > s.max_writes:
            reasons.append(f"{len(w.writes)} escrituras SMB en {s.window_s} s")
        if not reasons:
            return None
        if now - self._flagged.get(ip, -1e18) < s.window_s:
            return None  # one finding per window per client (spec §40)
        self._flagged[ip] = now
        samples = [to for _, _, to in list(w.renames)[-5:]] + [n for _, n in list(w.notes)[-2:]]
        return RansomwareFinding(ip=ip, server=self.servers.get(ip), reasons=reasons, renames=len(w.renames),
                                 writes=len(w.writes), samples=samples, duration_s=round(now - (w.first_seen or now), 1))
