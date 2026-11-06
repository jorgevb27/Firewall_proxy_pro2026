"""Anti-spam (spec §40): cooldown, deduplication, grouping, rate limit and digest, per channel.

Pure logic with an injectable clock: `offer()` is called for every event the channel wants and
returns the messages to send now; `tick()` is called periodically and returns the summaries whose
cooldown ended and the digest when it is due.
"""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field

from fwpro.core.events import Event, Severity
from fwpro.notifications.classify import event_weight, group_key
from fwpro.notifications.format import DigestEntry, Message, render_digest, render_event, render_summary, subject, zone
from fwpro.notifications.models import SEVERITY_RANK, AntiSpamPolicy, Category


@dataclass
class _Window:
    sample: Event
    category: Category
    first: float
    until: float
    max_severity: Severity
    suppressed: int = 0
    suppressed_ids: list[str] = field(default_factory=list)
    last: float = 0.0


class AntiSpam:
    def __init__(self, policy: Callable[[], AntiSpamPolicy], names: Callable[[], dict[str, str]],
                 clock: Callable[[], float] = time.time) -> None:
        self.policy = policy
        self.names = names
        self.clock = clock
        self.windows: dict[str, _Window] = {}
        self.sent: deque[float] = deque()
        self.digest: dict[tuple, DigestEntry] = {}
        self.digest_since: float | None = None
        self.stats = {"sent": 0, "summarised": 0, "digested": 0}

    # ------------------------------------------------------------------ rate limit
    def _allow(self, severity: Severity, now: float) -> bool:
        p = self.policy()
        while self.sent and now - self.sent[0] >= 3600:
            self.sent.popleft()
        if len(self.sent) < p.rate_limit_per_hour or (severity == Severity.CRITICAL and p.critical_bypasses_rate_limit):
            self.sent.append(now)
            return True
        return False

    def _to_digest(self, event: Event, category: Category, count: int, now: float) -> None:
        who = subject(event, self.names()) or ""
        key = (category, who)
        entry = self.digest.get(key)
        if entry is None:
            entry = self.digest[key] = DigestEntry(category, who, event.severity)
        entry.count += count
        if SEVERITY_RANK[event.severity] > SEVERITY_RANK[entry.severity]:
            entry.severity = event.severity
        if self.digest_since is None:
            self.digest_since = now
        self.stats["digested"] += count

    def _render(self, event: Event, category: Category) -> Message:
        msg = render_event(event, category, self.names(), zone(self.policy().timezone))
        msg.created = self.clock()
        return msg

    # ------------------------------------------------------------------ API
    def offer(self, event: Event, category: Category) -> list[Message]:
        now = self.clock()
        p = self.policy()
        key = group_key(event)
        out = self._close(key, now) if key in self.windows and now >= self.windows[key].until else []
        w = self.windows.get(key)
        if w is not None:
            if SEVERITY_RANK[event.severity] > SEVERITY_RANK[w.max_severity]:
                w.max_severity = event.severity  # escalation: a worse event is never held back
                if self._allow(event.severity, now):
                    self.stats["sent"] += 1
                    return out + [self._render(event, category)]
            w.suppressed += event_weight(event)
            w.suppressed_ids.append(event.id)
            w.last = now
            return out
        if self._allow(event.severity, now):
            if p.cooldown_minutes > 0:
                self.windows[key] = _Window(event, category, now, now + p.cooldown_minutes * 60, event.severity, last=now)
            self.stats["sent"] += 1
            out.append(self._render(event, category))
        else:
            self._to_digest(event, category, event_weight(event), now)
        return out

    def _close(self, key: str, now: float) -> list[Message]:
        w = self.windows.pop(key)
        if not w.suppressed:
            return []
        msg = render_summary(w.sample, w.category, w.suppressed, w.last - w.first, self.names(), w.suppressed_ids)
        msg.created = now
        if self._allow(w.max_severity, now):
            self.stats["summarised"] += 1
            return [msg]
        self._to_digest(w.sample, w.category, w.suppressed, now)
        return []

    def tick(self) -> list[Message]:
        now = self.clock()
        out: list[Message] = []
        for key in [k for k, w in self.windows.items() if now >= w.until]:
            out += self._close(key, now)
        if self.digest and self.digest_since is not None and now - self.digest_since >= self.policy().digest_minutes * 60:
            msg = render_digest(self.digest, now - self.digest_since)
            if self._allow(Severity.CRITICAL if self.policy().critical_bypasses_rate_limit else msg.severity, now):
                msg.created = now
                out.append(msg)
                self.digest, self.digest_since = {}, None
        return out
