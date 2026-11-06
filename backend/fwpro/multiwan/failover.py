"""Failover / failback state machine (spec §11).

Pure logic driven by probe results and an injectable clock, so every transition is unit-tested
without a network. The agent feeds it ProbeResults and re-applies the data plane whenever the
resulting WanRuntime changes.

Per-WAN states:
    UNKNOWN --ok--> UP            (optimistic at boot: UNKNOWN counts as usable)
    UNKNOWN --fail x fail_threshold--> DOWN
    UP      --fail x fail_threshold--> DOWN
    DOWN    --ok x recover_threshold--> UP
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum

from fwpro.multiwan.health import ProbeResult
from fwpro.multiwan.policy import WanRuntime, by_priority
from fwpro.state.models import DesiredState, FailbackMode, MultiWanMode


class WanState(StrEnum):
    UNKNOWN = "unknown"
    UP = "up"
    DOWN = "down"


@dataclass
class WanTrack:
    state: WanState = WanState.UNKNOWN
    ok_streak: int = 0
    fail_streak: int = 0
    up_since: float | None = None
    last: ProbeResult | None = None


@dataclass
class Transition:
    type: str  # wan.up | wan.down | wan.failover | wan.failback
    wan_id: int
    previous_wan_id: int | None = None
    detail: dict = field(default_factory=dict)


class FailoverMachine:
    def __init__(self, state: DesiredState, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self.tracks: dict[int, WanTrack] = {}
        self.active: int | None = None
        self.config = state
        self.reconfigure(state)

    def reconfigure(self, state: DesiredState) -> None:
        self.config = state
        ids = {w.id for w in state.wans}
        self.tracks = {i: self.tracks.get(i, WanTrack()) for i in ids}
        if self.active not in ids:
            self.active = None
        self.evaluate()  # pick an active WAN now, not on the first probe (avoids a spurious reload)

    def _usable(self) -> list[int]:
        return [
            w.id
            for w in by_priority(self.config.wans)
            if w.enabled and self.tracks[w.id].state in (WanState.UNKNOWN, WanState.UP)
        ]

    @property
    def runtime(self) -> WanRuntime:
        return WanRuntime(healthy=frozenset(self._usable()), active=self.active)

    def observe(self, result: ProbeResult) -> list[Transition]:
        wan = self.config.wan(result.wan_id)
        track = self.tracks.get(result.wan_id)
        if wan is None or track is None:
            return []
        hc = wan.health
        track.last = result
        out: list[Transition] = []
        if result.ok:
            track.ok_streak += 1
            track.fail_streak = 0
            needed = 1 if track.state == WanState.UNKNOWN else hc.recover_threshold
            if track.state != WanState.UP and track.ok_streak >= needed:
                track.state = WanState.UP
                track.up_since = self.clock()
                out.append(Transition("wan.up", wan.id, detail={"latency_ms": result.latency_ms}))
        else:
            track.fail_streak += 1
            track.ok_streak = 0
            if track.state != WanState.DOWN and track.fail_streak >= hc.fail_threshold:
                track.state = WanState.DOWN
                track.up_since = None
                out.append(Transition("wan.down", wan.id, detail={"errors": result.errors, "loss_pct": result.loss_pct}))
        return out + self.evaluate()

    def evaluate(self) -> list[Transition]:
        """Choose the active WAN. Returns failover/failback transitions."""
        usable = self._usable()
        if not usable:
            return []  # keep the current active; the policy layer fails open to all enabled WANs
        best = usable[0]
        previous = self.active

        if previous is None:
            self.active = best
            return []
        if previous not in usable:
            self.active = best
            return [Transition("wan.failover", best, previous)]
        if best != previous and self._prefers(best, previous) and self._may_failback(best):
            self.active = best
            return [Transition("wan.failback", best, previous)]
        return []

    def _prefers(self, a: int, b: int) -> bool:
        wa, wb = self.config.wan(a), self.config.wan(b)
        return wa is not None and wb is not None and (wa.priority, wa.id) < (wb.priority, wb.id)

    def _may_failback(self, wan_id: int) -> bool:
        policy = self.config.multiwan
        if policy.mode == MultiWanMode.LOAD_BALANCE:
            return True  # in LB mode "active" only selects the gateway's own default route
        if policy.failback == FailbackMode.MANUAL:
            return False
        track = self.tracks[wan_id]
        if track.up_since is None:  # UNKNOWN: never failed back to without a confirmed probe
            return False
        return self.clock() - track.up_since >= policy.failback_delay_s

    def force_active(self, wan_id: int) -> list[Transition]:
        """Manual failback / operator override. Only to a usable WAN."""
        if wan_id not in self._usable():
            raise ValueError(f"WAN {wan_id} is not usable")
        previous, self.active = self.active, wan_id
        return [] if previous == wan_id else [Transition("wan.failback", wan_id, previous, {"manual": True})]

    def snapshot(self) -> list[dict]:
        out = []
        for wan in by_priority(self.config.wans):
            t = self.tracks[wan.id]
            out.append(
                {
                    "id": wan.id,
                    "name": wan.name,
                    "interface": wan.interface,
                    "enabled": wan.enabled,
                    "state": t.state.value,
                    "active": wan.id == self.active,
                    "ok_streak": t.ok_streak,
                    "fail_streak": t.fail_streak,
                    "last": t.last.to_dict() if t.last else None,
                }
            )
        return out
