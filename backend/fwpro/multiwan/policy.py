"""Which WANs carry default traffic, given configuration and live health."""

from __future__ import annotations

from dataclasses import dataclass, field

from fwpro.state.models import DesiredState, MultiWanMode, Wan


@dataclass(frozen=True)
class WanRuntime:
    """Live data-plane view of the WANs, produced by the health monitor.

    `active` is the WAN chosen by the failover state machine. It can differ from the
    best-priority healthy WAN when failback is manual.
    """

    healthy: frozenset[int] = field(default_factory=frozenset)
    active: int | None = None

    @classmethod
    def all_healthy(cls, state: DesiredState) -> WanRuntime:
        """Optimistic runtime used before the first health round and for previews."""
        return cls(healthy=frozenset(w.id for w in state.wans if w.enabled))


@dataclass(frozen=True)
class EffectiveWans:
    primary: Wan | None  # default route for the gateway itself, and the failover target
    balanced: tuple[Wan, ...]  # WANs that receive new LAN connections (one element in failover mode)
    usable_ids: frozenset[int]  # enabled and healthy (or all enabled when everything is down)
    all_down: bool


def by_priority(wans) -> list[Wan]:
    return sorted(wans, key=lambda w: (w.priority, w.id))


def effective_wans(state: DesiredState, runtime: WanRuntime) -> EffectiveWans:
    enabled = [w for w in state.wans if w.enabled]
    usable = [w for w in enabled if w.id in runtime.healthy]
    all_down = bool(enabled) and not usable
    if all_down:
        # Fail open for routing: if every probe fails (e.g. probe targets are filtered upstream)
        # keep routing through all enabled WANs instead of black-holing the whole network.
        usable = enabled
    usable = by_priority(usable)
    usable_ids = frozenset(w.id for w in usable)

    if not usable:
        return EffectiveWans(None, (), usable_ids, all_down)

    if state.multiwan.mode == MultiWanMode.FAILOVER:
        primary = next((w for w in usable if w.id == runtime.active), usable[0])
        return EffectiveWans(primary, (primary,), usable_ids, all_down)

    return EffectiveWans(usable[0], tuple(usable), usable_ids, all_down)
